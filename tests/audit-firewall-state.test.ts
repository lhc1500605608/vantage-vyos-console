import test from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../server/config';
import { closeDatabase, openDatabase, setKv, type Db } from '../server/db';
import { AuditService } from '../server/audit/service';
import { AuditTrail } from '../server/audit/trail';
import { ChangeService } from '../server/changes/service';
import type { PreparedChange, StoredChange } from '../server/changes/types';
import { DemoRouterService } from '../server/routers/demo';
import { VyosRouterService, configFingerprint, parseFirewall } from '../server/routers/live';
import type { RouterService } from '../server/routers/types';
import type { VyosClient } from '../server/vyos/client';
import { createSeedState } from '../server/demo/seed';
import type { ActiveBlock, ChangeRecord, FirewallChain, FirewallRule, SessionUser } from '../shared/types';
import { TestClient, startTestApp, type ApiResponse, type TestApp } from './helpers';

const CHAINS: FirewallChain[] = ['forward', 'input', 'output'];
const CLIENT_HEADER = { 'X-Vantage-Client': 'web' };
const RECOVERY_FAILURE_PREFIX = '服务重启时发现未确认变更，自动回滚核对异常：';
const RECOVERY_SUCCESS_NOTE = '服务重启时未确认，已自动回滚到应用前配置';

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitUntil(predicate: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('condition was not reached in time');
    await delay(5);
  }
}

async function resolvesPromptly<T>(promise: Promise<T>, timeoutMs: number): Promise<{ timedOut: boolean; value?: T }> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise.then((value) => ({ timedOut: false as const, value })),
      new Promise<{ timedOut: true }>((resolve) => {
        timer = setTimeout(() => resolve({ timedOut: true as const }), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// These wrappers send the browser CSRF header themselves so the tests do not depend on shared helper defaults.
async function loginViaUi(app: TestApp, username = 'admin', password = 'admin'): Promise<TestClient> {
  const client = new TestClient(app.base);
  const response = await client.request('/auth/login', {
    method: 'POST',
    body: { username, password },
    headers: CLIENT_HEADER,
  });
  assert.equal(response.status, 200, `login failed for ${username}: ${response.status} ${response.text}`);
  return client;
}

function uiPost<T = any>(client: TestClient, path: string, body: unknown = {}): Promise<ApiResponse<T>> {
  return client.request<T>(path, { method: 'POST', body, headers: CLIENT_HEADER });
}

async function uiStageChange(client: TestClient, type: string, payload: unknown): Promise<ChangeRecord> {
  const response = await uiPost<{ change: ChangeRecord }>(client, '/changes', { type, payload });
  assert.equal(response.status, 201, `stage ${type} failed: ${response.status} ${response.text}`);
  return response.body.change;
}

async function uiApplyAndConfirm(client: TestClient, changeId: string): Promise<ChangeRecord> {
  const applied = await uiPost<{ change: ChangeRecord }>(client, `/changes/${changeId}/apply`, {});
  assert.equal(applied.status, 200, `apply failed: ${applied.status} ${applied.text}`);
  const confirmed = await uiPost<{ change: ChangeRecord }>(client, `/changes/${changeId}/confirm`, {});
  assert.equal(confirmed.status, 200, `confirm failed: ${confirmed.status} ${confirmed.text}`);
  return confirmed.body.change;
}

function liveTestConfig() {
  return loadConfig({
    VYOS_MODE: 'live',
    VYOS_API_URL: 'https://192.0.2.10',
    VYOS_API_KEY: 'unit-test-api-key',
    DASHBOARD_ADMIN_PASSWORD: 'a-very-long-dashboard-password',
    DB_PATH: ':memory:',
    NODE_ENV: 'test',
  });
}

function demoTestConfig() {
  return loadConfig({ NODE_ENV: 'test', MODE: 'demo', DB_PATH: ':memory:' });
}

function storedTestUser(): SessionUser {
  return { id: 1, username: 'admin', displayName: '管理员', role: 'admin' } as SessionUser;
}

/** Inserts a pre-restart change row straight into SQLite, as a previous process would have left it. */
function insertChangeRow(
  db: Db,
  row: { id: string; title: string; status?: 'pending_confirm' | 'staged'; snapshotJson?: string | null },
): void {
  const now = Date.now();
  const status = row.status ?? 'pending_confirm';
  const action = { type: 'route.toggle', payload: { destination: '10.30.0.0/24', enabled: false } };
  db.prepare(
    `INSERT INTO changes(id, kind, title, summary, risk, diff_text, operations_json, action_json, status,
       actor_id, actor_name, created_at, applied_at, confirm_deadline, confirmed_at, resolved_at, snapshot_json, note)
     VALUES(?, 'route.toggle', ?, '重启恢复测试', 'medium', '~ 禁用静态路由 10.30.0.0/24', ?, ?, ?,
       NULL, '管理员', ?, ?, ?, NULL, NULL, ?, NULL)`,
  ).run(
    row.id,
    row.title,
    JSON.stringify([{ op: 'set', path: ['protocols', 'static', 'route', '10.30.0.0/24', 'disable'] }]),
    JSON.stringify(action),
    status,
    now - 5000,
    status === 'staged' ? null : now - 4000,
    status === 'staged' ? null : now - 1000,
    row.snapshotJson === undefined ? (status === 'staged' ? null : 'pre-change-snapshot') : row.snapshotJson,
  );
}

function firewallRule(
  overrides: Partial<FirewallRule> & Pick<FirewallRule, 'id' | 'description' | 'action'>,
): FirewallRule {
  return {
    protocol: null,
    source: null,
    sourcePort: null,
    destination: null,
    destinationPort: null,
    sourceGroup: null,
    destinationGroup: null,
    sourcePortGroup: null,
    destinationPortGroup: null,
    enabled: true,
    log: true,
    hits: 0,
    bytes: 0,
    lastHitAt: null,
    createdAt: null,
    managedBy: null,
    clientId: null,
    groupId: null,
    ...overrides,
  };
}

function blocksByGroup(blocks: ActiveBlock[]): Map<string, ActiveBlock> {
  return new Map(blocks.map((block) => [block.groupId, block]));
}

// ── VULN-07: reserved managed-rule description prefixes ────────────────────────────────────────

test('VULN-07: rule descriptions imitating [VP:sec:*]/[VP:client:*] tags are rejected with 400', async () => {
  const app = await startTestApp();
  try {
    const admin = await loginViaUi(app);
    const draft = { chain: 'forward', action: 'drop', protocol: 'any', log: false };
    const reserved = [
      '[VP:sec:fake] 放行规则',
      '[VP:sec:fake]',
      '   [VP:sec:fake] 前导空白',
      '[vp:client:guest-iphone] 大小写混合',
      '[VP:Sec:grp-1] 伪装封禁',
      '\t[VP:CLIENT:abc]\t',
    ];
    for (const description of reserved) {
      const created = await uiPost(admin, '/changes', { type: 'firewall.rule.add', payload: { ...draft, description } });
      assert.equal(created.status, 400, `reserved description must be rejected on create: ${JSON.stringify(description)}`);
      assert.equal(created.body.error.code, 'VALIDATION_ERROR');
    }

    const seeded = (await admin.get('/firewall')).body.chains.forward.rules.find(
      (rule: FirewallRule) => rule.managedBy === null,
    );
    assert.ok(seeded, 'demo seed must contain an unmanaged rule to edit');
    const edited = await uiPost(admin, '/changes', {
      type: 'firewall.rule.edit',
      payload: { ...draft, id: seeded.id, description: '[VP:sec:fake] 编辑伪造' },
    });
    assert.equal(edited.status, 400, 'reserved description must also be rejected on edit');
    assert.equal(edited.body.error.code, 'VALIDATION_ERROR');

    // descriptionSchema is shared with NAT drafts, so the same reserved namespace is rejected there too.
    const nat = await uiPost(admin, '/changes', {
      type: 'nat.rule.add',
      payload: {
        description: '[VP:client:abc] 映射伪造',
        protocol: 'tcp',
        inboundInterface: 'eth0',
        externalPort: 9443,
        internalAddress: '10.10.10.20',
        internalPort: 443,
      },
    });
    assert.equal(nat.status, 400);
    assert.equal(nat.body.error.code, 'VALIDATION_ERROR');

    assert.equal((await admin.get('/changes')).body.staged.length, 0, 'rejected descriptions must never be staged');

    // Ordinary descriptions, including tag-like text that does not begin the description, stay valid.
    const ordinary = await uiPost(admin, '/changes', {
      type: 'firewall.rule.add',
      payload: { ...draft, description: '说明 [VP:sec:fake] 只是文本' },
    });
    assert.equal(ordinary.status, 201);
    assert.equal(ordinary.body.change.status, 'staged');
    assert.equal((await uiPost(admin, `/changes/${ordinary.body.change.id}/discard`)).status, 200);
  } finally {
    await app.close();
  }
});

test('VULN-07: managed drop rules reject toggle/delete but security and isolation helpers still release them', async () => {
  const app = await startTestApp();
  try {
    const admin = await loginViaUi(app);
    const expectManaged = (response: { status: number; body: any }, label: string): void => {
      assert.equal(response.status, 409, `${label} must return 409`);
      assert.equal(response.body.error.code, 'MANAGED_RULE', `${label} must return MANAGED_RULE`);
      assert.match(response.body.error.message, /托管/);
    };

    const firewall = (await admin.get('/firewall')).body;
    const securityForward = firewall.chains.forward.rules.find(
      (rule: FirewallRule) => rule.managedBy === 'security',
    );
    const securityInput = firewall.chains.input.rules.find((rule: FirewallRule) => rule.managedBy === 'security');
    assert.ok(securityForward && securityInput, 'demo seed must contain managed security rules on both chains');

    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.toggle', payload: { chain: 'forward', id: securityForward.id, enabled: false } }),
      'disabling a managed security rule',
    );
    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.toggle', payload: { chain: 'forward', id: securityForward.id, enabled: true } }),
      'toggling a managed security rule to its current state',
    );
    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.delete', payload: { chain: 'forward', id: securityForward.id } }),
      'deleting a managed forward security rule',
    );
    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.delete', payload: { chain: 'input', id: securityInput.id } }),
      'deleting a managed input security rule',
    );
    assert.equal((await admin.get('/changes')).body.staged.length, 0, 'blocked attempts must not stage changes');
    const stillManaging = (await admin.get('/firewall')).body.chains.forward.rules.find(
      (rule: FirewallRule) => rule.id === securityForward.id,
    );
    assert.ok(stillManaging?.enabled, 'managed rule must remain enabled in the running config');

    // Client isolation rules are equally protected against single-rule tampering.
    const isolate = await uiStageChange(admin, 'client.block', { clientId: 'guest-iphone' });
    await uiApplyAndConfirm(admin, isolate.id);
    const clientRule = (await admin.get('/firewall')).body.chains.forward.rules.find(
      (rule: FirewallRule) => rule.managedBy === 'client',
    );
    assert.ok(clientRule, 'client isolation must create a managed forward rule');
    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.toggle', payload: { chain: 'forward', id: clientRule.id, enabled: false } }),
      'disabling a client isolation rule',
    );
    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.delete', payload: { chain: 'forward', id: clientRule.id } }),
      'deleting a client isolation rule',
    );
    const unisolate = await uiStageChange(admin, 'client.unblock', { clientId: 'guest-iphone' });
    await uiApplyAndConfirm(admin, unisolate.id);
    assert.equal(
      (await admin.get('/firewall')).body.chains.forward.rules.some((rule: FirewallRule) => rule.managedBy === 'client'),
      false,
      'the managed client.unblock helper must still remove the isolation rule',
    );

    // Internal managed rule generation still emits reserved tags even though user input cannot.
    const block = await uiStageChange(admin, 'security.block_source', { ip: '203.0.113.200', reason: '审计回归封禁' });
    await uiApplyAndConfirm(admin, block.id);
    const afterBlock = (await admin.get('/firewall')).body;
    const forwardRule = afterBlock.chains.forward.rules.find((rule: FirewallRule) => rule.source === '203.0.113.200');
    const inputRule = afterBlock.chains.input.rules.find((rule: FirewallRule) => rule.source === '203.0.113.200');
    assert.ok(forwardRule && inputRule, 'security.block_source must still create both drop rules');
    assert.equal(forwardRule.managedBy, 'security');
    assert.equal(inputRule.managedBy, 'security');
    assert.equal(forwardRule.groupId, inputRule.groupId);
    assert.equal(forwardRule.action, 'drop');
    assert.equal(forwardRule.description, '安全封禁 · 审计回归封禁', 'the reserved tag is added at render time, not stored in the user-visible description');
    const generatedConfig = await admin.get('/config/running');
    assert.match(generatedConfig.body.text, new RegExp(`\\[VP:sec:${forwardRule.groupId}\\] 安全封禁 · 审计回归封禁`));

    expectManaged(
      await uiPost(admin, '/changes', { type: 'firewall.rule.toggle', payload: { chain: 'input', id: inputRule.id, enabled: false } }),
      'disabling a freshly generated managed rule',
    );

    const security = (await admin.get('/security')).body;
    const blocks = blocksByGroup(security.activeBlocks);
    const generated = blocks.get(forwardRule.groupId);
    assert.ok(generated, 'paired generated rules must appear as an active block');
    assert.equal(generated.degraded, false);
    assert.equal(generated.warning, null);
    assert.deepEqual(generated.rules, [
      { chain: 'forward', id: forwardRule.id },
      { chain: 'input', id: inputRule.id },
    ]);

    const seededPair = blocks.get('grp-seed-184');
    assert.ok(seededPair, 'seeded two-chain block must be listed');
    assert.equal(seededPair.degraded, false);
    assert.equal(seededPair.warning, null);
    assert.deepEqual(seededPair.rules.map((rule) => rule.chain).sort(), ['forward', 'input']);

    const seededPartial = blocks.get('grp-seed-ssh');
    assert.ok(seededPartial, 'a partial managed block remains visible for operator review');
    assert.equal(seededPartial.degraded, true);
    assert.match(seededPartial.warning ?? '', /forward/);
    assert.deepEqual(seededPartial.rules, [{ chain: 'input', id: 50 }]);

    const unblockGenerated = await uiStageChange(admin, 'security.unblock_source', { groupId: forwardRule.groupId });
    await uiApplyAndConfirm(admin, unblockGenerated.id);
    const unblockSeeded = await uiStageChange(admin, 'security.unblock_source', { groupId: 'grp-seed-184' });
    await uiApplyAndConfirm(admin, unblockSeeded.id);
    const afterUnblock = (await admin.get('/firewall')).body;
    for (const source of ['203.0.113.200']) {
      assert.equal(afterUnblock.chains.forward.rules.some((rule: FirewallRule) => rule.source === source), false);
      assert.equal(afterUnblock.chains.input.rules.some((rule: FirewallRule) => rule.source === source), false);
    }
    const remainingBlocks = (await admin.get('/security')).body.activeBlocks as ActiveBlock[];
    assert.equal(remainingBlocks.some((item) => item.groupId === forwardRule.groupId), false);
    assert.equal(remainingBlocks.some((item) => item.groupId === 'grp-seed-184'), false);
  } finally {
    await app.close();
  }
});

// ── VULN-07: active blocks only reflect genuine two-chain drop rules ───────────────────────────

test('VULN-07: live security view ignores non-drop/forged blocks and flags single-chain managed groups', async () => {
  const config = liveTestConfig();
  const db = openDatabase(config);
  try {
    const firewallConfig = {
      firewall: {
        ipv4: {
          forward: {
            filter: {
              rule: {
                '10': { action: 'accept', description: '[VP:sec:forged-accept] 安全封禁 · 伪造放行', source: '203.0.113.1' },
                '20': { action: 'drop', description: '[VP:sec:grp-complete] 安全封禁 · 完整封禁', source: '203.0.113.2' },
                '30': { action: 'drop', description: '[VP:sec:grp-half] 安全封禁 · 仅有转发链', source: '203.0.113.3' },
                '40': { action: 'reject', description: '[VP:sec:grp-reject] 安全封禁 · 转发链只是拒绝', source: '203.0.113.4' },
                '50': { action: 'drop', description: '[VP:client:guest-1] 隔离终端 · 访客', source: '10.20.30.50' },
                '60': { action: 'drop', description: '安全封禁 · 无标签', source: '203.0.113.6' },
                '70': { action: 'drop', description: '[VP:sec:grp-disabled] 安全封禁 · 已禁用', source: '203.0.113.7', disable: null },
              },
            },
          },
          input: {
            filter: {
              rule: {
                '20': { action: 'drop', description: '[VP:sec:grp-complete] 安全封禁 · 完整封禁', source: '203.0.113.2' },
                '40': { action: 'drop', description: '[VP:sec:grp-reject] 安全封禁 · 入站链正常', source: '203.0.113.4' },
              },
            },
          },
        },
      },
    };
    // The tag parser still classifies the forged accept rule as tagged; only the drop filter hides it.
    assert.equal(parseFirewall(firewallConfig).chains.forward.rules.find((rule) => rule.id === 10)?.managedBy, 'security');

    const fakeClient = { showConfig: async (path: string[] = []) => (path.length === 0 ? firewallConfig : {}) };
    const service = new VyosRouterService(
      config,
      fakeClient as unknown as VyosClient,
      new AuditService(db, config),
      db,
    );
    const security = await service.getSecurity();
    const blocks = blocksByGroup(security.activeBlocks);

    assert.deepEqual([...blocks.keys()].sort(), ['grp-complete', 'grp-half', 'grp-reject']);
    assert.equal(blocks.has('forged-accept'), false, 'an accept rule with a forged security tag is not a block');
    assert.equal(blocks.has('grp-disabled'), false, 'a disabled managed rule is not an active block');
    assert.equal(blocks.has('grp-client'), false, 'client isolation rules are not source blocks');

    const complete = blocks.get('grp-complete')!;
    assert.equal(complete.degraded, false);
    assert.equal(complete.warning, null);
    assert.equal(complete.ip, '203.0.113.2');
    assert.deepEqual(complete.rules, [
      { chain: 'forward', id: 20 },
      { chain: 'input', id: 20 },
    ]);

    const half = blocks.get('grp-half')!;
    assert.equal(half.degraded, true);
    assert.match(half.warning ?? '', /input/);
    assert.deepEqual(half.rules, [{ chain: 'forward', id: 30 }]);

    const rejectedForward = blocks.get('grp-reject')!;
    assert.equal(rejectedForward.degraded, true);
    assert.match(rejectedForward.warning ?? '', /forward/);
    assert.deepEqual(rejectedForward.rules, [{ chain: 'input', id: 40 }], 'the reject half must never be counted as a drop rule');
    assert.equal(security.stats.blockedSources, 3);
  } finally {
    closeDatabase(db);
  }
});

test('VULN-07: demo security view applies the same drop-only and degraded-pair checks', async () => {
  const config = demoTestConfig();
  const db = openDatabase(config);
  try {
    const state = createSeedState(1_700_000_000_000);
    for (const chain of CHAINS) {
      state.firewall[chain].rules = state.firewall[chain].rules.filter((rule) => rule.managedBy === null);
    }
    state.firewall.forward.rules.push(
      firewallRule({ id: 110, description: '安全封禁 · 伪造放行', action: 'accept', source: '203.0.113.10', managedBy: 'security', groupId: 'grp-accept' }),
      firewallRule({ id: 120, description: '安全封禁 · 完整封禁', action: 'drop', source: '203.0.113.20', managedBy: 'security', groupId: 'grp-complete', createdAt: 100 }),
      firewallRule({ id: 130, description: '安全封禁 · 仅有转发链', action: 'drop', source: '203.0.113.30', managedBy: 'security', groupId: 'grp-half', createdAt: 200 }),
      firewallRule({ id: 140, description: '安全封禁 · 转发链只是拒绝', action: 'reject', source: '203.0.113.40', managedBy: 'security', groupId: 'grp-reject', createdAt: 300 }),
      firewallRule({ id: 150, description: '安全封禁 · 已禁用', action: 'drop', source: '203.0.113.50', managedBy: 'security', groupId: 'grp-disabled', enabled: false }),
      firewallRule({ id: 160, description: '隔离终端 · 访客', action: 'drop', source: '10.20.30.57', managedBy: 'client', clientId: 'guest-iphone' }),
      firewallRule({ id: 170, description: '安全封禁 · 无标签伪造', action: 'drop', source: '203.0.113.60' }),
      firewallRule({ id: 180, description: '安全封禁 · 缺少规则组标识', action: 'drop', source: '203.0.113.70', managedBy: 'security' }),
      firewallRule({ id: 190, description: '安全封禁 · 未启用', action: 'drop', source: '203.0.113.80', managedBy: 'security', groupId: 'grp-half', enabled: false }),
    );
    state.firewall.input.rules.push(
      firewallRule({ id: 120, description: '安全封禁 · 完整封禁', action: 'drop', source: '203.0.113.20', managedBy: 'security', groupId: 'grp-complete', createdAt: 100 }),
      firewallRule({ id: 140, description: '安全封禁 · 入站链正常', action: 'drop', source: '203.0.113.40', managedBy: 'security', groupId: 'grp-reject', createdAt: 300 }),
    );
    setKv(db, 'demo.state.v1', JSON.stringify(state));

    const service = new DemoRouterService(db, config, new AuditService(db, config));
    const security = await service.getSecurity();
    const blocks = blocksByGroup(security.activeBlocks);

    assert.deepEqual([...blocks.keys()].sort(), ['grp-complete', 'grp-half', 'grp-reject']);
    assert.equal(blocks.has('grp-accept'), false, 'an accept rule tagged as managed security is not an active block');
    assert.equal(blocks.has('grp-disabled'), false, 'a disabled block is not active');
    assert.equal(blocks.has('client'), false, 'client isolation rules are not source blocks');

    const complete = blocks.get('grp-complete')!;
    assert.equal(complete.degraded, false);
    assert.equal(complete.warning, null);
    assert.equal(complete.createdAt, 100);
    assert.deepEqual(complete.rules, [
      { chain: 'forward', id: 120 },
      { chain: 'input', id: 120 },
    ]);

    const half = blocks.get('grp-half')!;
    assert.equal(half.degraded, true);
    assert.match(half.warning ?? '', /input/);
    assert.deepEqual(half.rules, [{ chain: 'forward', id: 130 }], 'the disabled input half and the ungrouped rule are excluded');

    const rejectedForward = blocks.get('grp-reject')!;
    assert.equal(rejectedForward.degraded, true);
    assert.match(rejectedForward.warning ?? '', /forward/);
    assert.deepEqual(rejectedForward.rules, [{ chain: 'input', id: 140 }]);
    assert.equal(security.stats.blockedSources, 3);
  } finally {
    closeDatabase(db);
  }
});

// ── VULN-08: startup recovery reliability and audit truthfulness ───────────────────────────────

test('VULN-08: failed startup rollback verification is recorded as an audited failure, not success', async () => {
  const config = demoTestConfig();
  const db = openDatabase(config);
  const trail = new AuditTrail(db);
  try {
    insertChangeRow(db, { id: 'chg-fail', title: '重启回滚失败测试' });
    insertChangeRow(db, { id: 'chg-ok', title: '重启回滚成功测试', snapshotJson: 'snapshot-ok' });
    const attempted: string[] = [];
    const router = {
      mode: 'demo',
      revertChange: async (change: StoredChange) => {
        attempted.push(change.id);
        if (change.id === 'chg-fail') throw new Error('路由器回滚核对失败：配置指纹不一致');
      },
    } as unknown as RouterService;
    const service = new ChangeService(db, router, trail, config);
    try {
      await service.initialize();
      await service.whenIdle();
      assert.deepEqual(attempted, ['chg-fail', 'chg-ok'], 'one failed rollback must not skip the remaining pending changes');

      const failed = db.prepare('SELECT status, note, snapshot_json FROM changes WHERE id = ?').get('chg-fail') as {
        status: string;
        note: string;
        snapshot_json: string | null;
      };
      assert.equal(failed.status, 'reverted', 'the record stays inspectable in history');
      assert.ok(failed.note.startsWith(RECOVERY_FAILURE_PREFIX), `unexpected note: ${failed.note}`);
      assert.ok(failed.note.includes('路由器回滚核对失败：配置指纹不一致'), 'the underlying revert error must be preserved');
      assert.match(failed.note, /带外/, 'operators are told to verify the device out-of-band');
      assert.equal(failed.note.includes(RECOVERY_SUCCESS_NOTE), false, 'a failed rollback must not carry the success note');
      assert.equal(failed.snapshot_json, 'pre-change-snapshot', 'the rollback baseline stays available for follow-up');

      const state = service.getState();
      assert.equal(state.pendingConfirm, null);
      assert.ok(state.history.some((item) => item.id === 'chg-fail' && item.note?.startsWith(RECOVERY_FAILURE_PREFIX)));

      const audit = trail.list(1, 50).items;
      const failureAudit = audit.find((entry) => entry.action === 'change.reverted' && entry.target === '重启回滚失败测试');
      assert.ok(failureAudit, 'failed recovery must write an audit entry');
      assert.equal(failureAudit.result, 'failure');
      assert.equal(failureAudit.actorName, '系统');
      assert.ok(failureAudit.detail?.startsWith(RECOVERY_FAILURE_PREFIX));
      assert.ok(failureAudit.detail?.includes('路由器回滚核对失败：配置指纹不一致'));
      assert.match(failureAudit.detail ?? '', /带外/);
      assert.equal(
        audit.some((entry) => entry.target === '重启回滚失败测试' && entry.result === 'success'),
        false,
        'no success audit may be written for the failed recovery',
      );

      const ok = db.prepare('SELECT status, note FROM changes WHERE id = ?').get('chg-ok') as { status: string; note: string };
      assert.equal(ok.status, 'reverted');
      assert.equal(ok.note, RECOVERY_SUCCESS_NOTE);
      const okAudit = audit.find((entry) => entry.action === 'change.reverted' && entry.target === '重启回滚成功测试');
      assert.ok(okAudit);
      assert.equal(okAudit.result, 'success');
      assert.equal(okAudit.detail, '服务重启时发现未确认的变更，已自动回滚');
    } finally {
      service.dispose();
    }
  } finally {
    closeDatabase(db);
  }
});

test('VULN-08: live initialize settles an immediate revert failure before returning, without whenIdle', async () => {
  const config = liveTestConfig();
  const db = openDatabase(config);
  const trail = new AuditTrail(db);
  try {
    insertChangeRow(db, { id: 'chg-live-fail', title: '实时重启回滚失败测试' });
    const router = {
      mode: 'live',
      revertChange: async () => {
        throw new Error('路由器 API 暂不可达：连接被拒绝');
      },
    } as unknown as RouterService;
    const service = new ChangeService(db, router, trail, config);
    try {
      await service.initialize();
      const row = db.prepare('SELECT status, note FROM changes WHERE id = ?').get('chg-live-fail') as {
        status: string;
        note: string;
      };
      assert.equal(row.status, 'reverted');
      assert.ok(row.note.startsWith(RECOVERY_FAILURE_PREFIX), `unexpected note: ${row.note}`);
      assert.ok(row.note.includes('路由器 API 暂不可达：连接被拒绝'));
      assert.match(row.note, /带外/);
      const audit = trail.list(1, 10).items.find((entry) => entry.target === '实时重启回滚失败测试');
      assert.ok(audit, 'the background recovery must have written its failure audit within the startup yield');
      assert.equal(audit.action, 'change.reverted');
      assert.equal(audit.result, 'failure');
      assert.ok(audit.detail?.includes('路由器 API 暂不可达：连接被拒绝'));
      await service.whenIdle();
    } finally {
      await service.whenIdle();
      service.dispose();
    }
  } finally {
    closeDatabase(db);
  }
});

test('VULN-08: live initialize returns before rollback polling; whenIdle and stage wait for recovery', { timeout: 15_000 }, async () => {
  const config = liveTestConfig();
  const db = openDatabase(config);
  const trail = new AuditTrail(db);
  let releaseRevert!: () => void;
  const revertGate = new Promise<void>((resolve) => {
    releaseRevert = resolve;
  });
  const events: string[] = [];
  let revertCalls = 0;
  let prepareCalls = 0;
  const router = {
    mode: 'live',
    revertChange: async (_change: StoredChange, _snapshot: string | null) => {
      revertCalls += 1;
      events.push('revert:start');
      await revertGate;
      events.push('revert:end');
    },
    prepareChange: async (): Promise<PreparedChange> => {
      prepareCalls += 1;
      events.push('prepare');
      return {
        kind: 'route.toggle',
        title: '恢复后暂存的变更',
        summary: '测试暂存',
        risk: 'low',
        diff: '~ 禁用静态路由 10.30.0.0/24',
        operations: [],
        action: { type: 'route.toggle', payload: { destination: '10.30.0.0/24', enabled: false } },
      };
    },
  } as unknown as RouterService;
  insertChangeRow(db, { id: 'chg-restart', title: '重启前待确认变更' });
  const service = new ChangeService(db, router, trail, config);
  try {
    const init = await resolvesPromptly(service.initialize(), 1500);
    assert.equal(init.timedOut, false, 'live initialize() must not wait for router rollback polling');

    await waitUntil(() => revertCalls === 1);
    assert.deepEqual(events, ['revert:start'], 'background recovery has started its rollback verification');
    const pendingDuringRecovery = db.prepare('SELECT status FROM changes WHERE id = ?').get('chg-restart') as { status: string };
    assert.equal(pendingDuringRecovery.status, 'pending_confirm', 'recovery is still in flight');

    let stageSettled = false;
    let idleSettled = false;
    const stagePromise = service
      .stage({ type: 'route.toggle', payload: { destination: '10.30.0.0/24', enabled: false } }, storedTestUser(), null)
      .then((record) => {
        stageSettled = true;
        return record;
      });
    const idlePromise = service.whenIdle().then(() => {
      idleSettled = true;
    });
    await delay(80);
    assert.equal(stageSettled, false, 'stage must queue behind the recovery lock instead of racing it');
    assert.equal(idleSettled, false, 'whenIdle must not resolve while recovery is still running');
    assert.equal(prepareCalls, 0, 'no new change may even be prepared during recovery');
    assert.deepEqual(events, ['revert:start']);

    releaseRevert();
    const staged = await stagePromise;
    await idlePromise;
    assert.equal(stageSettled, true);
    assert.equal(idleSettled, true);
    assert.equal(staged.status, 'staged');
    assert.deepEqual(events, ['revert:start', 'revert:end', 'prepare'], 'rollback verification completes before a queued change is prepared');
    const recovered = db.prepare('SELECT status, note FROM changes WHERE id = ?').get('chg-restart') as { status: string; note: string };
    assert.equal(recovered.status, 'reverted');
    assert.equal(recovered.note, RECOVERY_SUCCESS_NOTE);

    await service.whenIdle();
    await service.discard(staged.id, storedTestUser(), null);
  } finally {
    releaseRevert();
    await service.whenIdle();
    service.dispose();
    closeDatabase(db);
  }
});

test('VULN-08: apply queues behind live background recovery instead of racing it', { timeout: 15_000 }, async () => {
  const config = liveTestConfig();
  const db = openDatabase(config);
  const trail = new AuditTrail(db);
  let releaseRevert!: () => void;
  const revertGate = new Promise<void>((resolve) => {
    releaseRevert = resolve;
  });
  const events: string[] = [];
  let revertCalls = 0;
  const router = {
    mode: 'live',
    revertChange: async () => {
      revertCalls += 1;
      events.push('revert:start');
      await revertGate;
      events.push('revert:end');
    },
    applyChange: async () => {
      events.push('apply');
      return { snapshot: 'applied-baseline' };
    },
  } as unknown as RouterService;
  insertChangeRow(db, { id: 'chg-restart', title: '重启前待确认变更' });
  insertChangeRow(db, { id: 'chg-staged', title: '重启前已暂存变更', status: 'staged', snapshotJson: null });
  const service = new ChangeService(db, router, trail, config);
  try {
    const init = await resolvesPromptly(service.initialize(), 1500);
    assert.equal(init.timedOut, false, 'live initialize() must not wait for router rollback polling');
    await waitUntil(() => revertCalls === 1);

    let applySettled = false;
    const applyPromise = service.apply('chg-staged', storedTestUser(), null).then((record) => {
      applySettled = true;
      return record;
    });
    await delay(80);
    assert.equal(applySettled, false, 'apply must queue behind the recovery lock');
    assert.deepEqual(events, ['revert:start'], 'the router apply must not run while rollback verification is pending');
    assert.equal(
      (db.prepare('SELECT status FROM changes WHERE id = ?').get('chg-staged') as { status: string }).status,
      'staged',
      'the staged change stays untouched until recovery releases the lock',
    );

    releaseRevert();
    const applied = await applyPromise;
    await service.whenIdle();
    assert.equal(applySettled, true);
    assert.equal(applied.status, 'pending_confirm');
    assert.deepEqual(events, ['revert:start', 'revert:end', 'apply'], 'recovery completes before a queued apply reaches the router');
    assert.equal((db.prepare('SELECT status FROM changes WHERE id = ?').get('chg-restart') as { status: string }).status, 'reverted');
    assert.equal((db.prepare('SELECT snapshot_json FROM changes WHERE id = ?').get('chg-staged') as { snapshot_json: string }).snapshot_json, 'applied-baseline');
  } finally {
    releaseRevert();
    await service.whenIdle();
    service.dispose();
    closeDatabase(db);
  }
});

// ── VULN-12: rollback fingerprint completeness ─────────────────────────────────────────────────

test('VULN-12: rollback fingerprint prunes emptied firewall group and WireGuard peer containers', () => {
  const baseline = {
    system: { 'host-name': 'vyos' },
    firewall: { ipv4: { forward: { filter: { 'default-action': 'drop' } } } },
    interfaces: { wireguard: { wg0: { 'private-key': 'unit-test-private-key', port: '51820' } } },
  };
  const leftoverContainers = {
    system: { 'host-name': 'vyos' },
    firewall: {
      group: { 'address-group': {}, 'network-group': {}, 'port-group': {}, 'mac-group': {} },
      ipv4: { forward: { filter: { 'default-action': 'drop' } } },
    },
    interfaces: {
      wireguard: {
        wg0: { 'private-key': 'unit-test-private-key', port: '51820', peer: {} },
      },
    },
  };
  assert.equal(
    configFingerprint(baseline),
    configFingerprint(leftoverContainers),
    'empty group/*-group and peer containers left after deleting the last object must not break rollback verification',
  );
  assert.equal(configFingerprint({ firewall: { group: { 'address-group': {} } } }), configFingerprint({}));
  assert.equal(
    configFingerprint({ interfaces: { wireguard: { wg0: { peer: {} } } } }),
    configFingerprint({ interfaces: { wireguard: { wg0: {} } } }),
  );

  const withAddressGroup = {
    ...baseline,
    firewall: {
      group: { 'address-group': { ADMINS: { address: ['10.10.10.50'] } } },
      ipv4: baseline.firewall.ipv4,
    },
  };
  assert.notEqual(configFingerprint(withAddressGroup), configFingerprint(baseline), 'a populated address-group is real config state');
  const withNetworkGroup = {
    ...baseline,
    firewall: {
      group: { 'network-group': { OFFICE: { network: '10.10.10.0/24' } } },
      ipv4: baseline.firewall.ipv4,
    },
  };
  assert.notEqual(configFingerprint(withNetworkGroup), configFingerprint(baseline), 'a populated network-group is real config state');
  const withPortGroup = {
    ...baseline,
    firewall: {
      group: { 'port-group': { WEB: { port: ['443'] } } },
      ipv4: baseline.firewall.ipv4,
    },
  };
  assert.notEqual(configFingerprint(withPortGroup), configFingerprint(baseline), 'a populated port-group is real config state');
  const withMacGroup = {
    ...baseline,
    firewall: {
      group: { 'mac-group': { PRINTERS: { 'mac-address': ['aa:bb:cc:dd:ee:ff'] } } },
      ipv4: baseline.firewall.ipv4,
    },
  };
  assert.notEqual(configFingerprint(withMacGroup), configFingerprint(baseline), 'a populated mac-group is real config state');
  const withPeer = {
    ...baseline,
    interfaces: {
      wireguard: {
        wg0: {
          'private-key': 'unit-test-private-key',
          port: '51820',
          peer: { laptop: { 'public-key': 'unit-test-public-key', 'allowed-ips': ['10.88.0.2/32'] } },
        },
      },
    },
  };
  assert.notEqual(configFingerprint(withPeer), configFingerprint(baseline), 'a populated WireGuard peer is real config state');
});
