import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../server/config';
import { closeDatabase, openDatabase, prepareDatabaseMode } from '../server/db';
import { redactConfigText } from '../server/redact';
import { safeInternalPath } from '../shared/navigation';
import { startTestApp } from './helpers';

test('config snapshot redaction hides credentials while preserving ordinary configuration', () => {
  const source = [
    "set interfaces ethernet eth0 description 'WAN uplink'",
    "set service ssh",
    "set interfaces pppoe pppoe0 authentication password 'pppoe-secret'",
    "set interfaces pppoe pppoe0 authentication password 'correct horse battery staple'",
    "set interfaces pppoe pppoe0 authentication password 'it'\\''s a long passphrase'",
    "set system login radius-server 192.0.2.20 key 'radius shared secret with spaces'",
    "set system login user vyos authentication otp key 'JBSWY3DPEHPK3PXP SECRET'",
    "set system login user vyos authentication otp key 'otp-trailing-secret' trailing",
    "set container name app environment TOKEN value 'env-trailing-secret' trailing",
    "set service openvpn server vtun0 tls-crypt-key 'openvpn-tls-crypt-material'",
    "set service https api keys id app public-keys ops key 'AAAAC3NzaPublicSecondKey'",
    "set interfaces pppoe pppoe0 authentication password 'unterminated secret material",
    "set interfaces pppoe pppoe0 authentication password 'extra-token-secret-value' trailing",
    "set service https api keys id vyos-client key 'api-secret-value'",
    "set container name homepage environment HOMEPAGE_ALLOWED_HOSTS value '10.0.0.1:3000'",
    "set container name vyos-client environment VYOS_API_KEY value 'container-secret'",
    "set system login user vyos authentication encrypted-password '$6$rounds=1000$salt$hash'",
    "set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'",
    "set service wireguard wg0 private-key 'wireguard-private'",
    "set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'",
    "set service wireguard wg0 peer laptop pre-shared-key 'wireguard-psk'",
    "set firewall ipv4 forward filter rule 10 description 'password policy for guests'",
    "set protocols static route 10.30.0.0/24 next-hop '10.10.10.2'",
  ].join('\n');
  const redacted = redactConfigText(source);
  for (const secret of ['pppoe-secret', 'api-secret-value', 'container-secret', "10.0.0.1:3000", '$6$rounds=1000$salt$hash', 'wireguard-private', 'wireguard-psk', 'correct horse', 'battery staple', 'long passphrase', 'radius shared secret', 'JBSWY3DPEHPK3PXP', 'openvpn-tls-crypt-material', 'unterminated secret', 'extra-token-secret-value', 'otp-trailing-secret', 'env-trailing-secret']) {
    assert.equal(redacted.includes(secret), false, `secret leaked: ${secret}`);
  }
  assert.ok(redacted.includes("set interfaces pppoe pppoe0 authentication password '<redacted>'"));
  assert.ok(redacted.includes("set system login radius-server 192.0.2.20 key '<redacted>'"));
  assert.ok(redacted.includes("set system login user vyos authentication otp key '<redacted>'"));
  assert.ok(redacted.includes("set service openvpn server vtun0 tls-crypt-key '<redacted>'"));
  assert.ok(redacted.includes('set <redacted-unparseable>'), 'malformed set lines fail closed');
  assert.ok(redacted.includes('set service ssh'), 'valueless presence nodes are preserved');
  assert.equal(redacted.includes('AAAAC3NzaPublicSecondKey'), false, 'non-SSH public-keys key values are conservatively redacted');
  assert.ok(redacted.includes("set service https api keys id app public-keys ops key '<redacted>'"));
  assert.ok(redacted.includes("set service https api keys id vyos-client key '<redacted>'"));
  assert.ok(redacted.includes("set container name vyos-client environment VYOS_API_KEY value '<redacted>'"));
  assert.ok(redacted.includes("set system login user vyos authentication encrypted-password '<redacted>'"));
  assert.ok(redacted.includes("set service wireguard wg0 private-key '<redacted>'"));
  assert.ok(redacted.includes("set service wireguard wg0 peer laptop pre-shared-key '<redacted>'"));
  assert.ok(redacted.includes("set interfaces ethernet eth0 description 'WAN uplink'"));
  assert.ok(redacted.includes("set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'"), 'public keys are not secrets');
  assert.ok(redacted.includes("set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'"));
  assert.ok(redacted.includes("set firewall ipv4 forward filter rule 10 description 'password policy for guests'"));
  assert.ok(redacted.includes("set protocols static route 10.30.0.0/24 next-hop '10.10.10.2'"));
  assert.equal(redacted.split('\n').length, source.split('\n').length, 'line numbers in the snapshot stay stable');
});

test('admin-only evidence: audit trail and running config reject operator and viewer', async () => {
  const app = await startTestApp();
  try {
    for (const [username, password] of [['viewer', 'view-demo'], ['operator', 'ops-demo']] as const) {
      const client = await app.login(username, password);
      const audit = await client.get('/admin/audit');
      assert.equal(audit.status, 403, `${username} must not read the admin audit trail`);
      const config = await client.get('/config/running');
      assert.equal(config.status, 403, `${username} must not export the running config`);
    }
    const admin = await app.login();
    const audit = await admin.get('/admin/audit');
    assert.equal(audit.status, 200);
    assert.ok(Array.isArray(audit.body.items));
    const config = await admin.get<{ text: string }>('/config/running');
    assert.equal(config.status, 200);
    assert.match(config.body.text, /Vantage 运行配置预览/);
    const deniedStandalone = app.client();
    assert.equal((await deniedStandalone.get('/admin/audit')).status, 401);
    assert.equal((await deniedStandalone.get('/config/running')).status, 401);
  } finally {
    await app.close();
  }
});

test('change state machine serializes concurrent stage, apply and confirm requests', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const payload = { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } };
    const staged = await Promise.all(Array.from({ length: 8 }, () => admin.post('/changes', payload)));
    const winners = staged.filter((response) => response.status === 201);
    const rejected = staged.filter((response) => response.status === 409);
    assert.equal(winners.length, 1, 'exactly one concurrent stage may reserve the transaction slot');
    assert.equal(rejected.length, 7);
    assert.ok(rejected.every((response) => response.body.error.code === 'CHANGE_IN_PROGRESS'));
    const changeId = winners[0].body.change.id;
    assert.equal((await admin.get('/changes')).body.staged.length, 1);

    const applied = await Promise.all(Array.from({ length: 4 }, () => admin.post(`/changes/${changeId}/apply`, {})));
    assert.equal(applied.filter((response) => response.status === 200).length, 1, 'only one concurrent apply may reach the router');
    assert.ok(applied.filter((response) => response.status !== 200).every((response) => response.status === 409));
    assert.equal((await admin.get('/changes')).body.pendingConfirm.id, changeId);

    const confirmed = await Promise.all(Array.from({ length: 4 }, () => admin.post(`/changes/${changeId}/confirm`, {})));
    assert.equal(confirmed.filter((response) => response.status === 200).length, 1, 'only one concurrent confirm may persist the change');
    assert.ok(confirmed.filter((response) => response.status !== 200).every((response) => response.status === 409));
    const state = (await admin.get('/changes')).body;
    assert.equal(state.pendingConfirm, null);
    assert.equal(state.history.find((item: { id: string }) => item.id === changeId).status, 'applied');
    assert.equal(state.history.filter((item: { id: string }) => item.id === changeId).length, 1);
    assert.equal((await admin.post(`/changes/${changeId}/discard`, {})).status, 409, 'an applied change cannot be discarded');
  } finally {
    await app.close();
  }
});

test('hardening: denied activity is audited with bounds, API responses are non-cacheable and bad paging is rejected', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await viewer.post('/changes', { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } })).status, 403);
    const csrf = await admin.request('/changes', { method: 'POST', body: { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } }, origin: 'https://attacker.invalid' });
    assert.equal(csrf.status, 403);
    assert.equal((await admin.get('/audit/flows')).headers.get('cache-control'), 'no-store');

    const marker = 'NeverLogThisPasswordMarker!';
    const noisy = app.client();
    for (let i = 0; i < 5; i += 1) assert.equal((await noisy.post('/auth/login', { username: 'viewer', password: marker })).status, 401);
    assert.equal((await noisy.post('/auth/login', { username: 'viewer', password: 'view-demo' })).status, 429);

    const auditResponse = await admin.get('/admin/audit?pageSize=100');
    assert.equal(auditResponse.headers.get('cache-control'), 'no-store');
    assert.equal(auditResponse.headers.get('pragma'), null);
    const actions = auditResponse.body.items.map((item: { action: string }) => item.action);
    assert.ok(actions.includes('authz.denied'));
    assert.ok(actions.includes('csrf.rejected'));
    assert.ok(actions.includes('auth.login.throttled'));
    assert.equal(JSON.stringify(auditResponse.body).includes(marker), false, 'passwords never enter the audit trail');

    const config = await admin.get('/config/running');
    assert.equal(config.status, 200);
    assert.equal(config.headers.get('cache-control'), 'no-store');
    const afterRead = await admin.get('/admin/audit?pageSize=100');
    assert.ok(afterRead.body.items.some((item: { action: string }) => item.action === 'config.snapshot.read'));

    for (const path of ['/admin/audit?page=1.5&pageSize=7', '/admin/audit?page=1e309', '/admin/audit?page=1&pageSize=0', '/audit/flows?page=1e309&pageSize=1', '/audit/flows?page=1&pageSize=-5']) {
      const invalid = await admin.get(path);
      assert.equal(invalid.status, 400, `${path} must not reach SQLite with an invalid limit/offset`);
      assert.equal(invalid.body.error.code, 'VALIDATION_ERROR');
    }
    assert.equal((await admin.get('/audit/flows?page=2&pageSize=9999')).status, 200);

    const unsupportedCharset = await app.client().request('/auth/login', {
      method: 'POST',
      rawBody: '{"username":"admin","password":"admin"}',
      headers: { 'Content-Type': 'application/json; charset=iso-8859-1' },
    });
    assert.equal(unsupportedCharset.status, 415, 'unsupported charset must not surface as an internal error');
    assert.equal(unsupportedCharset.body.error.code, 'UNSUPPORTED_MEDIA_TYPE');

    const badEncoding = await admin.request('/audit/settings', {
      method: 'PUT',
      rawBody: '{"captureDomains":true}',
      headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
    });
    assert.equal(badEncoding.status, 400, 'malformed compressed bodies are client errors');
    assert.equal(badEncoding.body.error.code, 'INVALID_REQUEST');
  } finally {
    await app.close();
  }
});

test('demo boundary: typos never fall back to demo, remote demo is explicit, custom passwords are not advertised', async () => {
  assert.throws(() => loadConfig({ VYOS_MODE: 'liive' }), /仅支持 demo 或 live/);
  assert.throws(() => loadConfig({ VYOS_MODE: 'demo', HOST: '0.0.0.0' }), /只允许绑定回环地址/);
  assert.throws(() => loadConfig({ VYOS_MODE: 'demo', HOST: '0.0.0.0', DEMO_ALLOW_REMOTE: 'true' }), /禁止使用内置默认密码/);
  assert.throws(
    () => loadConfig({ VYOS_MODE: 'demo', HOST: '0.0.0.0', DEMO_ALLOW_REMOTE: 'true', DEMO_ADMIN_PASSWORD: 'custom-admin-demo', DEMO_VIEWER_PASSWORD: 'custom-viewer-demo' }),
    /禁止使用内置默认密码/,
    'every default account must be overridden for an explicit remote demo',
  );
  const remote = loadConfig({ VYOS_MODE: 'demo', HOST: '0.0.0.0', DEMO_ALLOW_REMOTE: 'true', DEMO_ADMIN_PASSWORD: 'custom-admin-demo', DEMO_OPERATOR_PASSWORD: 'custom-operator-demo', DEMO_VIEWER_PASSWORD: 'custom-viewer-demo' });
  assert.equal(remote.mode, 'demo');

  const app = await startTestApp({ DEMO_ADMIN_PASSWORD: 'custom-admin-demo-password' });
  try {
    const meta = await app.client().get('/meta');
    assert.equal(meta.status, 200);
    assert.deepEqual(meta.body.demoAccounts.map((account: { username: string }) => account.username), ['operator', 'viewer'], 'overridden credentials are never echoed');
    assert.equal(JSON.stringify(meta.body).includes('custom-admin-demo-password'), false);
    assert.equal((await app.login('admin', 'custom-admin-demo-password')).cookie.startsWith('vantage_session='), true);
  } finally {
    await app.close();
  }
});

test('netflow exposure guard: loopback default, trusted source allowlist required when exposed', () => {
  assert.throws(() => loadConfig({ NETFLOW_PORT: '2055', NETFLOW_HOST: '0.0.0.0' }), /NETFLOW_ALLOWED_SOURCES/);
  assert.throws(() => loadConfig({ NETFLOW_PORT: '2055', NETFLOW_HOST: '0.0.0.0', NETFLOW_ALLOWED_SOURCES: 'not-an-ip' }), /IPv4/);
  assert.throws(() => loadConfig({ NETFLOW_PORT: '2055', NETFLOW_HOST: '::1', NETFLOW_ALLOWED_SOURCES: '127.0.0.1' }), /仅支持 IPv4/);
  const local = loadConfig({ NETFLOW_PORT: '2055' });
  assert.equal(local.netflow.host, '127.0.0.1');
  assert.deepEqual(local.netflow.allowedSources, []);
  const exposed = loadConfig({ NETFLOW_PORT: '2055', NETFLOW_HOST: '0.0.0.0', NETFLOW_ALLOWED_SOURCES: '192.0.2.10, 192.0.2.11' });
  assert.deepEqual(exposed.netflow.allowedSources, ['192.0.2.10', '192.0.2.11']);
});

test('post-login return path accepts only normalized same-origin paths', () => {
  assert.equal(safeInternalPath('/traffic?q=dns#sessions'), '/traffic?q=dns#sessions');
  assert.equal(safeInternalPath('/'), '/');
  for (const hostile of ['https://evil.example', '//evil.example', '///evil.example', '/\\evil.example', '/..//evil.example', 'javascript:alert(1)', 'traffic', '', null, undefined, 42, '/ok\nLocation:https://evil.example', '/%0d%0aSet-Cookie:x']) {
    const result = safeInternalPath(hostile);
    if (hostile === '/%0d%0aSet-Cookie:x') {
      assert.equal(result.startsWith('/') && !result.startsWith('//'), true, 'encoded text remains a harmless local path');
    } else {
      assert.equal(result, '/', `hostile return target must collapse to root: ${String(hostile)}`);
    }
  }
});

test('live startup revokes demo sessions and removes all simulated data when reusing a database', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-reuse-'));
  const dbFile = path.join(dir, 'vantage.sqlite');
  try {
    const demo = await startTestApp({ DB_PATH: dbFile, DEMO_SEED_FLOWS: 'true' });
    const staleAdmin = await demo.login('admin', 'admin');
    const staleOperator = await demo.login('operator', 'ops-demo');
    assert.equal(staleAdmin.cookie.startsWith('vantage_session='), true);
    const demoFlows = await staleAdmin.get('/audit/flows?range=24h');
    assert.ok(demoFlows.body.total > 0, 'demo database contains simulated telemetry');
    const demoChange = await staleAdmin.post('/changes', { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } });
    assert.equal(demoChange.status, 201);
    assert.equal((await staleAdmin.post(`/changes/${demoChange.body.change.id}/discard`, {})).status, 200);
    await demo.close();

    const live = await startTestApp({
      DB_PATH: dbFile,
      VYOS_MODE: 'live',
      VYOS_API_URL: 'https://127.0.0.1:9',
      VYOS_API_KEY: 'unit-test-unused-router-key',
      DASHBOARD_ADMIN_USER: 'live-root',
      DASHBOARD_ADMIN_PASSWORD: 'a-long-live-only-password',
    });
    try {
      const users = (live.application.db.prepare('SELECT username, role FROM users ORDER BY username').all() as { username: string; role: string }[]).map((row) => ({ username: row.username, role: row.role }));
      assert.deepEqual(users, [{ username: 'live-root', role: 'admin' }], 'demo admin/operator/viewer must be removed in live mode');
      const sessions = live.application.db.prepare('SELECT COUNT(*) AS n FROM sessions').get() as { n: number };
      assert.equal(sessions.n, 0, 'all demo sessions must be revoked');
      for (const table of ['flows', 'changes', 'audit_log', 'settings']) {
        const count = live.application.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
        assert.equal(count.n, 0, `demo rows must be purged from ${table} before live mode starts`);
      }
      const marker = live.application.db.prepare("SELECT value FROM kv WHERE key = 'vantage.dbMode'").get() as { value: string };
      assert.equal(marker.value, 'live');

      const replayAdmin = live.client();
      replayAdmin.cookie = staleAdmin.cookie;
      assert.equal((await replayAdmin.get('/auth/me')).body.user, null, 'admin cookie issued in demo must not authenticate live');
      const replayOperator = live.client();
      replayOperator.cookie = staleOperator.cookie;
      assert.equal((await replayOperator.get('/overview')).status, 401, 'operator session issued in demo must not authenticate live');

      const anon = live.client();
      assert.equal((await anon.post('/auth/login', { username: 'admin', password: 'admin' })).status, 401);
      assert.equal((await anon.post('/auth/login', { username: 'operator', password: 'ops-demo' })).status, 401);
      const liveAdmin = await live.login('live-root', 'a-long-live-only-password');
      assert.equal((await liveAdmin.get('/audit/flows?range=24h')).body.total, 0, 'synthetic demo telemetry must never appear as live flows');
      assert.equal((await liveAdmin.get('/changes')).body.history.length, 0, 'simulated demo changes must not appear in live history');
    } finally {
      await live.close();
    }
    const probe = openDatabase({ dbPath: dbFile });
    try {
      assert.throws(() => prepareDatabaseMode(probe, 'demo'), /拒绝在原地启动演示模式/, 'a live database must not be reused for demo mode');
    } finally {
      closeDatabase(probe);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
