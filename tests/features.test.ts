import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, stageChange, applyAndConfirm } from './helpers';
import { operationsForAction, diffForAction } from '../server/changes/operations';
import type { ChangeAction } from '../server/changes/types';
import type { DiagnosticResult, FirewallData, FirewallRule } from '../shared/types';

test('firewall aliases: CRUD, member normalization, reference validation and in-use protection', async () => {
  const app = await startTestApp({ DEMO_SIMULATION: 'false', DEMO_SEED_FLOWS: 'false' });
  try {
    const admin = await app.login();
    const initial = await admin.get<FirewallData>('/firewall');
    assert.equal(initial.status, 200);
    assert.deepEqual(initial.body.aliases.map((alias) => alias.name).sort(), ['ADMIN_WORKSTATIONS', 'OFFICE_NETS', 'PRINTFARM_MACS', 'WEB_PORTS']);

    const invalidCases = [
      { name: 'BAD_RANGE', type: 'address', members: ['10.0.0.20-10.0.0.10'] },
      { name: 'BAD_MAC', type: 'mac', members: ['FF:FF:FF:FF:FF:FF'] },
      { name: 'BAD_PORT', type: 'port', members: ['9000-8000'] },
      { name: 'BAD_NET', type: 'network', members: ['10.0.0.1/99'] },
      { name: 'EMPTY', type: 'address', members: [] },
      { name: 'bad name!', type: 'address', members: ['10.0.0.1'] },
    ];
    for (const payload of invalidCases) {
      const response = await admin.post('/changes', { type: 'firewall.alias.add', payload });
      assert.equal(response.status, 400, JSON.stringify(payload));
    }
    const duplicate = await admin.post('/changes', { type: 'firewall.alias.add', payload: { name: 'web_ports', type: 'port', members: ['80'] } });
    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.body.error.code, 'ALIAS_EXISTS');

    const addAlias = await stageChange(admin, 'firewall.alias.add', {
      name: 'LAB_PORTS',
      type: 'port',
      description: '实验室服务端口',
      members: ['8080', '9443-9450', '8080'],
    });
    assert.match(addAlias.diff, /\+ set firewall group port-group LAB_PORTS description '实验室服务端口'/);
    assert.equal((addAlias.diff.match(/\+ set firewall group port-group LAB_PORTS port/g) ?? []).length, 2, 'duplicate members are collapsed');
    await applyAndConfirm(admin, addAlias.id);

    const addRule = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: '对象库引用规则',
      action: 'accept',
      protocol: 'tcp_udp',
      sourceGroup: { type: 'network', name: 'OFFICE_NETS' },
      destinationPortGroup: { type: 'port', name: 'LAB_PORTS' },
      log: true,
    });
    assert.match(addRule.diff, /source group network-group 'OFFICE_NETS'/);
    assert.match(addRule.diff, /destination group port-group 'LAB_PORTS'/);
    assert.match(addRule.diff, /protocol 'tcp_udp'/);
    await applyAndConfirm(admin, addRule.id);

    let firewall = (await admin.get<FirewallData>('/firewall')).body;
    const created = firewall.chains.forward.rules.find((rule) => rule.description === '对象库引用规则')!;
    assert.equal(created.protocol, 'tcp_udp');
    assert.deepEqual(created.sourceGroup, { type: 'network', name: 'OFFICE_NETS' });
    assert.deepEqual(created.destinationPortGroup, { type: 'port', name: 'LAB_PORTS' });
    assert.equal(firewall.aliases.find((alias) => alias.name === 'LAB_PORTS')!.usedBy, 1);

    const inUse = await admin.post('/changes', { type: 'firewall.alias.delete', payload: { name: 'LAB_PORTS' } });
    assert.equal(inUse.status, 409);
    assert.equal(inUse.body.error.code, 'ALIAS_IN_USE');

    const mismatch = await admin.post('/changes', { type: 'firewall.rule.add', payload: { chain: 'forward', description: '错误引用', action: 'accept', protocol: 'tcp', destinationPortGroup: { type: 'port', name: 'OFFICE_NETS' }, log: false } });
    assert.equal(mismatch.status, 400);
    const missingAlias = await admin.post('/changes', { type: 'firewall.rule.add', payload: { chain: 'forward', description: '不存在对象', action: 'accept', protocol: 'tcp', sourceGroup: { type: 'network', name: 'NO_SUCH' }, log: false } });
    assert.equal(missingAlias.status, 400);
    const portsOnIcmp = await admin.post('/changes', { type: 'firewall.rule.add', payload: { chain: 'forward', description: 'ICMP 端口', action: 'accept', protocol: 'icmp', destinationPort: '80', log: false } });
    assert.equal(portsOnIcmp.status, 400);

    const update = await stageChange(admin, 'firewall.alias.update', {
      name: 'LAB_PORTS',
      type: 'port',
      description: '实验室端口（更新）',
      members: ['9443-9450', '9000'],
    });
    assert.match(update.diff, /- delete firewall group port-group LAB_PORTS port '8080'/);
    assert.match(update.diff, /\+ set firewall group port-group LAB_PORTS port '9000'/);
    assert.match(update.diff, /~ set firewall group port-group LAB_PORTS description '实验室端口（更新）'/);
    await applyAndConfirm(admin, update.id);
    firewall = (await admin.get<FirewallData>('/firewall')).body;
    assert.deepEqual(firewall.aliases.find((alias) => alias.name === 'LAB_PORTS')!.members, ['9443-9450', '9000']);

    const edit = await stageChange(admin, 'firewall.rule.edit', {
      id: created.id,
      chain: 'forward',
      description: '对象库引用规则（已编辑）',
      action: 'drop',
      protocol: 'tcp',
      sourceGroup: { type: 'network', name: 'OFFICE_NETS' },
      destinationPort: '443,8443-8450',
      log: true,
    });
    assert.match(edit.diff, /~ 修改防火墙规则/);
    assert.match(edit.diff, /destination port '443,8443-8450'/);
    await applyAndConfirm(admin, edit.id);
    firewall = (await admin.get<FirewallData>('/firewall')).body;
    const edited = firewall.chains.forward.rules.find((rule) => rule.id === created.id)!;
    assert.equal(edited.description, '对象库引用规则（已编辑）');
    assert.equal(edited.action, 'drop');
    assert.equal(edited.protocol, 'tcp');
    assert.equal(edited.destinationPort, '443,8443-8450');
    assert.equal(edited.destinationPortGroup, null, 'omitting an old alias clears it during full rule replacement');
    assert.equal(edited.sourceGroup?.name, 'OFFICE_NETS');

    const managed = firewall.chains.forward.rules.find((rule) => rule.managedBy === 'security')!;
    const managedEdit = await admin.post('/changes', { type: 'firewall.rule.edit', payload: { id: managed.id, chain: 'forward', description: '试图篡改', action: 'accept', protocol: 'any', log: false } });
    assert.equal(managedEdit.status, 409);
    assert.equal(managedEdit.body.error.code, 'MANAGED_RULE');

    const defaultDrop = await stageChange(admin, 'firewall.chain.default.set', { chain: 'forward', defaultAction: 'accept' });
    assert.match(defaultDrop.diff, /default-action 'accept'/);
    await applyAndConfirm(admin, defaultDrop.id);
    assert.equal((await admin.get<FirewallData>('/firewall')).body.chains.forward.defaultAction, 'accept');
    const noChange = await admin.post('/changes', { type: 'firewall.chain.default.set', payload: { chain: 'forward', defaultAction: 'accept' } });
    assert.equal(noChange.status, 409);
    assert.equal(noChange.body.error.code, 'NO_CHANGE');

    const removeRule = await stageChange(admin, 'firewall.rule.delete', { chain: 'forward', id: created.id });
    await applyAndConfirm(admin, removeRule.id);
    const removeAlias = await stageChange(admin, 'firewall.alias.delete', { name: 'LAB_PORTS' });
    await applyAndConfirm(admin, removeAlias.id);
    firewall = (await admin.get<FirewallData>('/firewall')).body;
    assert.equal(firewall.aliases.some((alias) => alias.name === 'LAB_PORTS'), false);
  } finally {
    await app.close();
  }
});

test('firewall operations: group references, atomic rule replacement and alias diffs use VyOS 2026.x nodes', () => {
  const baseRule: FirewallRule & { chain: 'forward' } = {
    id: 70, chain: 'forward', description: 'Alias rule', action: 'accept', protocol: 'tcp_udp',
    source: null, sourcePort: null, destination: null, destinationPort: '443,8443-8450',
    sourceGroup: { type: 'address', name: 'ADMIN_HOSTS' }, destinationGroup: { type: 'mac', name: 'PRINTERS' },
    sourcePortGroup: { type: 'port', name: 'HIGH_PORTS' }, destinationPortGroup: { type: 'port', name: 'WEB_PORTS' },
    enabled: true, log: true, hits: 0, bytes: 0, lastHitAt: null, createdAt: 1, managedBy: null, clientId: null, groupId: null,
  };
  const add: ChangeAction = { type: 'firewall.rule.add', payload: { rule: baseRule } };
  const ops = operationsForAction(add);
  assert.ok(ops.some((op) => op.op === 'set' && op.path.join(' ') === 'firewall ipv4 forward filter rule 70 source group address-group' && op.value === 'ADMIN_HOSTS'));
  assert.ok(ops.some((op) => op.op === 'set' && op.path.join(' ') === 'firewall ipv4 forward filter rule 70 destination group mac-group' && op.value === 'PRINTERS'));
  assert.ok(ops.some((op) => op.op === 'set' && op.path.join(' ') === 'firewall ipv4 forward filter rule 70 source group port-group' && op.value === 'HIGH_PORTS'));
  assert.ok(ops.some((op) => op.op === 'set' && op.path.join(' ') === 'firewall ipv4 forward filter rule 70 destination group port-group' && op.value === 'WEB_PORTS'));
  const edit: ChangeAction = { type: 'firewall.rule.edit', payload: { rule: { ...baseRule, action: 'drop', destinationPort: null }, previous: baseRule } };
  const editOps = operationsForAction(edit);
  assert.deepEqual(editOps[0], { op: 'delete', path: ['firewall', 'ipv4', 'forward', 'filter', 'rule', '70'] }, 'replacement deletes the old rule first in the same atomic batch');
  assert.equal(editOps.filter((op) => op.op === 'set' && op.path.at(-1) === 'action').length, 1);
  assert.ok(!editOps.some((op) => op.op === 'set' && op.path.at(-1) === 'port' && op.path.includes('destination')));
  assert.match(diffForAction(edit), /~ set firewall ipv4 forward filter rule 70 action 'drop'/);

  const previous = { name: 'WEB_PORTS', type: 'port' as const, description: 'web', members: ['80', '443'], usedBy: 0, createdAt: 1 };
  const updated = { ...previous, description: 'web v2', members: ['443', '8443'], usedBy: 2 };
  const update: ChangeAction = { type: 'firewall.alias.update', payload: { alias: updated, previous } };
  assert.deepEqual(operationsForAction(update), [
    { op: 'set', path: ['firewall', 'group', 'port-group', 'WEB_PORTS', 'description'], value: 'web v2' },
    { op: 'delete', path: ['firewall', 'group', 'port-group', 'WEB_PORTS', 'port', '80'] },
    { op: 'set', path: ['firewall', 'group', 'port-group', 'WEB_PORTS', 'port'], value: '8443' },
  ]);
});

test('network diagnostics API: RBAC, input validation, simulated results and audit trail', async () => {
  const app = await startTestApp({ DEMO_SIMULATION: 'false', DEMO_SEED_FLOWS: 'false' });
  try {
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await viewer.post('/diagnostics/ping', { host: '192.0.2.10' })).status, 403);
    const operator = await app.login('operator', 'ops-demo');
    const admin = await app.login();

    for (const bad of [
      { path: '/diagnostics/ping', body: { host: '127.0.0.1; whoami' } },
      { path: '/diagnostics/ping', body: { host: '-f' } },
      { path: '/diagnostics/ping', body: { host: '192.0.2.10', count: 9 } },
      { path: '/diagnostics/tcp', body: { host: '192.0.2.10', port: 70000 } },
      { path: '/diagnostics/dns', body: { hostname: '192.0.2.10', type: 'A' } },
      { path: '/diagnostics/traceroute', body: { host: 'bad host', maxHops: 4 } },
      { path: '/diagnostics/ping', body: { host: '192.0.2.10', extra: true } },
    ]) {
      const response = await operator.post(bad.path, bad.body);
      assert.equal(response.status, 400, JSON.stringify(bad));
      assert.equal(response.body.error.code, 'VALIDATION_ERROR');
    }

    const ping = await operator.post<DiagnosticResult>('/diagnostics/ping', { host: '192.0.2.10', count: 3 });
    assert.equal(ping.status, 200);
    assert.equal(ping.body.simulated, true);
    assert.equal(ping.body.source, 'demo-simulator');
    assert.equal(ping.body.ok, true);
    assert.equal(ping.body.fields.find((field) => field.label === '收到')?.value, '3');

    const offline = await operator.post<DiagnosticResult>('/diagnostics/ping', { host: 'offline.example', count: 2 });
    assert.equal(offline.body.ok, false);
    assert.equal(offline.body.fields.find((field) => field.label === '丢包率')?.value, '100%');

    const dns = await operator.post<DiagnosticResult>('/diagnostics/dns', { hostname: 'nas.finance.example', type: 'A' });
    assert.equal(dns.status, 200);
    assert.equal(dns.body.ok, true);
    assert.equal(dns.body.lines.length, 2);
    assert.ok(dns.body.lines.every((line) => /^203\.0\.113\.\d+$/.test(line)));

    const tcp = await operator.post<DiagnosticResult>('/diagnostics/tcp', { host: '192.0.2.10', port: 443 });
    assert.equal(tcp.status, 200);
    assert.equal(tcp.body.ok, true);
    assert.match(tcp.body.summary, /可以建立 TCP 连接/);
    const closed = await operator.post<DiagnosticResult>('/diagnostics/tcp', { host: 'offline.example', port: 443 });
    assert.equal(closed.body.ok, false);

    const trace = await operator.post<DiagnosticResult>('/diagnostics/traceroute', { host: '192.0.2.10', maxHops: 8 });
    assert.equal(trace.body.ok, true);
    assert.ok(trace.body.lines.length >= 2);

    const audit = await admin.get('/admin/audit?pageSize=100');
    const actions = audit.body.items.map((item: { action: string }) => item.action);
    for (const action of ['diagnostics.ping', 'diagnostics.dns', 'diagnostics.tcp', 'diagnostics.traceroute']) assert.ok(actions.includes(action), `missing ${action} audit`);
  } finally {
    await app.close();
  }
});
