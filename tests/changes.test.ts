import test from 'node:test';
import assert from 'node:assert/strict';
import { applyAndConfirm, changesOf, stageChange, startTestApp, waitFor } from './helpers';

test('firewall rule: stage, diff, apply, confirm, discard and validation', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();

    const invalidAnyPort = await admin.post('/changes', {
      type: 'firewall.rule.add',
      payload: {
        chain: 'forward',
        description: '非法端口规则',
        action: 'drop',
        protocol: 'any',
        destinationPort: '445',
        log: false,
      },
    });
    assert.equal(invalidAnyPort.status, 400);
    assert.equal(invalidAnyPort.body.error.code, 'VALIDATION_ERROR');

    const invalidSource = await admin.post('/changes', {
      type: 'firewall.rule.add',
      payload: {
        chain: 'forward',
        description: '非法地址规则',
        action: 'drop',
        protocol: 'tcp',
        source: '999.1.1.1/24',
        log: false,
      },
    });
    assert.equal(invalidSource.status, 400);

    const change = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'E2E 阻断测试规则',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.50',
      destinationPort: '445',
      log: true,
    });
    assert.equal(change.title, '新增防火墙规则 #70');
    assert.equal(change.status, 'staged');
    assert.equal(change.risk, 'medium');
    assert.equal(change.operationsCount, 7);
    assert.match(change.diff, /\+ set firewall ipv4 forward filter rule 70 action 'drop'/);
    assert.match(change.diff, /\+ set firewall ipv4 forward filter rule 70 destination port '445'/);
    assert.match(change.diff, /\+ set firewall ipv4 forward filter rule 70 log/);

    const beforeApply = await admin.get('/firewall');
    assert.equal(beforeApply.body.chains.forward.rules.some((rule: any) => rule.id === 70), false, 'staging must not change running config');

    const queued = await admin.post('/changes', {
      type: 'firewall.rule.toggle',
      payload: { chain: 'forward', id: 30, enabled: false },
    });
    assert.equal(queued.status, 409);
    assert.equal(queued.body.error.code, 'CHANGE_IN_PROGRESS');

    const applied = await admin.post(`/changes/${change.id}/apply`);
    assert.equal(applied.status, 200);
    assert.equal(applied.body.change.status, 'pending_confirm');
    assert.ok(applied.body.change.confirmDeadline > Date.now() + 60_000);

    const duringConfirm = await admin.get('/firewall');
    const newRule = duringConfirm.body.chains.forward.rules.find((rule: any) => rule.id === 70);
    assert.equal(newRule.description, 'E2E 阻断测试规则');
    assert.equal(newRule.action, 'drop');
    assert.equal(newRule.protocol, 'tcp');
    assert.equal(newRule.source, '10.20.30.0/24');
    assert.equal(newRule.destination, '10.10.10.50');
    assert.equal(newRule.destinationPort, '445');
    assert.equal(newRule.log, true);

    const stageWhilePending = await admin.post('/changes', {
      type: 'firewall.rule.toggle',
      payload: { chain: 'forward', id: 30, enabled: false },
    });
    assert.equal(stageWhilePending.status, 409);
    assert.equal(stageWhilePending.body.error.code, 'CHANGE_IN_PROGRESS');

    const confirmed = await admin.post(`/changes/${change.id}/confirm`);
    assert.equal(confirmed.status, 200);
    assert.equal(confirmed.body.change.status, 'applied');
    assert.equal(confirmed.body.change.confirmedAt > 0, true);
    assert.deepEqual(confirmed.body.warnings, []);

    const state = await changesOf(admin);
    assert.equal(state.staged.length, 0);
    assert.equal(state.pendingConfirm, null);
    assert.equal(state.history[0].id, change.id);
    assert.equal(state.history[0].status, 'applied');

    const afterConfirm = await admin.get('/firewall');
    assert.equal(afterConfirm.body.chains.forward.rules.some((rule: any) => rule.id === 70), true);

    const toggle = await stageChange(admin, 'firewall.rule.toggle', { chain: 'forward', id: 70, enabled: false });
    assert.match(toggle.diff, /~ 禁用防火墙规则 #70/);
    const discarded = await admin.post(`/changes/${toggle.id}/discard`);
    assert.equal(discarded.status, 200);
    assert.equal(discarded.body.change.status, 'discarded');
    const unchanged = await admin.get('/firewall');
    assert.equal(unchanged.body.chains.forward.rules.find((rule: any) => rule.id === 70).enabled, true);

    const missing = await admin.post('/changes', {
      type: 'firewall.rule.delete',
      payload: { chain: 'forward', id: 9999 },
    });
    assert.equal(missing.status, 404);
    assert.equal(missing.body.error.code, 'NOT_FOUND');

    const audit = await admin.get('/admin/audit?pageSize=50');
    const actions = audit.body.items.map((entry: any) => entry.action);
    assert.ok(actions.includes('change.staged'));
    assert.ok(actions.includes('change.applied'));
    assert.ok(actions.includes('change.confirmed'));
    assert.ok(actions.includes('change.discarded'));
  } finally {
    await app.close();
  }
});

test('commit-confirm: unconfirmed change automatically rolls back after the deadline', async () => {
  const app = await startTestApp({ CONFIRM_SECONDS: '1' });
  try {
    const admin = await app.login();
    const change = await stageChange(admin, 'client.block', { clientId: 'guest-iphone' });
    assert.equal(change.title, '隔离终端 访客 iPhone 15');

    const applied = await admin.post(`/changes/${change.id}/apply`);
    assert.equal(applied.status, 200);
    assert.equal(applied.body.change.status, 'pending_confirm');

    const during = await admin.get('/clients');
    assert.ok(during.body.quarantinedIds.includes('guest-iphone'));
    const fwDuring = await admin.get('/firewall');
    const ruleDuring = fwDuring.body.chains.forward.rules.find((rule: any) => rule.id === 70);
    assert.equal(ruleDuring.managedBy, 'client');
    assert.equal(ruleDuring.source, '10.20.30.57');

    const reverted = await waitFor(async () => {
      const state = await changesOf(admin);
      return state.pendingConfirm === null && state.history.some((item) => item.id === change.id && item.status === 'reverted');
    }, 4500, 100);
    assert.equal(reverted, true, 'change should be reverted after the confirm window');

    const after = await admin.get('/clients');
    assert.equal(after.body.quarantinedIds.includes('guest-iphone'), false);
    const fwAfter = await admin.get('/firewall');
    assert.equal(fwAfter.body.chains.forward.rules.some((rule: any) => rule.id === 70), false);

    const state = await changesOf(admin);
    const record = state.history.find((item) => item.id === change.id)!;
    assert.equal(record.status, 'reverted');
    assert.match(record.note ?? '', /自动回滚/);
    const confirmAfter = await admin.post(`/changes/${change.id}/confirm`);
    assert.equal(confirmAfter.status, 409);
    const audit = await admin.get('/admin/audit?pageSize=50');
    assert.ok(audit.body.items.some((entry: any) => entry.action === 'change.reverted' && entry.actorName === '系统'));
  } finally {
    await app.close();
  }
});

test('NAT, static routes and interface descriptions follow the same change workflow', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();

    const conflict = await admin.post('/changes', {
      type: 'nat.rule.add',
      payload: {
        description: '冲突映射',
        protocol: 'tcp',
        inboundInterface: 'eth0',
        externalPort: 3389,
        internalAddress: '10.10.10.99',
        internalPort: 3389,
      },
    });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.body.error.code, 'PORT_CONFLICT');

    const badIf = await admin.post('/changes', {
      type: 'nat.rule.add',
      payload: {
        description: '错误接口',
        protocol: 'tcp',
        inboundInterface: 'eth99',
        externalPort: 9000,
        internalAddress: '10.10.10.99',
        internalPort: 80,
      },
    });
    assert.equal(badIf.status, 400);

    const nat = await stageChange(admin, 'nat.rule.add', {
      description: '测试 HTTPS 映射',
      protocol: 'tcp',
      inboundInterface: 'eth0',
      externalPort: 9443,
      internalAddress: '10.10.10.20',
      internalPort: 443,
      sourceCidr: '203.0.113.77/24',
    });
    assert.equal(nat.title, '新增端口转发 #40');
    assert.match(nat.summary, /eth0 :9443\/TCP → 10.10.10.20:443/);
    await applyAndConfirm(admin, nat.id);
    let natData = await admin.get('/nat');
    let added = natData.body.rules.find((rule: any) => rule.id === 40);
    assert.equal(added.externalPort, 9443);
    assert.equal(added.sourceCidr, '203.0.113.0/24');
    assert.equal(added.enabled, true);

    const disableNat = await stageChange(admin, 'nat.rule.toggle', { id: 40, enabled: false });
    await applyAndConfirm(admin, disableNat.id);
    natData = await admin.get('/nat');
    assert.equal(natData.body.rules.find((rule: any) => rule.id === 40).enabled, false);

    const deleteNat = await stageChange(admin, 'nat.rule.delete', { id: 40 });
    await applyAndConfirm(admin, deleteNat.id);
    assert.equal((await admin.get('/nat')).body.rules.some((rule: any) => rule.id === 40), false);

    const badRoute = await admin.post('/changes', {
      type: 'route.add',
      payload: { destination: '10.30.0.0/24', nextHop: 'not-an-ip' },
    });
    assert.equal(badRoute.status, 400);
    const route = await stageChange(admin, 'route.add', {
      destination: '10.30.0.5/24',
      nextHop: '10.10.10.254',
      description: 'E2E 测试网段',
    });
    assert.equal(route.title, '新增静态路由 10.30.0.0/24');
    await applyAndConfirm(admin, route.id);
    let routes = await admin.get('/routes');
    assert.equal(routes.body.routes.find((item: any) => item.destination === '10.30.0.0/24').enabled, true);
    const duplicate = await admin.post('/changes', {
      type: 'route.add',
      payload: { destination: '10.30.0.0/24', nextHop: '10.10.10.253' },
    });
    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.body.error.code, 'ROUTE_EXISTS');
    const routeOff = await stageChange(admin, 'route.toggle', { destination: '10.30.0.0/24', enabled: false });
    await applyAndConfirm(admin, routeOff.id);
    routes = await admin.get('/routes');
    assert.equal(routes.body.routes.find((item: any) => item.destination === '10.30.0.0/24').enabled, false);
    const routeDelete = await stageChange(admin, 'route.delete', { destination: '10.30.0.0/24' });
    await applyAndConfirm(admin, routeDelete.id);
    assert.equal((await admin.get('/routes')).body.routes.some((item: any) => item.destination === '10.30.0.0/24'), false);

    const iface = await stageChange(admin, 'interface.description.set', { name: 'eth1', description: 'LAN · 办公核心' });
    assert.equal(iface.title, '修改接口 eth1 描述');
    assert.match(iface.diff, /set interfaces ethernet eth1 description 'LAN · 办公核心'/);
    await applyAndConfirm(admin, iface.id);
    assert.equal((await admin.get('/interfaces')).body.find((item: any) => item.name === 'eth1').description, 'LAN · 办公核心');
    const noChange = await admin.post('/changes', {
      type: 'interface.description.set',
      payload: { name: 'eth1', description: 'LAN · 办公核心' },
    });
    assert.equal(noChange.status, 409);
  } finally {
    await app.close();
  }
});

test('security controls: isolate client, block source on two chains, unblock and resolve events', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();

    const isolate = await stageChange(admin, 'client.block', { clientId: 'guest-iphone' });
    await applyAndConfirm(admin, isolate.id);
    let clients = await admin.get('/clients');
    assert.deepEqual(clients.body.quarantinedIds, ['guest-iphone']);
    let firewall = await admin.get('/firewall');
    let rule = firewall.body.chains.forward.rules.find((item: any) => item.managedBy === 'client');
    assert.equal(rule.id, 70);
    assert.equal(rule.source, '10.20.30.57');
    assert.equal(rule.log, true);

    const duplicateClient = await admin.post('/changes', { type: 'client.block', payload: { clientId: 'guest-iphone' } });
    assert.equal(duplicateClient.status, 409);
    assert.equal(duplicateClient.body.error.code, 'ALREADY_BLOCKED');

    const unisolate = await stageChange(admin, 'client.unblock', { clientId: 'guest-iphone' });
    await applyAndConfirm(admin, unisolate.id);
    clients = await admin.get('/clients');
    assert.deepEqual(clients.body.quarantinedIds, []);

    const block = await stageChange(admin, 'security.block_source', { ip: '203.0.113.77', reason: '持续扫描', eventId: 'evt-003' });
    assert.equal(block.title, '封禁威胁源 203.0.113.77');
    assert.equal(block.operationsCount, 8, 'two drop rules with action, description, source address and log each');
    await applyAndConfirm(admin, block.id);
    firewall = await admin.get('/firewall');
    const forward = firewall.body.chains.forward.rules.find((item: any) => item.source === '203.0.113.77');
    const input = firewall.body.chains.input.rules.find((item: any) => item.source === '203.0.113.77');
    assert.ok(forward && input, 'both forward and input chains must carry the block rule');
    assert.equal(forward.managedBy, 'security');
    assert.equal(input.managedBy, 'security');
    assert.equal(forward.groupId, input.groupId);
    assert.equal(forward.action, 'drop');

    let security = await admin.get('/security');
    const active = security.body.activeBlocks.find((item: any) => item.ip === '203.0.113.77');
    assert.ok(active);
    assert.equal(active.rules.length, 2);

    const duplicateSource = await admin.post('/changes', {
      type: 'security.block_source',
      payload: { ip: '203.0.113.77', reason: '重复封禁' },
    });
    assert.equal(duplicateSource.status, 409);
    assert.equal(duplicateSource.body.error.code, 'ALREADY_BLOCKED');

    const unblock = await stageChange(admin, 'security.unblock_source', { groupId: active.groupId });
    await applyAndConfirm(admin, unblock.id);
    firewall = await admin.get('/firewall');
    assert.equal(firewall.body.chains.forward.rules.some((item: any) => item.source === '203.0.113.77'), false);
    assert.equal(firewall.body.chains.input.rules.some((item: any) => item.source === '203.0.113.77'), false);
    security = await admin.get('/security');
    assert.equal(security.body.activeBlocks.some((item: any) => item.ip === '203.0.113.77'), false);

    const invalidIp = await admin.post('/changes', { type: 'security.block_source', payload: { ip: 'not-an-ip', reason: '测试' } });
    assert.equal(invalidIp.status, 400);

    const before = security.body.stats.unresolved;
    const resolved = await admin.post('/security/events/evt-003/resolve', { resolved: true });
    assert.equal(resolved.status, 200);
    security = await admin.get('/security');
    assert.equal(security.body.events.find((event: any) => event.id === 'evt-003').resolved, true);
    assert.equal(security.body.stats.unresolved, before - 1);
    const reopened = await admin.post('/security/events/evt-003/resolve', { resolved: false });
    assert.equal(reopened.status, 200);
    assert.equal((await admin.get('/security')).body.events.find((event: any) => event.id === 'evt-003').resolved, false);
    const missing = await admin.post('/security/events/evt-nope/resolve', { resolved: true });
    assert.equal(missing.status, 404);
  } finally {
    await app.close();
  }
});

test('DHCP static reservations: validation, add and delete', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const baseDraft = { hostname: 'test-nas', ip: '10.10.10.150', mac: 'A8:60:B6:1C:4E:99', networkName: 'LAN_OFFICE', subnet: '10.10.10.0/24' };

    const badMac = await admin.post('/changes', { type: 'dhcp.reservation.add', payload: { ...baseDraft, mac: 'ZZ:ZZ' } });
    assert.equal(badMac.status, 400);
    const conflict = await admin.post('/changes', { type: 'dhcp.reservation.add', payload: { ...baseDraft, ip: '10.10.10.36' } });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.body.error.code, 'LEASE_CONFLICT');
    const gateway = await admin.post('/changes', { type: 'dhcp.reservation.add', payload: { ...baseDraft, ip: '10.10.10.1' } });
    assert.equal(gateway.status, 400);

    const change = await stageChange(admin, 'dhcp.reservation.add', baseDraft);
    assert.equal(change.title, '添加静态地址分配 test-nas');
    assert.match(change.diff, /\+ set service dhcp-server shared-network-name LAN_OFFICE subnet 10\.10\.10\.0\/24 static-mapping res-/);
    await applyAndConfirm(admin, change.id);
    let dhcp = await admin.get('/dhcp');
    const reservation = dhcp.body.reservations.find((item: any) => item.ip === '10.10.10.150');
    assert.equal(reservation.mac, 'A8:60:B6:1C:4E:99');
    assert.equal(reservation.networkName, 'LAN_OFFICE');

    const duplicateIp = await admin.post('/changes', { type: 'dhcp.reservation.add', payload: { ...baseDraft, mac: 'A8:60:B6:1C:4E:98' } });
    assert.equal(duplicateIp.status, 409);
    assert.equal(duplicateIp.body.error.code, 'IP_RESERVED');

    const deletion = await stageChange(admin, 'dhcp.reservation.delete', { id: reservation.id });
    await applyAndConfirm(admin, deletion.id);
    dhcp = await admin.get('/dhcp');
    assert.equal(dhcp.body.reservations.some((item: any) => item.id === reservation.id), false);
  } finally {
    await app.close();
  }
});
