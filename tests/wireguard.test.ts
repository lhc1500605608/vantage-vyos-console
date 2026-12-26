import test from 'node:test';
import assert from 'node:assert/strict';
import { AuditService } from '../server/audit/service';
import { operationsForAction, diffForAction } from '../server/changes/operations';
import type { ChangeAction, StoredChange, VyosOp } from '../server/changes/types';
import { loadConfig } from '../server/config';
import { closeDatabase, openDatabase } from '../server/db';
import { AppError } from '../server/errors';
import { parseWireGuard, VyosRouterService } from '../server/routers/live';
import type { VyosClient } from '../server/vyos/client';
import { deriveWireGuardPublicKey, generateWireGuardKeyPair, validateWireGuardKey } from '../server/wireguard/keys';
import type { ChangeRecord, WireGuardData, WireGuardPeer } from '../shared/types';
import { applyAndConfirm, stageChange, startTestApp } from './helpers';

const WG_BASE = ['interfaces', 'wireguard', 'wg0', 'peer'];

function makeWireGuardFixture() {
  const host = generateWireGuardKeyPair();
  const alpha = generateWireGuardKeyPair();
  const zeta = generateWireGuardKeyPair();
  const replacement = generateWireGuardKeyPair();
  const pskMarker = 'psk-fixture-value-never-returned';
  const invalidPrivateMarker = 'invalid-private-key-fixture-never-returned';
  const config = {
    interfaces: {
      wireguard: {
        wg2: {
          'private-key': invalidPrivateMarker,
          peer: {},
        },
        wg0: {
          description: 'Remote access',
          address: ['10.88.0.1/24', 'fd00:88::1/64'],
          port: '51820',
          'listen-port': '59999',
          mtu: '1420',
          'private-key': host.privateKey,
          peer: {
            zeta: {
              description: '总部 NAS',
              'public-key': zeta.publicKey,
              address: '198.51.100.9',
              port: '51820',
              'allowed-ips': '10.88.0.9/32',
              'persistent-keepalive': '25',
              'preshared-key': pskMarker,
            },
            alpha: {
              'public-key': alpha.publicKey,
              'allowed-ips': ['10.88.0.2/32', 'fd00:88::2/128'],
              'persistent-keepalive': '0',
              disable: null,
            },
          },
        },
        wg1: {
          address: '10.99.0.1/24',
          'listen-port': '51821',
          mtu: 'bad',
          disable: null,
          peer: {},
        },
      },
    },
  };
  return {
    config,
    hostPublic: host.publicKey,
    alphaPublic: alpha.publicKey,
    zetaPublic: zeta.publicKey,
    replacementPublic: replacement.publicKey,
    secrets: { hostPrivate: host.privateKey, pskMarker, invalidPrivateMarker },
  };
}

test('wireguard keys: real X25519 derivation, standard encoding and invalid-key rejection', () => {
  for (let index = 0; index < 3; index += 1) {
    const pair = generateWireGuardKeyPair();
    assert.equal(pair.publicKey.length, 44);
    assert.equal(pair.privateKey.length, 44);
    assert.match(pair.publicKey, /^[A-Za-z0-9+/]{43}=$/);
    assert.match(pair.privateKey, /^[A-Za-z0-9+/]{43}=$/);
    assert.notEqual(pair.publicKey, pair.privateKey);
    assert.equal(validateWireGuardKey(pair.publicKey), true);
    assert.equal(validateWireGuardKey(pair.privateKey), true);
    assert.equal(deriveWireGuardPublicKey(pair.privateKey), pair.publicKey);
  }
  assert.equal(validateWireGuardKey(Buffer.alloc(32, 7).toString('base64')), true);
  const valid = Buffer.alloc(32, 7).toString('base64');
  for (const invalid of [
    '',
    'not-a-key',
    'A'.repeat(43) + '=',
    Buffer.alloc(31, 7).toString('base64'),
    Buffer.alloc(33, 7).toString('base64'),
    `${valid}A`,
    `${valid.slice(0, 43)}!`,
    Buffer.alloc(32).toString('base64'),
  ]) {
    assert.equal(validateWireGuardKey(invalid), false);
  }
  assert.throws(() => deriveWireGuardPublicKey('not-a-key'), /私钥/);
});

test('wireguard operations and diffs: exact VyOS paths, minimal edits and PSK preservation', () => {
  const keyA = generateWireGuardKeyPair().publicKey;
  const keyB = generateWireGuardKeyPair().publicKey;
  const base = [...WG_BASE, 'nas-backup'];
  const addedPeer: WireGuardPeer = {
    name: 'phone-lin',
    description: '手机',
    publicKey: keyA,
    presharedKeyConfigured: false,
    endpoint: 'vpn.example.com:51820',
    allowedIps: ['10.88.0.8/32', 'fd00:db8::8/128'],
    persistentKeepalive: 25,
    enabled: true,
    latestHandshakeAt: null,
    rxBytes: null,
    txBytes: null,
  };
  const addAction: ChangeAction = { type: 'wireguard.peer.add', payload: { interface: 'wg0', peer: addedPeer } };
  assert.deepEqual(operationsForAction(addAction), [
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'public-key'], value: keyA },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'allowed-ips'], value: '10.88.0.8/32' },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'allowed-ips'], value: 'fd00:db8::8/128' },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'description'], value: '手机' },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'host-name'], value: 'vpn.example.com' },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'port'], value: '51820' },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'persistent-keepalive'], value: '25' },
  ]);
  assert.deepEqual(diffForAction(addAction).split('\n'), [
    `+ set interfaces wireguard wg0 peer phone-lin public-key '${keyA}'`,
    "+ set interfaces wireguard wg0 peer phone-lin allowed-ips '10.88.0.8/32'",
    "+ set interfaces wireguard wg0 peer phone-lin allowed-ips 'fd00:db8::8/128'",
    "+ set interfaces wireguard wg0 peer phone-lin description '手机'",
    "+ set interfaces wireguard wg0 peer phone-lin host-name 'vpn.example.com'",
    "+ set interfaces wireguard wg0 peer phone-lin port '51820'",
    "+ set interfaces wireguard wg0 peer phone-lin persistent-keepalive '25'",
  ]);

  const zeroKeepalive: WireGuardPeer = { ...addedPeer, description: '', endpoint: null, persistentKeepalive: 0 };
  const zeroOps = operationsForAction({ type: 'wireguard.peer.add', payload: { interface: 'wg0', peer: zeroKeepalive } });
  assert.deepEqual(zeroOps, [
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'public-key'], value: keyA },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'allowed-ips'], value: '10.88.0.8/32' },
    { op: 'set', path: [...WG_BASE, 'phone-lin', 'allowed-ips'], value: 'fd00:db8::8/128' },
  ]);
  assert.equal(diffForAction({ type: 'wireguard.peer.add', payload: { interface: 'wg0', peer: zeroKeepalive } }).includes('persistent-keepalive'), false);

  const previous: WireGuardPeer = {
    name: 'nas-backup',
    description: '旧描述',
    publicKey: keyA,
    presharedKeyConfigured: true,
    endpoint: '198.51.100.24:51820',
    allowedIps: ['10.88.0.3/32'],
    persistentKeepalive: 30,
    enabled: true,
    latestHandshakeAt: 1_234,
    rxBytes: 111,
    txBytes: 222,
  };
  const next: WireGuardPeer = {
    ...previous,
    description: '新描述',
    publicKey: keyB,
    endpoint: '[2001:DB8::20]:51821',
    allowedIps: ['fd00:db8::20/128', '10.88.0.30/32'],
    persistentKeepalive: 45,
  };
  const editAction: ChangeAction = { type: 'wireguard.peer.edit', payload: { interface: 'wg0', peer: next, previous } };
  const editOps = operationsForAction(editAction);
  assert.deepEqual(editOps, [
    { op: 'delete', path: [...base, 'address'] },
    { op: 'delete', path: [...base, 'port'] },
    { op: 'delete', path: [...base, 'persistent-keepalive'] },
    { op: 'delete', path: [...base, 'allowed-ips', '10.88.0.3/32'] },
    { op: 'set', path: [...base, 'public-key'], value: keyB },
    { op: 'set', path: [...base, 'description'], value: '新描述' },
    { op: 'set', path: [...base, 'allowed-ips'], value: 'fd00:db8::20/128' },
    { op: 'set', path: [...base, 'allowed-ips'], value: '10.88.0.30/32' },
    { op: 'set', path: [...base, 'address'], value: '2001:DB8::20' },
    { op: 'set', path: [...base, 'port'], value: '51821' },
    { op: 'set', path: [...base, 'persistent-keepalive'], value: '45' },
  ]);
  assert.equal(editOps.some((op) => op.path.some((part) => ['preshared-key', 'pre-shared-key', 'private-key'].includes(part))), false);
  assert.equal(editOps.some((op) => op.path.some((part) => ['latestHandshakeAt', 'rxBytes', 'txBytes'].includes(part))), false);
  assert.deepEqual(diffForAction(editAction).split('\n'), [
    '~ 修改 WireGuard 对等端 nas-backup（接口 wg0）',
    '- delete interfaces wireguard wg0 peer nas-backup address',
    '- delete interfaces wireguard wg0 peer nas-backup port',
    '- delete interfaces wireguard wg0 peer nas-backup persistent-keepalive',
    "- delete interfaces wireguard wg0 peer nas-backup allowed-ips '10.88.0.3/32'",
    `~ set interfaces wireguard wg0 peer nas-backup public-key '${keyB}'`,
    "~ set interfaces wireguard wg0 peer nas-backup description '新描述'",
    "+ set interfaces wireguard wg0 peer nas-backup allowed-ips 'fd00:db8::20/128'",
    "+ set interfaces wireguard wg0 peer nas-backup allowed-ips '10.88.0.30/32'",
    "~ set interfaces wireguard wg0 peer nas-backup address '2001:DB8::20'",
    "~ set interfaces wireguard wg0 peer nas-backup port '51821'",
    "~ set interfaces wireguard wg0 peer nas-backup persistent-keepalive '45'",
  ]);
  assert.equal(diffForAction(editAction).includes('preshared-key'), false);

  const cleared: WireGuardPeer = {
    ...previous,
    description: '',
    endpoint: null,
    persistentKeepalive: null,
  };
  const clearAction: ChangeAction = { type: 'wireguard.peer.edit', payload: { interface: 'wg0', peer: cleared, previous } };
  assert.deepEqual(operationsForAction(clearAction), [
    { op: 'delete', path: [...base, 'address'] },
    { op: 'delete', path: [...base, 'port'] },
    { op: 'delete', path: [...base, 'persistent-keepalive'] },
    { op: 'delete', path: [...base, 'description'] },
  ]);
  assert.deepEqual(diffForAction(clearAction).split('\n'), [
    '~ 修改 WireGuard 对等端 nas-backup（接口 wg0）',
    '- delete interfaces wireguard wg0 peer nas-backup address',
    '- delete interfaces wireguard wg0 peer nas-backup port',
    '- delete interfaces wireguard wg0 peer nas-backup persistent-keepalive',
    '- delete interfaces wireguard wg0 peer nas-backup description',
  ]);

  const deleteAction: ChangeAction = { type: 'wireguard.peer.delete', payload: { interface: 'wg0', peer: previous } };
  assert.deepEqual(operationsForAction(deleteAction), [{ op: 'delete', path: base }]);
  assert.equal(diffForAction(deleteAction), '- delete interfaces wireguard wg0 peer nas-backup');
});

test('parseWireGuard: reads VyOS 2026.x nodes, derives public keys and never returns private material', () => {
  const fixture = makeWireGuardFixture();
  const data = parseWireGuard(fixture.config);
  assert.equal(data.mode, 'live');
  assert.deepEqual(data.interfaces.map((iface) => iface.name), ['wg0', 'wg1', 'wg2']);
  assert.ok(data.notices.some((notice) => notice.includes('运行时') && notice.includes('未采集')));

  const wg0 = data.interfaces[0];
  assert.equal(wg0.description, 'Remote access');
  assert.deepEqual(wg0.addresses, ['10.88.0.1/24', 'fd00:88::1/64']);
  assert.equal(wg0.listenPort, 51820);
  assert.equal(wg0.mtu, 1420);
  assert.equal(wg0.privateKeyConfigured, true);
  assert.equal(wg0.publicKey, fixture.hostPublic);
  assert.equal(wg0.enabled, true);
  assert.deepEqual(wg0.peers.map((peer) => peer.name), ['alpha', 'zeta']);
  const alpha = wg0.peers[0];
  assert.equal(alpha.publicKey, fixture.alphaPublic);
  assert.equal(alpha.description, '');
  assert.equal(alpha.presharedKeyConfigured, false);
  assert.equal(alpha.endpoint, null);
  assert.deepEqual(alpha.allowedIps, ['10.88.0.2/32', 'fd00:88::2/128']);
  assert.equal(alpha.persistentKeepalive, null);
  assert.equal(alpha.enabled, false);
  assert.equal(alpha.latestHandshakeAt, null);
  assert.equal(alpha.rxBytes, null);
  assert.equal(alpha.txBytes, null);
  const zeta = wg0.peers[1];
  assert.equal(zeta.publicKey, fixture.zetaPublic);
  assert.equal(zeta.description, '总部 NAS');
  assert.equal(zeta.presharedKeyConfigured, true);
  assert.equal(zeta.endpoint, '198.51.100.9:51820');
  assert.deepEqual(zeta.allowedIps, ['10.88.0.9/32']);
  assert.equal(zeta.persistentKeepalive, 25);
  assert.equal(zeta.enabled, true);
  assert.equal(zeta.latestHandshakeAt, null);
  assert.equal(zeta.rxBytes, null);
  assert.equal(zeta.txBytes, null);

  const wg1 = data.interfaces[1];
  assert.deepEqual(wg1.addresses, ['10.99.0.1/24']);
  assert.equal(wg1.listenPort, 51821);
  assert.equal(wg1.mtu, null);
  assert.equal(wg1.privateKeyConfigured, false);
  assert.equal(wg1.publicKey, null);
  assert.equal(wg1.enabled, false);
  const wg2 = data.interfaces[2];
  assert.equal(wg2.privateKeyConfigured, true);
  assert.equal(wg2.publicKey, null);

  const serialized = JSON.stringify(data);
  assert.equal(serialized.includes(fixture.secrets.hostPrivate), false);
  assert.equal(serialized.includes(fixture.secrets.pskMarker), false);
  assert.equal(serialized.includes(fixture.secrets.invalidPrivateMarker), false);
  assert.equal(Object.hasOwn(wg0, 'privateKey'), false);
  assert.equal(Object.hasOwn(zeta, 'presharedKey'), false);
  assert.equal('private-key' in wg0, false);
  assert.equal('preshared-key' in zeta, false);

  const empty = parseWireGuard({});
  assert.deepEqual(empty.interfaces, []);
  assert.ok(empty.notices.length > 0);
});

test('live WireGuard preparation reads the same running config and only writes on apply', async () => {
  const fixture = makeWireGuardFixture();
  const config = loadConfig({
    VYOS_MODE: 'live',
    VYOS_API_URL: 'https://192.0.2.10',
    VYOS_API_KEY: 'unit-test-api-key',
    DASHBOARD_ADMIN_PASSWORD: 'a-very-long-dashboard-password',
    DB_PATH: ':memory:',
    NODE_ENV: 'test',
    CONFIRM_SECONDS: '75',
    VYOS_VERSION: 'VyOS 2026.11',
  });
  const db = openDatabase(config);
  const audit = new AuditService(db, config);
  const writes: { operations: VyosOp[]; confirmTime?: number }[] = [];
  const fakeClient = {
    showConfig: async () => fixture.config,
    info: async () => ({ version: 'VyOS 2026.11', hostname: 'lab-gw' }),
    configure: async (operations: VyosOp[], confirmTime?: number) => {
      writes.push({ operations, confirmTime });
      return 'Initialized commit-confirm';
    },
  };
  const service = new VyosRouterService(config, fakeClient as unknown as VyosClient, audit, db);
  try {
    const data = await service.getWireGuard();
    assert.deepEqual(data.interfaces.map((iface) => iface.name), ['wg0', 'wg1', 'wg2']);
    assert.equal(data.interfaces[0].publicKey, fixture.hostPublic);

    const newKey = generateWireGuardKeyPair().publicKey;
    const prepared = await service.prepareChange({
      type: 'wireguard.peer.add',
      payload: {
        interface: 'wg0',
        name: 'phone-lin',
        description: '手机',
        publicKey: newKey,
        allowedIps: ['10.88.0.8/32', 'FD00:0DB8:0:0::8/128'],
        endpoint: 'VPN.Example.COM:51820',
        persistentKeepalive: 25,
      },
    });
    assert.equal(prepared.kind, 'wireguard.peer.add');
    assert.equal(prepared.title, '添加 WireGuard 对等端 phone-lin');
    assert.equal(prepared.risk, 'medium');
    assert.deepEqual(prepared.operations, [
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'public-key'], value: newKey },
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'allowed-ips'], value: '10.88.0.8/32' },
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'allowed-ips'], value: 'fd00:db8::8/128' },
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'description'], value: '手机' },
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'host-name'], value: 'vpn.example.com' },
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'port'], value: '51820' },
      { op: 'set', path: ['interfaces', 'wireguard', 'wg0', 'peer', 'phone-lin', 'persistent-keepalive'], value: '25' },
    ]);
    assert.equal(prepared.action.type, 'wireguard.peer.add');
    if (prepared.action.type === 'wireguard.peer.add') {
      assert.equal(prepared.action.payload.interface, 'wg0');
      assert.deepEqual(prepared.action.payload.peer.allowedIps, ['10.88.0.8/32', 'fd00:db8::8/128']);
      assert.equal(prepared.action.payload.peer.endpoint, 'vpn.example.com:51820');
      assert.equal(prepared.action.payload.peer.persistentKeepalive, 25);
    }
    assert.equal(writes.length, 0, 'preparing a WireGuard change must not call configure');

    const stored: StoredChange = {
      id: 'chg-wg-live-add',
      kind: prepared.kind,
      title: prepared.title,
      summary: prepared.summary,
      risk: prepared.risk,
      diff: prepared.diff,
      operationsCount: prepared.operations.length,
      status: 'staged',
      actorId: 1,
      actorName: 'Admin',
      createdAt: 1,
      appliedAt: null,
      confirmDeadline: null,
      confirmedAt: null,
      resolvedAt: null,
      note: null,
      action: prepared.action,
      snapshotJson: null,
    };
    const snapshot = await service.applyChange(stored);
    assert.match(snapshot.snapshot ?? '', /^[a-f0-9]{64}$/);
    assert.equal(writes.length, 1);
    assert.deepEqual(writes[0].operations, prepared.operations);
    assert.equal(writes[0].confirmTime, 2);

    const editPrepared = await service.prepareChange({
      type: 'wireguard.peer.edit',
      payload: {
        interface: 'wg0',
        name: 'zeta',
        description: '',
        publicKey: fixture.zetaPublic,
        allowedIps: ['10.88.0.9/32', '10.88.0.10/32'],
        endpoint: '198.51.100.99:51820',
        persistentKeepalive: 0,
      },
    });
    assert.equal(editPrepared.kind, 'wireguard.peer.edit');
    assert.equal(editPrepared.title, '修改 WireGuard 对等端 zeta');
    assert.equal(editPrepared.action.type, 'wireguard.peer.edit');
    if (editPrepared.action.type === 'wireguard.peer.edit') {
      assert.equal(editPrepared.action.payload.previous.endpoint, '198.51.100.9:51820');
      assert.equal(editPrepared.action.payload.previous.persistentKeepalive, 25);
      assert.equal(editPrepared.action.payload.previous.presharedKeyConfigured, true);
      assert.equal(editPrepared.action.payload.peer.persistentKeepalive, null);
      assert.equal(editPrepared.action.payload.peer.presharedKeyConfigured, true);
    }
    assert.deepEqual(editPrepared.operations, [
      { op: 'delete', path: [...WG_BASE, 'zeta', 'address'] },
      { op: 'delete', path: [...WG_BASE, 'zeta', 'port'] },
      { op: 'delete', path: [...WG_BASE, 'zeta', 'persistent-keepalive'] },
      { op: 'delete', path: [...WG_BASE, 'zeta', 'description'] },
      { op: 'set', path: [...WG_BASE, 'zeta', 'allowed-ips'], value: '10.88.0.10/32' },
      { op: 'set', path: [...WG_BASE, 'zeta', 'address'], value: '198.51.100.99' },
      { op: 'set', path: [...WG_BASE, 'zeta', 'port'], value: '51820' },
    ]);
    assert.ok(editPrepared.operations.every((op) => !op.path.some((part) => part.includes('preshared-key') || part.includes('pre-shared-key'))));
    const editSerialized = JSON.stringify(editPrepared);
    assert.equal(editSerialized.includes(fixture.secrets.hostPrivate), false);
    assert.equal(editSerialized.includes(fixture.secrets.pskMarker), false);
    assert.equal(editSerialized.includes(fixture.secrets.invalidPrivateMarker), false);

    await assert.rejects(
      () =>
        service.prepareChange({
          type: 'wireguard.peer.add',
          payload: {
            interface: 'wg99',
            name: 'ghost',
            publicKey: newKey,
            allowedIps: ['10.88.0.99/32'],
          },
        }),
      (error: unknown) => error instanceof AppError && error.status === 404 && error.code === 'NOT_FOUND',
    );
    await assert.rejects(
      () =>
        service.prepareChange({
          type: 'wireguard.peer.add',
          payload: {
            interface: 'wg0',
            name: 'alpha-clone',
            publicKey: fixture.alphaPublic,
            allowedIps: ['10.88.0.50/32'],
          },
        }),
      (error: unknown) => error instanceof AppError && error.status === 409 && error.code === 'WIREGUARD_KEY_CONFLICT',
    );
    await assert.rejects(
      () =>
        service.prepareChange({
          type: 'wireguard.peer.add',
          payload: {
            interface: 'wg0',
            name: 'bad-cidr',
            publicKey: newKey,
            allowedIps: ['10.88.0.51'],
          },
        }),
      (error: unknown) => error instanceof AppError && error.status === 400 && error.code === 'VALIDATION_ERROR',
    );
    assert.equal(writes.length, 1, 'failed preparations must not write');
  } finally {
    closeDatabase(db);
  }
});

test('demo WireGuard API: seed shape, validation, operator staging, add/edit/delete commits and audit hygiene', async () => {
  const app = await startTestApp({ DEMO_SIMULATION: 'false', DEMO_SEED_FLOWS: 'false' });
  try {
    const anonymous = app.client();
    assert.equal((await anonymous.get('/vpn/wireguard')).status, 401);
    const viewer = await app.login('viewer', 'view-demo');
    const operator = await app.login('operator', 'ops-demo');
    const admin = await app.login();

    const initialResponse = await operator.get<WireGuardData>('/vpn/wireguard');
    assert.equal(initialResponse.status, 200);
    assert.equal(initialResponse.body.mode, 'demo');
    assert.ok(Array.isArray(initialResponse.body.notices));
    assert.equal(initialResponse.body.interfaces.length, 1);
    const wg0 = initialResponse.body.interfaces[0];
    assert.equal(wg0.name, 'wg0');
    assert.equal(wg0.description, 'WireGuard · 远程接入');
    assert.deepEqual(wg0.addresses, ['10.88.0.1/24']);
    assert.equal(wg0.listenPort, 51820);
    assert.equal(wg0.mtu, 1420);
    assert.equal(wg0.privateKeyConfigured, true);
    assert.equal(validateWireGuardKey(wg0.publicKey), true);
    assert.equal(wg0.enabled, true);
    assert.equal(Object.hasOwn(wg0, 'privateKey'), false);
    assert.equal(/"privateKey"\s*:/.test(initialResponse.text), false);
    assert.equal(/"presharedKey"\s*:/.test(initialResponse.text), false);
    assert.deepEqual(wg0.peers.map((peer) => peer.name), ['laptop-chen', 'nas-backup', 'travel-router']);
    for (const peer of wg0.peers) {
      assert.equal(validateWireGuardKey(peer.publicKey), true);
      assert.equal(Object.hasOwn(peer, 'privateKey'), false);
      assert.equal(Object.hasOwn(peer, 'presharedKey'), false);
      assert.ok(peer.allowedIps.length > 0);
    }
    const laptop = wg0.peers.find((peer) => peer.name === 'laptop-chen')!;
    const nas = wg0.peers.find((peer) => peer.name === 'nas-backup')!;
    const travel = wg0.peers.find((peer) => peer.name === 'travel-router')!;
    assert.deepEqual(laptop.allowedIps, ['10.88.0.2/32']);
    assert.equal(laptop.endpoint, null);
    assert.equal(laptop.persistentKeepalive, 25);
    assert.equal(laptop.presharedKeyConfigured, false);
    assert.ok(laptop.latestHandshakeAt !== null && laptop.latestHandshakeAt > 0 && laptop.latestHandshakeAt <= Date.now());
    assert.ok(Number.isInteger(laptop.rxBytes) && (laptop.rxBytes ?? 0) > 0);
    assert.ok(Number.isInteger(laptop.txBytes) && (laptop.txBytes ?? 0) > 0);
    assert.deepEqual(nas.allowedIps, ['10.88.0.3/32']);
    assert.equal(nas.persistentKeepalive, 30);
    assert.equal(nas.presharedKeyConfigured, true);
    assert.ok((nas.rxBytes ?? 0) > 0 && (nas.txBytes ?? 0) > 0);
    assert.deepEqual(travel.allowedIps, ['10.88.0.16/28']);
    assert.equal(travel.latestHandshakeAt, null);
    assert.equal(travel.rxBytes, null);
    assert.equal(travel.txBytes, null);

    const freshKey = (): string => generateWireGuardKeyPair().publicKey;
    const basePayload = {
      interface: 'wg0',
      name: 'phone-lin',
      description: '林晓的手机',
      publicKey: freshKey(),
      allowedIps: ['10.88.0.8/32'],
      endpoint: '198.51.100.88:51820',
      persistentKeepalive: 25,
    };
    assert.equal((await viewer.post('/changes', { type: 'wireguard.peer.add', payload: basePayload })).status, 403);

    const invalidCases: Record<string, unknown>[] = [
      { ...basePayload, publicKey: 'not-a-key' },
      { ...basePayload, publicKey: Buffer.alloc(32).toString('base64') },
      { ...basePayload, publicKey: Buffer.alloc(31, 7).toString('base64') },
      { ...basePayload, publicKey: `${basePayload.publicKey}A` },
      { ...basePayload, allowedIps: [] },
      { ...basePayload, allowedIps: Array.from({ length: 33 }, (_, index) => `10.90.0.${index + 1}/32`) },
      { ...basePayload, allowedIps: ['10.88.0.8'] },
      { ...basePayload, allowedIps: ['10.88.0.8/33'] },
      { ...basePayload, allowedIps: ['fd00::8/129'] },
      { ...basePayload, allowedIps: ['not-an-ip/24'] },
      { ...basePayload, allowedIps: ['10.88.0.8/32', '10.88.0.8/32'] },
      { ...basePayload, allowedIps: ['2001:DB8::/32', '2001:0db8:0:0:0:0:0:0/32'] },
      { ...basePayload, endpoint: '198.51.100.88' },
      { ...basePayload, endpoint: '198.51.100.88:0' },
      { ...basePayload, endpoint: '198.51.100.88:65536' },
      { ...basePayload, endpoint: 'bad host:51820' },
      { ...basePayload, endpoint: 'host_name:51820' },
      { ...basePayload, endpoint: '2001:db8::1:51820' },
      { ...basePayload, endpoint: '[2001:db8::1]' },
      { ...basePayload, endpoint: '[2001:db8::1]:70000' },
      { ...basePayload, persistentKeepalive: -1 },
      { ...basePayload, persistentKeepalive: 65536 },
      { ...basePayload, persistentKeepalive: 25.5 },
      { ...basePayload, persistentKeepalive: '25' },
      { ...basePayload, name: '1phone' },
      { ...basePayload, name: 'bad name' },
      { ...basePayload, name: 'a'.repeat(33) },
      { ...basePayload, description: 'x'.repeat(81) },
    ];
    for (const payload of invalidCases) {
      const response = await admin.post('/changes', { type: 'wireguard.peer.add', payload });
      assert.equal(response.status, 400, JSON.stringify(payload));
      assert.equal(response.body.error.code, 'VALIDATION_ERROR');
    }
    const secretMarker = 'PRIVATE_KEY_INPUT_MUST_NOT_BE_ECHOED_7f3';
    const rejectedPrivate = await admin.post('/changes', {
      type: 'wireguard.peer.add',
      payload: { ...basePayload, privateKey: secretMarker },
    });
    assert.equal(rejectedPrivate.status, 400);
    assert.equal(rejectedPrivate.text.includes(secretMarker), false);

    const missingInterface = await admin.post('/changes', {
      type: 'wireguard.peer.add',
      payload: { ...basePayload, interface: 'wg99' },
    });
    assert.equal(missingInterface.status, 404);
    assert.equal(missingInterface.body.error.code, 'NOT_FOUND');
    const wrongTypeInterface = await admin.post('/changes', {
      type: 'wireguard.peer.add',
      payload: { ...basePayload, interface: 'eth0' },
    });
    assert.equal(wrongTypeInterface.status, 404);
    const duplicateName = await admin.post('/changes', {
      type: 'wireguard.peer.add',
      payload: { ...basePayload, name: 'laptop-chen', publicKey: freshKey() },
    });
    assert.equal(duplicateName.status, 409);
    assert.equal(duplicateName.body.error.code, 'WIREGUARD_PEER_EXISTS');
    const duplicateKey = await admin.post('/changes', {
      type: 'wireguard.peer.add',
      payload: { ...basePayload, publicKey: laptop.publicKey },
    });
    assert.equal(duplicateKey.status, 409);
    assert.equal(duplicateKey.body.error.code, 'WIREGUARD_KEY_CONFLICT');

    const phoneKeys = generateWireGuardKeyPair();
    const addPayload = {
      ...basePayload,
      description: '  林晓的手机  ',
      publicKey: phoneKeys.publicKey,
      allowedIps: ['10.88.0.8/32', 'FD00:0DB8:0:0::8/128'],
      endpoint: 'VPN.Example.COM:51820',
      persistentKeepalive: 25,
    };
    const addStaged = await operator.post<{ change: ChangeRecord }>('/changes', { type: 'wireguard.peer.add', payload: addPayload });
    assert.equal(addStaged.status, 201, addStaged.text);
    const addChange = addStaged.body.change;
    assert.equal(addChange.kind, 'wireguard.peer.add');
    assert.equal(addChange.title, '添加 WireGuard 对等端 phone-lin');
    assert.equal(addChange.risk, 'medium');
    assert.equal(addChange.status, 'staged');
    assert.equal(addChange.operationsCount, 7);
    for (const expectedLine of [
      `+ set interfaces wireguard wg0 peer phone-lin public-key '${phoneKeys.publicKey}'`,
      "+ set interfaces wireguard wg0 peer phone-lin allowed-ips '10.88.0.8/32'",
      "+ set interfaces wireguard wg0 peer phone-lin allowed-ips 'fd00:db8::8/128'",
      "+ set interfaces wireguard wg0 peer phone-lin description '林晓的手机'",
      "+ set interfaces wireguard wg0 peer phone-lin host-name 'vpn.example.com'",
      "+ set interfaces wireguard wg0 peer phone-lin port '51820'",
      "+ set interfaces wireguard wg0 peer phone-lin persistent-keepalive '25'",
    ]) {
      assert.ok(addChange.diff.includes(expectedLine), `missing diff line: ${expectedLine}`);
    }
    assert.equal(addChange.diff.includes(phoneKeys.privateKey), false);
    assert.equal(addChange.diff.includes('preshared-key'), false);
    assert.equal((await operator.post(`/changes/${addChange.id}/apply`, {})).status, 403);
    assert.equal((await operator.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0].peers.some((peer) => peer.name === 'phone-lin'), false);

    const addApplied = await admin.post<{ change: ChangeRecord }>(`/changes/${addChange.id}/apply`, {});
    assert.equal(addApplied.status, 200, addApplied.text);
    assert.equal(addApplied.body.change.status, 'pending_confirm');
    const duringAdd = (await operator.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0];
    assert.deepEqual(duringAdd.peers.map((peer) => peer.name), ['laptop-chen', 'nas-backup', 'phone-lin', 'travel-router']);
    const phone = duringAdd.peers.find((peer) => peer.name === 'phone-lin')!;
    assert.equal(phone.description, '林晓的手机');
    assert.equal(phone.publicKey, phoneKeys.publicKey);
    assert.equal(phone.presharedKeyConfigured, false);
    assert.deepEqual(phone.allowedIps, ['10.88.0.8/32', 'fd00:db8::8/128']);
    assert.equal(phone.endpoint, 'vpn.example.com:51820');
    assert.equal(phone.persistentKeepalive, 25);
    assert.equal(phone.enabled, true);
    assert.equal(phone.latestHandshakeAt, null);
    assert.equal(phone.rxBytes, null);
    assert.equal(phone.txBytes, null);
    assert.equal((await admin.post(`/changes/${addChange.id}/confirm`, {})).status, 200);

    const beforeEdit = (await admin.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0];
    const nasBefore = beforeEdit.peers.find((peer) => peer.name === 'nas-backup')!;
    const nasReplacementKey = freshKey();
    const nasPayload = {
      interface: 'wg0',
      name: 'nas-backup',
      description: '财务 NAS 异地加密备份（已更新）',
      publicKey: nasReplacementKey,
      allowedIps: ['10.88.0.30/32', 'FD00:0DB8:0:0::20/128'],
      endpoint: '[2001:DB8::20]:51821',
      persistentKeepalive: 45,
    };
    const editStaged = await stageChange(admin, 'wireguard.peer.edit', nasPayload);
    assert.equal(editStaged.kind, 'wireguard.peer.edit');
    assert.equal(editStaged.title, '修改 WireGuard 对等端 nas-backup');
    assert.equal(editStaged.risk, 'medium');
    assert.equal(editStaged.operationsCount, 11);
    for (const expectedLine of [
      '~ 修改 WireGuard 对等端 nas-backup（接口 wg0）',
      '- delete interfaces wireguard wg0 peer nas-backup address',
      '- delete interfaces wireguard wg0 peer nas-backup port',
      '- delete interfaces wireguard wg0 peer nas-backup persistent-keepalive',
      "- delete interfaces wireguard wg0 peer nas-backup allowed-ips '10.88.0.3/32'",
      `~ set interfaces wireguard wg0 peer nas-backup public-key '${nasReplacementKey}'`,
      "~ set interfaces wireguard wg0 peer nas-backup description '财务 NAS 异地加密备份（已更新）'",
      "+ set interfaces wireguard wg0 peer nas-backup allowed-ips '10.88.0.30/32'",
      "+ set interfaces wireguard wg0 peer nas-backup allowed-ips 'fd00:db8::20/128'",
      "~ set interfaces wireguard wg0 peer nas-backup address '2001:db8::20'",
      "~ set interfaces wireguard wg0 peer nas-backup port '51821'",
      "~ set interfaces wireguard wg0 peer nas-backup persistent-keepalive '45'",
    ]) {
      assert.ok(editStaged.diff.includes(expectedLine), `missing edit diff line: ${expectedLine}`);
    }
    assert.equal(editStaged.diff.includes(nasBefore.publicKey), false);
    assert.equal(editStaged.diff.includes('preshared-key'), false);
    assert.equal((await admin.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0].peers.find((peer) => peer.name === 'nas-backup')!.description, nasBefore.description);

    const editApplied = await admin.post<{ change: ChangeRecord }>(`/changes/${editStaged.id}/apply`, {});
    assert.equal(editApplied.status, 200, editApplied.text);
    const afterEdit = (await admin.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0].peers.find((peer) => peer.name === 'nas-backup')!;
    assert.equal(afterEdit.description, '财务 NAS 异地加密备份（已更新）');
    assert.equal(afterEdit.publicKey, nasReplacementKey);
    assert.equal(afterEdit.presharedKeyConfigured, true);
    assert.equal(afterEdit.enabled, nasBefore.enabled);
    assert.deepEqual(afterEdit.allowedIps, ['10.88.0.30/32', 'fd00:db8::20/128']);
    assert.equal(afterEdit.endpoint, '[2001:db8::20]:51821');
    assert.equal(afterEdit.persistentKeepalive, 45);
    assert.equal(afterEdit.latestHandshakeAt, nasBefore.latestHandshakeAt);
    assert.equal(afterEdit.rxBytes, nasBefore.rxBytes);
    assert.equal(afterEdit.txBytes, nasBefore.txBytes);
    assert.equal((await admin.post(`/changes/${editStaged.id}/confirm`, {})).status, 200);

    const noChange = await admin.post('/changes', { type: 'wireguard.peer.edit', payload: nasPayload });
    assert.equal(noChange.status, 409);
    assert.equal(noChange.body.error.code, 'NO_CHANGE');
    const editKeyConflict = await admin.post('/changes', {
      type: 'wireguard.peer.edit',
      payload: { ...nasPayload, name: 'laptop-chen' },
    });
    assert.equal(editKeyConflict.status, 409);
    assert.equal(editKeyConflict.body.error.code, 'WIREGUARD_KEY_CONFLICT');
    const missingPeer = await admin.post('/changes', {
      type: 'wireguard.peer.edit',
      payload: { ...nasPayload, name: 'ghost-peer' },
    });
    assert.equal(missingPeer.status, 404);
    assert.equal(missingPeer.body.error.code, 'NOT_FOUND');

    const phoneClearKeys = generateWireGuardKeyPair();
    const clearStaged = await stageChange(admin, 'wireguard.peer.edit', {
      interface: 'wg0',
      name: 'phone-lin',
      publicKey: phoneClearKeys.publicKey,
      allowedIps: ['10.88.0.8/32', 'fd00:db8::8/128'],
      persistentKeepalive: 0,
    });
    assert.equal(clearStaged.operationsCount, 5);
    for (const expectedLine of [
      '- delete interfaces wireguard wg0 peer phone-lin host-name',
      '- delete interfaces wireguard wg0 peer phone-lin port',
      '- delete interfaces wireguard wg0 peer phone-lin persistent-keepalive',
      `~ set interfaces wireguard wg0 peer phone-lin public-key '${phoneClearKeys.publicKey}'`,
      '- delete interfaces wireguard wg0 peer phone-lin description',
    ]) {
      assert.ok(clearStaged.diff.includes(expectedLine), `missing clear diff line: ${expectedLine}`);
    }
    assert.equal(clearStaged.diff.includes('allowed-ips'), false);
    await applyAndConfirm(admin, clearStaged.id);
    const clearedPhone = (await admin.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0].peers.find((peer) => peer.name === 'phone-lin')!;
    assert.equal(clearedPhone.description, '');
    assert.equal(clearedPhone.endpoint, null);
    assert.equal(clearedPhone.persistentKeepalive, null);
    assert.deepEqual(clearedPhone.allowedIps, ['10.88.0.8/32', 'fd00:db8::8/128']);
    assert.equal(clearedPhone.publicKey, phoneClearKeys.publicKey);
    assert.equal(clearedPhone.presharedKeyConfigured, false);
    assert.equal(clearedPhone.latestHandshakeAt, null);
    assert.equal(clearedPhone.rxBytes, null);
    assert.equal(clearedPhone.txBytes, null);

    const deleteStaged = await stageChange(admin, 'wireguard.peer.delete', { interface: 'wg0', name: 'phone-lin' });
    assert.equal(deleteStaged.kind, 'wireguard.peer.delete');
    assert.equal(deleteStaged.title, '删除 WireGuard 对等端 phone-lin');
    assert.equal(deleteStaged.risk, 'high');
    assert.equal(deleteStaged.operationsCount, 1);
    assert.equal(deleteStaged.diff, '- delete interfaces wireguard wg0 peer phone-lin');
    const deleteResult = await applyAndConfirm(admin, deleteStaged.id);
    assert.equal(deleteResult.change.status, 'applied');
    assert.equal((await admin.get<WireGuardData>('/vpn/wireguard')).body.interfaces[0].peers.some((peer) => peer.name === 'phone-lin'), false);
    assert.equal((await admin.post('/changes', { type: 'wireguard.peer.delete', payload: { interface: 'wg0', name: 'phone-lin' } })).status, 404);
    assert.equal((await admin.post('/changes', { type: 'wireguard.peer.delete', payload: { interface: 'wg0', name: 'ghost-peer' } })).status, 404);
    assert.equal((await admin.post('/changes', { type: 'wireguard.peer.delete', payload: { interface: 'wg9', name: 'laptop-chen' } })).status, 404);
    assert.equal((await admin.post('/changes', { type: 'wireguard.peer.delete', payload: { name: 'laptop-chen' } })).status, 400);

    const changesText = (await admin.get('/changes')).text;
    const auditResponse = await admin.get('/admin/audit?pageSize=100');
    assert.ok(auditResponse.body.items.some((entry: { action: string }) => entry.action === 'change.applied'));
    assert.ok(auditResponse.body.items.some((entry: { action: string }) => entry.action === 'change.confirmed'));
    for (const secret of [phoneKeys.privateKey, phoneClearKeys.privateKey, secretMarker]) {
      assert.equal(auditResponse.text.includes(secret), false);
      assert.equal(changesText.includes(secret), false);
    }
  } finally {
    await app.close();
  }
});
