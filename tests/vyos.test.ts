import test from 'node:test';
import assert from 'node:assert/strict';
import { VyosClient, RouterApiError, type TransportResponse, type VyosTransport } from '../server/vyos/client';
import { loadConfig } from '../server/config';
import { openDatabase, closeDatabase } from '../server/db';
import { AuditService } from '../server/audit/service';
import {
  VyosRouterService,
  parseDhcp,
  parseFirewall,
  parseFirewallAliases,
  parseInterfaces,
  parseNat,
  parseRoutes,
  configFingerprint,
  dhcpMacLeafFor,
} from '../server/routers/live';
import type { StoredChange } from '../server/changes/types';
import { operationsForAction } from '../server/changes/operations';
import { confirmWindow } from '../server/changes/confirm';

class MockTransport implements VyosTransport {
  calls: { endpoint: string; form?: Record<string, string> }[] = [];
  responses: { endpoint: string; response: TransportResponse }[] = [];

  queue(endpoint: string, status: number, body: unknown): void {
    this.responses.push({ endpoint, response: { status, body: typeof body === 'string' ? body : JSON.stringify(body) } });
  }

  async post(endpoint: string, form: Record<string, string>): Promise<TransportResponse> {
    this.calls.push({ endpoint, form });
    const next = this.responses.shift();
    if (!next) throw new Error(`unexpected POST ${endpoint}`);
    return next.response;
  }

  async get(endpoint: string): Promise<TransportResponse> {
    this.calls.push({ endpoint });
    const index = this.responses.findIndex((item) => item.endpoint === endpoint);
    if (index < 0) throw new Error(`unexpected GET ${endpoint}`);
    const [next] = this.responses.splice(index, 1);
    return next.response;
  }
}

const LIVE_ENV = {
  VYOS_MODE: 'live',
  VYOS_API_URL: 'https://192.0.2.10',
  VYOS_API_KEY: 'unit-test-api-key',
  DASHBOARD_ADMIN_PASSWORD: 'a-very-long-dashboard-password',
  DB_PATH: ':memory:',
  NODE_ENV: 'test',
  CONFIRM_SECONDS: '75',
  VYOS_VERSION: 'VyOS 1.5 · test',
};

const FIXTURE = {
  system: { 'host-name': 'lab-gw', 'time-zone': 'Asia/Tokyo' },
  interfaces: {
    ethernet: {
      eth0: { address: '203.0.113.42/24', description: 'WAN uplink', speed: '1000', 'hw-id': '52:54:00:00:00:01' },
      eth1: { address: ['10.10.10.1/24'], description: 'LAN', disable: null },
    },
    wireguard: { wg0: { address: ['10.88.0.1/24'], description: 'Remote access', mtu: '1420' } },
  },
  firewall: {
    group: {
      'address-group': { ADMINS: { description: 'Admin hosts', address: ['10.10.10.50', '10.10.10.51-10.10.10.55'] } },
      'network-group': { LAN_NETS: { network: '10.10.10.0/24' } },
      'port-group': { WEB: { port: ['443', '8080-8443'] } },
    },
    ipv4: {
      forward: {
        filter: {
          'default-action': 'drop',
          rule: {
            '10': {
              action: 'accept',
              description: 'Office out',
              protocol: 'tcp',
              source: { address: '10.10.10.0/24', group: { 'address-group': 'ADMINS', 'port-group': 'WEB' } },
              destination: { port: '443', group: { 'network-group': 'LAN_NETS' } },
              log: null,
            },
            '20': { action: 'drop', description: '[VP:sec:grp-abc] 安全封禁 · 恶意来源', source: '203.0.113.9' },
            '30': { action: 'continue', description: 'Unsupported action reserved' },
          },
        },
      },
      input: {
        filter: {
          'default-action': 'drop',
          rule: {
            '10': { action: 'accept', description: 'SSH', protocol: 'tcp', destination: { port: '22' } },
            '20': { action: 'drop', description: 'Block brute force', source: { address: '198.51.100.0/24' } },
          },
        },
      },
    },
  },
  nat: {
    destination: {
      rule: {
        '20': {
          description: 'Web forward',
          protocol: 'tcp',
          'inbound-interface': { name: 'eth0' },
          destination: { port: '8443' },
          translation: { address: '172.16.30.10', port: '443' },
          source: { address: '203.0.113.0/24' },
        },
        '30': { description: 'Range rule reserved', protocol: 'tcp', destination: { port: '9000-9010' }, translation: { address: '10.10.10.5' } },
      },
    },
    source: { rule: { '100': { description: 'masq', translation: { address: 'masquerade' }, 'outbound-interface': { name: 'eth0' } } } },
  },
  protocols: {
    static: {
      route: {
        '10.30.0.0/24': { 'next-hop': { '10.10.10.2': {} }, description: 'Lab' },
        '192.168.50.0/24': { 'next-hop': '10.10.10.2', disable: null },
        '172.16.99.0/24': { blackhole: null },
      },
    },
  },
  service: {
    'dhcp-server': {
      'shared-network-name': {
        LAN_OFFICE: {
          subnet: {
            '10.10.10.0/24': {
              option: { 'default-router': '10.10.10.1', 'name-server': ['10.10.10.1', '223.5.5.5'] },
              range: { '0': { start: '10.10.10.100', stop: '10.10.10.200' } },
              lease: '86400',
              'static-mapping': { nas: { 'ip-address': '10.10.10.20', mac: '24:5e:be:0a:11:8c' } },
            },
          },
        },
      },
    },
    dns: { forwarding: { 'name-server': ['223.5.5.5'] } },
  },
};

test('VyOS client: form encoding, multi-command batches, commit-confirm and error mapping', async () => {
  const transport = new MockTransport();
  const client = new VyosClient({
    baseUrl: 'https://192.0.2.10',
    apiKey: 'unit-test-api-key',
    timeoutMs: 1500,
    tlsInsecure: false,
    allowHttp: false,
    transport,
  });

  transport.queue('configure', 200, { success: true, data: 'Initialized commit-confirm; 1 minutes to confirm before reload\n', error: null });
  await client.configure(
    [
      { op: 'set', path: ['interfaces', 'ethernet', 'eth1', 'description'], value: 'LAN' },
      { op: 'delete', path: ['interfaces', 'ethernet', 'eth1', 'disable'] },
    ],
    90,
  );
  assert.equal(transport.calls[0].endpoint, 'configure');
  assert.equal(transport.calls[0].form?.key, 'unit-test-api-key');
  const batch = JSON.parse(transport.calls[0].form!.data);
  assert.equal(batch.confirm_time, 90);
  assert.deepEqual(batch.commands, [
    { op: 'set', path: ['interfaces', 'ethernet', 'eth1', 'description'], value: 'LAN' },
    { op: 'delete', path: ['interfaces', 'ethernet', 'eth1', 'disable'] },
  ]);

  transport.queue('configure', 200, { success: true, data: null, error: null });
  await client.configure([{ op: 'set', path: ['system', 'host-name'], value: 'lab-gw' }]);
  const plain = JSON.parse(transport.calls[1].form!.data);
  assert.ok(Array.isArray(plain), 'a batch without commit-confirm uses the documented top-level list');
  assert.deepEqual(plain[0], { op: 'set', path: ['system', 'host-name'], value: 'lab-gw' });

  transport.queue('config-file', 200, { success: true, data: 'Reload timer stopped\n', error: null });
  await client.confirmConfigure();
  assert.equal(transport.calls[2].endpoint, 'config-file', 'VyOS 2026.x confirms through /config-file, not /configure');
  assert.deepEqual(JSON.parse(transport.calls[2].form!.data), { op: 'confirm' });

  transport.queue('config-file', 200, { success: true, data: "Saving configuration to '/config/config.boot'...\nDone\n", error: null });
  await client.saveConfig();
  assert.equal(transport.calls[3].endpoint, 'config-file');
  assert.deepEqual(JSON.parse(transport.calls[3].form!.data), { op: 'save' });

  // Older API builds that only expose confirm on /configure still work through the compatibility fallback.
  transport.queue('config-file', 400, { success: false, data: null, error: "'confirm' is not a valid operation" });
  transport.queue('configure', 200, { success: true, data: 'Reload timer stopped', error: null });
  await client.confirmConfigure();
  assert.equal(transport.calls[transport.calls.length - 2].endpoint, 'config-file');
  assert.equal(transport.calls[transport.calls.length - 1].endpoint, 'configure');
  assert.deepEqual(JSON.parse(transport.calls[transport.calls.length - 1].form!.data), { op: 'confirm' });

  transport.queue('retrieve', 400, { success: false, data: null, error: 'Configuration under specified path is empty' });
  assert.deepEqual(await client.showConfig(['firewall']), {});
  transport.queue('retrieve', 200, { success: true, data: { hostname: 'lab-gw' }, error: null });
  assert.deepEqual(await client.showConfig([]), { hostname: 'lab-gw' });

  transport.queue('retrieve', 400, { success: false, data: null, error: 'Configuration path is invalid' });
  await assert.rejects(() => client.showConfig(['bad', 'path']), (error: unknown) => error instanceof RouterApiError && error.code === 'HTTP_ERROR');
  transport.queue('show', 401, { success: false, data: null, error: 'Unauthorized' });
  await assert.rejects(() => client.show(['version']), (error: unknown) => error instanceof RouterApiError && error.code === 'AUTH_FAILED');
  transport.queue('show', 500, '<html>gateway error</html>');
  await assert.rejects(() => client.show(['version']), (error: unknown) => error instanceof RouterApiError && error.code === 'INVALID_RESPONSE');

  transport.queue('info', 200, { success: true, data: { version: 'VyOS 1.5', hostname: 'lab-gw' }, error: null });
  assert.equal((await client.info()).hostname, 'lab-gw');
  transport.responses.push({ endpoint: 'info', response: { status: 500, body: 'down' } });
  assert.deepEqual(await client.info(), {}, 'optional info metadata never blocks reads');
});

test('live config parser: interfaces, firewall tags, NAT, routes and DHCP', () => {
  const interfaces = parseInterfaces(FIXTURE);
  assert.deepEqual(interfaces.map((iface) => iface.name), ['eth0', 'eth1', 'wg0']);
  const eth0 = interfaces.find((iface) => iface.name === 'eth0')!;
  assert.equal(eth0.operStatus, 'unknown');
  assert.equal(eth0.adminUp, true);
  assert.equal(eth0.rxBps, null);
  assert.equal(eth0.speedMbps, 1000);
  assert.deepEqual(eth0.addresses, ['203.0.113.42/24']);
  const eth1 = interfaces.find((iface) => iface.name === 'eth1')!;
  assert.equal(eth1.adminUp, false);
  assert.equal(eth1.operStatus, 'down');
  const wg0 = interfaces.find((iface) => iface.name === 'wg0')!;
  assert.equal(wg0.mtu, 1420);
  assert.equal(wg0.speedMbps, null);

  const firewall = parseFirewall(FIXTURE);
  assert.equal(firewall.chains.forward.defaultAction, 'drop');
  assert.deepEqual(firewall.chains.forward.rules.map((rule) => rule.id), [10, 20], 'unsupported actions are not misrepresented');
  assert.match(firewall.notices[0], /暂不支持的 action（continue）/);
  const rule10 = firewall.chains.forward.rules[0];
  assert.equal(rule10.action, 'accept');
  assert.equal(rule10.source, '10.10.10.0/24');
  assert.equal(rule10.destinationPort, '443');
  assert.equal(rule10.log, true);
  assert.equal(rule10.hits, null);
  assert.deepEqual(rule10.sourceGroup, { type: 'address', name: 'ADMINS' });
  assert.deepEqual(rule10.sourcePortGroup, { type: 'port', name: 'WEB' });
  assert.deepEqual(rule10.destinationGroup, { type: 'network', name: 'LAN_NETS' });
  assert.equal(rule10.destinationPortGroup, null);
  const aliases = parseFirewallAliases(FIXTURE);
  assert.deepEqual(aliases.map((alias) => [alias.type, alias.name, alias.members]), [
    ['address', 'ADMINS', ['10.10.10.50', '10.10.10.51-10.10.10.55']],
    ['network', 'LAN_NETS', ['10.10.10.0/24']],
    ['port', 'WEB', ['443', '8080-8443']],
  ]);
  const rule20 = firewall.chains.forward.rules[1];
  assert.equal(rule20.description, '安全封禁 · 恶意来源');
  assert.equal(rule20.managedBy, 'security');
  assert.equal(rule20.groupId, 'grp-abc');
  assert.equal(rule20.enabled, true);
  assert.equal(rule20.source, '203.0.113.9');
  assert.equal(firewall.chains.input.rules.find((rule) => rule.id === 20)!.source, '198.51.100.0/24');

  const nat = parseNat(FIXTURE);
  assert.equal(nat.rules.length, 1, 'non-single-port range rules are not shown as editable single-port entries');
  const natRule = nat.rules[0];
  assert.equal(natRule.id, 20);
  assert.equal(natRule.externalPort, 8443);
  assert.equal(natRule.internalAddress, '172.16.30.10');
  assert.equal(natRule.internalPort, 443);
  assert.equal(natRule.inboundInterface, 'eth0');
  assert.equal(natRule.sourceCidr, '203.0.113.0/24');
  assert.deepEqual(nat.masquerade, { enabled: true, interfaceName: 'eth0' });

  const routes = parseRoutes(FIXTURE);
  assert.deepEqual(routes.map((route) => route.destination), ['10.30.0.0/24', '192.168.50.0/24']);
  assert.equal(routes[0].enabled, true);
  assert.equal(routes[1].enabled, false);
  assert.equal(routes[0].createdAt, null);

  const dhcp = parseDhcp(FIXTURE);
  assert.equal(dhcp.pools.length, 1);
  assert.equal(dhcp.pools[0].networkName, 'LAN_OFFICE');
  assert.equal(dhcp.pools[0].rangeStart, '10.10.10.100');
  assert.equal(dhcp.pools[0].rangeEnd, '10.10.10.200');
  assert.deepEqual(dhcp.pools[0].dnsServers, ['10.10.10.1', '223.5.5.5']);
  assert.equal(dhcp.reservations.length, 1);
  assert.equal(dhcp.reservations[0].id, 'nas');
  assert.equal(dhcp.reservations[0].mac, '24:5E:BE:0A:11:8C');
  assert.deepEqual(dhcp.dnsUpstreams, [{ address: '223.5.5.5', protocol: 'UDP', latencyMs: null, status: 'unknown', queries24h: null }]);
});

test('live mode never fabricates telemetry and writes only after explicit change application', async () => {
  const config = loadConfig(LIVE_ENV);
  const db = openDatabase(config);
  const audit = new AuditService(db, config);
  const writes: { kind: string; value?: unknown }[] = [];
  let failSave = false;
  const fakeClient = {
    showConfig: async (path: string[] = []) => (path.length === 0 ? FIXTURE : {}),
    info: async () => ({ version: '2026.11', hostname: 'lab-gw' }),
    show: async (path: string[]) => (path.join(' ') === 'configuration commands'
      ? "set system host-name 'lab-gw'\nset service https api keys id lab key 'TOP-SECRET-API-KEY'\nset system login user vyos authentication encrypted-password '$6$hash'\n"
      : ''),
    configure: async (operations: unknown[], confirmTime?: number) => {
      writes.push({ kind: 'configure', value: { operations, confirmTime } });
      return 'Initialized commit-confirm';
    },
    confirmConfigure: async () => {
      writes.push({ kind: 'confirm' });
      return 'Reload timer stopped';
    },
    saveConfig: async () => {
      writes.push({ kind: 'save' });
      if (failSave) throw new Error('disk full');
      return 'Done';
    },
  };
  const service = new VyosRouterService(config, fakeClient as unknown as VyosClient, audit, db);
  try {
    const overview = await service.getOverview('1h');
    assert.equal(overview.mode, 'live');
    assert.equal(overview.router.hostname, 'lab-gw');
    assert.equal(overview.router.version, '2026.11');
    assert.equal(overview.router.uptimeSeconds, null);
    assert.equal(overview.interfaces.length, 3);
    assert.equal(overview.stats.onlineClients, null);
    assert.equal(overview.stats.blockedToday, null);
    assert.equal(overview.stats.activeSessions, 0);
    assert.equal(overview.topApps.length, 0);
    assert.equal(overview.recentEvents.length, 0);
    assert.deepEqual(overview.health, { cpu: null, memory: null, disk: null, temperature: null, load: null });
    assert.ok(overview.traffic.series.every((point) => point.down === 0 && point.up === 0));
    assert.equal(overview.traffic.down, 0);

    const firewall = await service.getFirewall();
    assert.equal(firewall.mode, 'live');
    assert.equal(firewall.chains.forward.rules.length, 2);
    assert.equal(firewall.totalHits, null);
    assert.equal(firewall.blockedToday, null);
    assert.equal(firewall.stateful, null);
    assert.ok(firewall.notices?.some((notice) => notice.includes('running config')));

    const security = await service.getSecurity();
    assert.equal(security.score, null);
    assert.deepEqual(security.events, []);
    assert.equal(security.stats.blockedSources, 1);
    const block = security.activeBlocks[0];
    assert.equal(block.groupId, 'grp-abc');
    assert.equal(block.ip, '203.0.113.9');
    assert.equal(block.reason, '恶意来源');
    assert.deepEqual(block.rules, [{ chain: 'forward', id: 20 }]);
    assert.equal(security.controls.find((control) => control.id === 'boundary')?.status, 'active');
    assert.equal(security.controls.find((control) => control.id === 'intel')?.status, 'unknown');

    const clients = await service.getClients();
    assert.deepEqual(clients.clients, []);
    assert.ok((clients.notices?.length ?? 0) > 0);
    const dhcp = await service.getDhcp();
    assert.equal(dhcp.pools.length, 1);
    assert.deepEqual(dhcp.leases, []);
    const system = await service.getSystem();
    assert.equal(system.storage.flowRecords, 0);
    assert.equal(system.storage.apiEndpoint, 'https://192.0.2.10');
    assert.equal(system.storage.confirmSeconds, 120, '75 configured seconds rounds up to the two-minute VyOS timer');
    assert.equal(system.services.find((item) => item.name === 'flow-collector')?.status, 'stopped');
    assert.ok(system.notices?.some((notice) => notice.includes('不采集 CPU')));
    const sanitized = await service.getConfigText();
    assert.match(sanitized, /host-name 'lab-gw'/);
    assert.match(sanitized, /authentication encrypted-password '<redacted>'/);
    assert.match(sanitized, /service https api keys id lab key '<redacted>'/);
    assert.doesNotMatch(sanitized, /TOP-SECRET-API-KEY|\$6\$hash/);
    await assert.rejects(() => service.resolveEvent('evt-001', true), /没有本地安全事件源/);

    const forwarded = await service.prepareChange({
      type: 'firewall.rule.add',
      payload: { chain: 'forward', description: 'Live test rule', action: 'accept', protocol: 'tcp', destinationPort: '22', log: true },
    });
    assert.equal(forwarded.title, '新增防火墙规则 #40', 'must skip the unsupported reserved rule #30');
    assert.equal(forwarded.operations.length, 5);
    assert.ok(forwarded.operations.some((op) => op.path.join(' ') === 'firewall ipv4 forward filter rule 40 log'));
    // Tagged managed rules must still produce canonical VyOS paths.
    const managed = operationsForAction({
      type: 'security.block_source',
      payload: {
        ip: '203.0.113.77',
        reason: '扫描',
        groupId: 'sec-test',
        rules: [
          {
            id: 60, chain: 'forward', description: '安全封禁 · 扫描', action: 'drop', protocol: null, source: '203.0.113.77', sourcePort: null,
            destination: null, destinationPort: null, enabled: true, log: true, hits: 0, bytes: 0, lastHitAt: null, createdAt: 1,
            managedBy: 'security', clientId: null, groupId: 'sec-test',
          },
          {
            id: 40, chain: 'input', description: '安全封禁 · 扫描', action: 'drop', protocol: null, source: '203.0.113.77', sourcePort: null,
            destination: null, destinationPort: null, enabled: true, log: true, hits: 0, bytes: 0, lastHitAt: null, createdAt: 1,
            managedBy: 'security', clientId: null, groupId: 'sec-test',
          },
        ],
      },
    });
    assert.equal(managed.length, 8);
    assert.ok(managed.some((op) => op.path.join(' ') === 'firewall ipv4 forward filter rule 60 description' && op.value === '[VP:sec:sec-test] 安全封禁 · 扫描'));
    assert.equal(writes.length, 0, 'preparing a change must not write to the router');
  } catch (error) {
    // Surface real failures from the read-only portion; the catch only exists to keep the DB cleanup below.
    closeDatabase(db);
    throw error;
  }
  try {
    await assert.rejects(
      () => service.prepareChange({ type: 'route.add', payload: { destination: '172.16.99.0/24', nextHop: '10.10.10.99' } }),
      /占用/,
    );
    const reservedNat = await service.prepareChange({
      type: 'nat.rule.add',
      payload: { description: 'New mapping', protocol: 'tcp', inboundInterface: 'eth0', externalPort: 9443, internalAddress: '10.10.10.20', internalPort: 443 },
    });
    assert.equal(reservedNat.title, '新增端口转发 #10', 'picks the first free number and skips existing #20 and unsupported #30');
    assert.ok(reservedNat.operations.some((op) => op.path.join(' ') === 'nat destination rule 10 translation address' && op.value === '10.10.10.20'));
    assert.ok(reservedNat.operations.every((op) => !op.path.includes('30')), 'must never overwrite the unsupported reserved NAT rule #30');

    const reservedDhcp = await service.prepareChange({
      type: 'dhcp.reservation.add',
      payload: { hostname: 'lab-printer', ip: '10.10.10.77', mac: 'A8:60:B6:1C:4E:77', networkName: 'LAN_OFFICE', subnet: '10.10.10.0/24' },
    });
    assert.equal((reservedDhcp.action.payload as { reservation: { id: string; hostname: string } }).reservation.id, 'lab-printer', 'live VyOS static mappings are keyed by hostname');
    assert.ok(reservedDhcp.operations.some((op) => op.op === 'set' && op.path.join(' ') === 'service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping lab-printer ip-address' && op.value === '10.10.10.77'));
    assert.ok(reservedDhcp.operations.some((op) => op.op === 'set' && op.path.join(' ') === 'service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping lab-printer mac' && op.value === 'A8:60:B6:1C:4E:77'));
    assert.equal(dhcpMacLeafFor('2026.11'), 'mac');
    assert.equal(dhcpMacLeafFor('VyOS 1.5.0'), 'mac-address');
    assert.equal(dhcpMacLeafFor(undefined), 'mac');

    const stored: StoredChange = {
      id: 'chg-live-test', kind: reservedNat.kind, title: reservedNat.title, summary: reservedNat.summary, risk: reservedNat.risk,
      diff: reservedNat.diff, operationsCount: reservedNat.operations.length, status: 'staged', actorId: 1, actorName: 'Admin',
      createdAt: Date.now(), appliedAt: null, confirmDeadline: null, confirmedAt: null, resolvedAt: null, note: null,
      action: reservedNat.action, snapshotJson: null,
    };
    const appliedSnapshot = await service.applyChange(stored);
    assert.match(appliedSnapshot.snapshot ?? '', /^[a-f0-9]{64}$/, 'only a one-way config fingerprint is retained for rollback verification');
    assert.equal(writes.length, 1);
    assert.equal(writes[0].kind, 'configure');
    const call = writes[0].value as { operations: unknown[]; confirmTime: number };
    assert.equal(call.confirmTime, 2, '75 configured seconds must be sent as 2 whole minutes, never as 75 minutes');
    assert.equal(call.operations.length, reservedNat.operations.length);

    const confirmed = await service.confirmChange(stored);
    assert.deepEqual(confirmed.warnings, []);
    assert.deepEqual(writes.map((item) => item.kind), ['configure', 'confirm', 'save']);

    failSave = true;
    const withWarning = await service.confirmChange(stored);
    assert.equal(withWarning.warnings?.length, 1);
    assert.match(withWarning.warnings?.[0] ?? '', /写入启动配置失败.*disk full/);

    await assert.rejects(() => service.revertChange(stored, null), /缺少应用前配置指纹/);
    await service.revertChange(stored, appliedSnapshot.snapshot ?? null);
    assert.equal(writes.length, 5, 'revert is owned by the VyOS timer and issues no extra writes');
  } finally {
    closeDatabase(db);
  }
});

test('rollback fingerprint: ignores empty VyOS container leftovers but detects presence changes', () => {
  const base = { service: { https: { api: { rest: {} } }, ssh: {} }, interfaces: { ethernet: { eth0: { address: '172.27.47.200/20' } } } };
  const withEmptyFirewall = {
    ...base,
    firewall: { ipv4: { forward: { filter: {} } } },
    protocols: { static: { route: {} } },
    nat: { destination: { rule: {} } },
  };
  assert.equal(configFingerprint(base), configFingerprint(withEmptyFirewall), 'empty containers left by a confirmed delete must not fail rollback verification');
  const withDisabledRule = { ...base, firewall: { ipv4: { forward: { filter: { rule: { '10': { action: 'accept', disable: {} } } } } } } };
  const withEnabledRule = { ...base, firewall: { ipv4: { forward: { filter: { rule: { '10': { action: 'accept' } } } } } } };
  assert.notEqual(configFingerprint(withDisabledRule), configFingerprint(withEnabledRule), 'a presence leaf such as disable must change the fingerprint');
  assert.notEqual(configFingerprint(withDisabledRule), configFingerprint(base));
  assert.equal(configFingerprint({ system: { 'host-name': 'vyos' } }), configFingerprint({ system: { 'host-name': 'vyos' } }));
  assert.notEqual(configFingerprint({ system: { 'host-name': 'vyos' } }), configFingerprint({ system: { 'host-name': 'other' } }));
});

test('confirm timing: live mode rounds seconds up to whole VyOS minutes while demo keeps seconds', () => {
  assert.deepEqual(confirmWindow('live', 1), { seconds: 60, minutes: 1 });
  assert.deepEqual(confirmWindow('live', 60), { seconds: 60, minutes: 1 });
  assert.deepEqual(confirmWindow('live', 75), { seconds: 120, minutes: 2 });
  assert.deepEqual(confirmWindow('live', 90), { seconds: 120, minutes: 2 });
  assert.deepEqual(confirmWindow('live', 120), { seconds: 120, minutes: 2 });
  assert.deepEqual(confirmWindow('live', 600), { seconds: 600, minutes: 10 });
  assert.deepEqual(confirmWindow('demo', 90), { seconds: 90 });
  assert.equal(confirmWindow('demo', 90).minutes, undefined);
});

test('live mode configuration guard rejects missing credentials and plaintext HTTP', () => {
  assert.throws(() => loadConfig({ VYOS_MODE: 'live' }), /VYOS_API_URL/);
  assert.throws(
    () => loadConfig({ ...LIVE_ENV, VYOS_API_URL: 'http://192.0.2.10' }),
    /明文 HTTP/,
  );
  assert.throws(
    () => loadConfig({ ...LIVE_ENV, DASHBOARD_ADMIN_PASSWORD: 'short' }),
    /DASHBOARD_ADMIN_PASSWORD/,
  );
  const lab = loadConfig({ ...LIVE_ENV, VYOS_API_URL: 'http://192.0.2.10', VYOS_API_ALLOW_HTTP: 'true' });
  assert.equal(lab.mode, 'live');
});
