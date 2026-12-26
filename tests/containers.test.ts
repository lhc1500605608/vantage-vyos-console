import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startTestApp, type TestClient } from './helpers';
import { loadAppCatalog } from '../server/apps/catalog';
import { buildMagicPacket } from '../server/tools/wol';
import { parseTailscaleStatus, TailscaleService } from '../server/tailscale';
import type { AppCenterData, ContainerLogs, DockerData, DockerNetwork, InstalledApp, WolResult } from '../shared/types';

function remove(client: TestClient, pathName: string, body: unknown = {}): Promise<{ status: number; body: any; text: string }> {
  return client.request(pathName, { method: 'DELETE', body });
}

test('app catalog: declarative manifests load and unsafe or malformed plugins are rejected', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-plugins-'));
  try {
    const valid = {
      schemaVersion: 1, id: 'local-demo', name: 'Local Demo', version: '1.2.3', description: 'A local declarative app', category: 'utility', icon: 'box',
      image: 'example/local-demo:1.2', tags: ['demo'], ports: [{ name: 'web', label: 'Web', containerPort: 8080, protocol: 'tcp', hostPort: 18080 }],
      volumes: [{ name: 'data', label: 'Data', containerPath: '/data' }], env: [], web: { port: 'web' },
    };
    fs.writeFileSync(path.join(dir, 'local.vapp.json'), JSON.stringify(valid));
    fs.writeFileSync(path.join(dir, 'privileged.vapp.json'), JSON.stringify({ ...valid, id: 'bad-priv', privileged: true }));
    fs.writeFileSync(path.join(dir, 'shell.vapp.json'), JSON.stringify({ ...valid, id: 'bad-image', image: 'ubuntu;rm -rf /' }));
    fs.writeFileSync(path.join(dir, 'broken.vapp.json'), '{not json');
    fs.writeFileSync(path.join(dir, 'ignored.json'), JSON.stringify(valid));
    const loaded = loadAppCatalog(dir);
    assert.deepEqual(loaded.manifests.map((item) => [item.manifest.id, item.source]), [['local-demo', 'local']]);
    assert.equal(loaded.errors.length, 3);
    assert.ok(loaded.errors.some((item) => item.file === 'privileged.vapp.json' && item.message.includes('Unrecognized key')));
    assert.ok(loaded.errors.some((item) => item.file === 'shell.vapp.json'));
    assert.ok(loaded.errors.some((item) => item.file === 'broken.vapp.json'));
    const bundled = loadAppCatalog(path.join(process.cwd(), 'plugins'));
    assert.equal(bundled.errors.length, 0, JSON.stringify(bundled.errors));
    assert.ok(bundled.manifests.some((item) => item.manifest.id === 'tailscale' && item.manifest.env.some((field) => field.key === 'TS_AUTHKEY' && field.type === 'password')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('demo app center: simulated Podman engine, install validation, secret handling, lifecycle and volumes', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    const center = await admin.get<AppCenterData>('/apps');
    assert.equal(center.status, 200);
    assert.equal(center.body.engine.simulated, true);
    assert.equal(center.body.engine.engine, 'simulated');
    assert.equal(center.body.engine.available, true);
    assert.deepEqual(center.body.installed.map((item) => item.id).sort(), ['adguard', 'nginx-proxy', 'uptime']);
    assert.equal(center.body.pluginErrors.length, 0);
    assert.ok(center.body.catalog.find((item) => item.id === 'uptime-kuma')!.installedCount === 1);
    assert.equal(center.body.catalog.find((item) => item.id === 'tailscale')!.source, 'builtin');
    const adguard = center.body.installed.find((item) => item.id === 'adguard')!;
    assert.equal(adguard.webUrl, 'http://127.0.0.1:8081');
    assert.equal(adguard.status, 'running');

    assert.equal((await viewer.get('/apps')).status, 200, 'viewers can browse the catalog');
    assert.equal((await viewer.post('/apps/install', { templateId: 'filebrowser', instanceName: 'files' })).status, 403);
    assert.equal((await viewer.post('/apps/uptime/stop', {})).status, 403);
    assert.equal((await operator.post('/apps/install', { templateId: 'filebrowser', instanceName: 'files' })).status, 403, 'only admins install apps');

    const missing = await admin.post('/apps/install', { templateId: 'no-such-template', instanceName: 'none' });
    assert.equal(missing.status, 404);
    const duplicate = await admin.post('/apps/install', { templateId: 'filebrowser', instanceName: 'adguard' });
    assert.equal(duplicate.status, 409);
    assert.equal(duplicate.body.error.code, 'APP_INSTANCE_EXISTS');
    const conflict = await admin.post('/apps/install', { templateId: 'adguard-home', instanceName: 'adguard2' });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.body.error.code, 'APP_PORT_CONFLICT');
    assert.equal((await admin.post('/apps/install', { templateId: 'filebrowser', instanceName: 'Bad_Name' })).status, 400);
    assert.equal((await admin.post('/apps/install', { templateId: 'filebrowser', instanceName: 'files', settings: { UNKNOWN: 'x' } })).status, 400);
    assert.equal((await admin.post('/apps/install', { templateId: 'tailscale', instanceName: 'edge-ts' })).status, 400, 'required auth key must be supplied');
    assert.equal((await admin.post('/apps/install', { templateId: 'tailscale', instanceName: 'edge-ts', settings: { TS_AUTHKEY: 'x', TS_USERSPACE: 'maybe' } })).status, 400);

    const secret = 'tskey-auth-UNIT-TEST-NOT-A-REAL-SECRET-0123456789';
    const installedResponse = await admin.post<InstalledApp>('/apps/install', { templateId: 'tailscale', instanceName: 'edge-ts', settings: { TS_AUTHKEY: secret, TS_HOSTNAME: 'vantage-edge-ts' } });
    assert.equal(installedResponse.status, 200, installedResponse.text);
    const installed = installedResponse.body;
    assert.equal(installed.id, 'edge-ts');
    assert.equal(installed.templateId, 'tailscale');
    assert.equal(installed.containerName, 'vantage-edge-ts');
    assert.equal(installed.status, 'running');
    assert.equal(installed.simulated, true);
    assert.equal(installed.webUrl, null);
    assert.deepEqual(installed.volumes, [{ name: 'vantage-edge-ts-state', mountPath: '/var/lib/tailscale' }]);
    const authSetting = installed.settings.find((item) => item.key === 'TS_AUTHKEY')!;
    assert.equal(authSetting.secret, true);
    assert.equal(authSetting.value, '••••••••');
    assert.equal(installed.settings.find((item) => item.key === 'TS_HOSTNAME')!.value, 'vantage-edge-ts');
    assert.equal(installedResponse.text.includes(secret), false, 'install response must not echo secrets');
    assert.equal((await admin.get('/apps')).text.includes(secret), false, 'catalog/app listing must not expose secrets');
    assert.equal((await admin.get('/admin/audit?pageSize=100')).text.includes(secret), false, 'audit must not contain secrets');
    const persisted = app.application.db.prepare("SELECT value FROM kv WHERE key = 'docker.state.v1'").get() as { value: string };
    assert.equal(persisted.value.includes(secret), false, 'demo state never persists environment secrets');

    const stopped = await operator.post<InstalledApp>('/apps/edge-ts/stop', {});
    assert.equal(stopped.status, 200);
    assert.equal(stopped.body.status, 'exited');
    assert.equal((await viewer.post('/apps/edge-ts/start', {})).status, 403);
    const started = await operator.post<InstalledApp>('/apps/edge-ts/restart', {});
    assert.equal(started.body.status, 'running');
    assert.equal((await operator.post('/apps/edge-ts/uninstall', {})).status, 403);
    const uninstall = await admin.post('/apps/edge-ts/uninstall', { removeVolumes: true });
    assert.equal(uninstall.status, 200);
    assert.equal(uninstall.body.volumesRemoved, true);

    const files = await admin.post<InstalledApp>('/apps/install', { templateId: 'filebrowser', instanceName: 'files' });
    assert.equal(files.status, 200, files.text);
    assert.equal(files.body.webUrl, 'http://127.0.0.1:8082');
    assert.equal(files.body.settings.find((item) => item.key === 'TZ')!.value, 'Asia/Shanghai');
    const conflictSecond = await admin.post('/apps/install', { templateId: 'filebrowser', instanceName: 'files2' });
    assert.equal(conflictSecond.status, 409);
    assert.equal(conflictSecond.body.error.code, 'APP_PORT_CONFLICT');
    const second = await admin.post<InstalledApp>('/apps/install', { templateId: 'filebrowser', instanceName: 'files2', ports: { web: 8092 } });
    assert.equal(second.status, 200, second.text);
    assert.equal(second.body.webUrl, 'http://127.0.0.1:8092');

    const uninstallKeep = await admin.post('/apps/files2/uninstall', { removeVolumes: false });
    assert.equal(uninstallKeep.status, 200);
    let docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.volumes.some((volume) => volume.name === 'vantage-files2-data' && !volume.inUse), true);
    assert.equal((await remove(admin, '/volumes/vantage-files2-data')).status, 200);
    assert.equal((await admin.post('/apps/files/uninstall', { removeVolumes: true })).status, 200);
    docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.volumes.some((volume) => volume.name.startsWith('vantage-files-')), false);
    assert.equal(docker.containers.some((container) => container.name === 'vantage-files' || container.name === 'vantage-files2'), false);
  } finally {
    await app.close();
  }
});

test('container engine API: lifecycle, logs, images, networks and volumes with RBAC and validation', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    const initial = await admin.get<DockerData>('/containers');
    assert.equal(initial.status, 200);
    assert.equal(initial.body.engine.engine, 'simulated');
    assert.equal(initial.body.containers.length, 3);
    assert.equal(initial.body.networks.find((network) => network.name === 'vantage-apps')!.containers.length, 3);
    const uptime = initial.body.containers.find((container) => container.name === 'vantage-uptime')!;
    const adguard = initial.body.containers.find((container) => container.name === 'vantage-adguard')!;
    assert.equal((await viewer.get('/containers')).status, 200, 'viewers can read container status');

    assert.equal((await viewer.get(`/containers/${uptime.id}/logs`)).status, 403);
    assert.equal((await operator.get(`/containers/${uptime.id}/logs?tail=20`)).status, 200);
    const logs = await operator.get<ContainerLogs>(`/containers/${uptime.id}/logs?tail=4`);
    assert.equal(logs.body.simulated, true);
    assert.equal(logs.body.lines.length, 4);
    assert.equal((await operator.get(`/containers/${uptime.id}/logs?tail=0`)).status, 400);
    assert.equal((await operator.get(`/containers/${uptime.id}/logs?tail=501`)).status, 400);
    assert.equal((await operator.get('/containers/does-not-exist/logs')).status, 404);

    assert.equal((await viewer.post(`/containers/${uptime.id}/stop`, {})).status, 403);
    assert.equal((await operator.post(`/containers/${uptime.id}/stop`, {})).status, 200);
    let docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.containers.find((container) => container.id === uptime.id)!.state, 'exited');
    const restart = await operator.post(`/containers/${adguard.id}/restart`, {});
    assert.equal(restart.body.state, 'running');
    assert.equal(restart.body.restartCount, 1);

    assert.equal((await remove(operator, `/containers/${uptime.id}`)).status, 403);
    assert.equal((await remove(admin, '/containers/not-there')).status, 404);

    const network = await admin.post<DockerNetwork>('/networks', { name: 'lab-backend', subnet: '172.31.0.0/24', gateway: '172.31.0.1', internal: false });
    assert.equal(network.status, 200, network.text);
    assert.equal(network.body.subnet, '172.31.0.0/24');
    assert.equal((await admin.post('/networks', { name: 'lab-backend' })).status, 409);
    assert.equal((await admin.post('/networks', { name: 'bad-subnet', subnet: '172.31.0.4/24' })).status, 400);
    assert.equal((await admin.post('/networks', { name: 'bad-gw', subnet: '172.31.1.0/24', gateway: '172.31.2.1' })).status, 400);
    assert.equal((await admin.post('/networks', { name: 'bad name' })).status, 400);
    assert.equal((await remove(operator, `/networks/${network.body.id}`)).status, 403);
    assert.equal((await remove(admin, `/networks/${network.body.id}`)).status, 200);
    assert.equal((await remove(admin, '/networks/bridge')).status, 409);
    const appNetwork = docker.networks.find((item) => item.name === 'vantage-apps')!;
    assert.equal((await remove(admin, `/networks/${appNetwork.id}`)).status, 409);

    const volume = await admin.post('/volumes', { name: 'backup-restore-test' });
    assert.equal(volume.status, 200);
    assert.equal((await admin.post('/volumes', { name: 'backup-restore-test' })).status, 409);
    assert.equal((await admin.post('/volumes', { name: '../escape' })).status, 400);
    assert.equal((await remove(admin, '/volumes/vantage-adguard-work')).status, 409);
    assert.equal((await remove(admin, '/volumes/backup-restore-test')).status, 200);
    assert.equal((await remove(admin, '/volumes/backup-restore-test')).status, 404);

    docker = (await admin.get<DockerData>('/containers')).body;
    const inUse = docker.images.find((image) => image.repoTags.includes('adguard/adguardhome:latest'))!;
    assert.equal((await remove(admin, `/images/${encodeURIComponent(inUse.id)}`)).status, 409);
    const unused = docker.images.find((image) => image.repoTags.includes('syncthing/syncthing:latest'))!;
    assert.equal((await remove(admin, `/images/${encodeURIComponent('syncthing/syncthing:latest')}`)).status, 200);
    assert.equal((await admin.get<DockerData>('/containers')).body.images.some((image) => image.id === unused.id), false);
    const prune = await admin.post('/images/prune', {});
    assert.equal(prune.status, 200);
    assert.equal(prune.body.removed, 0);

    const auditResponse = await (await app.login()).get('/admin/audit?pageSize=100');
    assert.equal(auditResponse.body.items.some((item: { action: string }) => item.action === 'container.stop'), true);
  } finally {
    await app.close();
  }
});

test('Wake-on-LAN: magic packet, demo API, validation, RBAC and audit', async () => {
  const packet = buildMagicPacket('a8-60-b6-1c-4e-21');
  assert.equal(packet.length, 102);
  assert.deepEqual([...packet.subarray(0, 6)], [255, 255, 255, 255, 255, 255]);
  assert.deepEqual([...packet.subarray(6, 12)], [0xa8, 0x60, 0xb6, 0x1c, 0x4e, 0x21]);
  assert.deepEqual([...packet.subarray(96, 102)], [0xa8, 0x60, 0xb6, 0x1c, 0x4e, 0x21]);
  assert.throws(() => buildMagicPacket('FF:FF:FF:FF:FF:FF'));
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await viewer.post('/tools/wol', { mac: 'a8-60-b6-1c-4e-21' })).status, 403);
    const result = await operator.post<WolResult>('/tools/wol', { mac: 'a8-60-b6-1c-4e-21' });
    assert.equal(result.status, 200, result.text);
    assert.equal(result.body.mac, 'A8:60:B6:1C:4E:21');
    assert.equal(result.body.broadcast, '255.255.255.255');
    assert.equal(result.body.port, 9);
    assert.equal(result.body.simulated, true);
    assert.equal(result.body.bytesSent, 0);
    assert.match(result.body.summary, /演示模拟/);
    const directed = await operator.post<WolResult>('/tools/wol', { mac: 'a8:60:b6:1c:4e:21', broadcast: '10.10.10.255' });
    assert.equal(directed.body.broadcast, '10.10.10.255');
    for (const body of [{ mac: 'FF:FF:FF:FF:FF:FF' }, { mac: 'not-a-mac' }, { mac: 'a8:60:b6:1c:4e:21', broadcast: '127.0.0.255' }, { mac: 'a8:60:b6:1c:4e:21', broadcast: 'example.com' }, { mac: 'a8:60:b6:1c:4e:21', broadcast: '10.10.10.1' }, { mac: 'a8:60:b6:1c:4e:21', extra: true }]) {
      assert.equal((await operator.post('/tools/wol', body)).status, 400, JSON.stringify(body));
    }
    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.equal(audit.body.items.some((item: { action: string; target: string }) => item.action === 'tools.wol' && item.target.includes('A8:60:B6:1C:4E:21')), true);
  } finally {
    await app.close();
  }
});

test('Tailscale: demo status, live parser bounds and explicit unavailable state', async () => {
  const app = await startTestApp();
  try {
    const viewer = await app.login('viewer', 'view-demo');
    const response = await viewer.get('/tailscale');
    assert.equal(response.status, 200);
    assert.equal(response.body.simulated, true);
    assert.equal(response.body.source, 'demo-simulator');
    assert.equal(response.body.backendState, 'Running');
    assert.equal(response.body.self.hostName, 'edge-gw');
    assert.equal(response.body.peers.length, 3);
    assert.equal(response.body.peers.filter((peer: { online: boolean }) => peer.online).length, 2);
    assert.equal(response.text.includes('PrivateKey'), false);
    assert.equal(response.text.includes('AuthKey'), false);
  } finally {
    await app.close();
  }
  const raw = {
    Version: '1.80.0-t123', BackendState: 'Running', MagicDNSSuffix: 'example.ts.net', CurrentTailnet: { Name: 'example.ts.net', MagicDNSSuffix: 'example.ts.net' },
    Health: ['warning one'],
    User: { '42': { ID: 42, LoginName: 'ops@example.com' } },
    Self: { ID: 'self-id', PublicKey: 'pubkey-not-returned', UserID: 42, TailscaleIPs: ['100.64.0.1', 'fd7a::1'], HostName: 'edge', DNSName: 'edge.example.ts.net.', OS: 'linux', Online: true, KeyExpiry: '2027-01-01T00:00:00Z', Tags: ['tag:router'], RxBytes: 12, TxBytes: 34, PrivateKey: 'must-not-leak' },
    Peers: {
      a: { ID: 'peer-a', HostName: 'offline', DNSName: 'offline.example.ts.net.', OS: 'windows', TailscaleIPs: ['100.64.0.2'], Online: false, LastSeen: '2026-12-26T10:00:00Z', LastHandshake: '0001-01-01T00:00:00Z', RxBytes: 1, TxBytes: 2 },
      b: { ID: 'peer-b', HostName: 'online', DNSName: 'online.example.ts.net.', OS: 'linux', TailscaleIPs: ['100.64.0.3'], Online: true, LastHandshake: '2026-12-26T10:05:00Z', LastSeen: '2026-12-26T10:05:01Z', RxBytes: 5, TxBytes: 6, ExitNode: true, Relay: 'tok', CurAddr: '198.51.100.20:41641' },
    },
  };
  const parsed = parseTailscaleStatus(raw, 123456);
  assert.equal(parsed.available, true);
  assert.equal(parsed.version, '1.80.0-t123');
  assert.equal(parsed.account, 'ops@example.com');
  assert.equal(parsed.tailnetName, 'example.ts.net');
  assert.equal(parsed.self?.hostName, 'edge');
  assert.equal(parsed.self?.keyExpiryAt, Date.parse('2027-01-01T00:00:00Z'));
  assert.equal(parsed.self?.lastSeenAt, null);
  assert.deepEqual(parsed.peers.map((peer) => peer.hostName), ['online', 'offline']);
  assert.equal(parsed.peers[1].lastHandshakeAt, null);
  assert.equal(JSON.stringify(parsed).includes('must-not-leak'), false);
  assert.equal(JSON.stringify(parsed).includes('pubkey-not-returned'), false);
  const unavailable = await new TailscaleService({ mode: 'live', bin: 'definitely-not-installed-vantage-tailscale', timeoutMs: 2000 }).status();
  assert.equal(unavailable.available, false);
  assert.equal(unavailable.simulated, false);
  assert.equal(unavailable.backendState, 'Unavailable');
  assert.match(unavailable.error ?? '', /未找到/);
});
