import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { unlinkSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LiveDockerBackend } from '../server/docker/engine';
import { AppError } from '../server/errors';
import type { ContainerSpec } from '../server/docker/backend';
import type { ImagePullProgress } from '../shared/types';

interface RecordedRequest {
  method: string;
  url: string;
  path: string;
  query: URLSearchParams;
  headers: http.IncomingHttpHeaders;
  body: string;
  json: any;
}

type Handler = (ctx: { req: RecordedRequest; res: http.ServerResponse; url: URL; body: string }) => void | Promise<void>;

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  if (status === 204 || status === 304) {
    res.writeHead(status);
    res.end();
    return;
  }
  const text = JSON.stringify(payload);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Minimal Podman/Docker compatible HTTP endpoint on loopback TCP. Never talks to a real daemon. */
class FakeEngine {
  readonly requests: RecordedRequest[] = [];
  host = '';
  private readonly routes = new Map<string, Handler>();
  private readonly server: http.Server;

  private constructor() {
    this.server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const rawUrl = req.url ?? '/';
        const url = new URL(rawUrl, 'http://engine.test');
        const body = Buffer.concat(chunks).toString('utf8');
        let json: unknown;
        if (body) {
          try {
            json = JSON.parse(body);
          } catch {
            json = undefined;
          }
        }
        const record: RecordedRequest = {
          method: req.method ?? 'GET',
          url: rawUrl,
          path: url.pathname,
          query: url.searchParams,
          headers: req.headers,
          body,
          json,
        };
        this.requests.push(record);
        const normalized = url.pathname.replace(/^\/v\d+\.\d+/, '');
        const handler = this.routes.get(`${record.method} ${normalized}`);
        if (!handler) {
          sendJson(res, 404, { message: `mock has no route for ${record.method} ${normalized}` });
          return;
        }
        Promise.resolve(handler({ req: record, res, url, body })).catch(() => {
          if (!res.headersSent) sendJson(res, 500, { message: 'mock handler failed' });
          else res.end();
        });
      });
    });
  }

  static async create(t: TestContext): Promise<FakeEngine> {
    const engine = new FakeEngine();
    engine.server.listen(0, '127.0.0.1');
    await once(engine.server, 'listening');
    const address = engine.server.address() as AddressInfo;
    engine.host = `tcp://127.0.0.1:${address.port}`;
    t.after(async () => {
      engine.server.closeAllConnections();
      await new Promise<void>((resolve) => engine.server.close(() => resolve()));
    });
    return engine;
  }

  backend(timeoutMs = 1500): LiveDockerBackend {
    return new LiveDockerBackend({ host: this.host, timeoutMs });
  }

  on(method: string, route: string, handler: Handler): this {
    this.routes.set(`${method} ${route}`, handler);
    return this;
  }

  json(method: string, route: string, status: number, payload: unknown): this {
    return this.on(method, route, ({ res }) => sendJson(res, status, payload));
  }

  calls(method?: string, suffix?: string): RecordedRequest[] {
    return this.requests.filter(
      (request) => (method === undefined || request.method === method) && (suffix === undefined || request.path.endsWith(suffix)),
    );
  }

  trace(): string[] {
    return this.requests.map((request) => `${request.method} ${request.url.replace(/^\/v\d+\.\d+/, '')}`);
  }
}

async function expectAppError(promise: Promise<unknown>, status: number, code: string, messagePart?: string): Promise<AppError> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof AppError, `expected AppError, got ${String(error)}`);
    assert.equal(error.status, status);
    assert.equal(error.code, code);
    if (messagePart !== undefined) assert.ok(error.message.includes(messagePart), `message ${JSON.stringify(error.message)} should include ${JSON.stringify(messagePart)}`);
    return error;
  }
  assert.fail('expected operation to reject');
}

const PODMAN_VERSION = {
  Version: '5.4.2',
  ApiVersion: '1.41',
  Components: [{ Name: 'Podman Engine', Version: '5.4.2', Details: { APIVersion: '5.4.2', Arch: 'amd64', Os: 'linux' } }],
  Os: 'linux',
  Arch: 'amd64',
};

const DOCKER_VERSION = {
  Version: '27.5.1',
  ApiVersion: '1.52',
  Os: 'linux',
  Arch: 'amd64',
  Components: [{ Name: 'Engine', Version: '27.5.1', Details: { ApiVersion: '1.52', Arch: 'amd64', Os: 'linux' } }],
};

function pingHandler(apiVersion: string): Handler {
  return ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Api-Version': apiVersion });
    res.end('OK');
  };
}

function serveSnapshot(
  engine: FakeEngine,
  options: { apiVersion?: string; version?: unknown; info?: unknown; containers?: unknown[]; images?: unknown[]; networks?: unknown[]; volumes?: unknown; ping?: Handler } = {},
): void {
  const apiVersion = options.apiVersion ?? '1.41';
  engine.on('GET', '/_ping', options.ping ?? pingHandler(apiVersion));
  engine.json('GET', '/version', 200, options.version ?? PODMAN_VERSION);
  engine.json('GET', '/info', 200, options.info ?? {});
  engine.json('GET', '/containers/json', 200, options.containers ?? []);
  engine.json('GET', '/images/json', 200, options.images ?? []);
  engine.json('GET', '/networks', 200, options.networks ?? []);
  engine.json('GET', '/volumes', 200, options.volumes ?? { Volumes: [] });
}

function frame(stream: 1 | 2, text: string): Buffer {
  const payload = Buffer.from(text, 'utf8');
  const header = Buffer.alloc(8);
  header[0] = stream;
  header.writeUInt32BE(payload.length, 4);
  return Buffer.concat([header, payload]);
}

function inspectFixture(
  overrides: {
    id?: string;
    name?: string;
    status?: string;
    exitCode?: number;
    startedAt?: string;
    restartCount?: number;
    image?: string;
    cmd?: string[];
    entrypoint?: string[];
    labels?: Record<string, string>;
    ports?: Record<string, unknown>;
    health?: string;
    sizeRw?: number;
  } = {},
): Record<string, unknown> {
  const id = overrides.id ?? 'a'.repeat(64);
  const status = overrides.status ?? 'running';
  return {
    Id: id,
    Name: overrides.name ?? '/vantage-adguard',
    Created: '2026-12-20T08:00:00.123456789Z',
    Image: 'sha256:image-id',
    RestartCount: overrides.restartCount ?? 0,
    ...(overrides.sizeRw !== undefined ? { SizeRw: overrides.sizeRw } : {}),
    State: {
      Status: status,
      Running: status === 'running',
      ExitCode: overrides.exitCode ?? 0,
      StartedAt: overrides.startedAt ?? '2026-12-20T08:00:05.987654321Z',
      FinishedAt: '0001-01-01T00:00:00Z',
      ...(overrides.health !== undefined ? { Health: { Status: overrides.health, FailingStreak: 0, Log: [] } } : {}),
    },
    Config: {
      Image: overrides.image ?? 'adguard/adguardhome:latest',
      Cmd: overrides.cmd ?? ['--no-check-update', '--work-dir', '/opt/adguardhome/work'],
      Entrypoint: overrides.entrypoint ?? ['/opt/adguardhome/AdGuardHome'],
      Labels: overrides.labels ?? { 'vantage.managed': 'true', 'vantage.app': 'adguard-home', 'vantage.instance': 'adguard' },
    },
    HostConfig: { NetworkMode: 'vantage-apps', PortBindings: {} },
    NetworkSettings: {
      Ports: overrides.ports ?? {
        '3000/tcp': [{ HostIp: '0.0.0.0', HostPort: '8081' }],
        '53/udp': [
          { HostIp: '0.0.0.0', HostPort: '5353' },
          { HostIp: '127.0.0.1', HostPort: '5354' },
        ],
        '443/tcp': null,
      },
    },
  };
}

function sampleSpec(): ContainerSpec {
  return {
    name: 'vantage-adguard',
    image: 'adguard/adguardhome:latest',
    env: { TZ: 'Asia/Tokyo', ADMIN_PASSWORD: 's3cret-value' },
    ports: [
      { name: 'web', hostPort: 8081, containerPort: 3000, protocol: 'tcp', hostIp: '0.0.0.0' },
      { name: 'dns-udp', hostPort: 5353, containerPort: 53, protocol: 'udp', hostIp: null },
    ],
    volumes: [
      { name: 'vantage-adguard-work', mountPath: '/opt/adguardhome/work' },
      { name: 'vantage-adguard-conf', mountPath: '/opt/adguardhome/conf' },
    ],
    labels: { 'vantage.managed': 'true', 'vantage.app': 'adguard-home', 'vantage.instance': 'adguard', 'vantage.displayName': 'AdGuard Home' },
  };
}

// ── Snapshot ────────────────────────────────────────────────────────────────

test('snapshot maps Podman compat responses, derives counts and detects engine=podman', async (t) => {
  const engine = await FakeEngine.create(t);
  const protoLabels = JSON.parse(
    '{"vantage.managed":"true","vantage.app":"adguard-home","vantage.instance":"adguard","vantage.setting.TZ":"Asia%2FTokyo","__proto__":{"polluted":"yes"}}',
  ) as Record<string, unknown>;
  const containers = [
    {
      Id: 'c1'.repeat(32),
      Names: ['/vantage-adguard'],
      Image: 'adguard/adguardhome:latest',
      ImageID: 'sha256:img-adguard',
      Command: '/opt/adguardhome/AdGuardHome --no-check-update',
      Created: '2026-12-18T01:02:03.123456789Z',
      State: 'running',
      Status: 'Up 2 hours (healthy)',
      SizeRw: 4096,
      Ports: [
        { IP: '0.0.0.0', PrivatePort: 53, PublicPort: 5353, Type: 'udp' },
        { PrivatePort: 3000, Type: 'tcp' },
        { PrivatePort: 443, PublicPort: 8443, Type: 'sctp' },
        { PrivatePort: 80, PublicPort: 8088, Type: 'tcp' },
      ],
      Labels: protoLabels,
      Mounts: [
        { Type: 'volume', Name: 'vantage-adguard-work', Destination: '/opt/adguardhome/work' },
        { Type: 'bind', Source: '/etc/localtime', Destination: '/etc/localtime' },
      ],
    },
    {
      Id: 'c2'.repeat(32),
      Names: ['/stopped-app'],
      Image: 'busybox:latest',
      ImageID: 'sha256:img-busybox',
      Command: 'sleep 1',
      Created: 1_766_000_000,
      State: 'exited',
      Status: 'Exited (0) 3 minutes ago',
      Ports: [],
      Labels: null,
      Mounts: [],
    },
  ];
  const images = [
    { Id: 'sha256:img-adguard', RepoTags: ['adguard/adguardhome:latest'], Created: 1_766_000_100, Size: 188_743_680, Containers: -1, Labels: {} },
    { Id: 'sha256:img-dangling', RepoTags: null, Created: 1_766_000_200, Size: 1024, Containers: 2 },
    { Id: 'sha256:img-untagged', RepoTags: ['<none>:<none>'], Created: 1_766_000_300, Size: 2048, Containers: 0 },
  ];
  const networks = [
    {
      Id: 'net-apps',
      Name: 'vantage-apps',
      Driver: 'bridge',
      Scope: 'local',
      Internal: false,
      Created: '2026-12-01T10:00:00Z',
      IPAM: { Driver: 'default', Config: [{ Subnet: '172.28.0.0/16', Gateway: '172.28.0.1' }] },
      Containers: { c1: { Name: 'vantage-adguard' }, c2: { Name: 'stopped-app' } },
    },
    {
      Id: 'net-bridge',
      Name: 'bridge',
      Driver: 'bridge',
      Scope: 'local',
      Internal: false,
      Created: '0001-01-01T00:00:00Z',
      IPAM: { Driver: 'default', Config: [{ Subnet: '172.17.0.0/16', Gateway: '172.17.0.1' }] },
      Containers: null,
    },
    { Id: 'net-host', Name: 'host', Driver: 'host', Scope: 'local', Created: '0001-01-01T00:00:00Z', IPAM: null, Containers: {} },
    {
      Id: 'net-none',
      Name: 'none',
      Driver: 'null',
      Scope: 'local',
      Internal: true,
      Created: '2026-01-01T00:00:00Z',
      IPAM: { Config: [{ Subnet: '10.0.0.0/24', Gateway: '10.0.0.1' }] },
      Containers: {},
    },
  ];
  const volumes = {
    Volumes: [
      {
        Name: 'vantage-adguard-work',
        Driver: 'local',
        Mountpoint: '/home/u/.local/share/containers/storage/volumes/vantage-adguard-work/_data',
        CreatedAt: '2026-12-18T01:00:00.123456789Z',
        Labels: { team: 'ops' },
        UsageData: { Size: 4096, RefCount: 1 },
      },
      {
        Name: 'unused-vol',
        Driver: 'local',
        Mountpoint: '/home/u/.local/share/containers/storage/volumes/unused-vol/_data',
        CreatedAt: '2026-12-18T01:00:00Z',
        Labels: null,
      },
    ],
    Warnings: [],
  };
  serveSnapshot(engine, {
    apiVersion: '1.41',
    version: PODMAN_VERSION,
    info: {
      host: { arch: 'amd64', os: 'linux', cpus: 4, memTotal: 8_000_000_000 },
      store: { graphDriverName: 'overlay' },
      version: { APIVersion: '5.4.2', Version: '5.4.2' },
      registries: {},
    },
    containers,
    images,
    networks,
    volumes,
  });

  const snapshot = await engine.backend().snapshot();

  assert.equal(snapshot.engine.available, true);
  assert.equal(snapshot.engine.simulated, false);
  assert.equal(snapshot.engine.engine, 'podman');
  assert.equal(snapshot.engine.endpoint, engine.host);
  assert.equal(snapshot.engine.version, '5.4.2');
  assert.equal(snapshot.engine.apiVersion, '1.41');
  assert.equal(snapshot.engine.os, 'linux');
  assert.equal(snapshot.engine.architecture, 'amd64');
  assert.equal(snapshot.engine.cpus, 4);
  assert.equal(snapshot.engine.memoryBytes, 8_000_000_000);
  assert.equal(snapshot.engine.storageDriver, 'overlay');
  assert.equal(snapshot.engine.containersRunning, 1);
  assert.equal(snapshot.engine.containersStopped, 1);
  assert.equal(snapshot.engine.images, 3);
  assert.equal(snapshot.engine.error, null);

  // Versioned paths follow Podman's advertised compat API version; health/version stay unversioned.
  for (const url of [
    '/v1.41/info',
    '/v1.41/containers/json?all=1&size=1',
    '/v1.41/images/json',
    '/v1.41/networks',
    '/v1.41/volumes',
  ]) {
    assert.ok(
      engine.requests.some((request) => request.method === 'GET' && request.url === url),
      `expected GET ${url}`,
    );
  }
  assert.equal(engine.requests.some((request) => request.url.startsWith('/v1.41/version')), false);
  // A supported size=1 request must not trigger the plain fallback list request.
  assert.equal(engine.calls('GET', '/containers/json').length, 1);

  assert.equal(snapshot.containers.length, 2);
  const running = snapshot.containers[0]!;
  assert.equal(running.id, 'c1'.repeat(32));
  assert.equal(running.name, 'vantage-adguard');
  assert.equal(running.image, 'adguard/adguardhome:latest');
  assert.equal(running.command, '/opt/adguardhome/AdGuardHome --no-check-update');
  assert.equal(running.state, 'running');
  assert.equal(running.health, 'healthy');
  assert.equal(running.statusText, 'Up 2 hours (healthy)');
  assert.equal(running.createdAt, Date.parse('2026-12-18T01:02:03.123Z'));
  assert.equal(running.startedAt, null);
  assert.equal(running.writableBytes, 4096);
  assert.deepEqual(running.ports, [
    { name: '53/udp', hostPort: 5353, containerPort: 53, protocol: 'udp', hostIp: '0.0.0.0' },
    { name: '80/tcp', hostPort: 8088, containerPort: 80, protocol: 'tcp', hostIp: null },
  ]);
  assert.equal(running.labels['vantage.setting.TZ'], 'Asia%2FTokyo');
  assert.equal(Object.getOwnPropertyDescriptor(running.labels, '__proto__'), undefined);
  assert.equal(({} as { polluted?: string }).polluted, undefined);
  assert.equal(running.appId, 'adguard');
  assert.equal(running.cpuPercent, null);
  assert.equal(running.memoryBytes, null);
  assert.equal(running.memoryLimitBytes, null);
  assert.equal(running.restartCount, null);

  const stopped = snapshot.containers[1]!;
  assert.equal(stopped.name, 'stopped-app');
  assert.equal(stopped.state, 'exited');
  assert.equal(stopped.health, 'none');
  assert.equal(stopped.writableBytes, null);
  assert.deepEqual(stopped.labels, {});
  assert.equal(stopped.createdAt, 1_766_000_000_000);
  assert.equal(stopped.appId, null);

  assert.deepEqual(snapshot.images, [
    { id: 'sha256:img-adguard', repoTags: ['adguard/adguardhome:latest'], sizeBytes: 188_743_680, createdAt: 1_766_000_100_000, containers: 1, dangling: false },
    { id: 'sha256:img-dangling', repoTags: [], sizeBytes: 1024, createdAt: 1_766_000_200_000, containers: 2, dangling: true },
    { id: 'sha256:img-untagged', repoTags: [], sizeBytes: 2048, createdAt: 1_766_000_300_000, containers: 0, dangling: true },
  ]);

  assert.equal(snapshot.networks.length, 4);
  assert.deepEqual(snapshot.networks[0], {
    id: 'net-apps',
    name: 'vantage-apps',
    driver: 'bridge',
    scope: 'local',
    subnet: '172.28.0.0/16',
    gateway: '172.28.0.1',
    internal: false,
    containers: ['stopped-app', 'vantage-adguard'],
    createdAt: Date.parse('2026-12-01T10:00:00Z'),
    builtin: false,
  });
  assert.deepEqual(snapshot.networks[1], {
    id: 'net-bridge',
    name: 'bridge',
    driver: 'bridge',
    scope: 'local',
    subnet: '172.17.0.0/16',
    gateway: '172.17.0.1',
    internal: false,
    containers: [],
    createdAt: 0,
    builtin: true,
  });
  const hostNetwork = snapshot.networks[2]!;
  assert.equal(hostNetwork.builtin, true);
  assert.equal(hostNetwork.subnet, null);
  assert.equal(hostNetwork.gateway, null);
  assert.equal(hostNetwork.internal, false);
  assert.deepEqual(hostNetwork.containers, []);
  const noneNetwork = snapshot.networks[3]!;
  assert.equal(noneNetwork.builtin, true);
  assert.equal(noneNetwork.internal, true);
  assert.equal(noneNetwork.subnet, '10.0.0.0/24');
  assert.equal(noneNetwork.gateway, '10.0.0.1');

  assert.equal(snapshot.volumes.length, 2);
  assert.deepEqual(snapshot.volumes[0], {
    name: 'vantage-adguard-work',
    driver: 'local',
    mountpoint: '/home/u/.local/share/containers/storage/volumes/vantage-adguard-work/_data',
    createdAt: Date.parse('2026-12-18T01:00:00.123Z'),
    labels: { team: 'ops' },
    inUse: true,
    sizeBytes: 4096,
  });
  assert.deepEqual(snapshot.volumes[1], {
    name: 'unused-vol',
    driver: 'local',
    mountpoint: '/home/u/.local/share/containers/storage/volumes/unused-vol/_data',
    createdAt: Date.parse('2026-12-18T01:00:00Z'),
    labels: {},
    inUse: false,
    sizeBytes: null,
  });
});

test('snapshot detects Docker, caps the API version at v1.47 and reads Docker-style /info', async (t) => {
  const engine = await FakeEngine.create(t);
  serveSnapshot(engine, {
    apiVersion: '1.52',
    version: DOCKER_VERSION,
    info: {
      ServerVersion: '27.5.1',
      OperatingSystem: 'Debian GNU/Linux 12 (bookworm)',
      Architecture: 'x86_64',
      NCPU: 8,
      MemTotal: 16_000_000_000,
      Driver: 'overlay2',
      ContainersRunning: 3,
      ContainersStopped: 2,
      Images: 7,
    },
    volumes: { Volumes: null, Warnings: [] },
  });

  const snapshot = await engine.backend().snapshot();
  assert.equal(snapshot.engine.available, true);
  assert.equal(snapshot.engine.engine, 'docker');
  assert.equal(snapshot.engine.version, '27.5.1');
  assert.equal(snapshot.engine.apiVersion, '1.52');
  assert.equal(snapshot.engine.os, 'Debian GNU/Linux 12 (bookworm)');
  assert.equal(snapshot.engine.architecture, 'x86_64');
  assert.equal(snapshot.engine.cpus, 8);
  assert.equal(snapshot.engine.memoryBytes, 16_000_000_000);
  assert.equal(snapshot.engine.storageDriver, 'overlay2');
  assert.equal(snapshot.engine.containersRunning, 3);
  assert.equal(snapshot.engine.containersStopped, 2);
  assert.equal(snapshot.engine.images, 7);
  assert.equal(snapshot.engine.error, null);
  assert.deepEqual(snapshot.volumes, []);

  assert.ok(engine.requests.some((request) => request.url === '/v1.47/info'));
  assert.ok(engine.requests.some((request) => request.url === '/v1.47/containers/json?all=1&size=1'));
  assert.ok(engine.requests.some((request) => request.url === '/v1.47/images/json'));
  assert.equal(engine.requests.some((request) => request.url.startsWith('/v1.52')), false);
});

test('snapshot maps Podman-specific and unknown container states', async (t) => {
  const engine = await FakeEngine.create(t);
  const rows: [string, string][] = [
    ['running', 'running'],
    ['exited', 'exited'],
    ['stopped', 'exited'],
    ['paused', 'paused'],
    ['dead', 'dead'],
    ['removing', 'removing'],
    ['restarting', 'restarting'],
    ['created', 'created'],
    ['configured', 'unknown'],
  ];
  const containers = rows.map(([state], index) => ({
    Id: `s${index}`.padEnd(16, '0'),
    Names: [`/svc-${index}`],
    Image: 'img:latest',
    ImageID: 'sha256:x',
    Command: '',
    Created: '2026-12-01T00:00:00Z',
    State: state,
    Status: '',
    Ports: [],
    Labels: {},
  }));
  serveSnapshot(engine, { containers });
  const snapshot = await engine.backend().snapshot();
  assert.deepEqual(
    snapshot.containers.map((container) => container.state),
    rows.map(([, expected]) => expected),
  );
  assert.equal(snapshot.containers[8]!.statusText, 'unknown');
});

test('snapshot reports unavailable instead of throwing when the engine is unreachable', async () => {
  const probe = http.createServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = (probe.address() as AddressInfo).port;
  probe.closeAllConnections();
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  const host = `tcp://127.0.0.1:${port}`;

  const snapshot = await new LiveDockerBackend({ host, timeoutMs: 1000 }).snapshot();
  assert.equal(snapshot.engine.available, false);
  assert.equal(snapshot.engine.engine, 'unknown');
  assert.equal(snapshot.engine.simulated, false);
  assert.equal(snapshot.engine.endpoint, host);
  assert.match(snapshot.engine.error ?? '', /无法连接 Podman\/Docker 兼容引擎/);
  for (const value of [
    snapshot.engine.version,
    snapshot.engine.apiVersion,
    snapshot.engine.os,
    snapshot.engine.architecture,
    snapshot.engine.cpus,
    snapshot.engine.memoryBytes,
    snapshot.engine.storageDriver,
    snapshot.engine.containersRunning,
    snapshot.engine.containersStopped,
    snapshot.engine.images,
  ]) {
    assert.equal(value, null);
  }
  assert.deepEqual(snapshot.containers, []);
  assert.deepEqual(snapshot.images, []);
  assert.deepEqual(snapshot.networks, []);
  assert.deepEqual(snapshot.volumes, []);
});

test('snapshot stays unavailable when /_ping fails and /version returns corrupt JSON', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.json('GET', '/_ping', 500, { message: 'internal failure' });
  engine.on('GET', '/version', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('<html>not-json-secret-body</html>');
  });
  for (const route of ['/info', '/containers/json', '/images/json', '/networks', '/volumes']) {
    engine.json('GET', route, 500, { message: 'boom' });
  }

  const snapshot = await engine.backend().snapshot();
  assert.equal(snapshot.engine.available, false);
  assert.equal(snapshot.engine.engine, 'unknown');
  assert.equal(snapshot.engine.error, 'Podman/Docker 兼容引擎返回了无法解析的数据。');
  assert.ok(!JSON.stringify(snapshot).includes('not-json-secret-body'));
  assert.deepEqual(snapshot.containers, []);
  assert.deepEqual(snapshot.images, []);
  assert.deepEqual(snapshot.networks, []);
  assert.deepEqual(snapshot.volumes, []);
});

test('snapshot reports permission denial without echoing daemon error bodies', async (t) => {
  const engine = await FakeEngine.create(t);
  const denied = { message: 'permission denied: password=hunter2 token=abc123' };
  for (const route of ['/_ping', '/version', '/info', '/containers/json', '/images/json', '/networks', '/volumes']) {
    engine.json('GET', route, 403, denied);
  }

  const snapshot = await engine.backend().snapshot();
  assert.equal(snapshot.engine.available, false);
  assert.equal(snapshot.engine.error, 'Podman/Docker 兼容引擎拒绝访问（HTTP 403），请检查套接字或端点的访问权限。');
  const serialized = JSON.stringify(snapshot);
  assert.ok(!serialized.includes('hunter2'));
  assert.ok(!serialized.includes('abc123'));
  assert.deepEqual(snapshot.containers, []);
});

test('snapshot times out gracefully when the engine never answers', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', () => {});
  engine.on('GET', '/version', () => {});

  const snapshot = await engine.backend(80).snapshot();
  assert.equal(snapshot.engine.available, false);
  assert.equal(snapshot.engine.error, 'Podman/Docker 兼容引擎响应超时。');
  assert.deepEqual(snapshot.containers, []);
  assert.deepEqual(snapshot.images, []);
  assert.deepEqual(snapshot.networks, []);
  assert.deepEqual(snapshot.volumes, []);
});

test('API version negotiation falls back to /version when /_ping lacks Api-Version', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('OK');
  });
  engine.json('GET', '/version', 200, PODMAN_VERSION);
  engine.json('GET', '/info', 200, {});
  engine.json('GET', '/containers/json', 200, []);
  engine.json('GET', '/images/json', 200, []);
  engine.json('GET', '/networks', 200, []);
  engine.json('GET', '/volumes', 200, { Volumes: [] });

  const snapshot = await engine.backend().snapshot();
  assert.equal(snapshot.engine.available, true);
  assert.equal(snapshot.engine.engine, 'podman');
  assert.equal(snapshot.engine.apiVersion, '1.41');
  assert.ok(engine.requests.some((request) => request.url === '/v1.41/info'));
  assert.ok(engine.requests.some((request) => request.url === '/v1.41/containers/json?all=1&size=1'));
});

test('snapshot stays available when /_ping fails but /version answers and reports partial failures', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.json('GET', '/_ping', 500, { message: 'ping broken' });
  engine.json('GET', '/version', 200, DOCKER_VERSION);
  engine.json('GET', '/info', 500, { message: 'info unavailable' });
  engine.json('GET', '/containers/json', 200, [
    {
      Id: 'd1'.repeat(32),
      Names: ['/vantage-one'],
      Image: 'nginx:latest',
      ImageID: 'sha256:img',
      Created: '2026-12-01T00:00:00Z',
      State: 'running',
      Status: 'Up 1 minute',
      Ports: [],
      Labels: { 'vantage.instance': 'one' },
    },
  ]);
  engine.json('GET', '/images/json', 200, []);
  engine.json('GET', '/networks', 500, { message: 'networks unavailable' });
  engine.json('GET', '/volumes', 200, { Volumes: [] });

  const snapshot = await engine.backend().snapshot();
  assert.equal(snapshot.engine.available, true);
  assert.equal(snapshot.engine.engine, 'docker');
  assert.equal(snapshot.engine.version, '27.5.1');
  assert.equal(snapshot.engine.apiVersion, '1.52');
  assert.equal(snapshot.engine.cpus, null);
  assert.equal(snapshot.engine.containersRunning, 1);
  assert.equal(snapshot.engine.containersStopped, 0);
  assert.equal(snapshot.engine.images, 0);
  assert.equal(snapshot.engine.error, '部分信息读取失败：读取容器引擎状态失败：info unavailable。');
  assert.equal(snapshot.containers.length, 1);
  assert.equal(snapshot.containers[0]!.name, 'vantage-one');
  assert.deepEqual(snapshot.networks, []);
  assert.ok(engine.requests.some((request) => request.url === '/v1.47/info'));
});

// ── Logs ────────────────────────────────────────────────────────────────────

test('logs demultiplexes framed streams across chunk boundaries and strips ANSI', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'a1'.repeat(32);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/containers/vantage-adguard/json', 200, inspectFixture({ id, name: '/vantage-adguard' }));
  engine.on('GET', '/containers/vantage-adguard/logs', async ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/vnd.docker.multiplexed-stream' });
    const stream = Buffer.concat([
      frame(1, '\u001b[32mready\u001b[0m\nsecond line\n'),
      frame(2, '\u001b[31mstderr line\u001b[0m\n'),
      frame(1, '\u001b]0;title\u0007last line\n'),
    ]);
    // Split inside headers and payloads to exercise incremental decoding.
    let offset = 0;
    for (const size of [3, 7, 5, 11, 9, 4, 13, 4096]) {
      if (offset >= stream.length) break;
      const end = Math.min(stream.length, offset + size);
      res.write(stream.subarray(offset, end));
      offset = end;
      await delay(2);
    }
    res.end();
  });

  const logs = await engine.backend().logs('vantage-adguard', 2);
  assert.deepEqual(logs, {
    containerId: id,
    name: 'vantage-adguard',
    lines: ['stderr line', 'last line'],
    tail: 2,
    truncated: true,
    simulated: false,
  });
  const logRequest = engine.calls('GET', '/logs')[0]!;
  assert.equal(logRequest.path, '/v1.41/containers/vantage-adguard/logs');
  assert.equal(logRequest.query.get('stdout'), '1');
  assert.equal(logRequest.query.get('stderr'), '1');
  assert.equal(logRequest.query.get('tail'), '2');
  assert.equal(logRequest.query.get('timestamps'), '0');
});

test('logs accepts raw TTY text, clips long lines and reports truncation', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/containers/raw-app/json', 200, inspectFixture({ id: 'r'.repeat(64), name: '/raw-app' }));
  engine.on('GET', '/containers/raw-app/logs', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(`plain line\r\n${'x'.repeat(700)}\nlast\tline\n`);
  });
  engine.json('GET', '/containers/short-app/json', 200, inspectFixture({ id: 's'.repeat(64), name: '/short-app' }));
  engine.on('GET', '/containers/short-app/logs', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('alpha\nbeta\n');
  });

  const backend = engine.backend();
  const long = await backend.logs('raw-app', 10);
  assert.equal(long.containerId, 'r'.repeat(64));
  assert.equal(long.name, 'raw-app');
  assert.deepEqual(long.lines, ['plain line', `${'x'.repeat(500)}…`, 'last\tline']);
  assert.equal(long.lines[1]!.length, 501);
  assert.equal(long.tail, 10);
  assert.equal(long.truncated, true);
  assert.equal(long.simulated, false);

  const short = await backend.logs('short-app', 5);
  assert.deepEqual(short.lines, ['alpha', 'beta']);
  assert.equal(short.truncated, false);
  assert.equal(short.containerId, 's'.repeat(64));
  assert.equal(short.tail, 5);
});

// ── Create / start ──────────────────────────────────────────────────────────

test('createAndStart ensures the app network, pulls, creates, starts and inspects on the compat API', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'e1'.repeat(32);
  let pulled = false;
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 404, { cause: 'network not found', message: 'network vantage-apps not found', response: 404 });
  engine.json('POST', '/networks/create', 201, { Id: 'vantage-apps', Warning: '' });
  engine.on('POST', '/images/create', async ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write(`${JSON.stringify({ stream: 'Trying to pull docker.io/adguard/adguardhome:latest...\n' })}\n`);
    await delay(5);
    res.write(`${JSON.stringify({ status: 'Downloading', progressDetail: { current: 10, total: 100 }, id: 'layer1' })}\n`);
    res.write(`${JSON.stringify({ status: 'Pull complete', id: 'layer1' })}\n`);
    res.end();
    pulled = true;
  });
  engine.on('POST', '/containers/create', ({ res }) => {
    assert.equal(pulled, true, 'container create must wait for the pull stream to finish');
    sendJson(res, 201, { Id: id, Warnings: [] });
  });
  engine.json('POST', `/containers/${id}/start`, 204, undefined);
  engine.json('GET', '/images/adguard/adguardhome%3Alatest/json', 200, { Id: 'sha256:img-adguard', RepoTags: ['adguard/adguardhome:latest'], Size: 188_743_680 });
  engine.json('GET', `/containers/${id}/json`, 200, inspectFixture({ id, name: '/vantage-adguard', restartCount: 0, labels: { ...sampleSpec().labels } }));

  const result = await engine.backend().createAndStart(sampleSpec());

  assert.equal(result.id, id);
  assert.equal(result.name, 'vantage-adguard');
  assert.equal(result.image, 'adguard/adguardhome:latest');
  assert.equal(result.state, 'running');
  assert.equal(result.health, 'none');
  assert.equal(result.writableBytes, null);
  assert.equal(result.statusText, '运行中');
  assert.equal(result.command, '/opt/adguardhome/AdGuardHome --no-check-update --work-dir /opt/adguardhome/work');
  assert.equal(result.startedAt, Date.parse('2026-12-20T08:00:05.987Z'));
  assert.equal(result.createdAt, Date.parse('2026-12-20T08:00:00.123Z'));
  assert.equal(result.appId, 'adguard');
  assert.equal(result.restartCount, 0);
  assert.deepEqual(result.ports, [
    { name: '3000/tcp', hostPort: 8081, containerPort: 3000, protocol: 'tcp', hostIp: '0.0.0.0' },
    { name: '53/udp', hostPort: 5353, containerPort: 53, protocol: 'udp', hostIp: '0.0.0.0' },
    { name: '53/udp', hostPort: 5354, containerPort: 53, protocol: 'udp', hostIp: '127.0.0.1' },
  ]);

  assert.deepEqual(engine.trace(), [
    'GET /_ping',
    'GET /networks/vantage-apps',
    'POST /networks/create',
    'POST /images/create?fromImage=adguard%2Fadguardhome&tag=latest',
    'GET /images/adguard/adguardhome%3Alatest/json',
    'POST /containers/create?name=vantage-adguard',
    `POST /containers/${id}/start`,
    `GET /containers/${id}/json`,
  ]);

  assert.deepEqual(engine.calls('POST', '/networks/create')[0]!.json, { Name: 'vantage-apps', Driver: 'bridge', Internal: false, CheckDuplicate: true });
  const createRequest = engine.calls('POST', '/containers/create')[0]!;
  assert.equal(createRequest.query.get('name'), 'vantage-adguard');
  assert.deepEqual(createRequest.json, {
    Image: 'adguard/adguardhome:latest',
    Env: ['TZ=Asia/Tokyo', 'ADMIN_PASSWORD=s3cret-value'],
    Labels: sampleSpec().labels,
    ExposedPorts: { '3000/tcp': {}, '53/udp': {} },
    HostConfig: {
      PortBindings: {
        '3000/tcp': [{ HostIp: '0.0.0.0', HostPort: '8081' }],
        '53/udp': [{ HostIp: '0.0.0.0', HostPort: '5353' }],
      },
      Binds: ['vantage-adguard-work:/opt/adguardhome/work', 'vantage-adguard-conf:/opt/adguardhome/conf'],
      RestartPolicy: { Name: 'unless-stopped' },
      NetworkMode: 'vantage-apps',
    },
  });
  assert.deepEqual(Object.keys(createRequest.json).sort(), ['Env', 'ExposedPorts', 'HostConfig', 'Image', 'Labels']);
  assert.deepEqual(Object.keys(createRequest.json.HostConfig).sort(), ['Binds', 'NetworkMode', 'PortBindings', 'RestartPolicy']);
});

test('createAndStart surfaces sanitized pull failures and never creates the container', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.on('POST', '/images/create', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write(`${JSON.stringify({ stream: 'Trying to pull...\n' })}\n`);
    const message = 'pull access denied for https://alice:hunter2@registry.example/v2/app, password=hunter2 token: topsecret';
    res.end(`${JSON.stringify({ errorDetail: { message }, error: message })}\n`);
  });
  engine.json('POST', '/containers/create', 201, { Id: 'should-not-be-created' });

  const error = await expectAppError(engine.backend().createAndStart(sampleSpec()), 503, 'DOCKER_UNAVAILABLE', '拉取镜像 adguard/adguardhome:latest 失败：');
  assert.ok(!error.message.includes('alice'));
  assert.ok(!error.message.includes('hunter2'));
  assert.ok(!error.message.includes('topsecret'));
  assert.ok(error.message.includes('https://***@registry.example/v2/app'));
  assert.ok(error.message.includes('password=***'));
  assert.equal(engine.calls('POST', '/containers/create').length, 0);
  assert.equal(engine.calls('POST', '/networks/create').length, 0);
  assert.equal(engine.calls('POST', '/images/create').length, 1);
});

test('createAndStart recognises Podman-shaped error objects streamed during pull', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.on('POST', '/images/create', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write(`${JSON.stringify({ stream: 'Trying to pull...\n' })}\n`);
    // Podman's own error shape (cause/message) can appear without a numeric response field.
    res.end(`${JSON.stringify({ cause: 'initializing source', message: 'initializing source docker://adguard/adguardhome:latest: manifest unknown' })}\n`);
  });
  engine.json('POST', '/containers/create', 201, { Id: 'should-not-be-created' });

  const error = await expectAppError(engine.backend().createAndStart(sampleSpec()), 503, 'DOCKER_UNAVAILABLE', 'manifest unknown');
  assert.ok(error.message.startsWith('拉取镜像 adguard/adguardhome:latest 失败：'));
  assert.equal(engine.calls('POST', '/containers/create').length, 0);
});

test('createAndStart rolls back a created container when start fails and keeps the original error', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'f2'.repeat(32);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('POST', '/containers/create', 201, { Id: id, Warnings: [] });
  engine.json('POST', `/containers/${id}/start`, 500, {
    message: 'driver failed programming external connectivity on endpoint vantage-adguard: Bind for 0.0.0.0:5353 failed: port is already allocated',
  });
  engine.json('DELETE', `/containers/${id}`, 500, { message: 'cleanup also failed' });

  const error = await expectAppError(engine.backend().createAndStart(sampleSpec()), 503, 'DOCKER_UNAVAILABLE', '启动容器失败');
  assert.ok(error.message.includes('port is already allocated'));
  const cleanup = engine.calls('DELETE', `/containers/${id}`)[0]!;
  assert.equal(cleanup.url, `/v1.41/containers/${id}?force=1&v=0`);
  assert.equal(engine.calls('GET', `/containers/${id}/json`).length, 0);
  assert.equal(engine.calls('POST', '/networks/create').length, 0);
});

test('createAndStart maps a container name conflict to a clear 409', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('POST', '/containers/create', 409, { message: 'Conflict. The container name "/vantage-adguard" is already in use by container "abc".' });

  const error = await expectAppError(engine.backend().createAndStart(sampleSpec()), 409, 'DOCKER_CONFLICT');
  assert.equal(error.message, '容器名称 vantage-adguard 已存在。');
  assert.equal(engine.calls('POST', '/start').length, 0);
});

// ── Lifecycle ───────────────────────────────────────────────────────────────

test('start, stop and restart accept 304 and return inspected containers', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'b3'.repeat(32);
  let phase: 'running' | 'exited' = 'running';
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('POST', '/containers/vantage-adguard/start', 304, undefined);
  engine.json('POST', '/containers/vantage-adguard/stop', 304, undefined);
  engine.json('POST', '/containers/vantage-adguard/restart', 204, undefined);
  engine.on('GET', '/containers/vantage-adguard/json', ({ res }) => {
    sendJson(res, 200, inspectFixture({ id, name: '/vantage-adguard', status: phase, exitCode: 137, restartCount: 2 }));
  });

  const backend = engine.backend();
  const started = await backend.start('vantage-adguard');
  assert.equal(started.id, id);
  assert.equal(started.name, 'vantage-adguard');
  assert.equal(started.state, 'running');
  assert.equal(started.statusText, '运行中');
  assert.equal(started.restartCount, 2);
  assert.equal(started.startedAt, Date.parse('2026-12-20T08:00:05.987Z'));
  assert.equal(started.createdAt, Date.parse('2026-12-20T08:00:00.123Z'));
  assert.equal(started.command, '/opt/adguardhome/AdGuardHome --no-check-update --work-dir /opt/adguardhome/work');
  assert.equal(started.appId, 'adguard');
  assert.deepEqual(started.labels, { 'vantage.managed': 'true', 'vantage.app': 'adguard-home', 'vantage.instance': 'adguard' });

  phase = 'exited';
  const stopped = await backend.stop('vantage-adguard');
  assert.equal(stopped.state, 'exited');
  assert.equal(stopped.statusText, '已停止（退出码 137）');

  phase = 'running';
  const restarted = await backend.restart('vantage-adguard');
  assert.equal(restarted.state, 'running');

  assert.deepEqual(engine.trace(), [
    'GET /_ping',
    'POST /containers/vantage-adguard/start',
    'GET /containers/vantage-adguard/json',
    'POST /containers/vantage-adguard/stop',
    'GET /containers/vantage-adguard/json',
    'POST /containers/vantage-adguard/restart',
    'GET /containers/vantage-adguard/json',
  ]);
});

test('lifecycle maps not-found, conflict and server errors to typed AppErrors', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('POST', '/containers/ghost/start', 404, { message: 'No such container: ghost' });
  engine.json('POST', '/containers/paused/stop', 409, { message: 'cannot stop container: container is paused' });
  engine.json('POST', '/containers/broken/restart', 500, {
    message: 'Cannot restart container broken: driver failed programming external connectivity: Bind for 0.0.0.0:8080 failed: port is already allocated (password=hunter2)',
  });

  const backend = engine.backend();
  const missing = await expectAppError(backend.start('ghost'), 404, 'DOCKER_NOT_FOUND');
  assert.equal(missing.message, '找不到指定的容器。');
  const conflict = await expectAppError(backend.stop('paused'), 409, 'DOCKER_CONFLICT');
  assert.equal(conflict.message, '容器当前状态不允许停止。');
  const broken = await expectAppError(backend.restart('broken'), 503, 'DOCKER_UNAVAILABLE', '重启容器失败');
  assert.ok(broken.message.includes('port is already allocated'));
  assert.ok(!broken.message.includes('hunter2'));
  assert.ok(broken.message.includes('password=***'));
  assert.equal(engine.calls('GET', '/json').length, 0);
});

test('lifecycle falls back to a fresh snapshot when the follow-up inspect fails', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'c4'.repeat(32);
  serveSnapshot(engine, {
    apiVersion: '1.41',
    containers: [
      {
        Id: id,
        Names: ['/vantage-adguard'],
        Image: 'adguard/adguardhome:latest',
        ImageID: 'sha256:img',
        Command: '#',
        Created: '2026-12-20T08:00:00Z',
        State: 'running',
        Status: 'Up 1 second',
        Ports: [{ PrivatePort: 3000, PublicPort: 8081, Type: 'tcp', IP: '0.0.0.0' }],
        Labels: { 'vantage.instance': 'adguard' },
      },
    ],
  });
  engine.json('POST', `/containers/${id}/start`, 204, undefined);
  engine.json('GET', `/containers/${id}/json`, 500, { message: 'inspect temporarily unavailable' });

  const started = await engine.backend().start(id);
  assert.equal(started.id, id);
  assert.equal(started.name, 'vantage-adguard');
  assert.equal(started.state, 'running');
  assert.equal(started.startedAt, null);
  assert.equal(started.health, 'none');
  assert.equal(started.writableBytes, null);
  assert.ok(engine.requests.some((request) => request.url === '/v1.41/containers/json?all=1&size=1'));
});

test('removeContainer inspects first, passes v=1/v=0 and maps 409 conflicts', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'd5'.repeat(32);
  let conflict = false;
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/containers/vantage-old/json', 200, inspectFixture({ id, name: '/vantage-old' }));
  engine.json('GET', `/containers/${id}/json`, 200, inspectFixture({ id, name: '/vantage-old' }));
  engine.on('DELETE', `/containers/${id}`, ({ res }) => {
    if (conflict) sendJson(res, 409, { message: `You cannot remove a running container ${id}. Stop the container before attempting removal or force remove` });
    else sendJson(res, 204, undefined);
  });

  const backend = engine.backend();
  assert.deepEqual(await backend.removeContainer('vantage-old', true), { id, name: 'vantage-old' });
  assert.deepEqual(await backend.removeContainer(id, false), { id, name: 'vantage-old' });
  const deletes = engine.calls('DELETE', `/containers/${id}`);
  assert.equal(deletes.length, 2);
  assert.equal(deletes[0]!.url, `/v1.41/containers/${id}?v=1`);
  assert.equal(deletes[1]!.url, `/v1.41/containers/${id}?v=0`);

  conflict = true;
  const error = await expectAppError(backend.removeContainer(id, false), 409, 'DOCKER_CONFLICT');
  assert.equal(error.message, '容器正在运行，无法删除；请先停止容器。');
  const missing = await expectAppError(backend.removeContainer('ghost', false), 404, 'DOCKER_NOT_FOUND');
  assert.equal(missing.message, '找不到指定的容器。');
});

// ── Images ──────────────────────────────────────────────────────────────────

test('removeImage inspects the tag, preserves image tags and maps 409/404', async (t) => {
  const engine = await FakeEngine.create(t);
  const tags = ['adguard/adguardhome:latest', 'adguard/adguardhome:v2'];
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/images/adguard/adguardhome%3Alatest/json', 200, { Id: 'sha256:abc123', RepoTags: tags });
  engine.json('DELETE', '/images/adguard/adguardhome%3Alatest', 200, [{ Untagged: tags[0] }, { Deleted: 'sha256:abc123' }]);
  engine.json('GET', '/images/in-use/json', 200, { Id: 'sha256:inuse', RepoTags: ['in-use:latest'] });
  engine.json('DELETE', '/images/in-use', 409, { message: 'conflict: unable to delete in-use (must be forced) - image is referenced in multiple repositories' });
  engine.json('GET', '/images/sha256%3Aabc123/json', 404, { message: 'No such image: sha256:abc123' });

  const backend = engine.backend();
  assert.deepEqual(await backend.removeImage('adguard/adguardhome:latest'), { id: 'sha256:abc123', tags });
  assert.equal(engine.calls('GET', '/json')[0]!.url, '/v1.41/images/adguard/adguardhome%3Alatest/json');
  assert.equal(engine.calls('DELETE', '/adguardhome%3Alatest')[0]!.url, '/v1.41/images/adguard/adguardhome%3Alatest?force=0');

  const conflict = await expectAppError(backend.removeImage('in-use'), 409, 'DOCKER_IMAGE_IN_USE');
  assert.equal(conflict.message, '镜像仍被容器使用或被多个标签引用，无法删除。');
  const missing = await expectAppError(backend.removeImage('sha256:abc123'), 404, 'DOCKER_NOT_FOUND');
  assert.equal(missing.message, '找不到指定的镜像。');
});

test('pruneImages requests a dangling-only prune and maps removal counters', async (t) => {
  const engine = await FakeEngine.create(t);
  let call = 0;
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/prune', ({ res, req }) => {
    call += 1;
    assert.equal(req.query.get('filters'), '{"dangling":["true"]}');
    if (call === 1) {
      sendJson(res, 200, {
        ImagesDeleted: [{ Deleted: 'sha256:a' }, { Untagged: 'old:latest' }, { Deleted: 'sha256:b' }],
        SpaceReclaimed: 4096,
      });
    } else {
      sendJson(res, 200, { ImagesDeleted: null, SpaceReclaimed: 0 });
    }
  });

  const backend = engine.backend();
  assert.deepEqual(await backend.pruneImages(), { removed: 3, reclaimedBytes: 4096 });
  assert.deepEqual(await backend.pruneImages(), { removed: 0, reclaimedBytes: 0 });
  assert.equal(engine.calls('POST', '/images/prune').length, 2);
});

// ── Networks ────────────────────────────────────────────────────────────────

test('createNetwork sends IPAM only when requested and maps the created network', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('POST', '/networks/create', 201, { Id: 'net-123', Warning: '' });
  engine.json('GET', '/networks/net-123', 200, {
    Id: 'net-123',
    Name: 'lab-net',
    Driver: 'bridge',
    Scope: 'local',
    Internal: true,
    Created: '2026-02-03T04:05:06.789Z',
    IPAM: { Driver: 'default', Config: [{ Subnet: '10.20.0.0/24', Gateway: '10.20.0.1' }] },
    Containers: { c1: { Name: 'vantage-a' } },
  });

  const backend = engine.backend();
  const network = await backend.createNetwork({ name: 'lab-net', subnet: '10.20.0.0/24', gateway: '10.20.0.1', internal: true });
  assert.deepEqual(network, {
    id: 'net-123',
    name: 'lab-net',
    driver: 'bridge',
    scope: 'local',
    subnet: '10.20.0.0/24',
    gateway: '10.20.0.1',
    internal: true,
    containers: ['vantage-a'],
    createdAt: Date.parse('2026-02-03T04:05:06.789Z'),
    builtin: false,
  });
  assert.deepEqual(engine.calls('POST', '/networks/create')[0]!.json, {
    Name: 'lab-net',
    Driver: 'bridge',
    Internal: true,
    CheckDuplicate: true,
    IPAM: { Driver: 'default', Config: [{ Subnet: '10.20.0.0/24', Gateway: '10.20.0.1' }] },
  });

  engine.on('POST', '/networks/create', ({ res, req }) => {
    if (req.json.Name === 'plain-net') sendJson(res, 201, { Id: 'net-plain' });
    else sendJson(res, 409, { message: 'network with name lab-net already exists' });
  });
  engine.json('GET', '/networks/net-plain', 500, { message: 'inspect broke' });
  const fallback = await backend.createNetwork({ name: 'plain-net', internal: false });
  const plainBody = engine.calls('POST', '/networks/create')[1]!.json;
  assert.deepEqual(plainBody, { Name: 'plain-net', Driver: 'bridge', Internal: false, CheckDuplicate: true });
  assert.equal(Object.hasOwn(plainBody, 'IPAM'), false);
  assert.equal(fallback.id, 'net-plain');
  assert.equal(fallback.name, 'plain-net');
  assert.equal(fallback.driver, 'bridge');
  assert.equal(fallback.subnet, null);
  assert.equal(fallback.gateway, null);
  assert.equal(fallback.internal, false);
  assert.equal(fallback.builtin, false);
  assert.deepEqual(fallback.containers, []);
  assert.equal(typeof fallback.createdAt, 'number');

  const conflict = await expectAppError(backend.createNetwork({ name: 'lab-net', internal: false }), 409, 'DOCKER_CONFLICT');
  assert.equal(conflict.message, '网络名称 lab-net 已存在。');
});

test('removeNetwork resolves the network, protects built-ins and maps in-use conflicts', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, {
    Id: 'net-apps',
    Name: 'vantage-apps',
    Driver: 'bridge',
    Scope: 'local',
    IPAM: { Config: [{ Subnet: '172.28.0.0/16', Gateway: '172.28.0.1' }] },
    Containers: {},
  });
  engine.json('DELETE', '/networks/net-apps', 204, undefined);
  engine.json('GET', '/networks/bridge', 200, { Id: 'net-bridge', Name: 'bridge', Driver: 'bridge' });
  engine.json('DELETE', '/networks/net-bridge', 204, undefined);
  engine.json('GET', '/networks/busy', 200, { Id: 'net-busy', Name: 'busy', Driver: 'bridge' });
  engine.json('DELETE', '/networks/net-busy', 409, { message: 'network busy has active endpoints' });
  engine.json('GET', '/networks/ingress', 200, { Id: 'net-ingress', Name: 'ingress', Driver: 'bridge' });
  engine.json('DELETE', '/networks/net-ingress', 403, { message: 'ingress is a pre-defined network and cannot be removed' });

  const backend = engine.backend();
  assert.deepEqual(await backend.removeNetwork('vantage-apps'), { id: 'net-apps', name: 'vantage-apps' });
  assert.equal(engine.calls('DELETE', '/networks/net-apps')[0]!.url, '/v1.41/networks/net-apps');

  const builtin = await expectAppError(backend.removeNetwork('bridge'), 409, 'DOCKER_NETWORK_BUILTIN');
  assert.match(builtin.message, /内置网络不能删除/);
  assert.equal(engine.calls('DELETE', '/networks/net-bridge').length, 0);

  const busy = await expectAppError(backend.removeNetwork('busy'), 409, 'DOCKER_NETWORK_IN_USE');
  assert.equal(busy.message, '仍有容器连接到该网络，不能删除。');

  const predefined = await expectAppError(backend.removeNetwork('ingress'), 409, 'DOCKER_NETWORK_BUILTIN');
  assert.match(predefined.message, /预定义/);

  const missing = await expectAppError(backend.removeNetwork('nope'), 404, 'DOCKER_NOT_FOUND');
  assert.equal(missing.message, '找不到指定的网络。');
});

// ── Volumes ─────────────────────────────────────────────────────────────────

test('createVolume checks existence first, maps the created volume and handles conflicts', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/volumes/fresh-vol', 404, { message: 'no such volume' });
  engine.json('GET', '/volumes/taken-vol', 200, { Name: 'taken-vol', Driver: 'local' });
  engine.on('POST', '/volumes/create', ({ res, req }) => {
    if (req.json.Name === 'fresh-vol') {
      sendJson(res, 201, {
        Name: 'fresh-vol',
        Driver: 'local',
        Mountpoint: '/home/u/.local/share/containers/storage/volumes/fresh-vol/_data',
        CreatedAt: '2026-03-04T05:06:07.500000000Z',
        Labels: { team: 'ops' },
        Scope: 'local',
        Options: {},
      });
    } else {
      sendJson(res, 409, { message: 'volume already exists' });
    }
  });

  const backend = engine.backend();
  const created = await backend.createVolume('fresh-vol');
  assert.deepEqual(created, {
    name: 'fresh-vol',
    driver: 'local',
    mountpoint: '/home/u/.local/share/containers/storage/volumes/fresh-vol/_data',
    createdAt: Date.parse('2026-03-04T05:06:07.500Z'),
    labels: { team: 'ops' },
    inUse: false,
    sizeBytes: null,
  });
  assert.deepEqual(engine.calls('POST', '/volumes/create')[0]!.json, { Name: 'fresh-vol', Driver: 'local' });

  const conflict = await expectAppError(backend.createVolume('taken-vol'), 409, 'DOCKER_CONFLICT');
  assert.equal(conflict.message, '存储卷 taken-vol 已存在。');
  assert.equal(engine.calls('POST', '/volumes/create').length, 1);
});

test('removeVolume encodes force=0 and maps in-use and missing volumes', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('DELETE', '/volumes/fresh-vol', 204, undefined);
  engine.json('DELETE', '/volumes/busy-vol', 409, { message: 'volume is in use - [containerid]' });

  const backend = engine.backend();
  assert.deepEqual(await backend.removeVolume('fresh-vol'), { name: 'fresh-vol' });
  assert.equal(engine.calls('DELETE', '/volumes/fresh-vol')[0]!.url, '/v1.41/volumes/fresh-vol?force=0');
  const busy = await expectAppError(backend.removeVolume('busy-vol'), 409, 'DOCKER_VOLUME_IN_USE');
  assert.equal(busy.message, '存储卷正在被容器使用，不能删除。');
  const gone = await expectAppError(backend.removeVolume('gone-vol'), 404, 'DOCKER_NOT_FOUND');
  assert.equal(gone.message, '找不到指定的存储卷。');
});

// ── Input safety, error hygiene & transports ─────────────────────────────────

test('references are encoded as path data and dot segments are rejected before any request', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('DELETE', '/volumes/a%3Fb%3D1%26force%3D1', 204, undefined);
  engine.json('GET', '/containers/x%2F..%2Fy/json', 404, { message: 'No such container' });

  const backend = engine.backend();
  assert.deepEqual(await backend.removeVolume('a?b=1&force=1'), { name: 'a?b=1&force=1' });
  const deleteRequest = engine.calls('DELETE', '/volumes/a%3Fb%3D1%26force%3D1')[0]!;
  assert.equal(deleteRequest.url, '/v1.41/volumes/a%3Fb%3D1%26force%3D1?force=0');
  assert.deepEqual([...deleteRequest.query.keys()], ['force']);
  assert.equal(deleteRequest.query.get('force'), '0');

  const logsError = await expectAppError(backend.logs('x/../y', 10), 404, 'DOCKER_NOT_FOUND');
  assert.equal(logsError.message, '找不到指定的容器。');
  assert.equal(engine.requests.at(-1)!.url, '/v1.41/containers/x%2F..%2Fy/json');

  const before = engine.requests.length;
  for (const bad of ['..', '.', '../escape', 'repo/../escape', 'repo//name', '']) {
    const rejected = await expectAppError(backend.removeImage(bad), 400, 'VALIDATION_ERROR');
    assert.equal(rejected.status, 400);
  }
  assert.equal(engine.requests.length, before);
});

test('daemon error details are clipped and credential-looking fragments are redacted', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('POST', '/containers/svc/start', 500, {
    message: `failed pulling https://alice:hunter2@registry.example/v2/ with password=hunter2&token=abc123 Authorization: Bearer eyJhbGciOi.secret.sig ${'z'.repeat(400)}`,
  });

  const error = await expectAppError(engine.backend().start('svc'), 503, 'DOCKER_UNAVAILABLE', '启动容器失败：');
  for (const secret of ['alice', 'hunter2', 'abc123', 'eyJhbGciOi', '.secret.']) {
    assert.ok(!error.message.includes(secret), `leaked credential fragment ${secret}`);
  }
  assert.ok(error.message.includes('https://***@registry.example/v2/'));
  assert.ok(error.message.includes('password=***'));
  assert.ok(error.message.includes('Authorization: ***'));
  assert.ok(error.message.length <= '启动容器失败：'.length + 201, `message too long: ${error.message.length}`);
});

test('constructor rejects unsupported or malformed endpoints', () => {
  assert.throws(() => new LiveDockerBackend({ host: 'ssh://router', timeoutMs: 1000 }), /unix:\/\/、npipe:\/\/|回环实验端点/);
  assert.throws(() => new LiveDockerBackend({ host: 'unix://relative.sock', timeoutMs: 1000 }), /绝对套接字路径/);
  assert.throws(() => new LiveDockerBackend({ host: 'tcp://user:pass@127.0.0.1:2375', timeoutMs: 1000 }), /内嵌凭据/);
  assert.throws(() => new LiveDockerBackend({ host: 'http://127.0.0.1:2375/v1.47', timeoutMs: 1000 }), /不能包含路径/);
  assert.doesNotThrow(() => new LiveDockerBackend({ host: 'unix:///run/podman/podman.sock', timeoutMs: 1000 }));
  assert.doesNotThrow(() => new LiveDockerBackend({ host: 'npipe:////./pipe/docker_engine', timeoutMs: 1000 }));
});

test('transport supports unix sockets and Windows named pipes', async (t) => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://engine.test');
    const route = url.pathname.replace(/^\/v\d+\.\d+/, '');
    if (req.method === 'GET' && route === '/_ping') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Api-Version': '1.41' });
      res.end('OK');
      return;
    }
    if (req.method === 'GET' && route === '/version') return sendJson(res, 200, PODMAN_VERSION);
    if (req.method === 'GET' && route === '/info') return sendJson(res, 200, { host: { cpus: 2, memTotal: 1024, arch: 'arm64', os: 'linux' } });
    if (req.method === 'GET' && route === '/containers/json') return sendJson(res, 200, []);
    if (req.method === 'GET' && route === '/images/json') return sendJson(res, 200, []);
    if (req.method === 'GET' && route === '/networks') return sendJson(res, 200, []);
    if (req.method === 'GET' && route === '/volumes') return sendJson(res, 200, { Volumes: [] });
    sendJson(res, 404, { message: 'not found' });
  });
  let host: string;
  let socketPath: string;
  if (process.platform === 'win32') {
    const pipeName = `vantage-docker-test-${process.pid}-${Date.now()}`;
    socketPath = `\\\\.\\pipe\\${pipeName}`;
    host = `npipe:////./pipe/${pipeName}`;
  } else {
    socketPath = path.join(os.tmpdir(), `vantage-docker-test-${process.pid}-${Date.now()}.sock`);
    host = `unix://${socketPath}`;
  }
  server.listen(socketPath);
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (process.platform !== 'win32') {
      try {
        unlinkSync(socketPath);
      } catch {
        // Socket already removed.
      }
    }
  });

  const snapshot = await new LiveDockerBackend({ host, timeoutMs: 2000 }).snapshot();
  assert.equal(snapshot.engine.available, true);
  assert.equal(snapshot.engine.engine, 'podman');
  assert.equal(snapshot.engine.endpoint, host);
  assert.equal(snapshot.engine.version, '5.4.2');
  assert.equal(snapshot.engine.cpus, 2);
  assert.equal(snapshot.engine.memoryBytes, 1024);
  assert.equal(snapshot.engine.architecture, 'arm64');
  assert.equal(snapshot.engine.error, null);
});

// ── Phase 2: health, writable layer size, extended specs, standalone image pull ────────────────

test('snapshot parses health from status text or State.Health and maps SizeRw to writableBytes', async (t) => {
  const engine = await FakeEngine.create(t);
  const rows: { state?: unknown; status: string; sizeRw?: unknown; health: string; writableBytes: number | null }[] = [
    { status: 'Up 2 hours (healthy)', sizeRw: 4096, health: 'healthy', writableBytes: 4096 },
    { status: 'Up 1 minute (unhealthy)', sizeRw: 0, health: 'unhealthy', writableBytes: 0 },
    { status: 'Up 10 seconds (health: starting)', sizeRw: 12.9, health: 'starting', writableBytes: 12 },
    { status: 'Up 5 seconds (starting)', sizeRw: -1, health: 'starting', writableBytes: null },
    { status: 'Up 2 hours', sizeRw: '123', health: 'none', writableBytes: null },
    { status: 'Exited (0) 5 minutes ago', health: 'none', writableBytes: null },
    // An explicit State.Health.Status wins over parenthesised text in Status.
    { state: { Status: 'running', Health: { Status: 'unhealthy' } }, status: 'Up 2 hours (healthy)', sizeRw: 7, health: 'unhealthy', writableBytes: 7 },
    { state: { Status: 'running', Health: { Status: 'starting' } }, status: 'Up 5 seconds (healthy)', sizeRw: 8, health: 'starting', writableBytes: 8 },
    { state: { Status: 'running' }, status: 'Up 5 seconds (healthy)', sizeRw: 9, health: 'healthy', writableBytes: 9 },
    { state: { Status: 'running', Health: { Status: 'none' } }, status: 'Up 5 seconds (unhealthy)', health: 'none', writableBytes: null },
    { state: 'running', status: 'Up 5 seconds (unhealthy)', health: 'unhealthy', writableBytes: null },
  ];
  const containers = rows.map((row, index) => ({
    Id: `h${index}`.padEnd(16, '0'),
    Names: [`/health-${index}`],
    Image: 'demo:latest',
    ImageID: 'sha256:demo',
    Command: '',
    Created: '2026-12-01T00:00:00Z',
    State: row.state ?? 'running',
    Status: row.status,
    ...(row.sizeRw !== undefined ? { SizeRw: row.sizeRw } : {}),
    Ports: [],
    Labels: {},
  }));
  serveSnapshot(engine, { containers });

  const snapshot = await engine.backend().snapshot();
  assert.equal(snapshot.engine.available, true);
  assert.equal(snapshot.engine.error, null);
  assert.equal(snapshot.containers.length, rows.length);
  assert.ok(snapshot.containers.every((container) => container.state === 'running'));
  assert.deepEqual(
    snapshot.containers.map((container) => container.health),
    rows.map((row) => row.health),
  );
  assert.deepEqual(
    snapshot.containers.map((container) => container.writableBytes),
    rows.map((row) => row.writableBytes),
  );
  assert.equal(snapshot.containers[0]!.statusText, 'Up 2 hours (healthy)');
  assert.equal(snapshot.containers[5]!.statusText, 'Exited (0) 5 minutes ago');
});

test('snapshot falls back to an unsized container list when size=1 is rejected or malformed', async (t) => {
  const engine = await FakeEngine.create(t);
  let mode: 'reject' | 'garbage' = 'reject';
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/version', 200, PODMAN_VERSION);
  engine.json('GET', '/info', 200, {});
  engine.on('GET', '/containers/json', ({ req, res }) => {
    if (req.query.get('size') === '1') {
      if (mode === 'reject') {
        sendJson(res, 400, { cause: 'unknown query parameter', message: 'size is not supported', response: 400 });
      } else {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('<html>not a list</html>');
      }
      return;
    }
    sendJson(res, 200, [
      {
        Id: 'p1'.repeat(32),
        Names: ['/vantage-podman'],
        Image: 'demo:latest',
        ImageID: 'sha256:demo',
        Command: '',
        Created: '2026-12-01T00:00:00Z',
        State: 'running',
        Status: 'Up 1 minute (healthy)',
        Ports: [],
        Labels: { 'vantage.instance': 'podman' },
      },
    ]);
  });
  engine.json('GET', '/images/json', 200, []);
  engine.json('GET', '/networks', 200, []);
  engine.json('GET', '/volumes', 200, { Volumes: [] });

  const backend = engine.backend();
  const rejected = await backend.snapshot();
  assert.equal(rejected.engine.available, true);
  assert.equal(rejected.engine.error, null);
  assert.equal(rejected.containers.length, 1);
  assert.equal(rejected.containers[0]!.name, 'vantage-podman');
  assert.equal(rejected.containers[0]!.writableBytes, null);
  assert.equal(rejected.containers[0]!.health, 'healthy');
  assert.deepEqual(
    engine.calls('GET', '/containers/json').map((request) => request.url),
    ['/v1.41/containers/json?all=1&size=1', '/v1.41/containers/json?all=1'],
  );

  mode = 'garbage';
  const recovered = await backend.snapshot();
  assert.equal(recovered.engine.available, true);
  assert.equal(recovered.engine.error, null);
  assert.equal(recovered.containers.length, 1);
  assert.equal(recovered.containers[0]!.writableBytes, null);
  assert.deepEqual(
    engine.calls('GET', '/containers/json').map((request) => request.url),
    [
      '/v1.41/containers/json?all=1&size=1',
      '/v1.41/containers/json?all=1',
      '/v1.41/containers/json?all=1&size=1',
      '/v1.41/containers/json?all=1',
    ],
  );
});

test('lifecycle inspect maps State.Health and SizeRw to health and writableBytes', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'b4'.repeat(32);
  let health: string | undefined = 'healthy';
  let sizeRw: number | undefined = 2048;
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('POST', `/containers/${id}/start`, 204, undefined);
  engine.json('POST', `/containers/${id}/stop`, 204, undefined);
  engine.json('POST', `/containers/${id}/restart`, 204, undefined);
  engine.on('GET', `/containers/${id}/json`, ({ res }) => {
    sendJson(res, 200, inspectFixture({ id, name: '/vantage-adguard', status: 'running', health, sizeRw }));
  });

  const backend = engine.backend();
  const started = await backend.start(id);
  assert.equal(started.health, 'healthy');
  assert.equal(started.writableBytes, 2048);

  health = 'unhealthy';
  sizeRw = 4096;
  const stopped = await backend.stop(id);
  assert.equal(stopped.health, 'unhealthy');
  assert.equal(stopped.writableBytes, 4096);

  health = 'starting';
  sizeRw = -5;
  const restarted = await backend.restart(id);
  assert.equal(restarted.health, 'starting');
  assert.equal(restarted.writableBytes, null);

  health = undefined;
  sizeRw = undefined;
  const plain = await backend.start(id);
  assert.equal(plain.health, 'none');
  assert.equal(plain.writableBytes, null);
});

test('createAndStart maps cmd, entrypoint, restart policy, healthcheck and extra networks', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'e2'.repeat(32);
  const spec: ContainerSpec = {
    ...sampleSpec(),
    name: 'vantage-compose-web',
    image: 'ghcr.io/acme/demo:1.2.3',
    command: ['/bin/demo', 'serve', '--port', '3000'],
    entrypoint: ['/usr/local/bin/tini', '--'],
    networks: ['vantage-apps', 'extra-net', 'missing-net', 'extra-net'],
    restartPolicy: 'on-failure',
    healthcheck: {
      test: ['CMD-SHELL', 'curl -fsS http://127.0.0.1:3000/health || exit 1'],
      intervalMs: 30_000,
      timeoutMs: 5_000,
      startPeriodMs: 10_000,
      retries: 3,
    },
  };
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('GET', '/networks/extra-net', 200, { Id: 'net-extra', Name: 'extra-net' });
  engine.json('GET', '/networks/missing-net', 404, { message: 'network missing-net not found' });
  engine.on('POST', '/networks/create', ({ res, req }) => {
    assert.equal(req.json.Name, 'missing-net');
    sendJson(res, 201, { Id: 'net-missing', Warning: '' });
  });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('GET', '/images/ghcr.io/acme/demo%3A1.2.3/json', 200, { Id: 'sha256:demo', RepoTags: ['ghcr.io/acme/demo:1.2.3'], Size: 1000 });
  engine.json('POST', '/containers/create', 201, { Id: id, Warnings: [] });
  engine.json('POST', '/networks/net-extra/connect', 200, '');
  engine.json('POST', '/networks/net-missing/connect', 200, '');
  engine.json('POST', `/containers/${id}/start`, 204, undefined);
  engine.json('GET', `/containers/${id}/json`, 200, inspectFixture({ id, name: '/vantage-compose-web', health: 'starting', sizeRw: 512 }));

  const result = await engine.backend().createAndStart(spec);
  assert.equal(result.id, id);
  assert.equal(result.name, 'vantage-compose-web');
  assert.equal(result.state, 'running');
  assert.equal(result.health, 'starting');
  assert.equal(result.writableBytes, 512);

  assert.deepEqual(engine.trace(), [
    'GET /_ping',
    'GET /networks/vantage-apps',
    'GET /networks/extra-net',
    'GET /networks/missing-net',
    'POST /networks/create',
    'POST /images/create?fromImage=ghcr.io%2Facme%2Fdemo&tag=1.2.3',
    'GET /images/ghcr.io/acme/demo%3A1.2.3/json',
    'POST /containers/create?name=vantage-compose-web',
    'POST /networks/net-extra/connect',
    'POST /networks/net-missing/connect',
    `POST /containers/${id}/start`,
    `GET /containers/${id}/json`,
  ]);

  const createRequest = engine.calls('POST', '/containers/create')[0]!;
  assert.equal(createRequest.query.get('name'), 'vantage-compose-web');
  assert.equal(createRequest.json.Image, 'ghcr.io/acme/demo:1.2.3');
  assert.deepEqual(createRequest.json.Cmd, ['/bin/demo', 'serve', '--port', '3000']);
  assert.deepEqual(createRequest.json.Entrypoint, ['/usr/local/bin/tini', '--']);
  assert.equal(createRequest.json.HostConfig.RestartPolicy.Name, 'on-failure');
  assert.equal(createRequest.json.HostConfig.NetworkMode, 'vantage-apps');
  assert.equal(createRequest.json.HostConfig.Privileged, undefined);
  assert.deepEqual(createRequest.json.Healthcheck, {
    Test: ['CMD-SHELL', 'curl -fsS http://127.0.0.1:3000/health || exit 1'],
    Interval: 30_000_000_000,
    Timeout: 5_000_000_000,
    StartPeriod: 10_000_000_000,
    Retries: 3,
  });

  const networkCreates = engine.calls('POST', '/networks/create');
  assert.equal(networkCreates.length, 1);
  assert.deepEqual(networkCreates[0]!.json, { Name: 'missing-net', Driver: 'bridge', Internal: false, CheckDuplicate: true });
  const connects = engine.calls('POST', '/connect');
  assert.deepEqual(
    connects.map((request) => request.path.replace(/^\/v1\.41/, '')),
    ['/networks/net-extra/connect', '/networks/net-missing/connect'],
  );
  for (const connect of connects) assert.deepEqual(connect.json, { Container: id, EndpointConfig: { Aliases: ['vantage-compose-web'] } });
});

test('createAndStart omits absent optional fields and honours restartPolicy=no', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'e3'.repeat(32);
  const spec: ContainerSpec = {
    ...sampleSpec(),
    name: 'vantage-oneshot',
    image: 'demo:1',
    restartPolicy: 'no',
    healthcheck: { test: ['CMD', '/bin/true'], intervalMs: 1000, timeoutMs: 500, retries: 1 },
  };
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('GET', '/images/demo%3A1/json', 200, { Id: 'sha256:demo', RepoTags: ['demo:1'], Size: 10 });
  engine.json('POST', '/containers/create', 201, { Id: id, Warnings: [] });
  engine.json('POST', `/containers/${id}/start`, 204, undefined);
  engine.json('GET', `/containers/${id}/json`, 200, inspectFixture({ id, name: '/vantage-oneshot' }));

  const result = await engine.backend().createAndStart(spec);
  assert.equal(result.health, 'none');
  assert.equal(result.writableBytes, null);
  const createRequest = engine.calls('POST', '/containers/create')[0]!;
  assert.equal('Cmd' in createRequest.json, false);
  assert.equal('Entrypoint' in createRequest.json, false);
  assert.equal(createRequest.json.HostConfig.RestartPolicy.Name, 'no');
  assert.equal(createRequest.json.HostConfig.NetworkMode, 'vantage-apps');
  assert.deepEqual(createRequest.json.Healthcheck, { Test: ['CMD', '/bin/true'], Interval: 1_000_000_000, Timeout: 500_000_000, Retries: 1 });
  assert.equal('StartPeriod' in createRequest.json.Healthcheck, false);
  assert.equal(engine.calls('POST', '/connect').length, 0);
});

test('createAndStart rolls back the container and throws 503 when connecting an extra network fails', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'e4'.repeat(32);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('GET', '/networks/broken-net', 200, { Id: 'net-broken', Name: 'broken-net' });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('POST', '/containers/create', 201, { Id: id, Warnings: [] });
  engine.json('POST', '/networks/net-broken/connect', 500, { message: 'failed to connect network: password=hunter2 subnet overlap' });
  engine.json('DELETE', `/containers/${id}`, 204, undefined);
  engine.json('POST', `/containers/${id}/start`, 204, undefined);

  const spec: ContainerSpec = { ...sampleSpec(), name: 'vantage-multi', networks: ['vantage-apps', 'broken-net'] };
  const error = await expectAppError(engine.backend().createAndStart(spec), 503, 'DOCKER_UNAVAILABLE', '连接容器网络失败');
  assert.ok(error.message.includes('subnet overlap'));
  assert.ok(!error.message.includes('hunter2'));
  assert.ok(error.message.includes('password=***'));
  assert.equal(engine.calls('DELETE', `/containers/${id}`)[0]!.url, `/v1.41/containers/${id}?force=1&v=0`);
  assert.equal(engine.calls('POST', '/start').length, 0);
  assert.equal(engine.calls('GET', `/containers/${id}/json`).length, 0);
});

test('createAndStart keeps 409 and rolls back when an extra network connect conflicts', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'e5'.repeat(32);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('GET', '/networks/taken-net', 200, { Id: 'net-taken', Name: 'taken-net' });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('POST', '/containers/create', 201, { Id: id, Warnings: [] });
  engine.json('POST', '/networks/net-taken/connect', 409, { message: 'endpoint with name vantage-multi already exists in network taken-net' });
  engine.json('DELETE', `/containers/${id}`, 204, undefined);

  const spec: ContainerSpec = { ...sampleSpec(), name: 'vantage-multi', networks: ['vantage-apps', 'taken-net'] };
  const error = await expectAppError(engine.backend().createAndStart(spec), 409, 'DOCKER_CONFLICT');
  assert.equal(error.message, '容器无法连接到所选网络，可能存在网络冲突。');
  assert.equal(engine.calls('DELETE', `/containers/${id}`)[0]!.url, `/v1.41/containers/${id}?force=1&v=0`);
  assert.equal(engine.calls('POST', '/start').length, 0);
});

test('createAndStart refuses host and none network modes before any engine request', async (t) => {
  const engine = await FakeEngine.create(t);
  const backend = engine.backend();
  for (const network of ['host', 'none']) {
    const error = await expectAppError(backend.createAndStart({ ...sampleSpec(), networks: ['vantage-apps', network] }), 400, 'VALIDATION_ERROR');
    assert.match(error.message, /host 或 none/);
  }
  assert.equal(engine.requests.length, 0);
});

test('createAndStart falls back to a running object with health starting when inspect fails', async (t) => {
  const engine = await FakeEngine.create(t);
  const id = 'e6'.repeat(32);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('GET', '/networks/vantage-apps', 200, { Id: 'net-apps', Name: 'vantage-apps' });
  engine.json('POST', '/images/create', 200, { status: 'Done' });
  engine.json('POST', '/containers/create', 201, { Id: id, Warnings: [] });
  engine.json('POST', `/containers/${id}/start`, 204, undefined);
  engine.json('GET', `/containers/${id}/json`, 500, { message: 'inspect temporarily unavailable' });

  const spec: ContainerSpec = {
    ...sampleSpec(),
    command: ['/bin/demo', 'run'],
    healthcheck: { test: ['CMD', '/bin/true'], intervalMs: 1000, timeoutMs: 500, retries: 2 },
  };
  const result = await engine.backend().createAndStart(spec);
  assert.equal(result.id, id);
  assert.equal(result.state, 'running');
  assert.equal(result.health, 'starting');
  assert.equal(result.writableBytes, null);
  assert.equal(result.command, '/bin/demo run');
  assert.equal(result.appId, 'adguard');
});

test('pullImage streams NDJSON progress with per-layer aggregation, throttling and inspect metadata', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/create', async ({ req, res }) => {
    assert.equal(req.query.get('fromImage'), 'demo');
    assert.equal(req.query.get('tag'), 'latest');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write(
      [
        { status: 'Pulling from library/demo', id: 'latest' },
        { status: 'Pulling fs layer', progressDetail: {}, id: 'aaa' },
        { status: 'Downloading', progressDetail: { current: 60, total: 100 }, id: 'aaa' },
      ]
        .map((line) => `${JSON.stringify(line)}\n`)
        .join(''),
    );
    await delay(130);
    res.write(`${JSON.stringify({ status: 'Downloading', progressDetail: { current: 90, total: 100 }, id: 'bbb' })}\n`);
    res.write(
      [
        { status: 'Pull complete', id: 'aaa' },
        { status: 'Download complete', progressDetail: { current: 100, total: 100 }, id: 'bbb' },
        { status: 'Status: Downloaded newer image for demo:latest' },
      ]
        .map((line) => `${JSON.stringify(line)}\n`)
        .join(''),
    );
    res.end();
  });
  engine.json('GET', '/images/demo%3Alatest/json', 200, { Id: 'sha256:demo', RepoTags: ['demo:latest'], Size: 123_456_789 });

  const events: ImagePullProgress[] = [];
  const result = await engine.backend().pullImage('demo', (progress) => events.push({ ...progress }));

  assert.deepEqual(result, { reference: 'demo:latest', imageId: 'sha256:demo', tags: ['demo:latest'], sizeBytes: 123_456_789 });
  assert.deepEqual(events, [
    { status: 'Pulling from library/demo', current: null, total: null, percent: null },
    { status: 'Pulling fs layer', current: null, total: null, percent: null },
    { status: 'Downloading', current: 60, total: 100, percent: 60 },
    { status: 'Downloading', current: 150, total: 200, percent: 75 },
    { status: 'Pull complete', current: 190, total: 200, percent: 95 },
    { status: 'Download complete', current: 200, total: 200, percent: 100 },
    { status: 'Status: Downloaded newer image for demo:latest', current: 200, total: 200, percent: 100 },
    { status: '镜像拉取完成', current: 200, total: 200, percent: 100 },
  ]);
  assert.deepEqual(engine.trace(), [
    'GET /_ping',
    'POST /images/create?fromImage=demo&tag=latest',
    'GET /images/demo%3Alatest/json',
  ]);
});

test('pullImage coalesces a burst of same-status updates and reports the latest aggregate next window', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/create', async ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    const burst = [
      { status: 'Downloading', progressDetail: { current: 10, total: 100 }, id: 'aaa' },
      { status: 'Downloading', progressDetail: { current: 20, total: 100 }, id: 'aaa' },
      { status: 'Downloading', progressDetail: { current: 30, total: 100 }, id: 'aaa' },
      { status: 'Downloading', progressDetail: { current: 40, total: 100 }, id: 'aaa' },
      { status: 'Downloading', progressDetail: { current: 10, total: 100 }, id: 'bbb' },
      { status: 'Downloading', progressDetail: { current: 60, total: 100 }, id: 'bbb' },
    ];
    res.write(burst.map((line) => `${JSON.stringify(line)}\n`).join(''));
    await delay(130);
    res.write(`${JSON.stringify({ status: 'Downloading', progressDetail: { current: 80, total: 100 }, id: 'aaa' })}\n`);
    res.end();
  });
  engine.json('GET', '/images/demo%3A1/json', 200, { Id: 'sha256:demo1', RepoTags: ['demo:1'], Size: 10 });

  const events: ImagePullProgress[] = [];
  const result = await engine.backend().pullImage('demo:1', (progress) => events.push({ ...progress }));
  assert.equal(result.imageId, 'sha256:demo1');
  assert.equal(result.reference, 'demo:1');
  assert.equal(result.sizeBytes, 10);
  assert.deepEqual(events, [
    { status: 'Downloading', current: 10, total: 100, percent: 10 },
    { status: 'Downloading', current: 140, total: 200, percent: 70 },
    { status: '镜像拉取完成', current: 200, total: 200, percent: 100 },
  ]);
  assert.ok(events.every((event) => event.percent === null || (event.percent >= 0 && event.percent <= 100)));
});

test('pullImage handles Podman stream-style lines and digest references without inspect metadata', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/create', async ({ req, res }) => {
    assert.equal(req.query.get('fromImage'), 'registry.local:5000/team/app@sha256:abcdef');
    assert.equal(req.query.has('tag'), false);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    const lines = [
      { stream: 'Trying to pull registry.local:5000/team/app@sha256:abcdef...\n' },
      { stream: 'Getting image source signatures\n' },
      { stream: 'Copying blob sha256:1111 done\n' },
      { stream: 'Writing manifest to image destination\n' },
    ];
    for (const line of lines) {
      res.write(`${JSON.stringify(line)}\n`);
      await delay(5);
    }
    res.end();
  });
  // No image inspect route on purpose: metadata falls back to null/[] without failing the pull.
  const events: ImagePullProgress[] = [];
  const result = await engine.backend().pullImage('registry.local:5000/team/app@sha256:abcdef', (progress) => events.push({ ...progress }));
  assert.deepEqual(result, { reference: 'registry.local:5000/team/app@sha256:abcdef', imageId: null, tags: [], sizeBytes: null });
  assert.deepEqual(
    events.map((event) => event.status),
    [
      'Trying to pull registry.local:5000/team/app@sha256:abcdef...',
      'Getting image source signatures',
      'Copying blob sha256:1111 done',
      'Writing manifest to image destination',
      '镜像拉取完成',
    ],
  );
  assert.ok(events.every((event) => event.current === null && event.total === null && event.percent === null));
  assert.equal(engine.calls('GET', '/json').length, 1);
});

test('pullImage splits registry ports, tags and digests into safe query parameters', async (t) => {
  const engine = await FakeEngine.create(t);
  const seen: { fromImage: string | null; tag: string | null }[] = [];
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/create', ({ req, res }) => {
    seen.push({ fromImage: req.query.get('fromImage'), tag: req.query.get('tag') });
    sendJson(res, 200, { status: 'Done' });
  });
  engine.json('GET', '/images/registry.local%3A5000/team/app%3Alatest/json', 200, { Id: 'sha256:reg', RepoTags: ['registry.local:5000/team/app:latest'], Size: 42 });
  engine.json('GET', '/images/team/app%3Av2/json', 200, { Id: 'sha256:v2', RepoTags: ['team/app:v2'], Size: 7 });
  engine.json('GET', '/images/team/app%40sha256%3Adeadbeef/json', 404, { message: 'no such image' });

  const backend = engine.backend();
  assert.deepEqual(await backend.pullImage('registry.local:5000/team/app'), {
    reference: 'registry.local:5000/team/app:latest',
    imageId: 'sha256:reg',
    tags: ['registry.local:5000/team/app:latest'],
    sizeBytes: 42,
  });
  assert.deepEqual(await backend.pullImage('team/app:v2'), { reference: 'team/app:v2', imageId: 'sha256:v2', tags: ['team/app:v2'], sizeBytes: 7 });
  assert.deepEqual(await backend.pullImage('team/app@sha256:deadbeef'), { reference: 'team/app@sha256:deadbeef', imageId: null, tags: [], sizeBytes: null });
  assert.deepEqual(seen, [
    { fromImage: 'registry.local:5000/team/app', tag: 'latest' },
    { fromImage: 'team/app', tag: 'v2' },
    { fromImage: 'team/app@sha256:deadbeef', tag: null },
  ]);
  assert.deepEqual(
    engine.calls('GET', '/json').map((request) => request.url),
    [
      '/v1.41/images/registry.local%3A5000/team/app%3Alatest/json',
      '/v1.41/images/team/app%3Av2/json',
      '/v1.41/images/team/app%40sha256%3Adeadbeef/json',
    ],
  );
});

test('pullImage rejects streamed errors with a sanitized 503 and no completion event', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/create', ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write(`${JSON.stringify({ status: 'Pulling fs layer', progressDetail: {}, id: 'aaa' })}\n`);
    const message = 'pull access denied for https://bob:hunter2@registry.example/v2/private, password=hunter2 token: abc123';
    res.write(`${JSON.stringify({ errorDetail: { message }, error: message })}\n`);
    res.end();
  });
  engine.json('GET', '/images/private%3Alatest/json', 200, { Id: 'sha256:should-not-be-inspected' });

  const events: ImagePullProgress[] = [];
  const error = await expectAppError(engine.backend().pullImage('private', (progress) => events.push({ ...progress })), 503, 'DOCKER_UNAVAILABLE', '拉取镜像 private:latest 失败：');
  for (const secret of ['bob', 'hunter2', 'abc123']) assert.ok(!error.message.includes(secret), `leaked ${secret}`);
  assert.ok(error.message.includes('https://***@registry.example/v2/private'));
  assert.ok(error.message.includes('password=***'));
  assert.equal(events.some((event) => event.status === '镜像拉取完成'), false);
  assert.equal(engine.calls('GET', '/json').length, 0);
});

test('pullImage maps HTTP failures to a sanitized 503 AppError', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.json('POST', '/images/create', 500, {
    cause: 'server error',
    message: 'registry https://carol:hunter2@registry.example returned 500 for token=abc123',
    response: 500,
  });

  const events: ImagePullProgress[] = [];
  const error = await expectAppError(engine.backend().pullImage('broken:1', (progress) => events.push({ ...progress })), 503, 'DOCKER_UNAVAILABLE', '拉取镜像 broken:1 失败：');
  for (const secret of ['carol', 'hunter2', 'abc123']) assert.ok(!error.message.includes(secret), `leaked ${secret}`);
  assert.ok(error.message.includes('https://***@registry.example'));
  assert.ok(error.message.includes('token=***'));
  assert.deepEqual(events, []);
  assert.equal(engine.calls('GET', '/json').length, 0);
});

test('pullImage rejects with 503 when the progress stream is interrupted', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  engine.on('POST', '/images/create', async ({ res }) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write(`${JSON.stringify({ status: 'Downloading', progressDetail: { current: 50, total: 100 }, id: 'aaa' })}\n`);
    await delay(15);
    res.destroy();
  });

  const events: ImagePullProgress[] = [];
  const error = await expectAppError(engine.backend().pullImage('interrupted:1', (progress) => events.push({ ...progress })), 503, 'DOCKER_UNAVAILABLE');
  assert.ok(error.message.length > 0);
  assert.equal(events.some((event) => event.status === '镜像拉取完成'), false);
  assert.ok(events.every((event) => event.percent === null || event.percent < 100));
  assert.equal(engine.calls('GET', '/json').length, 0);
});

test('pullImage rejects unsafe references before any request and tolerates throwing observers', async (t) => {
  const engine = await FakeEngine.create(t);
  engine.on('GET', '/_ping', pingHandler('1.41'));
  const rejected = await expectAppError(engine.backend().pullImage('repo/../escape:latest'), 400, 'VALIDATION_ERROR');
  assert.match(rejected.message, /镜像引用格式无效/);
  assert.equal(engine.requests.length, 0);

  engine.on('POST', '/images/create', ({ res }) => sendJson(res, 200, { status: 'Done' }));
  engine.json('GET', '/images/demo%3Alatest/json', 200, { Id: 'sha256:demo', RepoTags: ['demo:latest'], Size: 5 });
  const result = await engine.backend().pullImage('demo', () => {
    throw new Error('observer boom');
  });
  assert.deepEqual(result, { reference: 'demo:latest', imageId: 'sha256:demo', tags: ['demo:latest'], sizeBytes: 5 });
});
