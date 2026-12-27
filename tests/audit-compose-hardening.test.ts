import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startTestApp } from './helpers';
import { AppCenterService } from '../server/apps/service';
import { loadConfig, type AppConfig } from '../server/config';
import { decryptSecret, encryptSecret, isEncryptedSecret, parseDataKey } from '../server/data-crypto';
import { closeDatabase, getKv, openDatabase, setKv, type Db } from '../server/db';
import type { ContainerSpec } from '../server/docker/backend';
import { DemoDockerBackend } from '../server/docker/demo';
import { AppError } from '../server/errors';
import { AsyncMutex } from '../server/mutex';
import { parseComposeYaml, validateComposeDocument } from '../server/stacks/compose';
import { COMPOSE_EXAMPLES } from '../server/stacks/samples';
import { StacksService } from '../server/stacks/service';
import type { AppCenterData, ComposeStack, ComposeStackData, ComposeValidationResult, DockerContainer, DockerData, InstalledApp } from '../shared/types';

const DATA_KEY_HEX = '0123456789abcdef'.repeat(4);
const DATA_KEY_BASE64 = Buffer.from(DATA_KEY_HEX, 'hex').toString('base64');
const STACKS_KEY = 'container.stacks.v1';
const DB_SECRET = 'UnitTest-db-Pass-9f3a7c1e-DO-NOT-LEAK';

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function demoConfig(overrides: Record<string, string> = {}): AppConfig {
  return loadConfig({
    NODE_ENV: 'test',
    VYOS_MODE: 'demo',
    DB_PATH: ':memory:',
    DEMO_SIMULATION: 'false',
    DEMO_SEED_FLOWS: 'false',
    PLUGIN_DIR: path.join(process.cwd(), 'plugins'),
    ...overrides,
  });
}

function tempDatabase(): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-audit-compose-'));
  return { dir, dbPath: path.join(dir, 'vantage.sqlite') };
}

/** Adds an async window after the preflight checks, reproducing the race that the mutex must close. */
class DelayedDemoBackend extends DemoDockerBackend {
  constructor(db: Db, private readonly delayMs = 30) {
    super(db);
  }

  override async createAndStart(spec: ContainerSpec): Promise<DockerContainer> {
    await delay(this.delayMs);
    return super.createAndStart(spec);
  }

  override async stop(reference: string): Promise<DockerContainer> {
    await delay(this.delayMs);
    return super.stop(reference);
  }

  override async restart(reference: string): Promise<DockerContainer> {
    await delay(this.delayMs);
    return super.restart(reference);
  }
}

function stackYaml(password: string, port: number): string {
  return [
    'services:',
    '  db:',
    '    image: postgres:16-alpine',
    '    environment:',
    `      POSTGRES_PASSWORD: "${password}"`,
    '  web:',
    '    image: nginx:1.27-alpine',
    '    environment:',
    `      DB_PASSWORD: "${password}"`,
    `      SESSION_SECRET: "${password}-session"`,
    '    ports:',
    `      - "127.0.0.1:${port}:80"`,
    '',
  ].join('\n');
}

function assertNoPlaintextInDatabase(dbPath: string, secrets: string[]): void {
  for (const suffix of ['', '-wal', '-shm']) {
    const file = `${dbPath}${suffix}`;
    if (!fs.existsSync(file)) continue;
    const bytes = fs.readFileSync(file);
    for (const secret of secrets) {
      assert.equal(bytes.includes(Buffer.from(secret, 'utf8')), false, `${path.basename(file)} 的原始字节不应包含明文密钥。`);
    }
  }
}

function flipFirstBase64UrlChar(text: string): string {
  return (text[0] === 'A' ? 'B' : 'A') + text.slice(1);
}

test('VULN-02 app installs bind to 127.0.0.1 by default, honor explicit bindIp, and reject unsafe addresses', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const center = (await admin.get<AppCenterData>('/apps')).body;
    assert.equal(center.defaultBindIp, '127.0.0.1');
    assert.equal(center.publicHost, null);

    const initial = (await admin.get<DockerData>('/containers')).body;
    const rejectedBindings = ['224.0.0.1', '239.255.255.255', '240.0.0.1', '255.255.255.255', '0.1.2.3', '256.0.0.1', 'not-an-ip', '127.0.0.1:8080', '::1', '10.0.0.1/24', '127.0.0.1;id', ''];
    for (const bindIp of rejectedBindings) {
      const response = await admin.post('/apps/install', { templateId: 'filebrowser', instanceName: 'files-bad', bindIp });
      assert.equal(response.status, 400, `${JSON.stringify(bindIp)} 应被拒绝：${response.text}`);
      assert.equal(response.body.error?.code, 'VALIDATION_ERROR');
    }
    const afterRejected = (await admin.get<DockerData>('/containers')).body;
    assert.equal(afterRejected.containers.length, initial.containers.length, '被拒绝的安装不得创建容器');

    const files = await admin.post<InstalledApp>('/apps/install', { templateId: 'filebrowser', instanceName: 'files' });
    assert.equal(files.status, 200, files.text);
    assert.ok(files.body.ports.length > 0);
    assert.ok(files.body.ports.every((port) => port.hostIp === '127.0.0.1'), '默认安装端口必须绑定 127.0.0.1');
    let docker = (await admin.get<DockerData>('/containers')).body;
    const defaultContainer = docker.containers.find((container) => container.labels['vantage.instance'] === 'files')!;
    assert.ok(defaultContainer.ports.every((port) => port.hostIp === '127.0.0.1'));

    const lan = await admin.post<InstalledApp>('/apps/install', { templateId: 'filebrowser', instanceName: 'files-lan', bindIp: '10.10.10.1', ports: { web: 18082 } });
    assert.equal(lan.status, 200, lan.text);
    assert.ok(lan.body.ports.every((port) => port.hostIp === '10.10.10.1'));
    const wildcard = await admin.post<InstalledApp>('/apps/install', { templateId: 'filebrowser', instanceName: 'files-any', bindIp: '0.0.0.0', ports: { web: 18083 } });
    assert.equal(wildcard.status, 200, wildcard.text);
    assert.ok(wildcard.body.ports.every((port) => port.hostIp === '0.0.0.0'));

    docker = (await admin.get<DockerData>('/containers')).body;
    assert.ok(docker.containers.find((container) => container.labels['vantage.instance'] === 'files-lan')!.ports.every((port) => port.hostIp === '10.10.10.1'));
    assert.ok(docker.containers.find((container) => container.labels['vantage.instance'] === 'files-any')!.ports.every((port) => port.hostIp === '0.0.0.0'));
  } finally {
    await app.close();
  }
});

test('VULN-02 app center exposes configured publicHost/defaultBindIp and uses the configured default for installs', async () => {
  const app = await startTestApp({ CONTAINER_PUBLIC_HOST: 'apps.lab.example', CONTAINER_DEFAULT_BIND_IP: '10.10.10.9' });
  try {
    const admin = await app.login();
    const center = (await admin.get<AppCenterData>('/apps')).body;
    assert.equal(center.publicHost, 'apps.lab.example');
    assert.equal(center.defaultBindIp, '10.10.10.9');
    const installed = await admin.post<InstalledApp>('/apps/install', { templateId: 'filebrowser', instanceName: 'files' });
    assert.equal(installed.status, 200, installed.text);
    assert.ok(installed.body.ports.every((port) => port.hostIp === '10.10.10.9'));
    const docker = (await admin.get<DockerData>('/containers')).body;
    assert.ok(docker.containers.find((container) => container.labels['vantage.instance'] === 'files')!.ports.every((port) => port.hostIp === '10.10.10.9'));
  } finally {
    await app.close();
  }
});

test('VULN-02 Compose parser defaults implicit host ports to loopback and warns on explicit 0.0.0.0', () => {
  const yaml = [
    'services:',
    '  web:',
    '    image: nginx:1.27-alpine',
    '    ports:',
    '      - "8080:80"',
    '      - "0.0.0.0:8081:81"',
    '      - target: 82',
    '        published: 8082',
    '      - target: 83',
    '        published: 8083',
    '        host_ip: "0.0.0.0"',
    '      - "192.168.50.10:8084:84"',
    '      - target: 85',
    '        published: 8085',
    '        host_ip: "10.0.0.8"',
    '      - "5353:53/udp"',
    '',
  ].join('\n');
  const parsed = parseComposeYaml(yaml, 'bind-audit');
  assert.deepEqual(
    parsed.services[0]!.ports.map((port) => [port.hostIp, port.hostPort, port.containerPort, port.protocol]),
    [
      ['127.0.0.1', 8080, 80, 'tcp'],
      ['0.0.0.0', 8081, 81, 'tcp'],
      ['127.0.0.1', 8082, 82, 'tcp'],
      ['0.0.0.0', 8083, 83, 'tcp'],
      ['192.168.50.10', 8084, 84, 'tcp'],
      ['10.0.0.8', 8085, 85, 'tcp'],
      ['127.0.0.1', 5353, 53, 'udp'],
    ],
  );
  const wildcardWarnings = parsed.warnings.filter((warning) => warning.includes('0.0.0.0'));
  assert.equal(wildcardWarnings.length, 2, 'only explicit wildcard bindings produce exposure warnings');
  assert.ok(wildcardWarnings.some((warning) => warning.includes('web') && warning.includes('8081')));
  assert.ok(wildcardWarnings.some((warning) => warning.includes('web') && warning.includes('8083')));
  assert.equal(new Set(parsed.warnings).size, parsed.warnings.length);
  const quiet = parseComposeYaml('services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - "8080:80"\n      - target: 81\n        published: 8081\n', 'bind-audit');
  assert.deepEqual(quiet.warnings, [], 'implicit loopback bindings produce no exposure warning');
  const validated = validateComposeDocument(yaml, 'bind-audit');
  assert.equal(validated.valid, true, validated.error ?? '');
  assert.deepEqual(validated.warnings, parsed.warnings);

  for (const longForm of ['host_ip: "::1"', 'host_ip: "localhost"', 'host_ip: "192.168.1.300"', 'host_ip: "01.2.3.4"']) {
    const invalid = `services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - target: 80\n        published: 8080\n        ${longForm}\n`;
    assert.throws(() => parseComposeYaml(invalid, 'bind-audit'), (error: unknown) => error instanceof AppError && error.code === 'COMPOSE_INVALID');
  }
  for (const shortForm of ['"::1:8080:80"', '"localhost:8080:80"', '"not-an-ip:8080:80"']) {
    const invalid = `services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - ${shortForm}\n`;
    assert.throws(() => parseComposeYaml(invalid, 'bind-audit'), (error: unknown) => error instanceof AppError && error.code === 'COMPOSE_INVALID');
  }
});

test('VULN-02 curated samples bind loopback, password-protect Redis, and reject unchanged placeholders on deploy/redeploy', async () => {
  const examples = new Map(COMPOSE_EXAMPLES.map((example) => [example.id, example]));
  const n8nExample = examples.get('n8n-postgres')!;
  const redisExample = examples.get('redis-stack')!;
  for (const example of COMPOSE_EXAMPLES) {
    const parsed = parseComposeYaml(example.composeYaml, example.id);
    for (const service of parsed.services) {
      for (const port of service.ports) assert.equal(port.hostIp, '127.0.0.1', `${example.id}.${service.name}:${port.hostPort} 必须默认仅监听回环地址`);
    }
    assert.equal(parsed.warnings.some((warning) => warning.includes('0.0.0.0')), false);
  }
  const redis = parseComposeYaml(redisExample.composeYaml, 'redis-stack');
  assert.equal(redis.services[0]!.environment.REDIS_ARGS, '--appendonly yes --requirepass change-this-redis-password');
  assert.deepEqual(redis.services[0]!.ports.map((port) => [port.hostIp, port.hostPort, port.containerPort, port.protocol]), [
    ['127.0.0.1', 6379, 6379, 'tcp'],
    ['127.0.0.1', 8001, 8001, 'tcp'],
  ]);
  const n8n = parseComposeYaml(n8nExample.composeYaml, 'n8n-postgres');
  assert.equal(n8n.services[1]!.name, 'n8n');
  assert.ok(n8n.services[1]!.ports.every((port) => port.hostIp === '127.0.0.1'));

  const app = await startTestApp();
  try {
    const admin = await app.login();
    const validation = await admin.post<ComposeValidationResult>('/stacks/validate', { name: 'redis-stack', composeYaml: redisExample.composeYaml });
    assert.equal(validation.status, 200);
    assert.equal(validation.body.valid, true, validation.body.error ?? '');

    for (const [name, example] of [['n8n-postgres', n8nExample], ['redis-stack', redisExample]] as const) {
      const rejected = await admin.post('/stacks', { name, composeYaml: example.composeYaml });
      assert.equal(rejected.status, 400, rejected.text);
      assert.equal(rejected.body.error?.code, 'VALIDATION_ERROR');
      assert.match(rejected.body.error?.message ?? '', /change-this|占位/);
    }
    assert.deepEqual((await admin.get<ComposeStackData>('/stacks')).body.stacks, []);
    let docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.containers.some((container) => Boolean(container.labels['vantage.stack'])), false, 'rejected samples must not create containers');

    const embedded = 'services:\n  app:\n    image: nginx:1.27-alpine\n    environment:\n      APP_SECRET: prefix-change-this-redis-password-suffix\n';
    const embeddedRejected = await admin.post('/stacks', { name: 'embedded-secret', composeYaml: embedded });
    assert.equal(embeddedRejected.status, 400, embeddedRejected.text);
    assert.equal(embeddedRejected.body.error?.code, 'VALIDATION_ERROR');

    const wildcardYaml = 'services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - "0.0.0.0:18090:80"\n      - "18091:81"\n';
    const wildcardValidation = await admin.post<ComposeValidationResult>('/stacks/validate', { name: 'wild-check', composeYaml: wildcardYaml });
    assert.equal(wildcardValidation.status, 200);
    assert.equal(wildcardValidation.body.valid, true, wildcardValidation.body.error ?? '');
    const exposureWarnings = wildcardValidation.body.warnings.filter((warning) => warning.includes('0.0.0.0'));
    assert.equal(exposureWarnings.length, 1);
    assert.match(exposureWarnings[0]!, /web/);
    assert.match(exposureWarnings[0]!, /18090/);

    const strongPassword = 'UnitTest-Only-n8n-Db-Password-4f1c';
    const safeN8n = n8nExample.composeYaml.replaceAll('change-this-database-password', strongPassword);
    const deployed = await admin.post<ComposeStack>('/stacks', { name: 'n8n-postgres', composeYaml: safeN8n });
    assert.equal(deployed.status, 201, deployed.text);
    assert.equal(deployed.body.status, 'running');
    assert.equal(deployed.body.composeYaml, safeN8n);
    const n8nService = deployed.body.services.find((service) => service.name === 'n8n')!;
    assert.ok(n8nService.ports.length > 0 && n8nService.ports.every((port) => port.hostIp === '127.0.0.1'));
    const originalContainerId = n8nService.containerId!;
    docker = (await admin.get<DockerData>('/containers')).body;
    assert.ok(docker.containers.find((container) => container.id === originalContainerId)!.ports.every((port) => port.hostIp === '127.0.0.1'));

    const rejectedRedeploy = await admin.post('/stacks/n8n-postgres/redeploy', { composeYaml: redisExample.composeYaml });
    assert.equal(rejectedRedeploy.status, 400, rejectedRedeploy.text);
    assert.equal(rejectedRedeploy.body.error?.code, 'VALIDATION_ERROR');
    const stacksAfterRejected = (await admin.get<ComposeStackData>('/stacks')).body.stacks;
    const afterRejected = stacksAfterRejected.find((item) => item.name === 'n8n-postgres')!;
    assert.equal(afterRejected.status, 'running');
    assert.equal(afterRejected.composeYaml, safeN8n);
    assert.equal(afterRejected.services.find((service) => service.name === 'n8n')!.containerId, originalContainerId, '被拒绝的重部署不得拆除正在运行的栈');
    docker = (await admin.get<DockerData>('/containers')).body;
    assert.ok(docker.containers.some((container) => container.id === originalContainerId));

    const down = await admin.post('/stacks/n8n-postgres/down', { removeVolumes: false });
    assert.equal(down.status, 200, down.text);
  } finally {
    await app.close();
  }
});

test('VULN-06 AsyncMutex is FIFO, never overlaps critical sections, and stays usable after errors', async () => {
  const mutex = new AsyncMutex();
  let active = 0;
  let maxActive = 0;
  const events: string[] = [];
  const task = (id: string, ms: number, fail = false): Promise<string> => mutex.exclusive(async () => {
    active += 1;
    maxActive = Math.max(maxActive, active);
    events.push(`start:${id}`);
    try {
      await delay(ms);
      if (fail) throw new Error(`injected:${id}`);
      return id;
    } finally {
      active -= 1;
      events.push(`end:${id}`);
    }
  });
  const results = await Promise.allSettled([task('A', 30, true), task('B', 10), task('C', 5), task('D', 1)]);
  assert.equal(maxActive, 1);
  assert.deepEqual(events, ['start:A', 'end:A', 'start:B', 'end:B', 'start:C', 'end:C', 'start:D', 'end:D']);
  assert.deepEqual(results.map((result) => result.status), ['rejected', 'fulfilled', 'fulfilled', 'fulfilled']);
  assert.equal(results[1]!.status === 'fulfilled' ? results[1]!.value : '', 'B');

  const afterSyncThrow = await Promise.allSettled([
    mutex.exclusive(() => { throw new Error('sync failure'); }),
    mutex.exclusive(() => 'after-sync'),
  ]);
  assert.equal(afterSyncThrow[0]!.status, 'rejected');
  assert.equal(afterSyncThrow[1]!.status, 'fulfilled');
  if (afterSyncThrow[1]!.status === 'fulfilled') assert.equal(afterSyncThrow[1]!.value, 'after-sync');
});

test('VULN-06 StacksService: four concurrent same-name deploys yield one stack and three STACK_EXISTS conflicts', async () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const config = demoConfig();
    const backend = new DelayedDemoBackend(db, 30);
    const service = new StacksService(backend, db, config);
    const yaml = stackYaml('Concurrency-Pass-8b2e', 19094);
    const results = await Promise.allSettled(Array.from({ length: 4 }, () => service.deploy({ name: 'race-stack', composeYaml: yaml })));
    const fulfilled = results.filter((result): result is PromiseFulfilledResult<ComposeStack> => result.status === 'fulfilled');
    const rejected = results.filter((result): result is PromiseRejectedResult => result.status === 'rejected');
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 3);
    for (const result of rejected) {
      const reason: unknown = result.reason;
      assert.ok(reason instanceof AppError);
      assert.equal(reason.status, 409);
      assert.equal(reason.code, 'STACK_EXISTS');
    }
    assert.equal(fulfilled[0]!.value.name, 'race-stack');
    assert.equal(fulfilled[0]!.value.status, 'running');
    const records = JSON.parse(getKv(db, STACKS_KEY)!) as Array<{ name: string; composeYaml: string; lastError: string | null }>;
    assert.equal(records.length, 1);
    assert.equal(records[0]!.name, 'race-stack');
    assert.equal(records[0]!.lastError, null);
    assert.equal(isEncryptedSecret(records[0]!.composeYaml), false, '未配置密钥时保持兼容的明文存储');
    const snapshot = await backend.snapshot();
    const raceContainers = snapshot.containers.filter((container) => container.labels['vantage.stack'] === 'race-stack');
    assert.deepEqual(raceContainers.map((container) => container.name).sort(), ['vantage-stack-race-stack-db', 'vantage-stack-race-stack-web'], '一个栈的每个服务只创建一次');
  } finally {
    closeDatabase(db);
  }
});

test('VULN-06 StacksService: redeploy, lifecycle and down run as serialized critical sections', async () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const backend = new DelayedDemoBackend(db, 25);
    const service = new StacksService(backend, db, demoConfig());
    const firstYaml = stackYaml('Serialization-Pass-One-001', 19095);
    const secondYaml = stackYaml('Serialization-Pass-Two-002', 19096);
    const initial = await service.deploy({ name: 'serial-stack', composeYaml: firstYaml });
    assert.equal(initial.status, 'running');

    const [redeployed, restarted, down] = await Promise.all([
      service.redeploy('serial-stack', { description: 'second generation', composeYaml: secondYaml }),
      service.lifecycle('serial-stack', 'restart'),
      service.down('serial-stack', { removeVolumes: false }),
    ]);
    assert.equal(redeployed.status, 'running');
    assert.equal(redeployed.description, 'second generation');
    assert.equal(redeployed.composeYaml, secondYaml);
    assert.equal(redeployed.services.find((item) => item.name === 'web')!.ports[0]!.hostPort, 19096);
    assert.equal(restarted.status, 'running');
    assert.deepEqual(down, { removed: true, name: 'serial-stack', volumesRemoved: [] });
    assert.deepEqual((await service.list()).stacks, []);
    assert.deepEqual(JSON.parse(getKv(db, STACKS_KEY)!), []);
    const snapshot = await backend.snapshot();
    assert.equal(snapshot.containers.some((container) => container.labels['vantage.stack'] === 'serial-stack'), false);

    const after = await service.deploy({ name: 'after-stack', composeYaml: firstYaml });
    assert.equal(after.status, 'running');
    assert.equal((await service.list()).stacks.length, 1);
  } finally {
    closeDatabase(db);
  }
});

test('VULN-06 Stacks API: four parallel POST /stacks requests return one 201, three 409 STACK_EXISTS and one stored record', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const yaml = stackYaml('Api-Race-Pass-3c7d', 19097);
    const responses = await Promise.all(Array.from({ length: 4 }, () => admin.post('/stacks', { name: 'api-race', composeYaml: yaml })));
    assert.deepEqual(responses.map((response) => response.status).sort((a, b) => a - b), [201, 409, 409, 409]);
    for (const response of responses.filter((item) => item.status === 409)) assert.equal(response.body.error?.code, 'STACK_EXISTS');
    assert.equal(responses.find((response) => response.status === 201)!.body.composeYaml, yaml);
    const records = JSON.parse(getKv(app.application.db, STACKS_KEY)!) as Array<{ name: string }>;
    assert.deepEqual(records.map((record) => record.name), ['api-race']);
  } finally {
    await app.close();
  }
});

test('VULN-06 AppCenterService: concurrent installs of one instance create one container and reject duplicates', async () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const config = demoConfig();
    const backend = new DelayedDemoBackend(db, 30);
    const service = new AppCenterService(backend, config);
    const results = await Promise.allSettled(Array.from({ length: 3 }, () => service.install({ templateId: 'filebrowser', instanceName: 'files' })));
    const fulfilled = results.filter((result): result is PromiseFulfilledResult<InstalledApp> => result.status === 'fulfilled');
    const rejected = results.filter((result): result is PromiseRejectedResult => result.status === 'rejected');
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 2);
    for (const result of rejected) {
      const reason: unknown = result.reason;
      assert.ok(reason instanceof AppError);
      assert.equal(reason.status, 409);
      assert.equal(reason.code, 'APP_INSTANCE_EXISTS');
    }
    assert.equal(fulfilled[0]!.value.id, 'files');
    assert.ok(fulfilled[0]!.value.ports.every((port) => port.hostIp === '127.0.0.1'));
    const snapshot = await backend.snapshot();
    assert.equal(snapshot.containers.filter((container) => container.labels['vantage.app'] === 'filebrowser' && container.labels['vantage.instance'] === 'files').length, 1);
  } finally {
    closeDatabase(db);
  }
});

test('VULN-06 AppCenterService: concurrent installs racing for one host port leave exactly one winner', async () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const config = demoConfig();
    const backend = new DelayedDemoBackend(db, 30);
    const service = new AppCenterService(backend, config);
    const names = ['files-a', 'files-b', 'files-c', 'files-d'];
    const results = await Promise.allSettled(names.map((instanceName) => service.install({ templateId: 'filebrowser', instanceName })));
    const fulfilled = results.filter((result): result is PromiseFulfilledResult<InstalledApp> => result.status === 'fulfilled');
    const rejected = results.filter((result): result is PromiseRejectedResult => result.status === 'rejected');
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 3);
    for (const result of rejected) {
      const reason: unknown = result.reason;
      assert.ok(reason instanceof AppError);
      assert.equal(reason.status, 409);
      assert.equal(reason.code, 'APP_PORT_CONFLICT');
    }
    assert.ok(names.includes(fulfilled[0]!.value.id));
    const snapshot = await backend.snapshot();
    assert.equal(snapshot.containers.filter((container) => container.labels['vantage.app'] === 'filebrowser' && names.includes(container.labels['vantage.instance'] ?? '')).length, 1);
    const published = snapshot.containers.flatMap((container) => container.ports.map((port) => `${port.protocol}:${port.hostPort}`));
    assert.equal(new Set(published).size, published.length, '串行安装后不得出现重复的主机端口绑定');
  } finally {
    closeDatabase(db);
  }
});

test('VULN-06 AppCenterService: appAction, uninstall and generic removal are serialized and still stop running containers first', async () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const backend = new DelayedDemoBackend(db, 20);
    const service = new AppCenterService(backend, demoConfig());
    const first = await service.install({ templateId: 'filebrowser', instanceName: 'files-act', ports: { web: 18095 } });
    assert.equal(first.status, 'running');
    const [stopped, removed] = await Promise.all([
      service.appAction('files-act', 'stop'),
      service.uninstall('files-act', false),
    ]);
    assert.equal(stopped.status, 'exited');
    assert.equal(stopped.id, 'files-act');
    assert.equal(removed.removed.id, 'files-act');
    assert.equal(removed.volumesRemoved, false);
    let snapshot = await backend.snapshot();
    assert.equal(snapshot.containers.some((container) => container.labels['vantage.instance'] === 'files-act'), false);

    const second = await service.install({ templateId: 'filebrowser', instanceName: 'files-gen', ports: { web: 18096 } });
    assert.equal(second.status, 'running');
    const [restarted, genericRemoved] = await Promise.all([
      service.appAction('files-gen', 'restart'),
      service.removeContainer('vantage-files-gen', false),
    ]);
    assert.equal(restarted.status, 'running');
    assert.equal(genericRemoved.name, 'vantage-files-gen');
    snapshot = await backend.snapshot();
    assert.equal(snapshot.containers.some((container) => container.labels['vantage.instance'] === 'files-gen'), false);

    const third = await service.install({ templateId: 'filebrowser', instanceName: 'files-last', ports: { web: 18097 } });
    assert.equal(third.status, 'running');
  } finally {
    closeDatabase(db);
  }
});

test('VULN-03 data crypto: key formats, AES-256-GCM round trips and authenticated failures', () => {
  const rawKey = Buffer.from(DATA_KEY_HEX, 'hex');
  const parsedHex = parseDataKey(DATA_KEY_HEX);
  assert.ok(parsedHex);
  assert.equal(parsedHex.length, 32);
  assert.deepEqual(parsedHex, rawKey);
  assert.deepEqual(parseDataKey(DATA_KEY_HEX.toUpperCase()), rawKey);
  assert.equal(DATA_KEY_BASE64.length, 44);
  assert.deepEqual(parseDataKey(DATA_KEY_BASE64), rawKey);
  assert.deepEqual(parseDataKey(rawKey.toString('base64url')), rawKey);
  assert.equal(parseDataKey(null), null);
  assert.equal(parseDataKey(undefined), null);

  const passphrase = 'vantage-unit-test-only-passphrase-2026';
  const derived = parseDataKey(passphrase);
  assert.ok(derived);
  assert.equal(derived.length, 32);
  assert.notDeepEqual(derived, rawKey);
  assert.deepEqual(parseDataKey(passphrase), derived, 'passphrase derivation is deterministic');
  const sixteen = parseDataKey('sixteen-chars-ok');
  assert.ok(sixteen && sixteen.length === 32);
  for (const malformed of ['short-key-12345', 'too-short', '', '   ']) {
    assert.throws(() => parseDataKey(malformed), /VANTAGE_DATA_KEY/);
  }

  const secret = 'POSTGRES_PASSWORD: s3cr3t-单元测试-π\nline2';
  const encrypted = encryptSecret(secret, parsedHex);
  assert.equal(isEncryptedSecret(encrypted), true);
  assert.equal(isEncryptedSecret(secret), false);
  assert.match(encrypted, /^enc:v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]*$/);
  assert.equal(encrypted.includes('s3cr3t'), false);
  const encryptedAgain = encryptSecret(secret, parsedHex);
  assert.notEqual(encryptedAgain, encrypted, 'each encryption uses a fresh IV');
  assert.equal(decryptSecret(encrypted, parsedHex), secret);
  assert.equal(decryptSecret(encryptedAgain, parsedHex), secret);
  assert.equal(decryptSecret(encryptSecret('', parsedHex), parsedHex), '');
  assert.equal(decryptSecret(encryptSecret(secret, derived), derived), secret);
  assert.equal(decryptSecret(encryptSecret(secret, parseDataKey(DATA_KEY_BASE64)!), parsedHex), secret);

  assert.throws(() => decryptSecret(encrypted, null), /VANTAGE_DATA_KEY/);
  assert.throws(() => decryptSecret(encrypted, parseDataKey('another-unit-test-passphrase-2026')!), /VANTAGE_DATA_KEY/);
  const parts = encrypted.split(':');
  assert.equal(parts.length, 5);
  const withIvTampered = [parts[0], parts[1], flipFirstBase64UrlChar(parts[2]!), parts[3], parts[4]].join(':');
  const withTagTampered = [parts[0], parts[1], parts[2], flipFirstBase64UrlChar(parts[3]!), parts[4]].join(':');
  const withCiphertextTampered = [parts[0], parts[1], parts[2], parts[3], flipFirstBase64UrlChar(parts[4]!)].join(':');
  for (const tampered of [withIvTampered, withTagTampered, withCiphertextTampered]) {
    assert.throws(() => decryptSecret(tampered, parsedHex), /VANTAGE_DATA_KEY/);
  }
  assert.throws(() => decryptSecret(secret, parsedHex), /无法解密/, '明文不得被当作密文回退接受');
  assert.throws(() => decryptSecret('enc:v1:bad', parsedHex), /无法解密/);
});

test('VULN-03 StacksService encrypts composeYaml at rest, round-trips in memory, and fails closed without the right key', async () => {
  const { dir, dbPath } = tempDatabase();
  const db = openDatabase({ dbPath });
  try {
    const config = demoConfig({ DB_PATH: dbPath, DATA_DIR: dir, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const backend = new DemoDockerBackend(db);
    const service = new StacksService(backend, db, config);
    const yaml = stackYaml(DB_SECRET, 19090);
    const deployed = await service.deploy({ name: 'encrypted-stack', description: 'encrypted at rest', composeYaml: yaml });
    assert.equal(deployed.composeYaml, yaml, 'authorized in-memory reads keep the plaintext Compose document');

    const raw = getKv(db, STACKS_KEY)!;
    const persisted = JSON.parse(raw) as Array<Record<string, unknown>>;
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0]!.name, 'encrypted-stack');
    assert.equal(persisted[0]!.description, 'encrypted at rest');
    const ciphertext = persisted[0]!.composeYaml;
    assert.equal(typeof ciphertext, 'string');
    assert.equal(isEncryptedSecret(ciphertext as string), true);
    assert.equal(raw.includes(DB_SECRET), false);
    assert.equal(raw.includes(`${DB_SECRET}-session`), false);
    assert.equal(raw.includes('POSTGRES_PASSWORD'), false, 'the whole Compose YAML is encrypted, not only selected values');
    assert.deepEqual(decryptSecret(ciphertext as string, parseDataKey(DATA_KEY_HEX)!), yaml);

    assertNoPlaintextInDatabase(dbPath, [DB_SECRET, `${DB_SECRET}-session`]);
    assert.equal((await service.get('encrypted-stack')).composeYaml, yaml);
    assert.equal((await service.list()).stacks[0]!.composeYaml, yaml);

    const reloaded = new StacksService(new DemoDockerBackend(db), db, config);
    assert.equal((await reloaded.get('encrypted-stack')).composeYaml, yaml);

    assert.throws(() => new StacksService(new DemoDockerBackend(db), db, demoConfig({ DB_PATH: dbPath, DATA_DIR: dir })), /VANTAGE_DATA_KEY/, '缺少密钥时必须报错而不是返回空栈列表或明文');
    const wrongKeyHex = 'fedcba9876543210'.repeat(4);
    assert.throws(() => new StacksService(new DemoDockerBackend(db), db, demoConfig({ DB_PATH: dbPath, DATA_DIR: dir, VANTAGE_DATA_KEY: wrongKeyHex })), /VANTAGE_DATA_KEY/);

    const storedCopy = JSON.parse(raw) as Array<{ composeYaml: string }>;
    const cipherParts = storedCopy[0]!.composeYaml.split(':');
    cipherParts[4] = flipFirstBase64UrlChar(cipherParts[4]!);
    setKv(db, STACKS_KEY, JSON.stringify([{ ...storedCopy[0], composeYaml: cipherParts.join(':') }]));
    assert.throws(() => new StacksService(new DemoDockerBackend(db), db, config), /VANTAGE_DATA_KEY/, '被篡改的密文不得回退为明文或静默丢栈');

    closeDatabase(db);
    assertNoPlaintextInDatabase(dbPath, [DB_SECRET, `${DB_SECRET}-session`]);
  } finally {
    closeDatabase(db);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('VULN-03 legacy plaintext stacks load with a key, upgrade on first save, and stay compatible without a key', async () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const legacySecret = 'Legacy-Plaintext-Pass-81c2';
    const legacyYaml = stackYaml(legacySecret, 19091);
    const legacyRaw = JSON.stringify([{ name: 'legacy-stack', description: 'legacy', composeYaml: legacyYaml, createdAt: 1, updatedAt: 1, lastError: null }]);
    setKv(db, STACKS_KEY, legacyRaw);
    const keyedConfig = demoConfig({ VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const keyed = new StacksService(new DemoDockerBackend(db), db, keyedConfig);
    assert.equal((await keyed.get('legacy-stack')).composeYaml, legacyYaml);
    assert.equal(getKv(db, STACKS_KEY), legacyRaw, '读取历史明文不会在加载时改写；首次保存才升级');

    const newSecret = 'New-Stack-Pass-4dfa';
    const newYaml = stackYaml(newSecret, 19092);
    await keyed.deploy({ name: 'new-stack', composeYaml: newYaml });
    const upgradedRaw = getKv(db, STACKS_KEY)!;
    assert.equal(upgradedRaw.includes(legacySecret), false);
    assert.equal(upgradedRaw.includes(newSecret), false);
    const records = JSON.parse(upgradedRaw) as Array<{ name: string; composeYaml: string }>;
    assert.equal(records.length, 2);
    assert.ok(records.every((record) => isEncryptedSecret(record.composeYaml)));
    assert.equal((await keyed.get('legacy-stack')).composeYaml, legacyYaml);
    assert.equal((await keyed.get('new-stack')).composeYaml, newYaml);

    const reloaded = new StacksService(new DemoDockerBackend(db), db, keyedConfig);
    assert.equal((await reloaded.get('legacy-stack')).composeYaml, legacyYaml);
    assert.equal((await reloaded.get('new-stack')).composeYaml, newYaml);
    assert.throws(() => new StacksService(new DemoDockerBackend(db), db, demoConfig()), /VANTAGE_DATA_KEY/);
  } finally {
    closeDatabase(db);
  }

  const plainDb = openDatabase({ dbPath: ':memory:' });
  try {
    const config = demoConfig();
    assert.throws(() => new StacksService(new DemoDockerBackend(plainDb), plainDb, demoConfig({ VANTAGE_DATA_KEY: 'too-short' })), /VANTAGE_DATA_KEY/);
    const service = new StacksService(new DemoDockerBackend(plainDb), plainDb, config);
    const plainSecret = 'Plaintext-Mode-Pass-7a1b';
    const yaml = stackYaml(plainSecret, 19093);
    await service.deploy({ name: 'plain-stack', composeYaml: yaml });
    const raw = getKv(plainDb, STACKS_KEY)!;
    assert.equal(isEncryptedSecret((JSON.parse(raw) as Array<{ composeYaml: string }>)[0]!.composeYaml), false);
    assert.ok(raw.includes(plainSecret), '未配置密钥时保留兼容的明文存储');
    const reloaded = new StacksService(new DemoDockerBackend(plainDb), plainDb, config);
    assert.equal((await reloaded.get('plain-stack')).composeYaml, yaml);
  } finally {
    closeDatabase(plainDb);
  }
});

test('VULN-03 encrypted stacks through the API never expose plaintext secrets in raw SQLite or WAL bytes', async () => {
  const { dir, dbPath } = tempDatabase();
  try {
    const app = await startTestApp({ DB_PATH: dbPath, DATA_DIR: dir, VANTAGE_DATA_KEY: DATA_KEY_BASE64 });
    try {
      const admin = await app.login();
      const apiSecret = 'Api-Encrypted-Db-Pass-5e8c-ONLY-TEST';
      const yaml = stackYaml(apiSecret, 19098);
      const deployed = await admin.post<ComposeStack>('/stacks', { name: 'api-encrypted', composeYaml: yaml });
      assert.equal(deployed.status, 201, deployed.text);
      assert.equal(deployed.body.composeYaml, yaml);

      const raw = getKv(app.application.db, STACKS_KEY)!;
      const persisted = JSON.parse(raw) as Array<{ composeYaml: string }>;
      assert.equal(isEncryptedSecret(persisted[0]!.composeYaml), true);
      assert.equal(raw.includes(apiSecret), false);
      assertNoPlaintextInDatabase(dbPath, [apiSecret, `${apiSecret}-session`]);
      const listed = await admin.get<ComposeStackData>('/stacks');
      assert.equal(listed.status, 200);
      assert.equal(listed.body.stacks.find((stack) => stack.name === 'api-encrypted')!.composeYaml, yaml);
    } finally {
      await app.close();
    }
    assertNoPlaintextInDatabase(dbPath, ['Api-Encrypted-Db-Pass-5e8c-ONLY-TEST', 'Api-Encrypted-Db-Pass-5e8c-ONLY-TEST-session']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
