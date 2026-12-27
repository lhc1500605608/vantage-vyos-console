import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, type TestClient } from './helpers';
import { parseComposeYaml } from '../server/stacks/compose';
import { COMPOSE_EXAMPLES } from '../server/stacks/samples';
import { AppError } from '../server/errors';
import type { AppCenterData, ComposeStack, ComposeStackData, ComposeValidationResult, DockerData, ImagePullJob } from '../shared/types';

function remove(client: TestClient, pathName: string, body: unknown = {}): Promise<{ status: number; body: any; text: string }> {
  return client.request(pathName, { method: 'DELETE', body });
}

const STACK_YAML = `services:
  db:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: sample-db-password-change-me
      POSTGRES_DB: app
    volumes:
      - db_data:/var/lib/postgresql/data
    networks: [backend]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U app -d app"]
      interval: 10s
      timeout: 5s
      retries: 4
      start_period: 8s
  web:
    image: nginx:1.27-alpine
    depends_on: [db]
    restart: unless-stopped
    ports:
      - "127.0.0.1:18080:80"
    volumes:
      - web_data:/usr/share/nginx/html
    networks: [backend]
    command: "nginx -g 'daemon off;'"
networks:
  backend:
    internal: true
volumes:
  db_data: {}
  web_data: {}
`;

function invalidCompose(yaml: string, pattern: RegExp): void {
  assert.throws(() => parseComposeYaml(yaml, 'safety-test'), (error: unknown) => error instanceof AppError && error.code === 'COMPOSE_INVALID' && pattern.test(error.message));
}

test('Compose parser: curated examples, dependency order, health normalization and safe-subset rejections', () => {
  assert.ok(COMPOSE_EXAMPLES.length >= 3);
  for (const example of COMPOSE_EXAMPLES) {
    const parsed = parseComposeYaml(example.composeYaml, example.id);
    assert.ok(parsed.services.length >= 1);
    assert.equal(parsed.name, example.id);
  }
  const n8n = parseComposeYaml(COMPOSE_EXAMPLES[0]!.composeYaml, 'n8n-postgres');
  assert.deepEqual(n8n.services.map((service) => service.name), ['postgres', 'n8n'], 'dependencies start before dependents');
  assert.deepEqual(n8n.services[0]!.environment, { POSTGRES_USER: 'n8n', POSTGRES_PASSWORD: 'change-this-database-password', POSTGRES_DB: 'n8n', TZ: 'Asia/Shanghai' });
  assert.deepEqual(n8n.services[0]!.healthcheck, { test: ['CMD-SHELL', 'pg_isready -U n8n -d n8n'], intervalMs: 10_000, timeoutMs: 5000, startPeriodMs: 15_000, retries: 5 });
  assert.deepEqual(n8n.networks, [{ name: 'automation', internal: false }]);
  assert.deepEqual(new Set(n8n.volumes), new Set(['postgres_data', 'n8n_data']));

  const stack = parseComposeYaml(STACK_YAML, 'lab-stack');
  assert.deepEqual(stack.services.map((service) => service.name), ['db', 'web']);
  assert.deepEqual(stack.services[1]!.ports, [{ hostIp: '127.0.0.1', hostPort: 18080, containerPort: 80, protocol: 'tcp' }]);
  assert.deepEqual(stack.services[1]!.command, ['/bin/sh', '-c', "nginx -g 'daemon off;'"]);
  assert.equal(stack.services[0]!.restart, 'unless-stopped');
  assert.deepEqual(stack.networks, [{ name: 'backend', internal: true }]);
  assert.deepEqual(stack.volumes, ['db_data', 'web_data']);

  invalidCompose(STACK_YAML.replace('restart: unless-stopped\n    environment:', 'privileged: true\n    environment:'), /privileged/i);
  invalidCompose(STACK_YAML.replace('depends_on: [db]', 'depends_on: [db]\n    network_mode: host'), /network_mode/);
  invalidCompose(STACK_YAML.replace('depends_on: [db]', 'depends_on: [db]\n    pid: host'), /pid/);
  invalidCompose(STACK_YAML.replace('depends_on: [db]', 'depends_on: [db]\n    cap_add: [NET_ADMIN]'), /cap_add/);
  invalidCompose(STACK_YAML.replace('depends_on: [db]', 'depends_on: [db]\n    devices: ["/dev/net/tun:/dev/net/tun"]'), /devices/);
  invalidCompose(STACK_YAML.replace('depends_on: [db]', 'depends_on: [db]\n    volumes_from: [db]'), /volumes_from/);
  invalidCompose(STACK_YAML.replace('depends_on: [db]', 'depends_on: [db]\n    build: .'), /build/);
  invalidCompose(STACK_YAML.replace('      - web_data:/usr/share/nginx/html', '      - ./html:/usr/share/nginx/html'), /bind|命名卷/);
  invalidCompose(STACK_YAML.replace('  backend:\n    internal: true', '  backend:\n    external: true'), /不支持字段 external/);
  invalidCompose(STACK_YAML.replace('    internal: true', '    driver: macvlan'), /bridge 驱动/);
  invalidCompose('services:\n  a:\n    image: redis:7-alpine\n    depends_on: [b]\n  b:\n    image: redis:7-alpine\n    depends_on: [a]\n', /循环依赖/);
  invalidCompose(`${STACK_YAML}\nconfigs:\n  secret:\n    file: /etc/passwd\n`, /顶层不支持字段 configs/);
  invalidCompose(STACK_YAML.replace('  web_data: {}', '  web_data:\n    driver_opts:\n      type: none\n      device: /etc'), /driver_opts/);
  invalidCompose(STACK_YAML.replace('    depends_on: [db]', '    depends_on: [ghost]'), /不存在的服务 ghost/);
  invalidCompose(STACK_YAML.replace('      - db_data:/var/lib/postgresql/data', '      - ../escape:/var/lib/postgresql/data'), /命名卷|bind/);
  invalidCompose(STACK_YAML.replace('      - "127.0.0.1:18080:80"', '      - "127.0.0.1:18080:80"\n      - "18080:81"'), /重复绑定/);
  invalidCompose(STACK_YAML.replace('      - "127.0.0.1:18080:80"', '      - "127.0.0.1:70000:80"'), /1–65535/);
  const small = parseComposeYaml('services:\n  one:\n    image: redis:7-alpine\n', 'small-stack');
  assert.equal(small.networks[0]!.name, 'default');
  assert.equal(small.services[0]!.image, 'redis:7-alpine');
});

test('Docker store: catalog image readiness, direct image pull jobs, progress, usage accounting and health states', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    const center = (await admin.get<AppCenterData>('/apps')).body;
    assert.equal(center.catalog.length, 7);
    assert.ok(center.catalog.every((template) => template.imagePresent && (template.imageSizeBytes ?? 0) > 0));
    assert.equal(center.installed.find((item) => item.id === 'adguard')!.health, 'healthy');
    assert.equal(center.installed.find((item) => item.id === 'nginx-proxy')!.health, 'none');

    const initial = (await admin.get<DockerData>('/containers')).body;
    assert.equal(initial.usage.volumesSizeKnown, true);
    assert.equal(initial.usage.containersWritableKnown, true);
    assert.equal(initial.usage.totalBytes, initial.usage.imagesBytes + initial.usage.volumesBytes + initial.usage.containersWritableBytes);
    assert.ok(initial.usage.imagesBytes > 0 && initial.usage.volumesBytes > 0 && initial.usage.containersWritableBytes > 0);
    assert.ok(initial.usage.reclaimableImagesBytes > 0);
    assert.equal(initial.containers.find((item) => item.name === 'vantage-adguard')!.health, 'healthy');
    assert.ok((initial.containers.find((item) => item.name === 'vantage-adguard')!.writableBytes ?? 0) > 0);
    const adguard = initial.containers.find((item) => item.name === 'vantage-adguard')!;
    assert.equal((await operator.post(`/containers/${adguard.id}/stop`, {})).body.health, 'none');
    assert.equal((await operator.post(`/containers/${adguard.id}/start`, {})).body.health, 'healthy');

    assert.equal((await operator.post('/images/pull', { reference: 'redis:7-alpine' })).status, 403);
    assert.equal((await viewer.post('/images/pull', { reference: 'redis:7-alpine' })).status, 403);
    assert.equal((await viewer.get('/images/pulls')).status, 403);
    assert.equal((await admin.post('/images/pull', { reference: 'INVALID UPPERCASE' })).status, 400);
    assert.equal((await admin.post('/images/pull', { reference: 'nginx; rm -rf /' })).status, 400);
    assert.equal((await admin.post('/images/pull', { reference: 'redis:7-alpine', extra: true })).status, 400);
    assert.equal((await admin.post('/images/pull', { reference: '' })).status, 400);
    const started = await admin.post<ImagePullJob>('/images/pull', { reference: 'redis:7-alpine' });
    assert.equal(started.status, 202, started.text);
    assert.equal(started.body.reference, 'redis:7-alpine');
    assert.equal(started.body.simulated, true);
    const again = await admin.post<ImagePullJob>('/images/pull', { reference: 'redis:7-alpine' });
    assert.equal(again.body.id, started.body.id, 'an active identical pull is coalesced');
    let job = started.body;
    const deadline = Date.now() + 5000;
    while (job.status !== 'done' && job.status !== 'error' && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 55));
      job = (await operator.get<ImagePullJob>(`/images/pulls/${encodeURIComponent(job.id)}`)).body;
    }
    assert.equal(job.status, 'done', JSON.stringify(job));
    assert.equal(job.progress.percent, 100);
    assert.equal(job.progress.current, job.sizeBytes);
    assert.ok((job.imageId ?? '').startsWith('sha256:'));
    assert.ok((job.sizeBytes ?? 0) > 0);
    const afterPull = (await admin.get<DockerData>('/containers')).body;
    assert.ok(afterPull.images.some((image) => image.repoTags.includes('redis:7-alpine')));
    assert.equal(afterPull.usage.imagesBytes, initial.usage.imagesBytes + job.sizeBytes!);
    const list = await admin.get<{ jobs: ImagePullJob[] }>('/images/pulls');
    assert.ok(list.body.jobs.some((item) => item.id === job.id && item.status === 'done'));
    assert.equal((await admin.get('/images/pulls/pull-does-not-exist')).status, 404);
    assert.equal((await admin.get('/admin/audit?pageSize=100')).body.items.some((entry: { action: string }) => entry.action === 'image.pull.started'), true);
  } finally {
    await app.close();
  }
});

test('Compose stacks API: validation, multi-service deploy, health, lifecycle, redeploy, rollback of conflicts and volume-safe down', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await viewer.get('/stacks')).status, 403);
    assert.equal((await viewer.post('/stacks/web/restart', {})).status, 403);
    assert.deepEqual((await admin.get<ComposeStackData>('/stacks')).body.stacks, []);
    assert.equal((await operator.get('/stacks')).status, 200);
    assert.equal((await admin.get<{ examples: unknown[] }>('/stacks/examples')).body.examples.length, 3);

    const validation = await operator.post<ComposeValidationResult>('/stacks/validate', { name: 'lab-stack', composeYaml: STACK_YAML });
    assert.equal(validation.status, 200);
    assert.equal(validation.body.valid, true, validation.body.error ?? '');
    assert.deepEqual(validation.body.services.map((item) => [item.name, item.image, item.ports, item.hasHealthcheck]), [['db', 'postgres:16-alpine', 0, true], ['web', 'nginx:1.27-alpine', 1, false]]);
    assert.deepEqual(validation.body.networks, ['backend']);
    assert.deepEqual(validation.body.volumes, ['db_data', 'web_data']);
    const badValidation = await operator.post<ComposeValidationResult>('/stacks/validate', { name: 'lab-stack', composeYaml: STACK_YAML.replace('depends_on: [db]', 'privileged: true\n    depends_on: [db]') });
    assert.equal(badValidation.status, 200);
    assert.equal(badValidation.body.valid, false);
    assert.match(badValidation.body.error ?? '', /privileged/);
    assert.equal((await operator.post('/stacks', { name: 'lab-stack', description: 'operator cannot deploy', composeYaml: STACK_YAML })).status, 403);
    assert.equal((await operator.post('/stacks/validate', { name: 'x', composeYaml: 'services: {}', extra: true })).body.valid, false);

    const beforeUsage = (await admin.get<DockerData>('/containers')).body.usage;
    const deployed = await admin.post<ComposeStack>('/stacks', { name: 'lab-stack', description: 'Lab multi-container app', composeYaml: STACK_YAML });
    assert.equal(deployed.status, 201, deployed.text);
    const stack = deployed.body;
    assert.equal(stack.name, 'lab-stack');
    assert.equal(stack.status, 'running');
    assert.equal(stack.runningCount, 2);
    assert.equal(stack.totalCount, 2);
    assert.deepEqual(stack.services.map((item) => item.name), ['db', 'web']);
    assert.ok(stack.services.every((item) => item.state === 'running' && item.containerId));
    assert.equal(stack.services[0]!.health, 'healthy');
    assert.equal(stack.services[1]!.health, 'none');
    assert.deepEqual(stack.services[1]!.ports.map((port) => [port.hostIp, port.hostPort, port.containerPort, port.protocol]), [['127.0.0.1', 18080, 80, 'tcp']]);
    assert.deepEqual(stack.networks, ['vantage-stack-lab-stack-backend']);
    assert.deepEqual(new Set(stack.volumes), new Set(['vantage-stack-lab-stack-db_data', 'vantage-stack-lab-stack-web_data']));
    assert.equal(stack.simulated, true);

    let docker = (await admin.get<DockerData>('/containers')).body;
    const dbContainer = docker.containers.find((item) => item.name === 'vantage-stack-lab-stack-db')!;
    const webContainer = docker.containers.find((item) => item.name === 'vantage-stack-lab-stack-web')!;
    assert.equal(dbContainer.labels['vantage.stack'], 'lab-stack');
    assert.equal(dbContainer.labels['vantage.service'], 'db');
    assert.equal(webContainer.labels['vantage.compose'], 'true');
    assert.match(webContainer.command, /daemon off/);
    assert.equal(dbContainer.health, 'healthy');
    assert.ok(docker.networks.find((network) => network.name === 'vantage-stack-lab-stack-backend')!.containers.includes('vantage-stack-lab-stack-db'));
    assert.ok(docker.volumes.find((volume) => volume.name === 'vantage-stack-lab-stack-db_data')!.inUse);
    assert.ok(docker.usage.imagesBytes > beforeUsage.imagesBytes, 'missing images are pulled during deploy');
    assert.ok(docker.usage.volumesBytes > beforeUsage.volumesBytes);
    assert.ok(docker.usage.containersWritableBytes > beforeUsage.containersWritableBytes);
    const appsAfterDeploy = (await admin.get<AppCenterData>('/apps')).body;
    assert.equal(appsAfterDeploy.installed.length, 3, 'stack services are not misrepresented as single-container store apps');
    assert.equal((await admin.post('/stacks', { name: 'lab-stack', composeYaml: STACK_YAML })).status, 409);

    const conflictYaml = STACK_YAML.replaceAll('18080', '18080');
    const conflict = await admin.post('/stacks', { name: 'other-stack', composeYaml: conflictYaml });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.body.error.code, 'STACK_PORT_CONFLICT');
    let allStacks = (await operator.get<ComposeStackData>('/stacks')).body.stacks;
    const failed = allStacks.find((item) => item.name === 'other-stack')!;
    assert.equal(failed.status, 'failed');
    assert.equal(failed.runningCount, 0);
    assert.match(failed.lastError ?? '', /18080/);
    assert.equal((await admin.post('/stacks/other-stack/down', { removeVolumes: false })).status, 200);

    let stopped = await operator.post<ComposeStack>('/stacks/lab-stack/stop', {});
    assert.equal(stopped.status, 200, stopped.text);
    assert.equal(stopped.body.status, 'stopped');
    assert.equal(stopped.body.runningCount, 0);
    assert.ok(stopped.body.services.every((service) => service.state === 'exited' && service.health === 'none'));
    let started = await operator.post<ComposeStack>('/stacks/lab-stack/start', {});
    assert.equal(started.body.status, 'running');
    assert.equal(started.body.runningCount, 2);
    assert.equal(started.body.services.find((service) => service.name === 'db')!.health, 'healthy');
    const restarted = await operator.post<ComposeStack>('/stacks/lab-stack/restart', {});
    assert.equal(restarted.body.status, 'running');
    let afterRestart = (await admin.get<DockerData>('/containers')).body;
    assert.ok(afterRestart.containers.find((item) => item.id === webContainer.id)!.restartCount! >= 1);
    assert.equal((await operator.post('/stacks/lab-stack/redeploy', { composeYaml: STACK_YAML })).status, 403);

    const invalidRedeploy = await admin.post('/stacks/lab-stack/redeploy', { composeYaml: STACK_YAML.replace('depends_on: [db]', 'network_mode: host') });
    assert.equal(invalidRedeploy.status, 400);
    assert.equal((await admin.get<ComposeStackData>('/stacks')).body.stacks.find((item) => item.name === 'lab-stack')!.runningCount, 2, 'invalid replacement never tears down the running stack');

    const newYaml = STACK_YAML.replace('"127.0.0.1:18080:80"', '"127.0.0.1:18081:80"').replace('command: "nginx -g \'daemon off;\'"', 'command: ["nginx", "-g", "daemon off;"]');
    const redeployed = await admin.post<ComposeStack>('/stacks/lab-stack/redeploy', { description: 'Redeployed safely', composeYaml: newYaml });
    assert.equal(redeployed.status, 200, redeployed.text);
    assert.equal(redeployed.body.status, 'running');
    assert.equal(redeployed.body.description, 'Redeployed safely');
    assert.equal(redeployed.body.services[1]!.ports[0]!.hostPort, 18081);
    assert.notEqual(redeployed.body.services[1]!.containerId, webContainer.id);
    docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.containers.filter((item) => item.labels['vantage.stack'] === 'lab-stack').length, 2);
    assert.ok(docker.volumes.find((volume) => volume.name === 'vantage-stack-lab-stack-db_data')!.inUse, 'redeploy keeps named data volumes');

    const downKeep = await admin.post('/stacks/lab-stack/down', { removeVolumes: false });
    assert.equal(downKeep.status, 200, downKeep.text);
    assert.deepEqual(downKeep.body.volumesRemoved, []);
    assert.deepEqual((await admin.get<ComposeStackData>('/stacks')).body.stacks, []);
    docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.containers.some((item) => item.labels['vantage.stack'] === 'lab-stack'), false);
    assert.equal(docker.networks.some((item) => item.name === 'vantage-stack-lab-stack-backend'), false);
    assert.ok(docker.volumes.some((volume) => volume.name === 'vantage-stack-lab-stack-db_data' && !volume.inUse));
    assert.equal((await admin.post('/stacks/lab-stack/start', {})).status, 404);

    const redeployAgain = await admin.post<ComposeStack>('/stacks', { name: 'lab-stack', composeYaml: STACK_YAML });
    assert.equal(redeployAgain.status, 201, redeployAgain.text);
    assert.equal(redeployAgain.body.status, 'running');
    const downDelete = await admin.post('/stacks/lab-stack/down', { removeVolumes: true });
    assert.equal(downDelete.status, 200);
    assert.equal(downDelete.body.volumesRemoved.length, 2);
    docker = (await admin.get<DockerData>('/containers')).body;
    assert.equal(docker.volumes.some((volume) => volume.name.startsWith('vantage-stack-lab-stack-')), false);
    assert.equal((await remove(admin, '/volumes/vantage-stack-lab-stack-db_data')).status, 404);
    const audit = await admin.get('/admin/audit?pageSize=100');
    for (const action of ['stack.deployed', 'stack.stop', 'stack.start', 'stack.restart', 'stack.redeployed', 'stack.down']) assert.ok(audit.body.items.some((entry: { action: string }) => entry.action === action), `missing audit ${action}`);
    assert.equal(JSON.stringify((await admin.get<DockerData>('/containers')).body.usage).includes('sample-db-password-change-me'), false);
  } finally {
    await app.close();
  }
});
