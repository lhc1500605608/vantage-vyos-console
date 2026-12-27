import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { startTestApp, type TestApp } from './helpers';
import { loadConfig } from '../server/config';
import { closeDatabase, openDatabase, secureDatabaseFiles } from '../server/db';
import {
  PERMISSION_META,
  PERMISSIONS,
  defaultPermissionsForRole,
  grantablePermissionsForRole,
  hasPermission,
  isPermission,
  type Permission,
} from '../shared/permissions';
import {
  REDACTED_VALUE,
  canUseContainer,
  containerForUser,
  dockerDataForUser,
  findContainer,
  isManagedContainer,
  redactCommand,
  sanitizeStackForUser,
} from '../server/access';
import { pruneAuditLog } from '../server/app';
import type {
  AppCenterData,
  AuthInfo,
  ComposeStack,
  ComposeStackData,
  DockerContainer,
  DockerData,
  ManagedUser,
  SessionUser,
  TailscaleStatus,
} from '../shared/types';

const ALL_PERMISSIONS = [...PERMISSIONS];

function userFixture(role: SessionUser['role'], permissions: Permission[]): SessionUser {
  return { id: 1, username: role, displayName: role, role, enabled: true, permissions };
}

function containerFixture(overrides: Partial<DockerContainer> & Pick<DockerContainer, 'id' | 'name' | 'command' | 'labels'>): DockerContainer {
  return {
    image: 'example/image:1',
    state: 'running',
    health: 'none',
    statusText: '运行中',
    createdAt: 0,
    startedAt: null,
    writableBytes: null,
    ports: [],
    appId: null,
    cpuPercent: null,
    memoryBytes: null,
    memoryLimitBytes: null,
    restartCount: null,
    ...overrides,
  };
}

test('VULN-01/09/11 config: public host, default bind IP, placeholder secrets, limits and retention defaults', () => {
  const defaults = loadConfig({});
  assert.equal(defaults.containers.publicHost, null);
  assert.equal(defaults.containers.defaultBindIp, '127.0.0.1');
  assert.equal(defaults.csrfRequireHeader, true);
  assert.equal(defaults.vantageDataKey, null);
  assert.equal(defaults.ingestMaxRecordsPerSecond, 2000);
  assert.equal(defaults.exportRateLimitPerMinute, 5);
  assert.equal(defaults.auditRetentionDays, 180);
  assert.equal(defaults.auditMaxRows, 200_000);
  assert.equal(loadConfig({ INGEST_TOKEN: 'test-ingest-token-0123456789' }).ingestToken, 'test-ingest-token-0123456789');

  const configured = loadConfig({
    CONTAINER_PUBLIC_HOST: 'vantage.example.com',
    CONTAINER_DEFAULT_BIND_IP: '10.10.10.5',
    CSRF_REQUIRE_HEADER: 'false',
    VANTAGE_DATA_KEY: 'unit-test-key-material',
    INGEST_MAX_RECORDS_PER_SECOND: '7',
    EXPORT_RATE_LIMIT_PER_MINUTE: '3',
    AUDIT_RETENTION_DAYS: '30',
    AUDIT_MAX_ROWS: '99',
  });
  assert.equal(configured.containers.publicHost, 'vantage.example.com');
  assert.equal(configured.containers.defaultBindIp, '10.10.10.5');
  assert.equal(configured.csrfRequireHeader, false);
  assert.equal(configured.vantageDataKey, 'unit-test-key-material');
  assert.equal(configured.ingestMaxRecordsPerSecond, 7);
  assert.equal(configured.exportRateLimitPerMinute, 3);
  assert.equal(configured.auditRetentionDays, 30);
  assert.equal(configured.auditMaxRows, 99);
  assert.equal(loadConfig({ CONTAINER_PUBLIC_HOST: '192.168.10.20' }).containers.publicHost, '192.168.10.20');
  assert.equal(loadConfig({ CONTAINER_DEFAULT_BIND_IP: '0.0.0.0' }).containers.defaultBindIp, '0.0.0.0');

  for (const hostile of [
    'https://vantage.example.com',
    'vantage.example.com/path',
    'vantage.example.com:8443',
    'Vantage.Example.com',
    'vantage example.com',
    'vantage.example.com\n',
    '-bad.example.com',
    '999.1.1.1',
    'vantage..example.com',
  ]) {
    assert.throws(() => loadConfig({ CONTAINER_PUBLIC_HOST: hostile }), /CONTAINER_PUBLIC_HOST/, hostile);
  }
  for (const hostile of [
    'localhost',
    '::1',
    '999.0.0.1',
    '127.0.0.1;rm',
    '10.0.0.256',
    '127.0.0.1/32',
    '224.0.0.1',
    '239.255.255.255',
    '240.0.0.1',
    '255.255.255.255',
    '0.1.2.3',
  ]) {
    assert.throws(() => loadConfig({ CONTAINER_DEFAULT_BIND_IP: hostile }), /CONTAINER_DEFAULT_BIND_IP/, hostile);
  }
  assert.equal(loadConfig({ CONTAINER_DEFAULT_BIND_IP: '0.0.0.0' }).containers.defaultBindIp, '0.0.0.0', 'all-interfaces remains an explicit opt-in');

  for (const placeholder of ['generate-a-long-random-token', 'generate-a-long-random-token-please']) {
    assert.throws(() => loadConfig({ INGEST_TOKEN: placeholder }), /INGEST_TOKEN/);
  }
  assert.throws(() => loadConfig({ INGEST_TOKEN: 'too-short-token' }), /INGEST_TOKEN/);
  assert.throws(() => loadConfig({ VYOS_API_KEY: 'replace-with-a-long-random-api-key' }), /VYOS_API_KEY/);
  assert.throws(() => loadConfig({ VYOS_API_KEY: 'replace-with-a-long-random-api-key-in-prod' }), /VYOS_API_KEY/);
  assert.throws(() => loadConfig({ DASHBOARD_ADMIN_PASSWORD: 'use-a-long-random-password-here' }), /DASHBOARD_ADMIN_PASSWORD/);
  assert.throws(() => loadConfig({ DASHBOARD_ADMIN_PASSWORD: 'change-me-please-now' }), /DASHBOARD_ADMIN_PASSWORD/);
});

test('permissions model and access helpers: defaults, command redaction, container filtering and capability matrix', () => {
  assert.deepEqual(ALL_PERMISSIONS, [
    'containers.managed.operate',
    'containers.unmanaged.read',
    'containers.unmanaged.logs',
    'containers.unmanaged.operate',
    'containers.unmanaged.admin',
    'compose.yaml.read',
    'compose.deploy',
    'changes.apply',
  ]);
  for (const permission of PERMISSIONS) {
    assert.equal(isPermission(permission), true);
    assert.ok(PERMISSION_META[permission].label.length > 0);
  }
  assert.equal(isPermission('root.everything'), false);
  assert.deepEqual(defaultPermissionsForRole('admin'), ALL_PERMISSIONS);
  assert.deepEqual(defaultPermissionsForRole('operator'), ['containers.managed.operate']);
  assert.deepEqual(defaultPermissionsForRole('viewer'), []);
  assert.deepEqual(grantablePermissionsForRole('viewer'), ['containers.managed.operate', 'containers.unmanaged.read']);
  assert.deepEqual(grantablePermissionsForRole('operator'), ALL_PERMISSIONS);

  const adminUser = userFixture('admin', []);
  const operatorUser = userFixture('operator', ['containers.managed.operate']);
  const viewerUser = userFixture('viewer', []);
  assert.equal(hasPermission(adminUser, 'changes.apply'), true, 'admins implicitly hold every permission');
  assert.equal(hasPermission(operatorUser, 'containers.managed.operate'), true);
  assert.equal(hasPermission(operatorUser, 'containers.unmanaged.read'), false);
  assert.equal(hasPermission(viewerUser, 'containers.managed.operate'), false);
  assert.equal(hasPermission(null, 'containers.managed.operate'), false);

  assert.equal(
    redactCommand('redis-server --requirepass SuperSecretPass --appendonly yes'),
    `redis-server --requirepass ${REDACTED_VALUE} --appendonly yes`,
  );
  assert.equal(
    redactCommand('mysqld --password=hunter2 --port=3306'),
    `mysqld --password=${REDACTED_VALUE} --port=3306`,
  );
  assert.equal(redactCommand('app --password "spaced secret value"'), `app --password ${REDACTED_VALUE}`);
  const spacedEquals = redactCommand('app --password = spaced-secret-value --port 8080');
  assert.equal(spacedEquals.includes('spaced-secret-value'), false);
  assert.ok(spacedEquals.includes(`--password = ${REDACTED_VALUE} --port 8080`));
  const connectionString = redactCommand('app --database-url postgres://user:dbpass@db.internal/app DATABASE_URL=postgres://user:envpass@db.internal/app');
  assert.equal(connectionString.includes('dbpass'), false);
  assert.equal(connectionString.includes('envpass'), false);
  assert.ok(connectionString.includes(`postgres://user:${REDACTED_VALUE}@db.internal/app`));
  const complex = redactCommand(
    'worker --token tok-123 --secret \'two word secret\' --api-key=key-abc --env DB_PASSWORD=env-secret --env="API_TOKEN=env tok" DB_SECRET=plain-secret --name web --port 8080',
  );
  for (const secret of ['tok-123', 'two word secret', 'key-abc', 'env-secret', 'env tok', 'plain-secret']) {
    assert.equal(complex.includes(secret), false, `command redaction leaked ${secret}: ${complex}`);
  }
  assert.ok(complex.includes(`--token ${REDACTED_VALUE}`));
  assert.ok(complex.includes(`--secret ${REDACTED_VALUE}`));
  assert.ok(complex.includes(`--api-key=${REDACTED_VALUE}`));
  assert.ok(complex.includes(`DB_PASSWORD=${REDACTED_VALUE}`));
  assert.ok(complex.includes(`--env="API_TOKEN=${REDACTED_VALUE}"`));
  assert.ok(complex.includes(`DB_SECRET=${REDACTED_VALUE}`));
  assert.ok(complex.includes('--name web --port 8080'));
  const benign = "nginx -g 'daemon off;' --worker-processes 4 --env NODE_ENV=production --monkey business";
  assert.equal(redactCommand(benign), benign, 'non-sensitive flags and arguments stay readable');

  const managed = containerFixture({
    id: 'a'.repeat(64),
    name: 'vantage-web',
    command: 'web --password=ManagedPass --token managed-token',
    labels: { 'vantage.managed': 'true' },
  });
  const composed = containerFixture({ id: 'b'.repeat(64), name: 'compose-api', command: 'api', labels: { 'vantage.compose': 'true' } });
  const unmanaged = containerFixture({
    id: 'c'.repeat(64),
    name: 'host-legacy-db',
    command: 'redis-server --requirepass UnmanagedPass',
    labels: {},
  });
  assert.equal(isManagedContainer(managed), true);
  assert.equal(isManagedContainer(composed), true);
  assert.equal(isManagedContainer(unmanaged), false);
  assert.equal(findContainer([managed, unmanaged], 'host-legacy-db')?.id, unmanaged.id);
  assert.equal(findContainer([managed, unmanaged], managed.id)?.name, managed.name);
  assert.equal(findContainer([managed, unmanaged], 'missing'), undefined);

  const data: DockerData = {
    mode: 'demo',
    engine: {
      available: true,
      simulated: true,
      engine: 'simulated',
      endpoint: 'unix:///run/podman/podman.sock',
      version: null,
      apiVersion: null,
      os: null,
      architecture: null,
      cpus: null,
      memoryBytes: null,
      storageDriver: null,
      containersRunning: null,
      containersStopped: null,
      images: null,
      error: null,
    },
    containers: [managed, unmanaged],
    images: [],
    networks: [
      { id: 'bridge', name: 'bridge', driver: 'bridge', scope: 'local', subnet: null, gateway: null, internal: false, containers: [managed.name, unmanaged.name], createdAt: 0, builtin: true },
    ],
    volumes: [
      { name: 'host-vol', driver: 'local', mountpoint: '/srv/host/vol/_data', createdAt: 0, labels: {}, inUse: true, sizeBytes: null },
    ],
    usage: {
      imagesBytes: 0,
      volumesBytes: 0,
      containersWritableBytes: 0,
      totalBytes: 0,
      reclaimableImagesBytes: 0,
      reclaimableVolumesBytes: 0,
      volumesSizeKnown: false,
      containersWritableKnown: false,
    },
  };

  assert.equal(dockerDataForUser(data, adminUser), data);
  const viewerView = dockerDataForUser(data, viewerUser);
  assert.deepEqual(viewerView.containers.map((item) => item.name), ['vantage-web']);
  assert.equal(viewerView.containers[0]!.command.includes('ManagedPass'), false);
  assert.equal(viewerView.containers[0]!.command.includes('managed-token'), false);
  assert.equal(viewerView.engine.endpoint, '');
  assert.ok(viewerView.volumes.every((volume) => volume.mountpoint === null));
  assert.deepEqual(viewerView.networks[0]!.containers, ['vantage-web']);
  assert.equal(JSON.stringify(viewerView).includes('/srv/host'), false);
  assert.equal(JSON.stringify(viewerView).includes('UnmanagedPass'), false);

  const inherited = dockerDataForUser(data, operatorUser);
  assert.deepEqual(inherited.containers.map((item) => item.name), ['vantage-web']);
  assert.equal(inherited.engine.endpoint, '');
  assert.ok(inherited.volumes.every((volume) => volume.mountpoint === null));

  const reader = dockerDataForUser(data, userFixture('viewer', ['containers.unmanaged.read']));
  assert.deepEqual(reader.containers.map((item) => item.name).sort(), ['host-legacy-db', 'vantage-web']);
  assert.equal(reader.containers.find((item) => item.name === 'host-legacy-db')!.command.includes('UnmanagedPass'), false);
  assert.equal(reader.engine.endpoint, '');
  assert.ok(reader.volumes.every((volume) => volume.mountpoint === null));
  assert.deepEqual(reader.networks[0]!.containers.sort(), ['host-legacy-db', 'vantage-web']);
  assert.equal(data.containers[0]!.command.includes('ManagedPass'), true, 'the raw admin/backend snapshot is not mutated');
  assert.equal(data.volumes[0]!.mountpoint, '/srv/host/vol/_data');

  const redactedContainer = containerForUser(unmanaged, operatorUser);
  assert.equal(redactedContainer.command.includes('UnmanagedPass'), false);
  assert.equal(containerForUser(unmanaged, adminUser), unmanaged);

  // Capability matrix: managed logs/actions need managed.operate, unmanaged actions need the matching grant,
  // and only admins may delete managed containers through the raw engine endpoint.
  assert.equal(canUseContainer(adminUser, managed, 'delete'), true);
  assert.equal(canUseContainer(adminUser, unmanaged, 'delete'), true);
  assert.equal(canUseContainer(operatorUser, managed, 'logs'), true);
  assert.equal(canUseContainer(operatorUser, managed, 'operate'), true);
  assert.equal(canUseContainer(operatorUser, managed, 'delete'), false);
  assert.equal(canUseContainer(operatorUser, unmanaged, 'logs'), false);
  assert.equal(canUseContainer(operatorUser, unmanaged, 'operate'), false);
  assert.equal(canUseContainer(operatorUser, unmanaged, 'delete'), false);
  assert.equal(canUseContainer(operatorUser, undefined, 'logs'), true, 'unknown targets still reach the service 404 for authorized users');
  assert.equal(canUseContainer(viewerUser, managed, 'logs'), false);
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.read']), unmanaged, 'logs'), false);
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.logs']), unmanaged, 'logs'), true);
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.logs']), unmanaged, 'operate'), false);
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.operate']), unmanaged, 'operate'), true);
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.admin']), unmanaged, 'delete'), true);
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.admin']), managed, 'delete'), false, 'non-admins can never delete managed containers here');
  assert.equal(canUseContainer(userFixture('operator', ['containers.unmanaged.admin']), unmanaged, 'operate'), false);
  assert.equal(canUseContainer(viewerUser, managed, 'operate'), false);
  assert.equal(canUseContainer(userFixture('viewer', ['containers.managed.operate']), managed, 'logs'), true);

  const stack = { name: 'secret-stack', composeYaml: 'services: { db: { environment: { PASSWORD: top-secret } } }' };
  assert.equal(sanitizeStackForUser(stack, adminUser), stack);
  assert.equal(sanitizeStackForUser(stack, operatorUser).composeYaml, null);
  assert.equal(sanitizeStackForUser(stack, userFixture('operator', ['compose.yaml.read'])).composeYaml, stack.composeYaml);
  assert.equal(stack.composeYaml.includes('top-secret'), true);
});

test('VULN-03 database hardening: legacy user migration, permission backfill and POSIX file modes', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-db-core-'));
  try {
    const dbFile = path.join(dir, 'legacy.sqlite');
    const legacy = new DatabaseSync(dbFile);
    legacy.exec(`
      CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
        created_at INTEGER NOT NULL
      );
      INSERT INTO users(username, password_hash, display_name, role, created_at)
        VALUES('legacy-op', 'hash', 'Legacy Operator', 'operator', 1);
    `);
    legacy.close();
    if (process.platform !== 'win32') {
      fs.chmodSync(dbFile, 0o644);
      fs.chmodSync(dir, 0o755);
    }
    const db = openDatabase({ dbPath: dbFile });
    try {
      const columns = (db.prepare('PRAGMA table_info(users)').all() as { name: string }[]).map((column) => column.name);
      assert.ok(columns.includes('enabled'));
      assert.ok(columns.includes('updated_at'));
      const migrated = db.prepare("SELECT enabled, updated_at FROM users WHERE username = 'legacy-op'").get() as { enabled: number; updated_at: number | null };
      assert.equal(migrated.enabled, 1);
      assert.equal(migrated.updated_at, null);
      assert.ok(db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'user_permissions'").get());
      const grants = db
        .prepare("SELECT permission FROM user_permissions WHERE user_id = (SELECT id FROM users WHERE username = 'legacy-op') ORDER BY permission")
        .all() as { permission: string }[];
      assert.deepEqual(grants.map((row) => row.permission), ['containers.managed.operate'], 'pre-existing operators receive the default managed-container grant');
    } finally {
      closeDatabase(db);
    }
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(dbFile).mode & 0o777, 0o600, 'database file is forced to 0600');
      assert.equal(fs.statSync(dir).mode & 0o777, 0o700, 'data directory is forced to 0700');
      for (const suffix of ['-wal', '-shm']) {
        const file = `${dbFile}${suffix}`;
        if (fs.existsSync(file)) assert.equal(fs.statSync(file).mode & 0o777, 0o600, `${suffix} is owner-only`);
      }
    }
    secureDatabaseFiles(dbFile);
    secureDatabaseFiles(':memory:');
    const reopened = openDatabase({ dbPath: dbFile });
    try {
      const rows = reopened.prepare('SELECT COUNT(*) AS n FROM user_permissions').get() as { n: number };
      assert.equal(rows.n, 1, 'reopening does not duplicate default grants');
    } finally {
      closeDatabase(reopened);
    }
    const memory = openDatabase({ dbPath: ':memory:' });
    try {
      assert.ok(memory.prepare("SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'user_permissions'").get());
    } finally {
      closeDatabase(memory);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('audit log retention and capacity bounds never delete change history or flow telemetry', () => {
  const db = openDatabase({ dbPath: ':memory:' });
  try {
    const now = Date.now();
    const insert = db.prepare("INSERT INTO audit_log(ts, actor_name, action, target, result) VALUES(?, 'tester', 'test.event', ?, 'success')");
    insert.run(now - 40 * 86_400_000, 'expired');
    insert.run(now - 2 * 86_400_000, 'recent-1');
    insert.run(now - 1 * 86_400_000, 'recent-2');
    insert.run(now, 'recent-3');
    db.prepare(
      `INSERT INTO changes(id, kind, title, summary, risk, diff_text, operations_json, action_json, status, actor_name, created_at)
       VALUES('old-change', 'route.toggle', 'Old change', 'summary', 'low', '', '[]', '{}', 'discarded', 'tester', ?)`,
    ).run(now - 40 * 86_400_000);
    db.prepare(
      `INSERT INTO flows(ts, client_name, src_ip, src_port, dst_ip, dst_port, protocol, app, category, upload_bytes, download_bytes, packets, duration_ms, action, risk)
       VALUES(?, 'old-client', '10.0.0.1', 1234, '10.0.0.2', 80, 'TCP', 'old-app', 'other', 1, 2, 3, 4, 'allow', 'low')`,
    ).run(now - 40 * 86_400_000);

    assert.equal(pruneAuditLog(db, { retentionDays: 30, maxRows: 100 }), 1);
    let targets = (db.prepare('SELECT target FROM audit_log ORDER BY ts DESC, id DESC').all() as { target: string }[]).map((row) => row.target);
    assert.deepEqual(targets, ['recent-3', 'recent-2', 'recent-1']);
    assert.equal(pruneAuditLog(db, { retentionDays: 30, maxRows: 2 }), 1);
    targets = (db.prepare('SELECT target FROM audit_log ORDER BY ts DESC, id DESC').all() as { target: string }[]).map((row) => row.target);
    assert.deepEqual(targets, ['recent-3', 'recent-2'], 'capacity pruning keeps the newest audit entries');
    assert.equal(pruneAuditLog(db, { retentionDays: 30, maxRows: 2 }), 0);
    assert.equal(Number((db.prepare('SELECT COUNT(*) AS n FROM changes').get() as { n: number }).n), 1, 'change history is never pruned by audit cleanup');
    assert.equal(Number((db.prepare('SELECT COUNT(*) AS n FROM flows').get() as { n: number }).n), 1, 'flow telemetry retention stays under audit.cleanup');
  } finally {
    closeDatabase(db);
  }
});

test('auth cookies, CSRF client header, permission defaults and authz denial auditing', async () => {
  const app = await startTestApp();
  try {
    const anon = app.client();
    const missingHeaderLogin = await anon.request('/auth/login', {
      method: 'POST',
      body: { username: 'admin', password: 'admin' },
      headers: { 'X-Vantage-Client': '' },
    });
    assert.equal(missingHeaderLogin.status, 403);
    assert.equal(missingHeaderLogin.body.error.code, 'CSRF_FAILED');
    assert.equal(anon.cookie, '');
    const crossOriginLogin = await anon.request('/auth/login', {
      method: 'POST',
      body: { username: 'admin', password: 'admin' },
      origin: 'https://evil.example',
    });
    assert.equal(crossOriginLogin.status, 403);
    assert.equal(crossOriginLogin.body.error.code, 'CSRF_FAILED');

    const admin = anon;
    const login = await admin.post<AuthInfo>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(login.status, 200);
    const cookie = login.headers.get('set-cookie') ?? '';
    assert.match(cookie, /Path=\/api(?:;|$)/i);
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Strict/i);
    assert.equal(/Domain=/i.test(cookie), false);
    assert.equal(login.body.user?.enabled, true);
    assert.deepEqual(login.body.user?.permissions, ALL_PERMISSIONS);
    assert.equal(login.text.includes('password_hash'), false);

    const me = await admin.get<AuthInfo>('/auth/me');
    assert.equal(me.status, 200);
    assert.deepEqual(me.body.user?.permissions, ALL_PERMISSIONS);

    const unsafePayload = { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } };
    const missingHeaderPost = await admin.request('/changes', {
      method: 'POST',
      body: unsafePayload,
      headers: { 'X-Vantage-Client': '' },
    });
    assert.equal(missingHeaderPost.status, 403);
    assert.equal(missingHeaderPost.body.error.code, 'CSRF_FAILED');
    const missingHeaderDelete = await admin.request('/volumes/not-a-real-volume', {
      method: 'DELETE',
      body: {},
      headers: { 'X-Vantage-Client': '' },
    });
    assert.equal(missingHeaderDelete.status, 403);
    assert.equal(missingHeaderDelete.body.error.code, 'CSRF_FAILED');
    const getWithoutHeader = await admin.request('/changes', { method: 'GET', headers: { 'X-Vantage-Client': '' } });
    assert.equal(getWithoutHeader.status, 200, 'safe methods do not require the CSRF header');

    // Recorded before the bounded security-event audit gate (5/minute/source) is filled by the CSRF probes below.
    const earlyViewer = await app.login('viewer', 'view-demo');
    const denied = await earlyViewer.get('/admin/users');
    assert.equal(denied.status, 403);
    assert.equal(denied.body.error.code, 'FORBIDDEN');

    const wrongHeader = await admin.request('/changes', {
      method: 'POST',
      body: unsafePayload,
      headers: { 'X-Vantage-Client': 'not-web' },
    });
    assert.equal(wrongHeader.status, 403);
    assert.equal(wrongHeader.body.error.code, 'CSRF_FAILED');

    const missingHeaderLogout = await admin.request('/auth/logout', {
      method: 'POST',
      body: {},
      headers: { 'X-Vantage-Client': '' },
    });
    assert.equal(missingHeaderLogout.status, 403);
    assert.equal((await admin.get('/overview')).status, 200, 'a rejected CSRF logout must not end the session');
    const logout = await admin.post('/auth/logout', {});
    assert.equal(logout.status, 200);
    assert.equal(admin.cookie, '');
    assert.match(logout.headers.get('set-cookie') ?? '', /Path=\/api/i);

    const operator = await app.login('operator', 'ops-demo');
    const operatorMe = await operator.get<AuthInfo>('/auth/me');
    assert.deepEqual(operatorMe.body.user?.permissions, ['containers.managed.operate']);
    const viewer = await app.login('viewer', 'view-demo');
    const viewerMe = await viewer.get<AuthInfo>('/auth/me');
    assert.deepEqual(viewerMe.body.user?.permissions, []);
    assert.equal(viewerMe.body.user?.enabled, true);

    const freshAdmin = await app.login();
    const audit = await freshAdmin.get('/admin/audit?pageSize=100');
    const actions = audit.body.items.map((item: { action: string }) => item.action);
    assert.ok(actions.includes('csrf.rejected'));
    assert.ok(actions.includes('authz.denied'));
  } finally {
    await app.close();
  }

  const legacyCsrf = await startTestApp({ CSRF_REQUIRE_HEADER: 'false' });
  try {
    const client = legacyCsrf.client();
    const login = await client.request('/auth/login', {
      method: 'POST',
      body: { username: 'viewer', password: 'view-demo' },
      headers: { 'X-Vantage-Client': '' },
    });
    assert.equal(login.status, 200, 'CSRF_REQUIRE_HEADER=false keeps the legacy Origin-only mode');
    const cross = await legacyCsrf.client().request('/auth/login', {
      method: 'POST',
      body: { username: 'viewer', password: 'view-demo' },
      origin: 'https://evil.example',
      headers: { 'X-Vantage-Client': '' },
    });
    assert.equal(cross.status, 403, 'cross-origin writes remain rejected without the custom header');
    assert.equal(cross.body.error.code, 'CSRF_FAILED');
  } finally {
    await legacyCsrf.close();
  }
});

test('multi-user administration: DTOs, validation, immediate grants, apply permission, role/password/status lifecycle and last-admin protection', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');

    const listed = await admin.get<{ users: ManagedUser[] }>('/admin/users');
    assert.equal(listed.status, 200);
    assert.deepEqual(listed.body.users.map((user) => user.username), ['admin', 'operator', 'viewer']);
    for (const user of listed.body.users) {
      assert.equal('password_hash' in user, false);
      assert.equal('passwordHash' in user, false);
      assert.equal(typeof user.enabled, 'boolean');
      assert.equal(typeof user.sessionCount, 'number');
      assert.equal(typeof user.createdAt, 'number');
    }
    assert.equal(JSON.stringify(listed.body).includes('scrypt$'), false, 'password hashes never leave the service');
    const adminId = listed.body.users.find((user) => user.username === 'admin')!.id;
    const operatorId = listed.body.users.find((user) => user.username === 'operator')!.id;
    const viewerId = listed.body.users.find((user) => user.username === 'viewer')!.id;
    assert.deepEqual(listed.body.users.find((user) => user.id === adminId)!.permissions, ALL_PERMISSIONS);
    assert.deepEqual(listed.body.users.find((user) => user.id === operatorId)!.permissions, ['containers.managed.operate']);
    assert.deepEqual(listed.body.users.find((user) => user.id === viewerId)!.permissions, []);
    assert.equal(listed.body.users.find((user) => user.id === operatorId)!.sessionCount >= 1, true);

    for (const client of [operator, viewer]) {
      assert.equal((await client.get('/admin/users')).status, 403);
      assert.equal((await client.post('/admin/users', { username: 'intruder', displayName: 'Intruder', password: 'intruder-password-123', role: 'admin' })).status, 403);
      assert.equal((await client.put(`/admin/users/${viewerId}/permissions`, { permissions: ['changes.apply'] })).status, 403);
    }

    const validPassword = 'alice-password-123';
    const baseAlice = { username: 'alice', displayName: 'Alice', password: validPassword, role: 'viewer' };
    for (const invalid of [
      { ...baseAlice, password: 'short' },
      { ...baseAlice, username: 'bad name' },
      { ...baseAlice, username: 'a' },
      { ...baseAlice, displayName: '   ' },
      { ...baseAlice, role: 'root' },
      { ...baseAlice, permissions: ['root.everything'] },
      { ...baseAlice, permissions: ['containers.unmanaged.operate'] },
      { ...baseAlice, extra: true },
    ]) {
      const response = await admin.post('/admin/users', invalid);
      assert.equal(response.status, 400, JSON.stringify(invalid));
      assert.equal(response.body.error.code, 'VALIDATION_ERROR');
    }

    const created = await admin.post<ManagedUser>('/admin/users', {
      username: 'Alice',
      displayName: '  Alice Cooper  ',
      password: validPassword,
      role: 'viewer',
      permissions: ['containers.managed.operate', 'containers.managed.operate'],
    });
    assert.equal(created.status, 201, created.text);
    const aliceId = created.body.id;
    assert.equal(created.body.username, 'Alice');
    assert.equal(created.body.displayName, 'Alice Cooper');
    assert.equal(created.body.role, 'viewer');
    assert.equal(created.body.enabled, true);
    assert.deepEqual(created.body.permissions, ['containers.managed.operate']);
    assert.equal(created.body.sessionCount, 0);
    assert.equal(created.text.includes(validPassword), false);
    assert.equal(created.text.includes('scrypt$'), false);
    assert.equal((await admin.post('/admin/users', { ...baseAlice, username: 'alice' })).status, 409, 'usernames are unique case-insensitively');
    assert.equal((await admin.post('/admin/users', { ...baseAlice, username: 'alice' })).body.error.code, 'USERNAME_EXISTS');

    const ops2Created = await admin.post<ManagedUser>('/admin/users', {
      username: 'ops2',
      displayName: 'Ops Two',
      password: 'ops2-password-1234',
      role: 'operator',
    });
    assert.equal(ops2Created.status, 201);
    assert.deepEqual(ops2Created.body.permissions, ['containers.managed.operate'], 'operator defaults are materialized');

    const alice = await app.login('Alice', validPassword);
    const aliceMe = await alice.get<AuthInfo>('/auth/me');
    assert.equal(aliceMe.status, 200);
    assert.equal(aliceMe.body.user?.role, 'viewer');
    assert.equal(aliceMe.body.user?.enabled, true);
    assert.deepEqual(aliceMe.body.user?.permissions, ['containers.managed.operate']);
    assert.equal((await admin.get<{ users: ManagedUser[] }>('/admin/users')).body.users.find((user) => user.id === aliceId)!.sessionCount, 1);

    const docker = (await admin.get<DockerData>('/containers')).body;
    const managedId = docker.containers[0]!.id;
    const stoppedByAlice = await alice.post(`/containers/${managedId}/stop`, {});
    assert.equal(stoppedByAlice.status, 200, 'a viewer explicitly granted containers.managed.operate may stop managed containers');
    assert.equal((await alice.get(`/containers/${managedId}/logs?tail=2`)).status, 200);
    assert.equal((await alice.post('/apps/uptime/stop', {})).status, 200, 'app lifecycle is permission-based, not role-based');

    const staged = await operator.post('/changes', { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } });
    assert.equal(staged.status, 201, staged.text);
    const changeId = staged.body.change.id;
    const aliceApply = await alice.post(`/changes/${changeId}/apply`, {});
    assert.equal(aliceApply.status, 403, 'viewers cannot be granted changes.apply');
    assert.equal((await admin.put(`/admin/users/${aliceId}/permissions`, { permissions: ['containers.managed.operate', 'changes.apply'] })).status, 400);

    const grantedAlice = await admin.put<ManagedUser>(`/admin/users/${aliceId}/permissions`, {
      permissions: ['containers.unmanaged.read', 'containers.managed.operate'],
    });
    assert.equal(grantedAlice.status, 200, grantedAlice.text);
    assert.deepEqual(grantedAlice.body.permissions, ['containers.managed.operate', 'containers.unmanaged.read']);
    assert.deepEqual((await alice.get<AuthInfo>('/auth/me')).body.user?.permissions, ['containers.managed.operate', 'containers.unmanaged.read'], 'grants reload on the existing session without re-login');

    const ops2 = await app.login('ops2', 'ops2-password-1234');
    assert.equal((await ops2.post(`/changes/${changeId}/apply`, {})).status, 403);
    const ops2Grant = await admin.put<ManagedUser>(`/admin/users/${ops2Created.body.id}/permissions`, {
      permissions: ['changes.apply', 'containers.managed.operate'],
    });
    assert.equal(ops2Grant.status, 200);
    assert.deepEqual(ops2Grant.body.permissions, ['changes.apply', 'containers.managed.operate']);
    assert.deepEqual((await ops2.get<AuthInfo>('/auth/me')).body.user?.permissions, ['changes.apply', 'containers.managed.operate']);
    const applied = await ops2.post(`/changes/${changeId}/apply`, {});
    assert.equal(applied.status, 200, applied.text);
    assert.equal(applied.body.change.status, 'pending_confirm');
    const confirmed = await ops2.post(`/changes/${changeId}/confirm`, {});
    assert.equal(confirmed.status, 200, confirmed.text);
    assert.equal(confirmed.body.change.status, 'applied');

    // Role changes reset unspecified permissions to the new role defaults and revoke sessions.
    const roleChanged = await admin.put<ManagedUser>(`/admin/users/${aliceId}/permissions`, { role: 'operator', permissions: ['compose.deploy'] });
    assert.equal(roleChanged.status, 200, roleChanged.text);
    assert.equal(roleChanged.body.role, 'operator');
    assert.deepEqual(roleChanged.body.permissions, ['compose.deploy']);
    assert.equal((await alice.get('/overview')).status, 401, 'role changes revoke existing sessions');
    const aliceOperator = await app.login('Alice', validPassword);
    const aliceOperatorMe = await aliceOperator.get<AuthInfo>('/auth/me');
    assert.equal(aliceOperatorMe.body.user?.role, 'operator');
    assert.deepEqual(aliceOperatorMe.body.user?.permissions, ['compose.deploy']);

    const reset = await admin.post(`/admin/users/${aliceId}/reset-password`, { password: 'alice-new-password-456' });
    assert.equal(reset.status, 200);
    assert.deepEqual(reset.body, { ok: true });
    assert.equal((await aliceOperator.get('/overview')).status, 401, 'password reset revokes all sessions');
    assert.equal((await app.client().post('/auth/login', { username: 'Alice', password: validPassword })).status, 401);
    const aliceNew = await app.login('Alice', 'alice-new-password-456');
    assert.equal((await admin.post(`/admin/users/${aliceId}/reset-password`, { password: 'short' })).status, 400);
    assert.equal((await admin.post('/admin/users/999999/reset-password', { password: 'valid-long-password-123' })).status, 404);
    assert.equal((await admin.post('/admin/users/999999/reset-password', { password: 'valid-long-password-123' })).body.error.code, 'USER_NOT_FOUND');
    assert.equal((await admin.put('/admin/users/not-a-number/status', { enabled: false })).status, 404);

    const disabled = await admin.put<ManagedUser>(`/admin/users/${aliceId}/status`, { enabled: false });
    assert.equal(disabled.status, 200);
    assert.equal(disabled.body.enabled, false);
    assert.equal(disabled.body.sessionCount, 0);
    assert.equal((await aliceNew.get('/overview')).status, 401, 'disable immediately invalidates existing sessions');
    const disabledLogin = await app.client().post('/auth/login', { username: 'Alice', password: 'alice-new-password-456' });
    assert.equal(disabledLogin.status, 401);
    assert.equal(disabledLogin.body.error.code, 'INVALID_CREDENTIALS');
    const enabled = await admin.put<ManagedUser>(`/admin/users/${aliceId}/status`, { enabled: true });
    assert.equal(enabled.status, 200);
    assert.equal(enabled.body.enabled, true);
    const aliceEnabled = await app.login('Alice', 'alice-new-password-456');
    assert.equal((await aliceEnabled.get('/overview')).status, 200);

    // Role-only change falls back to the new role's default permissions and revokes sessions.
    const demotedToViewer = await admin.put<ManagedUser>(`/admin/users/${aliceId}/permissions`, { role: 'viewer' });
    assert.equal(demotedToViewer.status, 200);
    assert.equal(demotedToViewer.body.role, 'viewer');
    assert.deepEqual(demotedToViewer.body.permissions, []);
    assert.equal((await aliceEnabled.get('/overview')).status, 401);
    assert.equal((await admin.put(`/admin/users/${aliceId}/permissions`, { role: 'viewer', permissions: ['compose.deploy'] })).status, 400);

    // Last enabled administrator and self-protection.
    const demoteLast = await admin.put(`/admin/users/${adminId}/permissions`, { role: 'operator', permissions: ['containers.managed.operate'] });
    assert.equal(demoteLast.status, 409);
    assert.equal(demoteLast.body.error.code, 'LAST_ADMIN');
    const disableLast = await admin.put(`/admin/users/${adminId}/status`, { enabled: false });
    assert.equal(disableLast.status, 409);
    assert.equal(disableLast.body.error.code, 'LAST_ADMIN');

    const root2 = await admin.post<ManagedUser>('/admin/users', {
      username: 'root2',
      displayName: 'Root Two',
      password: 'root2-password-1234',
      role: 'admin',
      permissions: ['changes.apply'],
    });
    assert.equal(root2.status, 201, root2.text);
    assert.equal(root2.body.role, 'admin');
    assert.deepEqual(root2.body.permissions, ALL_PERMISSIONS, 'admins implicitly hold all permissions');
    const storedAdminGrants = app.application.db.prepare('SELECT COUNT(*) AS n FROM user_permissions WHERE user_id = ?').get(root2.body.id) as { n: number };
    assert.equal(storedAdminGrants.n, 0, 'irrelevant explicit grants are never stored for admins');
    const root2Client = await app.login('root2', 'root2-password-1234');
    assert.equal((await root2Client.get('/admin/users')).status, 200);

    const selfDemote = await admin.put(`/admin/users/${adminId}/permissions`, { role: 'operator', permissions: ['containers.managed.operate'] });
    assert.equal(selfDemote.status, 409);
    assert.equal(selfDemote.body.error.code, 'CANNOT_DEMOTE_SELF');
    const selfDisable = await admin.put(`/admin/users/${adminId}/status`, { enabled: false });
    assert.equal(selfDisable.status, 409);
    assert.equal(selfDisable.body.error.code, 'CANNOT_DISABLE_SELF');
    const root2Disabled = await admin.put<ManagedUser>(`/admin/users/${root2.body.id}/status`, { enabled: false });
    assert.equal(root2Disabled.status, 200);
    assert.equal(root2Disabled.body.enabled, false);
    assert.equal((await root2Client.get('/admin/users')).status, 401, 'disabling another admin revokes their sessions');

    const audit = await admin.get('/admin/audit?pageSize=100');
    const actions = audit.body.items.map((item: { action: string }) => item.action);
    for (const action of [
      'user.created',
      'user.permissions.updated',
      'user.role.updated',
      'user.password.reset',
      'user.disabled',
      'user.enabled',
      'authz.denied',
    ]) {
      assert.ok(actions.includes(action), `missing audit action ${action}`);
    }
    const serialized = JSON.stringify(audit.body);
    for (const secret of [validPassword, 'alice-new-password-456', 'ops2-password-1234', 'root2-password-1234']) {
      assert.equal(serialized.includes(secret), false, 'passwords never enter the audit trail');
    }
    const createdEntry = audit.body.items.find((item: { action: string; target: string }) => item.action === 'user.created' && item.target === 'Alice');
    assert.ok(createdEntry);
    assert.match(createdEntry.detail, /viewer/);
    assert.match(createdEntry.detail, /containers\.managed\.operate/);
    const resetEntry = audit.body.items.find((item: { action: string; target: string }) => item.action === 'user.password.reset' && item.target === 'Alice');
    assert.ok(resetEntry);
  } finally {
    await app.close();
  }
});

test('VULN-04: unmanaged containers are isolated by default, grants/revocations apply immediately, and viewer/operator responses are redacted', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-access-'));
  const dbFile = path.join(dir, 'vantage.sqlite');
  let first: TestApp | null = null;
  let app: TestApp | null = null;
  try {
    first = await startTestApp({ DB_PATH: dbFile });
    const firstAdmin = await first.login();
    const persistedUser = await firstAdmin.post<ManagedUser>('/admin/users', {
      username: 'persisted-ops',
      displayName: '持久操作员',
      password: 'persisted-password-123',
      role: 'operator',
    });
    assert.equal(persistedUser.status, 201, persistedUser.text);
    const persistedAdminCookie = firstAdmin.cookie;
    await first.close();
    first = null;

    const rawDb = new DatabaseSync(dbFile);
    const stateRow = rawDb.prepare("SELECT value FROM kv WHERE key = 'docker.state.v1'").get() as { value: string } | undefined;
    assert.ok(stateRow, 'demo docker state is persisted in SQLite');
    const state = JSON.parse(stateRow.value) as { containers: Record<string, unknown>[] };
    const template = state.containers[0]!;
    state.containers.push({
      ...template,
      id: 'a1'.repeat(32),
      name: 'host-legacy-db',
      image: 'redis:7-alpine',
      command: 'redis-server --requirepass SuperSecretPass --appendonly yes --token tok-abc123 --api-key=key-xyz --env DB_PASSWORD=env-secret-value',
      state: 'running',
      health: 'none',
      statusText: '运行中',
      labels: {},
      appId: null,
      ports: [],
      logs: ['host legacy database started', 'ready to accept connections'],
    });
    state.containers.push({
      ...template,
      id: 'b2'.repeat(32),
      name: 'vantage-secret-worker',
      image: 'example/worker:1',
      command: "worker --password=ManagedSecretPass --secret 'two word secret' --port 9000",
      state: 'running',
      health: 'none',
      statusText: '运行中',
      labels: { 'vantage.managed': 'true' },
      appId: null,
      ports: [],
      logs: ['worker started', 'listening on 9000'],
    });
    rawDb.prepare("UPDATE kv SET value = ? WHERE key = 'docker.state.v1'").run(JSON.stringify(state));
    rawDb.close();

    app = await startTestApp({
      DB_PATH: dbFile,
      CONTAINER_PUBLIC_HOST: 'vantage.lab.example',
      CONTAINER_DEFAULT_BIND_IP: '10.10.10.5',
    });
    const admin = app.client();
    admin.cookie = persistedAdminCookie;
    const adminMe = await admin.get<AuthInfo>('/auth/me');
    assert.equal(adminMe.status, 200);
    assert.equal(adminMe.body.user?.username, 'admin', 'demo restart keeps sessions');

    const persisted = await app.login('persisted-ops', 'persisted-password-123');
    const persistedMe = await persisted.get<AuthInfo>('/auth/me');
    assert.equal(persistedMe.status, 200);
    assert.equal(persistedMe.body.user?.username, 'persisted-ops');
    assert.deepEqual(persistedMe.body.user?.permissions, ['containers.managed.operate'], 'custom users survive demo restarts');

    const raw = await admin.get<DockerData>('/containers');
    assert.equal(raw.status, 200);
    const rawUnmanaged = raw.body.containers.find((container) => container.name === 'host-legacy-db');
    const rawManaged = raw.body.containers.find((container) => container.name === 'vantage-secret-worker');
    assert.ok(rawUnmanaged);
    assert.ok(rawManaged);
    assert.ok(rawUnmanaged.command.includes('SuperSecretPass'), 'admins still see raw engine details');
    assert.ok(rawManaged.command.includes('ManagedSecretPass'));
    assert.notEqual(raw.body.engine.endpoint, '');
    assert.ok(raw.body.volumes.some((volume) => volume.mountpoint?.includes('/var/lib/docker/volumes')));
    const managedSecretId = rawManaged.id;

    const appsAdmin = await admin.get<AppCenterData>('/apps');
    assert.equal(appsAdmin.status, 200);
    assert.equal(appsAdmin.body.publicHost, 'vantage.lab.example');
    assert.equal(appsAdmin.body.defaultBindIp, '10.10.10.5');
    assert.notEqual(appsAdmin.body.engine.endpoint, '');

    const adminTailscale = await admin.get<TailscaleStatus>('/tailscale');
    assert.equal(adminTailscale.status, 200);
    assert.equal(adminTailscale.body.account, 'ops@lab.example');
    assert.ok(adminTailscale.body.self?.currentAddress);
    assert.ok(adminTailscale.body.peers.some((peer) => peer.currentAddress !== null));

    const viewer = await app.login('viewer', 'view-demo');
    const viewerContainers = await viewer.get<DockerData>('/containers');
    assert.equal(viewerContainers.status, 200);
    assert.equal(viewerContainers.body.containers.some((container) => container.name === 'host-legacy-db'), false, 'viewers do not see unmanaged containers by default');
    const viewerManaged = viewerContainers.body.containers.find((container) => container.name === 'vantage-secret-worker');
    assert.ok(viewerManaged);
    assert.equal(viewerManaged.command.includes('ManagedSecretPass'), false);
    assert.equal(viewerManaged.command.includes('two word secret'), false);
    assert.ok(viewerManaged.command.includes(REDACTED_VALUE));
    assert.ok(viewerManaged.command.includes('--port 9000'));
    for (const secret of ['SuperSecretPass', 'tok-abc123', 'key-xyz', 'env-secret-value', 'ManagedSecretPass', '/var/lib/docker/volumes', 'unix://']) {
      assert.equal(viewerContainers.text.includes(secret), false, `viewer container view leaked ${secret}`);
    }
    assert.ok(viewerContainers.body.volumes.every((volume) => volume.mountpoint === null));
    assert.equal(viewerContainers.body.engine.endpoint, '');
    const viewerNetwork = viewerContainers.body.networks.find((network) => network.name === 'vantage-apps');
    assert.ok(viewerNetwork);
    assert.equal(viewerNetwork.containers.includes('host-legacy-db'), false, 'network membership of unmanaged containers is hidden too');
    assert.deepEqual([...viewerNetwork.containers].sort(), ['vantage-adguard', 'vantage-nginx-proxy', 'vantage-uptime']);
    assert.equal((await viewer.get(`/containers/${managedSecretId}/logs`)).status, 403);
    assert.equal((await viewer.post(`/containers/${managedSecretId}/stop`, {})).status, 403);
    assert.equal((await viewer.post('/containers/host-legacy-db/stop', {})).status, 403);
    assert.equal((await viewer.get('/containers/host-legacy-db/logs')).status, 403);
    assert.equal((await viewer.request('/containers/host-legacy-db', { method: 'DELETE', body: {} })).status, 403);

    const viewerApps = await viewer.get<AppCenterData>('/apps');
    assert.equal(viewerApps.body.publicHost, 'vantage.lab.example');
    assert.equal(viewerApps.body.defaultBindIp, '10.10.10.5');
    assert.equal(viewerApps.body.engine.endpoint, '');

    const viewerTailscale = await viewer.get<TailscaleStatus>('/tailscale');
    assert.equal(viewerTailscale.status, 200);
    assert.equal(viewerTailscale.body.account, null);
    assert.equal(viewerTailscale.body.self?.currentAddress, null);
    assert.ok(viewerTailscale.body.peers.every((peer) => peer.currentAddress === null));
    assert.equal(viewerTailscale.text.includes('198.51.100.'), false);
    assert.equal(viewerTailscale.text.includes('203.0.113.50'), false);
    assert.equal(viewerTailscale.body.self?.hostName, 'edge-gw');
    assert.equal(viewerTailscale.body.peers.length, 3);
    assert.equal(viewerTailscale.body.peers.filter((peer) => peer.online).length, 2);

    const operator = await app.login('operator', 'ops-demo');
    const operatorContainers = await operator.get<DockerData>('/containers');
    assert.equal(operatorContainers.status, 200);
    assert.equal(operatorContainers.body.containers.some((container) => container.name === 'host-legacy-db'), false, 'operators default to managed containers only');
    const operatorManaged = operatorContainers.body.containers.find((container) => container.name === 'vantage-secret-worker');
    assert.ok(operatorManaged);
    assert.equal(operatorManaged.command.includes('ManagedSecretPass'), false);
    assert.equal(operatorContainers.text.includes('SuperSecretPass'), false);
    assert.equal(operatorContainers.text.includes('/var/lib/docker/volumes'), false);
    assert.ok(operatorContainers.body.volumes.every((volume) => volume.mountpoint === null));
    assert.equal(operatorContainers.body.engine.endpoint, '');
    assert.equal((await operator.get('/containers/host-legacy-db/logs')).status, 403);
    assert.equal((await operator.post('/containers/host-legacy-db/stop', {})).status, 403);
    assert.equal((await operator.request('/containers/host-legacy-db', { method: 'DELETE', body: {} })).status, 403);
    assert.equal((await operator.get('/containers/does-not-exist/logs')).status, 404);
    const operatorTailscale = await operator.get<TailscaleStatus>('/tailscale');
    assert.equal(operatorTailscale.body.account, null);
    assert.ok(operatorTailscale.body.peers.every((peer) => peer.currentAddress === null));

    const operatorManagedStop = await operator.post(`/containers/${managedSecretId}/stop`, {});
    assert.equal(operatorManagedStop.status, 200, operatorManagedStop.text);
    assert.equal(operatorManagedStop.body.state, 'exited');
    assert.equal(operatorManagedStop.text.includes('ManagedSecretPass'), false, 'action responses are redacted for non-admins');
    assert.ok(operatorManagedStop.body.command.includes(REDACTED_VALUE));
    assert.equal((await operator.get(`/containers/${managedSecretId}/logs?tail=2`)).status, 200);
    assert.equal((await admin.get(`/containers/${managedSecretId}/logs?tail=2`)).status, 200);

    const allUsers = (await admin.get<{ users: ManagedUser[] }>('/admin/users')).body.users;
    const operatorId = allUsers.find((user) => user.username === 'operator')!.id;
    const viewerId = allUsers.find((user) => user.username === 'viewer')!.id;

    const grantOperate = await admin.put<ManagedUser>(`/admin/users/${operatorId}/permissions`, {
      permissions: ['containers.managed.operate', 'containers.unmanaged.operate'],
    });
    assert.equal(grantOperate.status, 200);
    const startedUnmanaged = await operator.post('/containers/host-legacy-db/start', {});
    assert.equal(startedUnmanaged.status, 200, startedUnmanaged.text);
    assert.equal(startedUnmanaged.body.name, 'host-legacy-db');
    assert.equal((await operator.get('/containers/host-legacy-db/logs')).status, 403, 'operate alone does not grant log access');
    assert.equal((await operator.get<DockerData>('/containers')).body.containers.some((container) => container.name === 'host-legacy-db'), false, 'operate alone does not grant listing');

    const revoked = await admin.put<ManagedUser>(`/admin/users/${operatorId}/permissions`, { permissions: ['containers.managed.operate'] });
    assert.equal(revoked.status, 200);
    assert.equal((await operator.post('/containers/host-legacy-db/stop', {})).status, 403, 'revocation takes effect immediately on the existing session');

    const grantViewer = await admin.put<ManagedUser>(`/admin/users/${viewerId}/permissions`, {
      permissions: ['containers.managed.operate', 'containers.unmanaged.read'],
    });
    assert.equal(grantViewer.status, 200);
    assert.deepEqual(grantViewer.body.permissions, ['containers.managed.operate', 'containers.unmanaged.read']);
    const viewerContainers2 = await viewer.get<DockerData>('/containers');
    const viewerUnmanaged = viewerContainers2.body.containers.find((container) => container.name === 'host-legacy-db');
    assert.ok(viewerUnmanaged, 'unmanaged.read lists unmanaged containers even for viewers');
    assert.equal(viewerUnmanaged.command.includes('SuperSecretPass'), false);
    assert.ok(viewerUnmanaged.command.includes(REDACTED_VALUE));
    assert.equal(viewerContainers2.text.includes('SuperSecretPass'), false);
    assert.equal(viewerContainers2.text.includes('tok-abc123'), false);
    assert.equal(viewerContainers2.text.includes('env-secret-value'), false);
    assert.ok(viewerContainers2.body.volumes.every((volume) => volume.mountpoint === null));
    assert.equal(viewerContainers2.body.engine.endpoint, '');
    assert.equal((await viewer.get('/containers/host-legacy-db/logs')).status, 403, 'unmanaged.read does not grant logs');
    assert.equal((await viewer.post('/containers/host-legacy-db/stop', {})).status, 403, 'unmanaged.read does not grant operate');
    assert.equal((await viewer.request('/containers/host-legacy-db', { method: 'DELETE', body: {} })).status, 403);
    const viewerManagedStop = await viewer.post(`/containers/${managedSecretId}/stop`, {});
    assert.equal(viewerManagedStop.status, 200, 'the earlier two permissions still allow managed actions');
    assert.equal((await viewer.get(`/containers/${managedSecretId}/logs?tail=2`)).status, 200);
    assert.equal((await viewer.post('/apps/uptime/stop', {})).status, 200, 'app lifecycle accepts an explicitly granted viewer');
    assert.equal((await admin.put(`/admin/users/${viewerId}/permissions`, { permissions: ['containers.unmanaged.logs'] })).status, 400, 'unmanaged.logs cannot be granted to viewers');

    const grantAll = await admin.put<ManagedUser>(`/admin/users/${operatorId}/permissions`, {
      permissions: [
        'containers.managed.operate',
        'containers.unmanaged.read',
        'containers.unmanaged.logs',
        'containers.unmanaged.operate',
        'containers.unmanaged.admin',
      ],
    });
    assert.equal(grantAll.status, 200);
    const operatorAll = await operator.get<DockerData>('/containers');
    const listedUnmanaged = operatorAll.body.containers.find((container) => container.name === 'host-legacy-db');
    assert.ok(listedUnmanaged);
    assert.equal(listedUnmanaged.command.includes('SuperSecretPass'), false);
    assert.equal(listedUnmanaged.command.includes('tok-abc123'), false);
    assert.equal(listedUnmanaged.command.includes('env-secret-value'), false);
    assert.ok(listedUnmanaged.command.includes(REDACTED_VALUE));
    assert.equal(operatorAll.text.includes('SuperSecretPass'), false);
    assert.equal(operatorAll.text.includes('/var/lib/docker/volumes'), false, 'non-admin operators with read still never see host mountpoints');
    assert.ok(operatorAll.body.volumes.every((volume) => volume.mountpoint === null));
    assert.equal(operatorAll.body.engine.endpoint, '');
    const unmanagedLogs = await operator.get<{ lines: string[] }>('/containers/host-legacy-db/logs');
    assert.equal(unmanagedLogs.status, 200, unmanagedLogs.text);
    assert.ok(unmanagedLogs.body.lines.length > 0);

    // containers.unmanaged.admin also opens raw image/network/volume management for trusted operators.
    const createdVolume = await operator.post<{ name: string; mountpoint: string | null }>('/volumes', { name: 'ops-managed-volume' });
    assert.equal(createdVolume.status, 200, createdVolume.text);
    assert.equal(createdVolume.body.mountpoint, null, 'host volume paths stay hidden from non-admins');
    assert.equal((await operator.request('/volumes/ops-managed-volume', { method: 'DELETE', body: {} })).status, 200);
    const createdNetwork = await operator.post<{ id: string; name: string }>('/networks', { name: 'ops-managed-net' });
    assert.equal(createdNetwork.status, 200, createdNetwork.text);
    assert.equal((await operator.request(`/networks/${createdNetwork.body.id}`, { method: 'DELETE', body: {} })).status, 200);
    const pruneResult = await operator.post<{ removed: number }>('/images/prune', {});
    assert.equal(pruneResult.status, 200, pruneResult.text);
    const unusedImage = operatorAll.body.images.find((image) => image.repoTags.includes('syncthing/syncthing:latest'));
    assert.ok(unusedImage);
    assert.equal((await operator.request(`/images/${encodeURIComponent('syncthing/syncthing:latest')}`, { method: 'DELETE', body: {} })).status, 200);
    assert.equal((await operator.post('/images/pull', { reference: 'redis:7-alpine' })).status, 403, 'image pulls remain admin-only');
    assert.equal((await operator.post('/apps/install', { templateId: 'filebrowser', instanceName: 'operator-files' })).status, 403, 'app installation remains admin-only');
    assert.equal((await viewer.post('/volumes', { name: 'viewer-forbidden-volume' })).status, 403);

    assert.equal((await operator.request(`/containers/${managedSecretId}`, { method: 'DELETE', body: {} })).status, 403, 'even unmanaged.admin cannot delete managed containers directly');
    const removed = await operator.request('/containers/host-legacy-db', { method: 'DELETE', body: {} });
    assert.equal(removed.status, 200, removed.text);
    assert.equal(removed.body.name, 'host-legacy-db');
    assert.equal((await operator.request('/containers/host-legacy-db', { method: 'DELETE', body: {} })).status, 404);

    const operatorAuditTrail = await admin.get('/admin/audit?pageSize=100');
    assert.ok(operatorAuditTrail.body.items.some((item: { action: string; target: string }) => item.action === 'container.start' && item.target === 'host-legacy-db'));
    assert.ok(operatorAuditTrail.body.items.some((item: { action: string; target: string }) => item.action === 'container.removed' && item.target === 'host-legacy-db'));
  } finally {
    if (app) await app.close();
    if (first) await first.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('VULN-04 Compose: raw YAML requires compose.yaml.read while deploy, redeploy and down require compose.deploy', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    const yaml = [
      'services:',
      '  web:',
      '    image: nginx:1.27-alpine',
      '    restart: unless-stopped',
      '    environment:',
      '      APP_SECRET: stack-secret-value-42',
      '    ports:',
      '      - "127.0.0.1:18090:80"',
      '    networks: [backend]',
      'networks:',
      '  backend: {}',
      '',
    ].join('\n');
    const deployed = await admin.post<ComposeStack>('/stacks', { name: 'perm-stack', description: 'permission stack', composeYaml: yaml });
    assert.equal(deployed.status, 201, deployed.text);
    assert.equal(deployed.body.composeYaml, yaml);

    const adminList = await admin.get<ComposeStackData>('/stacks');
    assert.equal(adminList.body.stacks.find((stack) => stack.name === 'perm-stack')?.composeYaml, yaml);
    assert.notEqual(adminList.body.engine.endpoint, '');

    const operatorList = await operator.get<ComposeStackData>('/stacks');
    assert.equal(operatorList.status, 200);
    const operatorStack = operatorList.body.stacks.find((stack) => stack.name === 'perm-stack');
    assert.ok(operatorStack);
    assert.equal(operatorStack.composeYaml, null);
    assert.equal(operatorList.body.engine.endpoint, '', 'non-admin stack listings hide the raw engine endpoint');
    assert.equal(operatorList.text.includes('stack-secret-value-42'), false, 'operators without compose.yaml.read never receive raw YAML');
    assert.equal((await operator.get('/stacks/examples')).status, 200);
    assert.equal((await operator.post('/stacks/validate', { name: 'perm-stack', composeYaml: yaml })).status, 200);

    const operatorLifecycle = await operator.post<ComposeStack>('/stacks/perm-stack/restart', {});
    assert.equal(operatorLifecycle.status, 200, operatorLifecycle.text);
    assert.equal(operatorLifecycle.body.composeYaml, null, 'lifecycle responses are also YAML-redacted');
    assert.equal(operatorLifecycle.text.includes('stack-secret-value-42'), false);

    assert.equal((await operator.post('/stacks/perm-stack/redeploy', { composeYaml: yaml.replace('18090', '18092') })).status, 403);
    assert.equal((await operator.post('/stacks/perm-stack/down', {})).status, 403);
    assert.equal((await operator.post('/stacks', { name: 'second-stack', composeYaml: yaml.replace('18090', '18091') })).status, 403);
    assert.equal((await viewer.get('/stacks')).status, 403);
    assert.equal((await viewer.get('/stacks/examples')).status, 403);
    assert.equal((await viewer.post('/stacks/validate', { name: 'perm-stack', composeYaml: yaml })).status, 403);
    assert.equal((await viewer.post('/stacks/perm-stack/restart', {})).status, 403);

    const userRows = (await admin.get<{ users: ManagedUser[] }>('/admin/users')).body.users;
    const viewerId = userRows.find((user) => user.username === 'viewer')!.id;
    assert.equal((await admin.put(`/admin/users/${viewerId}/permissions`, { permissions: ['compose.deploy'] })).status, 400);
    const grantViewerManaged = await admin.put<ManagedUser>(`/admin/users/${viewerId}/permissions`, {
      permissions: ['containers.managed.operate'],
    });
    assert.equal(grantViewerManaged.status, 200, grantViewerManaged.text);
    const viewerStacks = await viewer.get<ComposeStackData>('/stacks');
    assert.equal(viewerStacks.status, 200, viewerStacks.text);
    const viewerStack = viewerStacks.body.stacks.find((stack) => stack.name === 'perm-stack');
    assert.ok(viewerStack);
    assert.equal(viewerStack.composeYaml, null, 'a viewer with managed.operate sees sanitized stack summaries only');
    assert.equal(viewerStacks.body.engine.endpoint, '');
    assert.equal(viewerStacks.text.includes('stack-secret-value-42'), false);
    assert.equal((await viewer.get('/stacks/examples')).status, 200);
    assert.equal((await viewer.post('/stacks/validate', { name: 'perm-stack', composeYaml: yaml })).status, 200);
    const viewerRestart = await viewer.post<ComposeStack>('/stacks/perm-stack/restart', {});
    assert.equal(viewerRestart.status, 200, viewerRestart.text);
    assert.equal(viewerRestart.body.composeYaml, null);
    assert.equal(viewerRestart.text.includes('stack-secret-value-42'), false);
    assert.equal((await viewer.post('/stacks/perm-stack/redeploy', { composeYaml: yaml.replace('18090', '18092') })).status, 403);
    assert.equal((await viewer.post('/stacks/perm-stack/down', {})).status, 403);

    const operatorId = userRows.find((user) => user.username === 'operator')!.id;
    const grantRead = await admin.put<ManagedUser>(`/admin/users/${operatorId}/permissions`, {
      permissions: ['containers.managed.operate', 'compose.yaml.read'],
    });
    assert.equal(grantRead.status, 200);
    const operatorListWithRead = await operator.get<ComposeStackData>('/stacks');
    assert.equal(operatorListWithRead.body.stacks.find((stack) => stack.name === 'perm-stack')?.composeYaml, yaml, 'compose.yaml.read takes effect immediately');
    assert.equal((await operator.post('/stacks/perm-stack/redeploy', { composeYaml: yaml.replace('18090', '18092') })).status, 403, 'reading YAML does not imply deploy rights');

    const grantDeployWithoutRead = await admin.put<ManagedUser>(`/admin/users/${operatorId}/permissions`, {
      permissions: ['containers.managed.operate', 'compose.deploy'],
    });
    assert.equal(grantDeployWithoutRead.status, 200);
    const redeployed = await operator.post<ComposeStack>('/stacks/perm-stack/redeploy', { composeYaml: yaml.replace('18090', '18092') });
    assert.equal(redeployed.status, 200, redeployed.text);
    assert.equal(redeployed.body.composeYaml, null);
    assert.equal(redeployed.text.includes('stack-secret-value-42'), false);
    assert.equal((await operator.get<ComposeStackData>('/stacks')).body.stacks.find((stack) => stack.name === 'perm-stack')?.composeYaml, null);
    const down = await operator.post('/stacks/perm-stack/down', { removeVolumes: false });
    assert.equal(down.status, 200, down.text);
    const createdByOperator = await operator.post<ComposeStack>('/stacks', { name: 'second-stack', composeYaml: yaml.replace('18090', '18091') });
    assert.equal(createdByOperator.status, 201, createdByOperator.text);
    assert.equal(createdByOperator.body.composeYaml, null, 'a deployer without compose.yaml.read does not get raw YAML echoed back');

    const trail = await admin.get('/admin/audit?pageSize=100');
    assert.ok(trail.body.items.some((item: { action: string; result: string; target: string }) => item.action === 'stack.redeployed' && item.target === 'perm-stack' && item.result === 'success'));
    assert.ok(trail.body.items.some((item: { action: string; target: string }) => item.action === 'authz.denied' && item.target.includes('/stacks/perm-stack/down')));
  } finally {
    await app.close();
  }
});

test('VULN-09 HTTP limits: ingest auth-failure auditing, per-second row quota and per-account CSV export rate limit', async () => {
  const token = 'test-ingest-token-0123456789';
  const app = await startTestApp({
    INGEST_TOKEN: token,
    INGEST_MAX_RECORDS_PER_SECOND: '2',
    EXPORT_RATE_LIMIT_PER_MINUTE: '2',
    DEMO_SEED_FLOWS: 'false',
  });
  try {
    const now = Date.now();
    const flow = (index: number) => ({
      ts: now - 1000 + index,
      clientName: `rate-client-${index}`,
      srcIp: '10.10.10.36',
      srcPort: 50000 + index,
      dstIp: '203.0.113.10',
      dstPort: 443,
      protocol: 'TCP',
      domain: 'rate.example.test',
      app: 'rate-test',
      category: '其他',
      uploadBytes: 10,
      downloadBytes: 20,
      packets: 2,
      durationMs: 50,
      action: 'allow',
      risk: 'low',
    });
    const anonymous = app.client();
    const invalid = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: 'Bearer wrong-token', 'X-Vantage-Client': '' },
      body: { flows: [flow(0)] },
    });
    assert.equal(invalid.status, 401, 'machine ingestion is exempt from the browser CSRF header and rejects bad bearer tokens');
    const admin = await app.login();
    const afterInvalid = await admin.get('/admin/audit?pageSize=100');
    assert.ok(afterInvalid.body.items.some((item: { action: string }) => item.action === 'ingest.auth.failure'));

    const tooMany = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Vantage-Client': '' },
      body: { flows: [flow(1), flow(2), flow(3)] },
    });
    assert.equal(tooMany.status, 429);
    assert.equal(tooMany.body.error.code, 'INGEST_RATE_LIMITED');

    await new Promise((resolve) => setTimeout(resolve, 1100));
    const accepted = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Vantage-Client': '' },
      body: { flows: [flow(4), flow(5)] },
    });
    assert.equal(accepted.status, 202, accepted.text);
    assert.equal(accepted.body.accepted, 2);
    const limited = await anonymous.request('/ingest/flows', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Vantage-Client': '' },
      body: { flows: [flow(6)] },
    });
    assert.equal(limited.status, 429);
    assert.equal(limited.body.error.code, 'INGEST_RATE_LIMITED');
    assert.ok(limited.body.error.details.retryAfter >= 1);

    const exporter = await app.login();
    for (let index = 0; index < 2; index += 1) {
      const exported = await exporter.get('/audit/flows/export?range=24h');
      assert.equal(exported.status, 200, `export ${index + 1}: ${exported.text.slice(0, 120)}`);
      assert.match(exported.headers.get('content-type') ?? '', /text\/csv/i);
    }
    const limitedExport = await exporter.get('/audit/flows/export?range=24h');
    assert.equal(limitedExport.status, 429);
    assert.equal(limitedExport.body.error.code, 'EXPORT_RATE_LIMITED');
    assert.ok(limitedExport.body.error.details.retryAfter > 0);

    const otherAccount = await app.login('operator', 'ops-demo');
    const otherExport = await otherAccount.get('/audit/flows/export?range=24h');
    assert.equal(otherExport.status, 200, 'export quotas are tracked per authenticated account');
    const afterExports = await exporter.get('/admin/audit?pageSize=100');
    assert.ok(afterExports.body.items.some((item: { action: string }) => item.action === 'flows.export.throttled'));
  } finally {
    await app.close();
  }
});

test('live multi-user: normal restarts preserve custom users and sessions; env password rotation only revokes the bootstrap admin', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-live-users-'));
  const dbFile = path.join(dir, 'vantage.sqlite');
  const baseEnv: Record<string, string> = {
    DB_PATH: dbFile,
    VYOS_MODE: 'live',
    VYOS_API_URL: 'https://127.0.0.1:9',
    VYOS_API_KEY: 'unit-test-unused-router-key',
    DASHBOARD_ADMIN_USER: 'live-root',
    DASHBOARD_ADMIN_PASSWORD: 'a-long-live-only-password-123',
    DEMO_SEED_FLOWS: 'false',
  };
  let first: TestApp | null = null;
  try {
    first = await startTestApp(baseEnv);
    const root = await first.login('live-root', 'a-long-live-only-password-123');
    const created = await root.post<ManagedUser>('/admin/users', {
      username: 'live-ops',
      displayName: 'Live Ops',
      password: 'live-ops-password-123',
      role: 'operator',
      permissions: ['containers.managed.operate', 'changes.apply'],
    });
    assert.equal(created.status, 201, created.text);
    const ops = await first.login('live-ops', 'live-ops-password-123');
    const rootCookie = root.cookie;
    const opsCookie = ops.cookie;
    await first.close();
    first = null;

    const second = await startTestApp(baseEnv);
    try {
      const rootAgain = second.client();
      rootAgain.cookie = rootCookie;
      const listed = await rootAgain.get<{ users: ManagedUser[] }>('/admin/users');
      assert.equal(listed.status, 200, listed.text);
      assert.deepEqual(listed.body.users.map((user) => user.username).sort(), ['live-ops', 'live-root']);
      assert.deepEqual(listed.body.users.find((user) => user.username === 'live-ops')?.permissions, ['changes.apply', 'containers.managed.operate']);
      const opsAgain = second.client();
      opsAgain.cookie = opsCookie;
      const opsMe = await opsAgain.get<AuthInfo>('/auth/me');
      assert.equal(opsMe.status, 200);
      assert.equal(opsMe.body.user?.username, 'live-ops');
      assert.deepEqual(opsMe.body.user?.permissions, ['changes.apply', 'containers.managed.operate']);
      assert.equal((await second.login('live-ops', 'live-ops-password-123')).cookie.startsWith('vantage_session='), true);
    } finally {
      await second.close();
    }

    const third = await startTestApp({ ...baseEnv, DASHBOARD_ADMIN_PASSWORD: 'a-new-long-live-password-456' });
    try {
      const staleRoot = third.client();
      staleRoot.cookie = rootCookie;
      assert.equal((await staleRoot.get('/admin/users')).status, 401, 'rotation of DASHBOARD_ADMIN_PASSWORD revokes bootstrap admin sessions');
      const oldPasswordLogin = await third.client().post('/auth/login', { username: 'live-root', password: 'a-long-live-only-password-123' });
      assert.equal(oldPasswordLogin.status, 401);
      const newRoot = await third.login('live-root', 'a-new-long-live-password-456');
      const users = await newRoot.get<{ users: ManagedUser[] }>('/admin/users');
      assert.equal(users.status, 200);
      assert.deepEqual(users.body.users.map((user) => user.username).sort(), ['live-ops', 'live-root']);
      assert.equal(users.body.users.find((user) => user.username === 'live-root')?.role, 'admin');
      assert.equal(users.body.users.find((user) => user.username === 'live-root')?.enabled, true);
      const opsStill = third.client();
      opsStill.cookie = opsCookie;
      const opsMe = await opsStill.get<AuthInfo>('/auth/me');
      assert.equal(opsMe.status, 200, 'non-bootstrap sessions survive bootstrap admin password rotation');
      assert.equal(opsMe.body.user?.username, 'live-ops');
    } finally {
      await third.close();
    }
  } finally {
    if (first) await first.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
