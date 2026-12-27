import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startTestApp, stageChange, changesOf, type ApiResponse, type TestApp, type TestClient } from './helpers';
import { loadConfig, type AppConfig } from '../server/config';
import { closeDatabase, getKv, openDatabase } from '../server/db';
import { seedUsers } from '../server/auth';
import {
  decryptSecret,
  decryptSecretWithContext,
  encryptSecretWithContext,
  parseDataKey,
} from '../server/data-crypto';
import { AppError } from '../server/errors';
import { DemoDockerBackend } from '../server/docker/demo';
import type { ContainerSpec } from '../server/docker/backend';
import { VAULT_CONTEXT, SecretVault } from '../server/secret-vault';
import { StacksService } from '../server/stacks/service';
import { generateTotpCode, generateTotpSecret, totpUri, verifyTotp } from '../server/totp';
import type {
  AuthInfo,
  ComposeStack,
  ComposeStackData,
  ComposeValidationResult,
  DockerContainer,
  DockerData,
  LoginChallenge,
  ManagedUser,
  MfaSetupResult,
  MfaStatus,
  SecretListResult,
  SecretMetadata,
  SecretUpsertResult,
} from '../shared/types';

const DATA_KEY_HEX = '0123456789abcdef'.repeat(4);
const OTHER_DATA_KEY_HEX = 'fedcba9876543210'.repeat(4);
const STACKS_KEY = 'container.stacks.v1';

function demoConfig(overrides: Record<string, string> = {}): AppConfig {
  return loadConfig({
    NODE_ENV: 'test',
    VYOS_MODE: 'demo',
    DB_PATH: ':memory:',
    DEMO_SIMULATION: 'false',
    DEMO_SEED_FLOWS: 'false',
    VANTAGE_DATA_KEY: DATA_KEY_HEX,
    ...overrides,
  });
}

function tempDatabase(): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase2-'));
  return { dir, dbPath: path.join(dir, 'vantage.sqlite') };
}

function assertNoPlaintextInDatabase(dbPath: string, values: readonly string[]): void {
  for (const suffix of ['', '-wal', '-shm']) {
    const file = `${dbPath}${suffix}`;
    if (!fs.existsSync(file)) continue;
    const bytes = fs.readFileSync(file);
    for (const value of values) {
      if (!value) continue;
      assert.equal(bytes.includes(Buffer.from(value, 'utf8')), false, `${path.basename(file)} 的原始字节不应包含明文敏感值。`);
    }
  }
}

function sessionCookie(response: ApiResponse): string {
  const headers = response.headers.getSetCookie?.() ?? [];
  const raw = headers.find((value) => value.startsWith('vantage_session='));
  assert.ok(raw, 'response must issue a vantage_session cookie');
  return raw.split(';')[0]!;
}

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

function wrongCodeFor(secret: string, now = Date.now()): string {
  const valid = new Set<string>();
  for (let offset = -3; offset <= 3; offset += 1) {
    const code = generateTotpCode(secret, now + offset * 30_000);
    if (code) valid.add(code);
  }
  for (let value = 0; value < 1000; value += 1) {
    const candidate = String(value).padStart(6, '0');
    if (!valid.has(candidate)) return candidate;
  }
  throw new Error('could not generate an invalid TOTP code for the test window');
}

function nextCodeAfterUse(secret: string): string {
  const code = generateTotpCode(secret, Date.now() + 30_000);
  assert.ok(code);
  return code;
}

async function enableMfa(client: TestClient): Promise<{ secret: string; enableCode: string }> {
  const setup = await client.post<MfaSetupResult>('/auth/mfa/setup');
  assert.equal(setup.status, 200, setup.text);
  const enableCode = generateTotpCode(setup.body.secret, Date.now());
  assert.ok(enableCode);
  const enabled = await client.post('/auth/mfa/enable', { code: enableCode });
  assert.equal(enabled.status, 200, enabled.text);
  assert.deepEqual(enabled.body, { ok: true, enabled: true });
  return { secret: setup.body.secret, enableCode };
}

class CapturingDemoBackend extends DemoDockerBackend {
  readonly created: ContainerSpec[] = [];
  failNextWith?: string;

  override async createAndStart(spec: ContainerSpec): Promise<DockerContainer> {
    this.created.push({ ...spec, env: { ...spec.env }, labels: { ...spec.labels } });
    if (this.failNextWith !== undefined) {
      const value = this.failNextWith;
      this.failNextWith = undefined;
      throw new Error(`simulated engine failure while applying env POSTGRES_PASSWORD=${value} at postgres://app:${value}@db/app`);
    }
    return super.createAndStart(spec);
  }
}

// ── TOTP primitives ─────────────────────────────────────────────────────────

test('TOTP: RFC 6238 SHA-1 vectors, ±1 step window, replay rejection, strict input and URI format', () => {
  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const vectors: [number, string][] = [
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ];
  for (const [seconds, expected] of vectors) {
    const now = seconds * 1000;
    assert.equal(generateTotpCode(rfcSecret, now), expected, `RFC vector at T=${seconds}`);
    const verified = verifyTotp(rfcSecret, expected, now);
    assert.deepEqual(verified, { valid: true, step: Math.floor(seconds / 30) });
  }

  const generated = generateTotpSecret();
  assert.match(generated, /^[A-Z2-7]{32}$/);
  assert.notEqual(generated, generateTotpSecret());

  const now = 1_700_000_000_000;
  const step = Math.floor(now / 1000 / 30);
  const previous = generateTotpCode(generated, (step - 1) * 30_000)!;
  const current = generateTotpCode(generated, step * 30_000)!;
  const next = generateTotpCode(generated, (step + 1) * 30_000)!;
  const tooOld = generateTotpCode(generated, (step - 2) * 30_000)!;
  const tooNew = generateTotpCode(generated, (step + 2) * 30_000)!;
  assert.deepEqual(verifyTotp(generated, previous, now), { valid: true, step: step - 1 });
  assert.deepEqual(verifyTotp(generated, current, now), { valid: true, step });
  assert.deepEqual(verifyTotp(generated, next, now), { valid: true, step: step + 1 });
  assert.deepEqual(verifyTotp(generated, tooOld, now), { valid: false });
  assert.deepEqual(verifyTotp(generated, tooNew, now), { valid: false });

  assert.deepEqual(verifyTotp(generated, current, now, step - 1), { valid: true, step });
  assert.deepEqual(verifyTotp(generated, current, now, step), { valid: false });
  assert.deepEqual(verifyTotp(generated, previous, now, step), { valid: false });
  assert.deepEqual(verifyTotp(generated, next, now, step), { valid: true, step: step + 1 });

  assert.deepEqual(verifyTotp(generated, ` ${current} `, now), { valid: true, step });
  for (const malformed of ['', '12345', '1234567', '123 456', 'abcdef', '12345x', '１２３４５６']) {
    assert.deepEqual(verifyTotp(generated, malformed, now), { valid: false }, `must reject ${JSON.stringify(malformed)}`);
  }
  assert.deepEqual(verifyTotp('not-base32!', current, now), { valid: false });
  assert.deepEqual(verifyTotp(generated, current, Number.NaN), { valid: false });

  const uri = totpUri('Vantage', 'Vantage:alice', rfcSecret);
  assert.equal(
    uri,
    `otpauth://totp/Vantage%3Aalice?secret=${rfcSecret}&issuer=Vantage&algorithm=SHA1&digits=6&period=30`,
  );
  const parsed = new URL(uri);
  assert.equal(parsed.protocol, 'otpauth:');
  assert.equal(parsed.host, 'totp');
  assert.equal(parsed.pathname, '/Vantage%3Aalice');
  assert.equal(decodeURIComponent(parsed.pathname.slice(1)), 'Vantage:alice');
  assert.equal(parsed.searchParams.get('secret'), rfcSecret);
  assert.equal(parsed.searchParams.get('issuer'), 'Vantage');
  assert.equal(parsed.searchParams.get('algorithm'), 'SHA1');
  assert.equal(parsed.searchParams.get('digits'), '6');
  assert.equal(parsed.searchParams.get('period'), '30');
});

// ── Independent secrets vault ───────────────────────────────────────────────

test('SecretVault: encrypted AAD-separated storage, validation, exact whitespace, metadata and non-recursive refs', () => {
  const config = demoConfig();
  const db = openDatabase(config);
  seedUsers(db, config);
  try {
    const vault = new SecretVault(db, config);
    assert.equal(vault.available(), true);
    const adminId = Number((db.prepare("SELECT id FROM users WHERE username = 'admin'").get() as { id: number }).id);

    const exact = '  Vault-Whitespace-Value-9f3a7c1e \nline2\twith-tab  ';
    const first = vault.upsert('db_password', exact, adminId);
    assert.equal(first.created, true);
    assert.equal(first.secret.name, 'db_password');
    assert.equal(first.secret.createdBy, adminId);
    assert.equal(first.secret.updatedBy, adminId);
    assert.equal('value' in first.secret, false);
    assert.equal('ciphertext' in first.secret, false);
    const storedRow = db.prepare('SELECT * FROM vault_secrets WHERE name = ?').get('db_password') as Record<string, unknown>;
    assert.match(String(storedRow.ciphertext), /^enc:v1:/);
    assert.equal(String(storedRow.ciphertext).includes('Vault-Whitespace-Value'), false);
    assert.equal(decryptSecretWithContext(String(storedRow.ciphertext), parseDataKey(DATA_KEY_HEX)!, VAULT_CONTEXT), exact);
    assert.throws(() => decryptSecret(String(storedRow.ciphertext), parseDataKey(DATA_KEY_HEX)!), /无法解密/);
    assert.throws(() => decryptSecretWithContext(String(storedRow.ciphertext), parseDataKey(OTHER_DATA_KEY_HEX)!, VAULT_CONTEXT), /无法解密/);

    const second = vault.upsert('api_token', 'top-secret-api-token-Wx9', { id: adminId + 100 });
    assert.equal(second.created, true);
    assert.equal(second.secret.updatedBy, adminId + 100);
    const updated = vault.upsert('db_password', exact, adminId);
    assert.equal(updated.created, false);
    assert.equal(updated.secret.createdBy, adminId);
    assert.equal(updated.secret.updatedAt >= first.secret.updatedAt, true);

    const listed = vault.list();
    assert.deepEqual(listed.map((item) => item.name), ['api_token', 'db_password']);
    const serialized = JSON.stringify(listed);
    assert.equal(serialized.includes(exact), false);
    assert.equal(serialized.includes('top-secret-api-token-Wx9'), false);
    assert.equal(serialized.includes('enc:v1:'), false);
    assert.equal(vault.has('db_password'), true);
    assert.equal(vault.has('missing_name'), false);

    assert.deepEqual(vault.extractReferences('a ${SECRET:db_password} b ${SECRET:api_token} c ${SECRET:db_password}'), ['api_token', 'db_password']);
    assert.deepEqual(vault.extractReferences('no references here'), []);
    assert.equal(vault.resolveReferences('plain text with ${OTHER} and $SECRET:x'), 'plain text with ${OTHER} and $SECRET:x');
    assert.equal(vault.resolveReferences('${SECRET:db_password}'), exact);
    assert.equal(vault.resolveReferences('prefix:${SECRET:db_password}:suffix'), `prefix:${exact}:suffix`);
    assert.equal(vault.resolveReferences('a-${SECRET:db_password}-b-${SECRET:api_token}'), `a-${exact}-b-top-secret-api-token-Wx9`);

    vault.upsert('nested_ref', 'literal-${SECRET:api_token}-value', adminId);
    assert.equal(vault.resolveReferences('${SECRET:nested_ref}'), 'literal-${SECRET:api_token}-value');
    assert.equal(vault.resolveReferences('${SECRET:nested_ref}-${SECRET:api_token}'), 'literal-${SECRET:api_token}-value-top-secret-api-token-Wx9');

    for (const badName of ['a', 'Bad-Name', 'Upper', '1leading', 'has space', 'a-b', 'a'.repeat(65), '']) {
      assert.throws(() => vault.upsert(badName, 'value', adminId), (error: unknown) =>
        error instanceof AppError && error.status === 400 && error.code === 'SECRET_INVALID_NAME');
    }
    assert.equal(vault.upsert('a'.repeat(64), 'max-name-value', adminId).created, true);
    assert.equal(vault.upsert('a_0', 'min-name-value', adminId).created, true);
    const maxValue = 'x'.repeat(16_384);
    assert.equal(vault.upsert('max_value', maxValue, adminId).secret.name, 'max_value');
    assert.equal(vault.resolveReferences('${SECRET:max_value}'), maxValue);
    for (const badValue of ['', 'x'.repeat(16_385), 'has\u0000nul', 'has\u0007bell', 'has\ud800lone-high', 'has\udc00lone-low']) {
      assert.throws(() => vault.upsert('bad_value', badValue, adminId), (error: unknown) =>
        error instanceof AppError && error.status === 400 && error.code === 'SECRET_INVALID_VALUE');
    }

    for (const malformed of ['${SECRET:Bad-Name}', 'x-${SECRET:Missing-Upper}-y', '${SECRET:a}', '${SECRET:}']) {
      assert.throws(() => vault.extractReferences(malformed), (error: unknown) =>
        error instanceof AppError && error.status === 400 && error.code === 'SECRET_INVALID_NAME');
      assert.throws(() => vault.resolveReferences(malformed), (error: unknown) =>
        error instanceof AppError && error.status === 400 && error.code === 'SECRET_INVALID_NAME');
    }
    assert.throws(() => vault.resolveReferences('${SECRET:db_password'), (error: unknown) =>
      error instanceof AppError && error.status === 400 && error.code === 'SECRET_INVALID_REFERENCE');
    assert.throws(() => vault.resolveReferences('${SECRET:missing_name}'), (error: unknown) => {
      return error instanceof AppError
        && error.status === 400
        && error.code === 'SECRET_NOT_FOUND'
        && error.message.includes('missing_name')
        && !error.message.includes(exact)
        && !error.message.includes('top-secret-api-token-Wx9');
    });

    // A corrupted/tampered ciphertext (or one encrypted under another AAD) fails closed without echoing it.
    db.prepare("UPDATE vault_secrets SET ciphertext = ? WHERE name = 'api_token'").run(
      encryptSecretWithContext('top-secret-api-token-Wx9', parseDataKey(DATA_KEY_HEX)!, 'vantage.compose.v1'),
    );
    assert.throws(() => vault.resolveReferences('${SECRET:api_token}'), (error: unknown) => {
      return error instanceof AppError
        && error.status === 503
        && error.code === 'SECRET_VAULT_UNAVAILABLE'
        && error.message.includes('api_token')
        && !error.message.includes('top-secret-api-token-Wx9')
        && !error.message.includes('enc:v1:');
    });

    assert.equal(vault.remove('db_password'), true);
    assert.equal(vault.remove('db_password'), false);
    assert.equal(vault.has('db_password'), false);

    const noKeyConfig = demoConfig({ VANTAGE_DATA_KEY: '' });
    const unavailable = new SecretVault(db, noKeyConfig);
    assert.equal(unavailable.available(), false);
    const metadataOnly = unavailable.list();
    assert.ok(metadataOnly.some((item) => item.name === 'api_token'));
    assert.equal(JSON.stringify(metadataOnly).includes('top-secret-api-token-Wx9'), false);
    for (const run of [
      () => unavailable.upsert('new_secret', 'value', adminId),
      () => unavailable.resolveReferences('${SECRET:api_token}'),
      () => unavailable.resolveReferences('plain-with-no-refs'),
    ]) {
      assert.throws(run, (error: unknown) => error instanceof AppError && error.status === 503 && error.code === 'SECRET_VAULT_UNAVAILABLE');
    }
    assert.equal(unavailable.remove('api_token'), true);
    assert.equal(unavailable.list().some((item) => item.name === 'api_token'), false);
  } finally {
    closeDatabase(db);
  }
});

// ── Compose + vault service integration ─────────────────────────────────────

test('Compose + vault: validate refs, resolved env only reaches backend, rotation, fail-before-teardown, placeholders, unavailable and scrubbed errors', async () => {
  const config = demoConfig();
  const db = openDatabase(config);
  seedUsers(db, config);
  const adminId = Number((db.prepare("SELECT id FROM users WHERE username = 'admin'").get() as { id: number }).id);
  const backend = new CapturingDemoBackend(db);
  const vault = new SecretVault(db, config);
  const service = new StacksService(backend, db, config, vault);
  const VAULT_PW = '  Vault-Db-P@ss-9f3a7c1e \nline2\t ';
  const EXTRA = 'extra-Secret-XYZ-123';
  const ROTATED = 'Rotated-Db-P@ss-6b1d2e4f';
  const YAML = [
    'services:',
    '  db:',
    '    image: postgres:16-alpine',
    '    environment:',
    '      POSTGRES_PASSWORD: "${SECRET:db_password}"',
    '      DATABASE_URL: "postgres://app:${SECRET:db_password}@db:5432/app"',
    '      COMBINED: "a-${SECRET:db_password}-b-${SECRET:db_extra}"',
    '      PLAIN: "plain-value"',
    '  web:',
    '    image: nginx:1.27-alpine',
    '    environment:',
    '      DB_PASSWORD: "${SECRET:db_password}"',
    '      EXTRA: "${SECRET:db_extra}"',
    '',
  ].join('\n');
  try {
    const initial = service.validate({ name: 'vault-stack', composeYaml: YAML });
    assert.equal(initial.valid, true, initial.error ?? '');
    assert.deepEqual(initial.secretRefs, ['db_extra', 'db_password']);
    assert.ok(initial.warnings.some((warning) => warning.includes('引用的密钥 db_extra 尚未在密钥库中定义')));
    assert.ok(initial.warnings.some((warning) => warning.includes('引用的密钥 db_password 尚未在密钥库中定义')));
    assert.equal(initial.warnings.some((warning) => warning.includes('Bad-Name')), false);

    await assert.rejects(service.deploy({ name: 'vault-stack', composeYaml: YAML }), (error: unknown) => {
      return error instanceof AppError
        && error.status === 400
        && error.code === 'SECRET_NOT_FOUND'
        && error.message.includes('db_password')
        && !error.message.includes(VAULT_PW)
        && !error.message.includes(EXTRA);
    });
    assert.equal(backend.created.length, 0, 'missing secret must fail before any container is created');
    assert.deepEqual((await service.list()).stacks, []);
    assert.equal(getKv(db, STACKS_KEY), null);

    vault.upsert('db_password', VAULT_PW, adminId);
    vault.upsert('db_extra', EXTRA, { id: adminId });
    const ready = service.validate({ name: 'vault-stack', composeYaml: YAML });
    assert.equal(ready.valid, true);
    assert.deepEqual(ready.secretRefs, ['db_extra', 'db_password']);
    assert.equal(ready.warnings.some((warning) => warning.includes('尚未在密钥库中定义')), false);

    const deployed = await service.deploy({ name: 'vault-stack', composeYaml: YAML, description: 'vault-backed stack' });
    assert.equal(deployed.status, 'running');
    assert.equal(deployed.totalCount, 2);
    assert.equal(deployed.composeYaml, YAML, 'stored/in-memory YAML must keep raw placeholders');
    assert.equal(deployed.composeYaml.includes(VAULT_PW), false);
    assert.equal(backend.created.length, 2);
    const dbSpec = backend.created.find((spec) => spec.name === 'vantage-stack-vault-stack-db')!;
    const webSpec = backend.created.find((spec) => spec.name === 'vantage-stack-vault-stack-web')!;
    assert.equal(dbSpec.env.POSTGRES_PASSWORD, VAULT_PW, 'exact secret bytes including whitespace/newlines/tabs');
    assert.equal(dbSpec.env.DATABASE_URL, `postgres://app:${VAULT_PW}@db:5432/app`);
    assert.equal(dbSpec.env.COMBINED, `a-${VAULT_PW}-b-${EXTRA}`);
    assert.equal(dbSpec.env.PLAIN, 'plain-value');
    assert.equal(webSpec.env.DB_PASSWORD, VAULT_PW);
    assert.equal(webSpec.env.EXTRA, EXTRA);
    assert.equal(JSON.stringify(deployed).includes(VAULT_PW), false);
    const rawKv = getKv(db, STACKS_KEY)!;
    assert.equal(rawKv.includes(VAULT_PW), false);
    assert.equal(rawKv.includes(EXTRA), false);
    assert.equal(rawKv.includes('${SECRET:db_password}'), false, 'stored YAML page is encrypted at rest when a key is configured');
    const decryptedKv = decryptSecret(JSON.parse(rawKv)[0].composeYaml, parseDataKey(DATA_KEY_HEX)!);
    assert.equal(decryptedKv.includes('${SECRET:db_password}'), true);
    assert.equal(decryptedKv.includes(VAULT_PW), false);
    assert.equal(decryptedKv.includes(EXTRA), false);
    assert.deepEqual(service.namesUsingSecret('db_password'), ['vault-stack']);
    assert.deepEqual(service.namesUsingSecret('db_extra'), ['vault-stack']);
    assert.deepEqual(service.namesUsingSecret('not_referenced'), []);
    assert.deepEqual(service.secretReferences(), { db_extra: ['vault-stack'], db_password: ['vault-stack'] });

    vault.upsert('db_password', ROTATED, adminId);
    backend.created.length = 0;
    const redeployed = await service.redeploy('vault-stack', { composeYaml: YAML });
    assert.equal(redeployed.status, 'running');
    assert.equal(backend.created.length, 2);
    for (const spec of backend.created) {
      assert.equal(spec.env.DB_PASSWORD ?? spec.env.POSTGRES_PASSWORD, ROTATED, 'redeploy must inject the rotated secret');
      assert.equal(JSON.stringify(spec.env).includes(VAULT_PW), false);
      if (spec.name.endsWith('-db')) {
        assert.equal(spec.env.DATABASE_URL, `postgres://app:${ROTATED}@db:5432/app`);
        assert.equal(spec.env.COMBINED, `a-${ROTATED}-b-${EXTRA}`);
      }
    }
    assert.equal(redeployed.composeYaml, YAML);
    assert.equal(getKv(db, STACKS_KEY)!.includes(ROTATED), false);

    backend.created.length = 0;
    const missingRedeployYaml = YAML.replace('EXTRA: "${SECRET:db_extra}"', 'EXTRA: "${SECRET:missing_secret}"');
    await assert.rejects(service.redeploy('vault-stack', { composeYaml: missingRedeployYaml }), (error: unknown) => {
      return error instanceof AppError
        && error.status === 400
        && error.code === 'SECRET_NOT_FOUND'
        && error.message.includes('missing_secret')
        && !error.message.includes(ROTATED)
        && !error.message.includes(EXTRA);
    });
    assert.equal(backend.created.length, 0, 'failed resolution must not create new resources');
    const afterMissing = backend.snapshot();
    const stillRunning = (await afterMissing).containers.filter((container) => container.labels['vantage.stack'] === 'vault-stack');
    assert.equal(stillRunning.length, 2);
    assert.ok(stillRunning.every((container) => container.state === 'running'), 'old stack containers must keep running');
    assert.equal((await service.get('vault-stack')).composeYaml, YAML, 'failed redeploy must not replace the stored definition');
    assert.equal((await service.get('vault-stack')).status, 'running');

    vault.upsert('placeholder_password', 'change-this-database-password', adminId);
    const placeholderYaml = YAML.replace('EXTRA: "${SECRET:db_extra}"', 'EXTRA: "${SECRET:placeholder_password}"');
    await assert.rejects(service.redeploy('vault-stack', { composeYaml: placeholderYaml }), (error: unknown) => {
      return error instanceof AppError
        && error.status === 400
        && error.code === 'VALIDATION_ERROR'
        && error.message.includes('占位')
        && !error.message.includes('change-this-database-password')
        && !error.message.includes(ROTATED);
    });
    assert.equal(backend.created.length, 0);
    assert.equal((await service.get('vault-stack')).composeYaml, YAML);
    assert.ok((await afterMissing).containers.filter((container) => container.labels['vantage.stack'] === 'vault-stack').every((container) => container.state === 'running'));
    const placeholderInvalid = service.validate({ name: 'vault-stack', composeYaml: placeholderYaml });
    assert.equal(placeholderInvalid.valid, true, 'placeholder resolution is a deploy-time guard, not a structural error');

    backend.failNextWith = ROTATED;
    await assert.rejects(service.redeploy('vault-stack', { composeYaml: YAML }), (error: unknown) => {
      return error instanceof AppError
        && error.status === 502
        && error.code === 'STACK_DEPLOY_FAILED'
        && !error.message.includes(ROTATED)
        && error.message.includes('<redacted-secret>');
    });
    const failedStack = await service.get('vault-stack');
    assert.equal(failedStack.status, 'failed');
    assert.ok(failedStack.lastError?.includes('<redacted-secret>'));
    assert.equal(failedStack.lastError?.includes(ROTATED), false, 'engine errors must be scrubbed before lastError persistence');
    assert.equal(getKv(db, STACKS_KEY)!.includes(ROTATED), false);
  } finally {
    closeDatabase(db);
  }

  const noKeyConfig = demoConfig({ VANTAGE_DATA_KEY: '' });
  const plainDb = openDatabase(noKeyConfig);
  seedUsers(plainDb, noKeyConfig);
  try {
    const plainBackend = new CapturingDemoBackend(plainDb);
    const keyless = new StacksService(plainBackend, plainDb, noKeyConfig);
    const validated = keyless.validate({ name: 'vault-stack', composeYaml: YAML });
    assert.equal(validated.valid, true, 'missing vault key must not make structurally valid Compose invalid');
    assert.deepEqual(validated.secretRefs, ['db_extra', 'db_password']);
    assert.ok(validated.warnings.some((warning) => warning.includes('密钥库不可用') && warning.includes('db_password')));
    await assert.rejects(keyless.deploy({ name: 'vault-stack', composeYaml: YAML }), (error: unknown) =>
      error instanceof AppError && error.status === 503 && error.code === 'SECRET_VAULT_UNAVAILABLE');
    assert.equal(plainBackend.created.length, 0);
    assert.deepEqual((await keyless.list()).stacks, []);
  } finally {
    closeDatabase(plainDb);
  }
});

// ── Vault API ───────────────────────────────────────────────────────────────

test('Vault API without key: admin-only, available=false, writes/resolution fail 503, metadata list and delete still work', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: '' });
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await operator.get('/admin/secrets')).status, 403);
    assert.equal((await operator.put('/admin/secrets/db_password', { value: 'irrelevant' })).status, 403);
    assert.equal((await viewer.get('/admin/secrets')).status, 403);
    assert.equal((await viewer.put('/admin/secrets/db_password', { value: 'irrelevant' })).status, 403);
    assert.equal((await viewer.request('/admin/secrets/db_password', { method: 'DELETE' })).status, 403);

    const listed = await admin.get<SecretListResult>('/admin/secrets');
    assert.equal(listed.status, 200);
    assert.deepEqual(listed.body, { available: false, secrets: [] });
    const created = await admin.put('/admin/secrets/db_password', { value: 'should-not-store' });
    assert.equal(created.status, 503);
    assert.equal(created.body.error.code, 'SECRET_VAULT_UNAVAILABLE');
    assert.equal(created.body.error.message.includes('should-not-store'), false);
    const rows = app.application.db.prepare('SELECT COUNT(*) AS n FROM vault_secrets').get() as { n: number };
    assert.equal(Number(rows.n), 0);

    // Metadata/ciphertext deletion does not need the key; listing remains metadata-only.
    const key = parseDataKey(DATA_KEY_HEX)!;
    app.application.db
      .prepare('INSERT INTO vault_secrets(name, ciphertext, created_at, updated_at, created_by, updated_by) VALUES(?, ?, ?, ?, ?, ?)')
      .run('legacy_secret', encryptSecretWithContext('legacy-ciphertext-value', key, VAULT_CONTEXT), 1000, 2000, 7, 8);
    const withMetadata = await admin.get<SecretListResult>('/admin/secrets');
    assert.equal(withMetadata.body.available, false);
    assert.deepEqual(withMetadata.body.secrets, [{ name: 'legacy_secret', createdAt: 1000, updatedAt: 2000, createdBy: 7, updatedBy: 8 }]);
    assert.equal(JSON.stringify(withMetadata.body).includes('legacy-ciphertext-value'), false);
    const removed = await admin.request('/admin/secrets/legacy_secret', { method: 'DELETE' });
    assert.equal(removed.status, 200, removed.text);
    assert.deepEqual(removed.body, { ok: true, name: 'legacy_secret' });
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM vault_secrets').get() as { n: number }).n), 0);
    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'secret.deleted'));
  } finally {
    await app.close();
  }
});

test('Vault API with key: RBAC, strict validation, write-only metadata, encryption at rest, audit hygiene and unreferenced delete', async () => {
  const { dir, dbPath } = tempDatabase();
  const rawValues = ['Vault-Api-Value-One-7d9a2c', 'Vault-Api-Value-Two-4e8b1f'];
  let app: TestApp | null = null;
  try {
    app = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await operator.get('/admin/secrets')).status, 403);
    assert.equal((await operator.put('/admin/secrets/db_password', { value: rawValues[0] })).status, 403);
    assert.equal((await viewer.get('/admin/secrets')).status, 403);
    assert.equal((await viewer.request('/admin/secrets/db_password', { method: 'DELETE' })).status, 403);
    assert.equal((await operator.request('/admin/secrets/db_password', { method: 'DELETE' })).status, 403);

    for (const badBody of [{}, { value: '' }, { value: 'x'.repeat(16_385) }, { value: 123 }, { value: 'ok', extra: true }]) {
      const rejected = await admin.put('/admin/secrets/db_password', badBody);
      assert.equal(rejected.status, 400, JSON.stringify(badBody).slice(0, 80));
      assert.equal(rejected.body.error.code, 'VALIDATION_ERROR');
    }
    const badName = await admin.put('/admin/secrets/Bad-Name', { value: rawValues[0] });
    assert.equal(badName.status, 400);
    assert.equal(badName.body.error.code, 'SECRET_INVALID_NAME');
    const nulValue = await admin.put('/admin/secrets/db_password', { value: 'bad\u0000value' });
    assert.equal(nulValue.status, 400);
    assert.equal(nulValue.body.error.code, 'SECRET_INVALID_VALUE');
    assert.equal(nulValue.body.error.message.includes('bad\u0000value'), false);

    const first = await admin.put<SecretUpsertResult>('/admin/secrets/db_password', { value: rawValues[0] });
    assert.equal(first.status, 201, first.text);
    assert.equal(first.body.created, true);
    const firstMeta = first.body.secret;
    assert.equal(firstMeta.name, 'db_password');
    assert.equal(typeof firstMeta.createdAt, 'number');
    assert.equal(typeof firstMeta.updatedAt, 'number');
    assert.equal(firstMeta.createdBy, 1);
    assert.equal(firstMeta.updatedBy, 1);
    assert.deepEqual(Object.keys(firstMeta).sort(), ['createdAt', 'createdBy', 'name', 'updatedAt', 'updatedBy']);
    assert.equal(first.text.includes(rawValues[0]), false);
    assert.equal(first.text.includes('enc:v1:'), false);

    const second = await admin.put<SecretUpsertResult>('/admin/secrets/db_password', { value: rawValues[1] });
    assert.equal(second.status, 200, second.text);
    assert.equal(second.body.created, false);
    assert.equal(second.body.secret.createdBy, 1);
    assert.equal(second.body.secret.updatedBy, 1);
    assert.equal(second.text.includes(rawValues[1]), false);

    const listed = await admin.get<SecretListResult>('/admin/secrets');
    assert.equal(listed.status, 200);
    assert.equal(listed.body.available, true);
    assert.deepEqual(listed.body.secrets.map((item: SecretMetadata) => item.name), ['db_password']);
    for (const value of rawValues) {
      assert.equal(listed.text.includes(value), false);
    }
    assert.equal(listed.text.includes('enc:v1:'), false);
    assert.equal(listed.text.includes('ciphertext'), false);

    const row = app.application.db.prepare('SELECT * FROM vault_secrets WHERE name = ?').get('db_password') as Record<string, unknown>;
    assert.match(String(row.ciphertext), /^enc:v1:/);
    assert.equal(row.created_by, 1);
    assert.equal(row.updated_by, 1);
    assert.equal(decryptSecretWithContext(String(row.ciphertext), parseDataKey(DATA_KEY_HEX)!, VAULT_CONTEXT), rawValues[1]);
    assert.throws(() => decryptSecret(String(row.ciphertext), parseDataKey(DATA_KEY_HEX)!), /无法解密/);

    const audit = await admin.get('/admin/audit?pageSize=100');
    const secretEntries = audit.body.items.filter((item: { action: string }) => item.action.startsWith('secret.'));
    assert.ok(secretEntries.some((item: { action: string; target: string; detail: string }) => item.action === 'secret.created' && item.target === 'db_password' && item.detail.includes('createdBy=1')));
    assert.ok(secretEntries.some((item: { action: string; target: string; detail: string }) => item.action === 'secret.updated' && item.target === 'db_password' && item.detail.includes('updatedBy=1')));
    const rawAudit = app.application.db.prepare('SELECT action, target, detail FROM audit_log').all() as Record<string, unknown>[];
    for (const value of rawValues) assert.equal(JSON.stringify(rawAudit).includes(value), false, 'audit rows must never contain a secret value');

    const removed = await admin.request('/admin/secrets/db_password', { method: 'DELETE' });
    assert.equal(removed.status, 200, removed.text);
    assert.deepEqual(removed.body, { ok: true, name: 'db_password' });
    assert.equal(JSON.stringify((await admin.get<SecretListResult>('/admin/secrets')).body.secrets), '[]');
    const afterDeleteAudit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(afterDeleteAudit.body.items.some((item: { action: string }) => item.action === 'secret.deleted'));
    assert.equal(afterDeleteAudit.text.includes(rawValues[0]) || afterDeleteAudit.text.includes(rawValues[1]), false);

    await app.close();
    app = null;
    assertNoPlaintextInDatabase(dbPath, rawValues);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Stacks API + vault: raw placeholders only in stored YAML, 409 in-use protection, rotate/redeploy, invalid refs, placeholder guard and keyless deployment refusal', async () => {
  const { dir, dbPath } = tempDatabase();
  const OLD = 'Stack-Api-Secret-Old-3f8c1a';
  const NEW = 'Stack-Api-Secret-New-8b2d4e';
  const rawValues = [OLD, NEW];
  let app: TestApp | null = null;
  const yamlFor = (secretName: string): string => [
    'services:',
    '  web:',
    '    image: nginx:1.27-alpine',
    '    environment:',
    '      APP_PASSWORD: "${SECRET:' + secretName + '}"',
    '      PUBLIC_FLAG: "visible"',
    '    ports:',
    '      - "127.0.0.1:18443:80"',
    '',
  ].join('\n');
  const YAML = yamlFor('app_password');
  try {
    app = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const admin = await app.login();

    const missingValidation = await admin.post<ComposeValidationResult>('/stacks/validate', { name: 'vault-stack', composeYaml: yamlFor('not_defined_yet') });
    assert.equal(missingValidation.status, 200);
    assert.equal(missingValidation.body.valid, true);
    assert.deepEqual(missingValidation.body.secretRefs, ['not_defined_yet']);
    assert.ok(missingValidation.body.warnings.some((warning) => warning.includes('引用的密钥 not_defined_yet 尚未在密钥库中定义')));
    const badNameValidation = await admin.post<ComposeValidationResult>('/stacks/validate', { name: 'vault-stack', composeYaml: yamlFor('Bad-Name') });
    assert.equal(badNameValidation.status, 200);
    assert.equal(badNameValidation.body.valid, false);
    assert.match(badNameValidation.body.error ?? '', /Bad-Name/);
    assert.match(badNameValidation.body.error ?? '', /密钥引用/);
    assert.deepEqual(badNameValidation.body.secretRefs, []);

    const created = await admin.put<SecretUpsertResult>('/admin/secrets/app_password', { value: OLD });
    assert.equal(created.status, 201, created.text);
    const beforeDeploy = await admin.post<ComposeValidationResult>('/stacks/validate', { name: 'vault-stack', composeYaml: YAML });
    assert.equal(beforeDeploy.body.valid, true);
    assert.deepEqual(beforeDeploy.body.secretRefs, ['app_password']);
    assert.equal(beforeDeploy.body.warnings.some((warning) => warning.includes('尚未在密钥库中定义')), false);

    const invalidDeploy = await admin.post('/stacks', { name: 'bad-name-stack', composeYaml: yamlFor('Bad-Name') });
    assert.equal(invalidDeploy.status, 400);
    assert.equal(invalidDeploy.body.error.code, 'SECRET_INVALID_NAME');
    const missingDeploy = await admin.post('/stacks', { name: 'missing-stack', composeYaml: yamlFor('not_defined_yet') });
    assert.equal(missingDeploy.status, 400);
    assert.equal(missingDeploy.body.error.code, 'SECRET_NOT_FOUND');
    assert.ok(missingDeploy.body.error.message.includes('not_defined_yet'));
    assert.equal((await admin.get<ComposeStackData>('/stacks')).body.stacks.length, 0, 'failed resolutions must not persist a stack');

    const placed = await admin.post<ComposeStack>('/stacks', { name: 'vault-stack', composeYaml: YAML });
    assert.equal(placed.status, 201, placed.text);
    assert.equal(placed.body.composeYaml, YAML);
    assert.equal(placed.text.includes(OLD), false, 'deploy response must never contain resolved secret values');
    assert.equal(placed.body.services[0]?.state, 'running');
    const listed = await admin.get<ComposeStackData>('/stacks');
    assert.equal(listed.body.stacks.find((stack) => stack.name === 'vault-stack')?.composeYaml, YAML);
    const containers = await admin.get<DockerData>('/containers');
    assert.equal(containers.text.includes(OLD), false);
    assert.equal(containers.text.includes('${SECRET:app_password}'), false, 'demo containers never persist env values');
    const rawKv = getKv(app.application.db, STACKS_KEY)!;
    assert.equal(rawKv.includes(OLD), false);
    assert.equal(decryptSecret(JSON.parse(rawKv)[0].composeYaml, parseDataKey(DATA_KEY_HEX)!).includes('${SECRET:app_password}'), true);

    const blocked = await admin.request('/admin/secrets/app_password', { method: 'DELETE' });
    assert.equal(blocked.status, 409, blocked.text);
    assert.equal(blocked.body.error.code, 'SECRET_IN_USE');
    assert.ok(blocked.body.error.message.includes('vault-stack'));
    assert.ok(blocked.body.error.message.includes('app_password'));
    assert.deepEqual(blocked.body.error.details.stacks, ['vault-stack']);
    assert.equal(blocked.text.includes(OLD), false);
    assert.equal((await admin.get<SecretListResult>('/admin/secrets')).body.secrets.some((item) => item.name === 'app_password'), true);

    const rotated = await admin.put<SecretUpsertResult>('/admin/secrets/app_password', { value: NEW });
    assert.equal(rotated.status, 200, rotated.text);
    assert.equal(rotated.body.created, false);
    const redeployed = await admin.post<ComposeStack>('/stacks/vault-stack/redeploy', { composeYaml: YAML });
    assert.equal(redeployed.status, 200, redeployed.text);
    assert.equal(redeployed.body.composeYaml, YAML);
    assert.equal(redeployed.text.includes(NEW), false);
    assert.equal((await admin.get<DockerData>('/containers')).body.containers.filter((container) => container.labels['vantage.stack'] === 'vault-stack').length, 1);

    const missingRedeploy = await admin.post('/stacks/vault-stack/redeploy', { composeYaml: yamlFor('missing_later') });
    assert.equal(missingRedeploy.status, 400);
    assert.equal(missingRedeploy.body.error.code, 'SECRET_NOT_FOUND');
    assert.ok(missingRedeploy.body.error.message.includes('missing_later'));
    const still = (await admin.get<ComposeStackData>('/stacks')).body.stacks.find((stack) => stack.name === 'vault-stack')!;
    assert.equal(still.composeYaml, YAML);
    assert.equal(still.status, 'running');
    assert.equal(still.runningCount, 1);
    assert.equal(still.lastError, null);

    const placeholderSecret = 'change-this-database-password';
    await admin.put('/admin/secrets/placeholder_password', { value: placeholderSecret });
    const placeholderRedeploy = await admin.post('/stacks/vault-stack/redeploy', { composeYaml: yamlFor('placeholder_password') });
    assert.equal(placeholderRedeploy.status, 400);
    assert.equal(placeholderRedeploy.body.error.code, 'VALIDATION_ERROR');
    assert.match(placeholderRedeploy.body.error.message, /占位/);
    assert.equal(placeholderRedeploy.text.includes(placeholderSecret), false, 'resolved sample placeholders must not be echoed');
    const stillAfterPlaceholder = (await admin.get<ComposeStackData>('/stacks')).body.stacks.find((stack) => stack.name === 'vault-stack')!;
    assert.equal(stillAfterPlaceholder.status, 'running');
    assert.equal(stillAfterPlaceholder.composeYaml, YAML);

    const down = await admin.post('/stacks/vault-stack/down', { removeVolumes: false });
    assert.equal(down.status, 200, down.text);
    assert.equal(down.body.removed, true);
    const deleted = await admin.request('/admin/secrets/app_password', { method: 'DELETE' });
    assert.equal(deleted.status, 200, deleted.text);
    assert.deepEqual(deleted.body, { ok: true, name: 'app_password' });
    assert.equal((await admin.get<SecretListResult>('/admin/secrets')).body.secrets.some((item) => item.name === 'app_password'), false);
    const removeOther = await admin.request('/admin/secrets/placeholder_password', { method: 'DELETE' });
    assert.equal(removeOther.status, 200, removeOther.text);

    await app.close();
    app = null;
    assertNoPlaintextInDatabase(dbPath, rawValues);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ── TOTP MFA API ────────────────────────────────────────────────────────────

test('MFA setup/enable: encrypted pending and active secrets, URI/secret returned once, status and managed user flags', async () => {
  const { dir, dbPath } = tempDatabase();
  const rawValues: string[] = [];
  let app: TestApp | null = null;
  try {
    app = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const admin = await app.login();
    const before = await admin.get<MfaStatus>('/auth/mfa');
    assert.deepEqual(before.body, { available: true, enabled: false });
    assert.equal((await admin.get<AuthInfo>('/auth/me')).body.user?.mfaEnabled, false);
    const usersBefore = await admin.get<{ users: ManagedUser[] }>('/admin/users');
    assert.equal(usersBefore.body.users.find((user) => user.username === 'admin')?.mfaEnabled, false);
    const me = await admin.get<AuthInfo>('/auth/me');
    const adminId = me.body.user!.id;

    const startedAt = Date.now();
    const setup = await admin.post<MfaSetupResult>('/auth/mfa/setup');
    assert.equal(setup.status, 200, setup.text);
    const { secret, otpauthUri, expiresAt } = setup.body;
    rawValues.push(secret);
    assert.match(secret, /^[A-Z2-7]{32}$/);
    assert.equal(otpauthUri, totpUri('Vantage', 'Vantage:admin', secret));
    assert.ok(otpauthUri.startsWith('otpauth://totp/Vantage%3Aadmin?'));
    assert.ok(expiresAt >= startedAt + 10 * 60_000 - 1000 && expiresAt <= Date.now() + 10 * 60_000 + 1000);
    assert.equal(setup.headers.get('cache-control'), 'no-store');

    let row = app.application.db.prepare('SELECT totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, totp_enabled FROM users WHERE id = ?').get(adminId) as Record<string, unknown>;
    assert.match(String(row.totp_pending_secret), /^enc:v1:/);
    assert.equal(String(row.totp_pending_secret).includes(secret), false);
    assert.equal(row.totp_pending_expires_at, expiresAt);
    assert.equal(row.totp_secret, null);
    assert.equal(row.totp_enabled, 0);

    const wrong = wrongCodeFor(secret);
    const rejected = await admin.post('/auth/mfa/enable', { code: wrong });
    assert.equal(rejected.status, 400, rejected.text);
    assert.equal(rejected.body.error.code, 'MFA_INVALID_CODE');
    assert.equal((await admin.get<MfaStatus>('/auth/mfa')).body.enabled, false);
    const malformed = await admin.post('/auth/mfa/enable', { code: '123', extra: true });
    assert.equal(malformed.status, 400);
    assert.equal(malformed.body.error.code, 'VALIDATION_ERROR');

    const enableCode = generateTotpCode(secret, Date.now())!;
    const enabled = await admin.post('/auth/mfa/enable', { code: enableCode });
    assert.equal(enabled.status, 200, enabled.text);
    assert.deepEqual(enabled.body, { ok: true, enabled: true });
    assert.equal(enabled.text.includes(secret), false);
    row = app.application.db.prepare('SELECT totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, totp_enabled FROM users WHERE id = ?').get(adminId) as Record<string, unknown>;
    assert.match(String(row.totp_secret), /^enc:v1:/);
    assert.equal(String(row.totp_secret).includes(secret), false);
    assert.equal(String(row.totp_secret).includes(enableCode), false);
    assert.equal(row.totp_pending_secret, null);
    assert.equal(row.totp_pending_expires_at, null);
    assert.equal(row.totp_enabled, 1);
    assert.equal(typeof row.totp_last_step, 'number');
    assert.deepEqual((await admin.get<MfaStatus>('/auth/mfa')).body, { available: true, enabled: true });
    const meEnabled = await admin.get<AuthInfo>('/auth/me');
    assert.equal(meEnabled.body.user?.mfaEnabled, true, 'existing session stays valid and reflects MFA state');
    const usersAfter = await admin.get<{ users: ManagedUser[] }>('/admin/users');
    assert.equal(usersAfter.body.users.find((user) => user.username === 'admin')?.mfaEnabled, true);
    assert.equal(JSON.stringify(usersAfter.body).includes(secret), false);

    const again = await admin.post('/auth/mfa/setup');
    assert.equal(again.status, 409);
    assert.equal(again.body.error.code, 'MFA_ALREADY_ENABLED');

    const auditBefore = await admin.get('/admin/audit?pageSize=100');
    assert.ok(auditBefore.body.items.some((item: { action: string }) => item.action === 'auth.mfa.enabled'));
    assert.equal(auditBefore.text.includes(secret), false);
    assert.equal(auditBefore.text.includes('otpauth'), false);
    const rawAudit = app.application.db.prepare('SELECT target, detail FROM audit_log').all() as Record<string, unknown>[];
    assert.equal(JSON.stringify(rawAudit).includes(secret), false);

    await app.close();
    app = null;
    assertNoPlaintextInDatabase(dbPath, rawValues);
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('MFA login: password-only challenge never sets a session; invalid/replayed codes, attempt cap, expiry and audits', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const { secret } = await enableMfa(admin);

    const badPassword = await app.client().post('/auth/login', { username: 'admin', password: 'definitely-wrong-password' });
    assert.equal(badPassword.status, 401);
    assert.equal(badPassword.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal(badPassword.body.mfaRequired, undefined);
    assert.equal(badPassword.headers.get('set-cookie'), null);

    const firstClient = app.client();
    const first = await firstClient.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(first.status, 200, first.text);
    assert.equal(first.body.mfaRequired, true);
    assert.equal(first.body.mode, 'demo');
    assert.equal(typeof first.body.challengeToken, 'string');
    assert.ok(first.body.challengeToken.length >= 32);
    assert.ok(first.body.expiresAt > Date.now() + 4 * 60_000);
    assert.equal('user' in first.body, false);
    assert.equal(first.headers.get('set-cookie'), null, 'password stage must not issue a session cookie');
    assert.equal((await firstClient.get<AuthInfo>('/auth/me')).body.user, null);

    const storedChallenges = app.application.db.prepare('SELECT token_hash, attempts FROM mfa_challenges').all() as { token_hash: string; attempts: number }[];
    assert.equal(storedChallenges.length, 1);
    assert.equal(storedChallenges[0]!.token_hash, sha256(first.body.challengeToken));
    assert.notEqual(storedChallenges[0]!.token_hash, first.body.challengeToken);

    const wrong = wrongCodeFor(secret);
    const badCode = await firstClient.post('/auth/login/totp', { challengeToken: first.body.challengeToken, code: wrong });
    assert.equal(badCode.status, 401, badCode.text);
    assert.equal(badCode.body.error.code, 'MFA_INVALID_CODE');
    assert.equal(badCode.headers.get('set-cookie'), null);
    const afterBad = app.application.db.prepare('SELECT attempts FROM mfa_challenges WHERE token_hash = ?').get(sha256(first.body.challengeToken)) as { attempts: number };
    assert.equal(Number(afterBad.attempts), 1);
    assert.equal((await firstClient.get<AuthInfo>('/auth/me')).body.user, null);

    const loginCode = nextCodeAfterUse(secret);
    const success = await firstClient.post<AuthInfo>('/auth/login/totp', { challengeToken: first.body.challengeToken, code: loginCode });
    assert.equal(success.status, 200, success.text);
    assert.equal(success.body.user?.username, 'admin');
    assert.equal(success.body.user?.mfaEnabled, true);
    assert.equal(success.body.mode, 'demo');
    const cookieHeader = success.headers.getSetCookie?.().find((value) => value.startsWith('vantage_session=')) ?? '';
    assert.match(cookieHeader, /HttpOnly/i);
    assert.match(cookieHeader, /SameSite=Strict/i);
    assert.match(cookieHeader, /Path=\/api/i);
    firstClient.cookie = sessionCookie(success);
    const me = await firstClient.get<AuthInfo>('/auth/me');
    assert.equal(me.body.user?.username, 'admin');
    assert.equal(me.body.user?.mfaEnabled, true);
    assert.equal(me.body.user?.permissions.length, 8);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges').get() as { n: number }).n), 0, 'success consumes the challenge');

    const tokenReplay = await app.client().post('/auth/login/totp', { challengeToken: first.body.challengeToken, code: loginCode });
    assert.equal(tokenReplay.status, 401);
    assert.equal(tokenReplay.body.error.code, 'MFA_CHALLENGE_INVALID');
    assert.equal(tokenReplay.headers.get('set-cookie'), null);

    const secondClient = app.client();
    const second = await secondClient.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(second.status, 200);
    const codeReplay = await secondClient.post('/auth/login/totp', { challengeToken: second.body.challengeToken, code: loginCode });
    assert.equal(codeReplay.status, 401, codeReplay.text);
    assert.equal(codeReplay.body.error.code, 'MFA_INVALID_CODE');
    assert.equal(codeReplay.headers.get('set-cookie'), null);
    assert.equal(secondClient.cookie, '');

    const thirdClient = app.client();
    const third = await thirdClient.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(third.status, 200);
    const wrongAgain = wrongCodeFor(secret);
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const failed = await thirdClient.post('/auth/login/totp', { challengeToken: third.body.challengeToken, code: wrongAgain });
      assert.equal(failed.status, 401, `attempt ${attempt}: ${failed.text}`);
      assert.equal(failed.body.error.code, 'MFA_INVALID_CODE');
      assert.equal(failed.headers.get('set-cookie'), null);
    }
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE token_hash = ?').get(sha256(third.body.challengeToken)) as { n: number }).n), 0, 'fifth failure burns the challenge');
    const afterCap = await thirdClient.post('/auth/login/totp', { challengeToken: third.body.challengeToken, code: nextCodeAfterUse(secret) });
    assert.equal(afterCap.status, 401);
    assert.equal(afterCap.body.error.code, 'MFA_CHALLENGE_INVALID');
    assert.equal(afterCap.headers.get('set-cookie'), null);

    const fourthClient = app.client();
    const fourth = await fourthClient.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(fourth.status, 200);
    app.application.db.prepare('UPDATE mfa_challenges SET expires_at = ? WHERE token_hash = ?').run(Date.now() - 1, sha256(fourth.body.challengeToken));
    const expired = await fourthClient.post('/auth/login/totp', { challengeToken: fourth.body.challengeToken, code: nextCodeAfterUse(secret) });
    assert.equal(expired.status, 401);
    assert.equal(expired.body.error.code, 'MFA_CHALLENGE_INVALID');
    assert.equal(expired.headers.get('set-cookie'), null);

    const missingToken = await app.client().post('/auth/login/totp', { challengeToken: 'x'.repeat(40), code: nextCodeAfterUse(secret) });
    assert.equal(missingToken.status, 401);
    assert.equal(missingToken.body.error.code, 'MFA_CHALLENGE_INVALID');
    const invalidBody = await app.client().post('/auth/login/totp', { challengeToken: 'short', code: '123456' });
    assert.equal(invalidBody.status, 400);
    assert.equal(invalidBody.body.error.code, 'VALIDATION_ERROR');

    const audit = await admin.get('/admin/audit?pageSize=100');
    const actions = audit.body.items.map((item: { action: string }) => item.action);
    assert.ok(actions.includes('auth.login.mfa.challenge'));
    assert.ok(actions.includes('auth.login.mfa.success'));
    assert.ok(actions.includes('auth.login.mfa.failure'));
    for (const forbidden of [secret, first.body.challengeToken, second.body.challengeToken, third.body.challengeToken, fourth.body.challengeToken, loginCode]) {
      assert.equal(audit.text.includes(forbidden), false, 'audit API must not contain secrets, codes or challenge tokens');
    }
    const rawAudit = app.application.db.prepare('SELECT action, target, detail FROM audit_log').all() as Record<string, unknown>[];
    for (const forbidden of [secret, first.body.challengeToken, second.body.challengeToken, loginCode]) {
      assert.equal(JSON.stringify(rawAudit).includes(forbidden), false);
    }
    const rawChallenges = JSON.stringify(app.application.db.prepare('SELECT * FROM mfa_challenges').all());
    assert.equal(rawChallenges.includes(first.body.challengeToken), false);
  } finally {
    await app.close();
  }
});

test('MFA apply gate: missing code 403, invalid code 400, valid code consumed, confirm needs no new code, replay rejected', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const change = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'MFA guard rule one',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.50',
      destinationPort: '445',
      log: false,
    });
    const { secret } = await enableMfa(admin);
    assert.equal((await admin.get<AuthInfo>('/auth/me')).body.user?.mfaEnabled, true);
    const rulesBefore = (await admin.get('/firewall')).body.chains.forward.rules.length;

    const missing = await admin.post(`/changes/${change.id}/apply`, {});
    assert.equal(missing.status, 403, missing.text);
    assert.equal(missing.body.error.code, 'MFA_REQUIRED');
    assert.equal(missing.body.error.message, '此高风险操作需要身份验证器动态码。');
    assert.deepEqual(missing.body.error.details, { mfaRequired: true });
    const stateAfterMissing = await changesOf(admin);
    assert.equal(stateAfterMissing.staged.find((item) => item.id === change.id)?.status, 'staged');
    assert.equal(stateAfterMissing.pendingConfirm, null);
    assert.equal((await admin.get('/firewall')).body.chains.forward.rules.length, rulesBefore);

    const invalid = await admin.post(`/changes/${change.id}/apply`, { totpCode: wrongCodeFor(secret) });
    assert.equal(invalid.status, 400, invalid.text);
    assert.equal(invalid.body.error.code, 'MFA_INVALID_CODE');
    assert.equal((await changesOf(admin)).staged.find((item) => item.id === change.id)?.status, 'staged');
    assert.equal((await admin.get('/firewall')).body.chains.forward.rules.length, rulesBefore);

    const malformed = await admin.post(`/changes/${change.id}/apply`, { totpCode: '123' });
    assert.equal(malformed.status, 400, malformed.text);
    assert.equal(malformed.body.error.code, 'MFA_INVALID_CODE');
    const extra = await admin.post(`/changes/${change.id}/apply`, { totpCode: nextCodeAfterUse(secret), extra: true });
    assert.equal(extra.status, 400);
    assert.equal((await changesOf(admin)).staged.find((item) => item.id === change.id)?.status, 'staged');

    const code = nextCodeAfterUse(secret);
    const applied = await admin.post(`/changes/${change.id}/apply`, { totpCode: code });
    assert.equal(applied.status, 200, applied.text);
    assert.equal(applied.body.change.status, 'pending_confirm');
    const rulesAfter = (await admin.get('/firewall')).body.chains.forward.rules as { description: string }[];
    assert.equal(rulesAfter.length, rulesBefore + 1);
    assert.ok(rulesAfter.some((rule) => rule.description === 'MFA guard rule one'));

    const confirmed = await admin.post(`/changes/${change.id}/confirm`, {});
    assert.equal(confirmed.status, 200, confirmed.text);
    assert.equal(confirmed.body.change.status, 'applied');

    const second = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'MFA guard rule two',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.51',
      destinationPort: '446',
      log: false,
    });
    const replay = await admin.post(`/changes/${second.id}/apply`, { totpCode: code });
    assert.equal(replay.status, 400, replay.text);
    assert.equal(replay.body.error.code, 'MFA_INVALID_CODE');
    const stateAfterReplay = await changesOf(admin);
    assert.equal(stateAfterReplay.staged.find((item) => item.id === second.id)?.status, 'staged');
    assert.equal(stateAfterReplay.pendingConfirm, null);
    assert.equal((await admin.get('/firewall')).body.chains.forward.rules.some((rule: { description: string }) => rule.description === 'MFA guard rule two'), false);
  } finally {
    await app.close();
  }
});

test('MFA self-service disable and admin reset: credential checks, field/challenge/session cleanup and audit', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const { secret } = await enableMfa(admin);
    const disableCode = nextCodeAfterUse(secret);

    const wrongPassword = await admin.post('/auth/mfa/disable', { password: 'not-the-password', code: disableCode });
    assert.equal(wrongPassword.status, 401, wrongPassword.text);
    assert.equal(wrongPassword.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal((await admin.get<MfaStatus>('/auth/mfa')).body.enabled, true, 'failed password must not disable MFA');
    const wrongCode = await admin.post('/auth/mfa/disable', { password: 'admin', code: wrongCodeFor(secret) });
    assert.equal(wrongCode.status, 400, wrongCode.text);
    assert.equal(wrongCode.body.error.code, 'MFA_INVALID_CODE');
    assert.equal((await admin.get<MfaStatus>('/auth/mfa')).body.enabled, true);

    // Create a pending login challenge that must be purged when MFA is disabled.
    const pendingLogin = await app.client().post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(pendingLogin.status, 200);
    assert.equal(pendingLogin.body.mfaRequired, true);

    const disabled = await admin.post('/auth/mfa/disable', { password: 'admin', code: disableCode });
    assert.equal(disabled.status, 200, disabled.text);
    assert.deepEqual(disabled.body, { ok: true, enabled: false });
    assert.equal(disabled.text.includes(secret) || disabled.text.includes(disableCode), false);
    assert.deepEqual((await admin.get<MfaStatus>('/auth/mfa')).body, { available: true, enabled: false });
    const me = await admin.get<AuthInfo>('/auth/me');
    assert.equal(me.body.user?.username, 'admin', 'current session is preserved after self-disable');
    assert.equal(me.body.user?.mfaEnabled, false);
    const cleared = app.application.db.prepare("SELECT totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, totp_enabled FROM users WHERE username = 'admin'").get() as Record<string, unknown>;
    assert.equal(cleared.totp_secret, null);
    assert.equal(cleared.totp_pending_secret, null);
    assert.equal(cleared.totp_pending_expires_at, null);
    assert.equal(cleared.totp_last_step, null);
    assert.equal(cleared.totp_enabled, 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges').get() as { n: number }).n), 0);
    const clearedChallenge = await app.client().post('/auth/login/totp', { challengeToken: pendingLogin.body.challengeToken, code: disableCode });
    assert.equal(clearedChallenge.status, 401);
    assert.equal(clearedChallenge.body.error.code, 'MFA_CHALLENGE_INVALID');

    const directLogin = await app.client().post<AuthInfo>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(directLogin.status, 200, directLogin.text);
    assert.equal(directLogin.body.mfaRequired, undefined);
    assert.equal(directLogin.body.user?.username, 'admin');
    assert.equal(directLogin.body.user?.mfaEnabled, false);
    assert.match(directLogin.headers.get('set-cookie') ?? '', /vantage_session=/);
    const again = await admin.post('/auth/mfa/disable', { password: 'admin', code: disableCode });
    assert.equal(again.status, 409);
    assert.equal(again.body.error.code, 'MFA_NOT_ENABLED');
    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'auth.mfa.disabled'));
    assert.equal(audit.text.includes(secret) || audit.text.includes(disableCode), false);

    // Admin reset of another user's MFA clears enrollment, challenges and sessions.
    const created = await admin.post<ManagedUser>('/admin/users', {
      username: 'alice',
      displayName: 'Alice',
      password: 'alice-long-password-123',
      role: 'operator',
    });
    assert.equal(created.status, 201, created.text);
    const aliceId = created.body.id;
    const alice = await app.login('alice', 'alice-long-password-123');
    await enableMfa(alice);
    const oldAliceCookie = alice.cookie;
    const adminListBefore = await admin.get<{ users: ManagedUser[] }>('/admin/users');
    assert.equal(adminListBefore.body.users.find((user) => user.username === 'alice')?.mfaEnabled, true);
    const challengeLogin = await app.client().post<LoginChallenge>('/auth/login', { username: 'alice', password: 'alice-long-password-123' });
    assert.equal(challengeLogin.status, 200);
    assert.equal(challengeLogin.body.mfaRequired, true);

    const reset = await admin.post(`/admin/users/${aliceId}/reset-mfa`);
    assert.equal(reset.status, 200, reset.text);
    assert.deepEqual(reset.body, { ok: true, id: aliceId });
    const aliceRow = app.application.db.prepare('SELECT totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, totp_enabled FROM users WHERE id = ?').get(aliceId) as Record<string, unknown>;
    assert.equal(aliceRow.totp_secret, null);
    assert.equal(aliceRow.totp_pending_secret, null);
    assert.equal(aliceRow.totp_pending_expires_at, null);
    assert.equal(aliceRow.totp_last_step, null);
    assert.equal(aliceRow.totp_enabled, 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE user_id = ?').get(aliceId) as { n: number }).n), 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(aliceId) as { n: number }).n), 0);

    const staleAlice = app.client();
    staleAlice.cookie = oldAliceCookie;
    assert.equal((await staleAlice.get<AuthInfo>('/auth/me')).body.user, null, 'reset revokes existing sessions');
    const freshAlice = app.client();
    const aliceRelogin = await freshAlice.post<AuthInfo>('/auth/login', { username: 'alice', password: 'alice-long-password-123' });
    assert.equal(aliceRelogin.status, 200, aliceRelogin.text);
    assert.equal(aliceRelogin.body.mfaRequired, undefined);
    assert.equal(aliceRelogin.body.user?.username, 'alice');
    assert.equal(aliceRelogin.body.user?.mfaEnabled, false);
    freshAlice.cookie = sessionCookie(aliceRelogin);
    const forbidden = await freshAlice.post(`/admin/users/${adminIdOf(app)}/reset-mfa`);
    assert.equal(forbidden.status, 403, 'non-admin cannot reset MFA');
    const auditAfterReset = await admin.get('/admin/audit?pageSize=100');
    const resetAudit = auditAfterReset.body.items.find((item: { action: string; target: string }) => item.action === 'user.mfa.reset' && item.target === 'alice');
    assert.ok(resetAudit, 'admin MFA reset is audited against the target username');
    assert.ok(resetAudit.detail.includes('陈默') && resetAudit.detail.includes('#1'), 'reset audit detail identifies the actor');
    assert.equal(auditAfterReset.text.includes('alice-long-password-123'), false);
  } finally {
    await app.close();
  }
});

function adminIdOf(app: TestApp): number {
  const row = app.application.db.prepare("SELECT id FROM users WHERE username = 'admin'").get() as { id: number };
  return Number(row.id);
}

test('MFA fail-closed without a key or with the wrong key: challenge verification and apply return 503, never a session', async () => {
  const { dir, dbPath } = tempDatabase();
  const rawValues: string[] = [];
  let first: TestApp | null = null;
  let withoutKey: TestApp | null = null;
  let wrongKey: TestApp | null = null;
  try {
    first = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const root = await first.login();
    const { secret } = await enableMfa(root);
    rawValues.push(secret);
    const oldCookie = root.cookie;
    const staged = await stageChange(root, 'firewall.rule.add', {
      chain: 'forward',
      description: 'key missing guard rule',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.55',
      destinationPort: '447',
      log: false,
    });
    await first.close();
    first = null;

    withoutKey = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: '' });
    const carried = withoutKey.client();
    carried.cookie = oldCookie;
    const me = await carried.get<AuthInfo>('/auth/me');
    assert.equal(me.status, 200);
    assert.equal(me.body.user?.username, 'admin');
    assert.equal(me.body.user?.mfaEnabled, true, 'MFA flag is still visible, never silently cleared');
    assert.deepEqual((await carried.get<MfaStatus>('/auth/mfa')).body, { available: false, enabled: true });
    const setup = await carried.post('/auth/mfa/setup');
    assert.equal(setup.status, 503, setup.text);
    assert.equal(setup.body.error.code, 'MFA_UNAVAILABLE');
    const disable = await carried.post('/auth/mfa/disable', { password: 'admin', code: nextCodeAfterUse(secret) });
    assert.equal(disable.status, 503, disable.text);
    assert.equal(disable.body.error.code, 'MFA_UNAVAILABLE');
    const rulesBefore = (await carried.get('/firewall')).body.chains.forward.rules.length;
    const applyNoKey = await carried.post(`/changes/${staged.id}/apply`, { totpCode: nextCodeAfterUse(secret) });
    assert.equal(applyNoKey.status, 503, applyNoKey.text);
    assert.equal(applyNoKey.body.error.code, 'MFA_UNAVAILABLE');
    assert.equal((await carried.get('/firewall')).body.chains.forward.rules.length, rulesBefore);
    assert.equal((await changesOf(carried)).staged.find((item) => item.id === staged.id)?.status, 'staged');

    const passwordOnly = await withoutKey.client().post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(passwordOnly.status, 200, passwordOnly.text);
    assert.equal(passwordOnly.body.mfaRequired, true);
    assert.equal(typeof passwordOnly.body.challengeToken, 'string');
    assert.equal(passwordOnly.headers.get('set-cookie'), null);
    const noKeyClient = withoutKey.client();
    const verifyNoKey = await noKeyClient.post('/auth/login/totp', { challengeToken: passwordOnly.body.challengeToken, code: nextCodeAfterUse(secret) });
    assert.equal(verifyNoKey.status, 503, verifyNoKey.text);
    assert.equal(verifyNoKey.body.error.code, 'MFA_UNAVAILABLE');
    assert.equal(verifyNoKey.headers.get('set-cookie'), null);
    assert.equal(noKeyClient.cookie, '');
    assert.equal((await noKeyClient.get<AuthInfo>('/auth/me')).body.user, null);
    await withoutKey.close();
    withoutKey = null;

    wrongKey = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: OTHER_DATA_KEY_HEX });
    const wrongCarried = wrongKey.client();
    wrongCarried.cookie = oldCookie;
    assert.deepEqual((await wrongCarried.get<MfaStatus>('/auth/mfa')).body, { available: true, enabled: true });
    const wrongLogin = await wrongKey.client().post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(wrongLogin.status, 200, wrongLogin.text);
    assert.equal(wrongLogin.body.mfaRequired, true);
    const wrongClient = wrongKey.client();
    const verifyWrongKey = await wrongClient.post('/auth/login/totp', { challengeToken: wrongLogin.body.challengeToken, code: nextCodeAfterUse(secret) });
    assert.equal(verifyWrongKey.status, 503, verifyWrongKey.text);
    assert.equal(verifyWrongKey.body.error.code, 'MFA_UNAVAILABLE');
    assert.equal(verifyWrongKey.headers.get('set-cookie'), null);
    assert.equal(verifyWrongKey.text.includes(secret), false);
    assert.equal((await wrongClient.get<AuthInfo>('/auth/me')).body.user, null);
    const applyWrongKey = await wrongCarried.post(`/changes/${staged.id}/apply`, { totpCode: nextCodeAfterUse(secret) });
    assert.equal(applyWrongKey.status, 503, applyWrongKey.text);
    assert.equal(applyWrongKey.body.error.code, 'MFA_UNAVAILABLE');
    assert.equal((await changesOf(wrongCarried)).staged.find((item) => item.id === staged.id)?.status, 'staged');
    await wrongKey.close();
    wrongKey = null;

    assertNoPlaintextInDatabase(dbPath, rawValues);
  } finally {
    if (first) await first.close();
    if (withoutKey) await withoutKey.close();
    if (wrongKey) await wrongKey.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Live bootstrap admin: normal restart keeps MFA and session; rotating DASHBOARD_ADMIN_PASSWORD clears MFA as recovery', async () => {
  const { dir, dbPath } = tempDatabase();
  const passwordOne = 'a-long-live-only-password-123';
  const passwordTwo = 'a-new-long-live-password-456';
  const baseEnv: Record<string, string> = {
    DATA_DIR: dir,
    DB_PATH: dbPath,
    VYOS_MODE: 'live',
    VYOS_API_URL: 'https://127.0.0.1:9',
    VYOS_API_KEY: 'unit-test-unused-router-key',
    DASHBOARD_ADMIN_USER: 'live-root',
    DASHBOARD_ADMIN_PASSWORD: passwordOne,
    DEMO_SEED_FLOWS: 'false',
    VANTAGE_DATA_KEY: DATA_KEY_HEX,
  };
  const rawValues: string[] = [];
  let first: TestApp | null = null;
  let second: TestApp | null = null;
  let third: TestApp | null = null;
  try {
    first = await startTestApp(baseEnv);
    const root = await first.login('live-root', passwordOne);
    const { secret } = await enableMfa(root);
    rawValues.push(secret);
    const oldCookie = root.cookie;
    assert.equal((await root.get<AuthInfo>('/auth/me')).body.user?.mfaEnabled, true);
    await first.close();
    first = null;

    second = await startTestApp(baseEnv);
    const carried = second.client();
    carried.cookie = oldCookie;
    const persisted = await carried.get<AuthInfo>('/auth/me');
    assert.equal(persisted.status, 200, persisted.text);
    assert.equal(persisted.body.user?.username, 'live-root');
    assert.equal(persisted.body.user?.mfaEnabled, true, 'normal live restart preserves MFA enrollment and session');
    const stillChallenged = await second.client().post<LoginChallenge>('/auth/login', { username: 'live-root', password: passwordOne });
    assert.equal(stillChallenged.status, 200, stillChallenged.text);
    assert.equal(stillChallenged.body.mfaRequired, true);
    assert.equal(stillChallenged.headers.get('set-cookie'), null);
    const rowBefore = second.application.db.prepare("SELECT totp_secret, totp_enabled, totp_last_step FROM users WHERE username = 'live-root'").get() as Record<string, unknown>;
    assert.match(String(rowBefore.totp_secret), /^enc:v1:/);
    assert.equal(rowBefore.totp_enabled, 1);
    await second.close();
    second = null;

    third = await startTestApp({ ...baseEnv, DASHBOARD_ADMIN_PASSWORD: passwordTwo });
    const stale = third.client();
    stale.cookie = oldCookie;
    assert.equal((await stale.get<AuthInfo>('/auth/me')).body.user, null, 'bootstrap password rotation revokes sessions');
    const oldPassword = await third.client().post('/auth/login', { username: 'live-root', password: passwordOne });
    assert.equal(oldPassword.status, 401);
    const fresh = third.client();
    const recovered = await fresh.post<AuthInfo>('/auth/login', { username: 'live-root', password: passwordTwo });
    assert.equal(recovered.status, 200, recovered.text);
    assert.equal(recovered.body.mfaRequired, undefined, 'bootstrap password rotation is the recovery path and clears MFA');
    assert.equal(recovered.body.user?.username, 'live-root');
    assert.equal(recovered.body.user?.mfaEnabled, false);
    fresh.cookie = sessionCookie(recovered);
    assert.deepEqual((await fresh.get<MfaStatus>('/auth/mfa')).body, { available: true, enabled: false });
    const cleared = third.application.db.prepare("SELECT totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, totp_enabled FROM users WHERE username = 'live-root'").get() as Record<string, unknown>;
    assert.equal(cleared.totp_secret, null);
    assert.equal(cleared.totp_pending_secret, null);
    assert.equal(cleared.totp_pending_expires_at, null);
    assert.equal(cleared.totp_last_step, null);
    assert.equal(cleared.totp_enabled, 0);
    assert.equal(Number((third.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges').get() as { n: number }).n), 0);
    await third.close();
    third = null;
    assertNoPlaintextInDatabase(dbPath, rawValues);
  } finally {
    if (first) await first.close();
    if (second) await second.close();
    if (third) await third.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
