import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { closeDatabase, getKv, openDatabase, setKv } from '../server/db';
import {
  decryptSecret,
  decryptSecretWithContext,
  encryptSecret,
  encryptSecretWithContext,
  isEncryptedSecret,
  parseDataKey,
} from '../server/data-crypto';
import {
  describeKeyProvider,
  resolveDataKeyMaterial,
  resolveDataKeyMaterialDetailed,
} from '../server/key-provider';
import { rotateDataKey } from '../server/key-rotation';
import { resolveRotationDbPath } from '../scripts/rotate-data-key';

const STACKS_KEY = 'container.stacks.v1';
const VAULT_CONTEXT = 'vantage.vault.v1';
const MFA_CONTEXT = 'vantage.mfa.v1';
const UNRELATED_KEY = 'unrelated.setting';
const UNRELATED_VALUE = 'UNRELATED_KV_SENTINEL_keep_me';

// Test-only fixtures; none of these values are used by a real deployment.
const ENV_MATERIAL = 'env-provider-material-sentinel-0123456789';
const FILE_MATERIAL = 'file-provider-material-sentinel-0123456789';
const VAULT_TOKEN = 'hvs.TEST_CANARY_TOKEN_7f3c9a1b2d4e';
const VAULT_MATERIAL = 'vault-provider-material-sentinel-0123456789';
const RESPONSE_CANARY = 'VAULT_RESPONSE_BODY_CANARY_5d2f';
const OLD_KEY = 'a1b2c3d4'.repeat(8);
const NEW_KEY = '5e6f7a8b'.repeat(8);
const WRONG_KEY = '0f1e2d3c'.repeat(8);

const PLAINTEXT = {
  composeEncrypted: 'services:\n  web:\n    image: nginx:1.27\n    environment:\n      DATABASE_PASSWORD: COMPOSE_ENC_SENTINEL_4b1d\n',
  composeLegacy: 'services:\n  legacy:\n    image: redis:7\n    environment:\n      REDIS_PASSWORD: COMPOSE_LEGACY_SENTINEL_9a2f\n',
  vaultPassword: 'VAULT_PASSWORD_SENTINEL_6c3e',
  vaultApiToken: 'VAULT_API_TOKEN_SENTINEL_2b7f',
  totpAlice: 'TOTP_ALICE_ACTIVE_SENTINEL_7d1a',
  totpAlicePending: 'TOTP_ALICE_PENDING_SENTINEL_8e2b',
  totpBob: 'TOTP_BOB_ACTIVE_SENTINEL_5f0c',
} as const;
const ALL_PLAINTEXTS: readonly string[] = Object.values(PLAINTEXT);

async function captureRejection(promise: Promise<unknown>): Promise<Error> {
  try {
    await promise;
  } catch (error) {
    return error instanceof Error ? error : new Error(String(error));
  }
  throw new Error('expected the promise to reject');
}

function captureSyncError(fn: () => unknown): Error {
  try {
    fn();
  } catch (error) {
    return error instanceof Error ? error : new Error(String(error));
  }
  throw new Error('expected the function to throw');
}

function assertNoSecrets(text: string, secrets: readonly string[], label: string): void {
  for (const secret of secrets) {
    if (secret === '') continue;
    assert.equal(text.includes(secret), false, `${label} 不应包含敏感值。`);
  }
}

// ── env and file providers ──────────────────────────────────────────────────

test('env provider is the default and returns trimmed VANTAGE_DATA_KEY material or null', async () => {
  assert.equal(await resolveDataKeyMaterial({ VANTAGE_DATA_KEY: `  ${ENV_MATERIAL}\n` }), ENV_MATERIAL);
  assert.deepEqual(await resolveDataKeyMaterialDetailed({ VANTAGE_DATA_KEY: `  ${ENV_MATERIAL}\n` }), {
    material: ENV_MATERIAL,
    source: 'env',
  });
  assert.equal(await resolveDataKeyMaterial({ VANTAGE_DATA_KEY: '   ' }), null);
  assert.equal(await resolveDataKeyMaterial({}), null);
  assert.deepEqual(await resolveDataKeyMaterialDetailed({ VANTAGE_KEY_PROVIDER: 'env', VANTAGE_DATA_KEY: '' }), {
    material: null,
    source: 'env',
  });
  // An explicit env provider never contacts or reads other provider configuration.
  assert.equal(
    await resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: ' ENV ', VANTAGE_DATA_KEY: ` ${ENV_MATERIAL} `, VAULT_ADDR: 'not a url', VAULT_TOKEN: 'ignored' }),
    ENV_MATERIAL,
  );
});

test('unknown VANTAGE_KEY_PROVIDER is rejected clearly', async () => {
  const error = await captureRejection(resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'aws-kms', VANTAGE_DATA_KEY: ENV_MATERIAL }));
  assert.match(error.message, /VANTAGE_KEY_PROVIDER/);
  assert.match(error.message, /env/);
  assert.match(error.message, /file/);
  assert.match(error.message, /vault-kv/);
  assert.equal(error.message.includes('aws-kms'), false);
  assert.equal(error.message.includes(ENV_MATERIAL), false);
  assert.throws(() => describeKeyProvider({ VANTAGE_KEY_PROVIDER: 'aws-kms' }), /VANTAGE_KEY_PROVIDER/);
});

test('file provider reads trimmed material from a private key file, including relative paths', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-keyfile-'));
  try {
    const file = path.join(dir, 'data.key');
    fs.writeFileSync(file, `\n  ${FILE_MATERIAL}  \r\n`, { mode: 0o600 });
    fs.chmodSync(file, 0o600);
    const env = { VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: file, VANTAGE_DATA_KEY: ENV_MATERIAL };
    assert.deepEqual(await resolveDataKeyMaterialDetailed(env), { material: FILE_MATERIAL, source: 'file' });
    const relative = path.relative(process.cwd(), file);
    if (!path.isAbsolute(relative)) {
      assert.equal(await resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: relative }), FILE_MATERIAL);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('file provider refuses group/world-accessible key files on POSIX', { skip: process.platform === 'win32' ? 'POSIX mode bits only' : false }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-keymode-'));
  try {
    const file = path.join(dir, 'data.key');
    fs.writeFileSync(file, FILE_MATERIAL, { mode: 0o600 });
    fs.chmodSync(file, 0o600);
    const env = { VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: file };
    assert.equal(await resolveDataKeyMaterial(env), FILE_MATERIAL);
    for (const mode of [0o640, 0o604, 0o644, 0o660, 0o666]) {
      fs.chmodSync(file, mode);
      const error = await captureRejection(resolveDataKeyMaterial(env));
      assert.match(error.message, /权限过宽/);
      assert.match(error.message, /拒绝读取密钥文件/);
      assert.equal(error.message.includes(FILE_MATERIAL), false);
    }
    fs.chmodSync(file, 0o400);
    assert.equal(await resolveDataKeyMaterial(env), FILE_MATERIAL);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('file provider rejects missing paths, directories and empty or blank files without exposing contents', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-keyerrors-'));
  try {
    let error = await captureRejection(resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'file' }));
    assert.match(error.message, /VANTAGE_KEY_FILE/);
    error = await captureRejection(resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: '   ' }));
    assert.match(error.message, /VANTAGE_KEY_FILE/);
    const missing = path.join(dir, 'absent.key');
    error = await captureRejection(resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: missing }));
    assert.match(error.message, /无法打开密钥文件/);
    assert.match(error.message, /ENOENT/);
    const blank = path.join(dir, 'blank.key');
    fs.writeFileSync(blank, ' \n\t\r\n', { mode: 0o600 });
    fs.chmodSync(blank, 0o600);
    error = await captureRejection(resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: blank }));
    assert.match(error.message, /密钥文件为空/);
    const folder = path.join(dir, 'folder.key');
    fs.mkdirSync(folder);
    error = await captureRejection(resolveDataKeyMaterial({ VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: folder }));
    assert.match(error.message, /不是常规文件|无法打开密钥文件/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('describeKeyProvider returns only safe metadata, never key material or tokens', () => {
  const envDescription = describeKeyProvider({ VANTAGE_DATA_KEY: ENV_MATERIAL });
  assert.deepEqual(envDescription, { provider: 'env', envMaterialConfigured: true });
  assert.equal(JSON.stringify(envDescription).includes(ENV_MATERIAL), false);
  assert.deepEqual(describeKeyProvider({}), { provider: 'env', envMaterialConfigured: false });
  assert.deepEqual(describeKeyProvider({ VANTAGE_KEY_PROVIDER: 'file', VANTAGE_KEY_FILE: 'relative/path.key' }), {
    provider: 'file',
    keyFile: path.resolve('relative/path.key'),
  });

  const description = describeKeyProvider({
    VANTAGE_KEY_PROVIDER: 'vault-kv',
    VAULT_ADDR: 'HTTPS://Vault.Example:8200/base/',
    VAULT_TOKEN,
    VAULT_NAMESPACE: 'team-a/ns',
    VAULT_KV_MOUNT: 'kv/team',
    VAULT_KV_PATH: '/apps/prod key#1/',
    VAULT_KV_FIELD: 'material',
    VAULT_TIMEOUT_MS: '999999',
  });
  assert.deepEqual(description, {
    provider: 'vault-kv',
    vault: {
      address: 'https://vault.example:8200/base',
      mount: 'kv/team',
      secretPath: 'apps/prod key#1',
      field: 'material',
      namespace: 'team-a/ns',
      timeoutMs: 60_000,
      caCertFile: null,
      allowHttp: false,
    },
  });
  const serialized = JSON.stringify(description);
  assert.equal(serialized.includes(VAULT_TOKEN), false);
  assert.equal(serialized.includes(VAULT_MATERIAL), false);

  const clamped = (timeout: string) =>
    describeKeyProvider({ VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.example', VAULT_TOKEN, VAULT_TIMEOUT_MS: timeout }).vault?.timeoutMs;
  assert.equal(clamped('1'), 100);
  assert.equal(clamped('-5'), 100);
  assert.equal(clamped('not-a-number'), 5000);
  assert.equal(clamped(''), 5000);
  assert.equal(clamped('2500'), 2500);
  assert.equal(describeKeyProvider({ VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.example', VAULT_TOKEN }).vault?.timeoutMs, 5000);
});

// ── Vault KV v2 provider against a local mock ───────────────────────────────

interface RecordedRequest {
  method: string | undefined;
  url: string | undefined;
  headers: http.IncomingHttpHeaders;
}

interface MockVault {
  url: string;
  requests: RecordedRequest[];
  close(): Promise<void>;
}

async function startMockVault(handler: (req: http.IncomingMessage, res: http.ServerResponse) => void): Promise<MockVault> {
  const requests: RecordedRequest[] = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, headers: req.headers });
    req.on('error', () => {});
    res.on('error', () => {});
    req.resume();
    handler(req, res);
  });
  server.on('clientError', (_error, socket) => socket.destroy());
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function jsonVaultResponse(material: string, field = 'data_key'): (req: http.IncomingMessage, res: http.ServerResponse) => void {
  return (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data: { data: { [field]: material }, metadata: { version: 1 } } }));
  };
}

function vaultEnv(url: string, overrides: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: url, VAULT_ALLOW_HTTP: 'true', VAULT_TOKEN, ...overrides };
}

test('Vault KV v2 provider GETs the default secret path with the token header and returns trimmed material', async () => {
  const vault = await startMockVault(jsonVaultResponse(`  ${VAULT_MATERIAL}\n`));
  try {
    const detailed = await resolveDataKeyMaterialDetailed(vaultEnv(`${vault.url}/`));
    assert.deepEqual(detailed, { material: VAULT_MATERIAL, source: 'vault-kv' });
    assert.equal(vault.requests.length, 1);
    const request = vault.requests[0]!;
    assert.equal(request.method, 'GET');
    assert.equal(request.url, '/v1/secret/data/vantage/data-key');
    assert.equal(request.headers['x-vault-token'], VAULT_TOKEN);
    assert.equal(request.headers['x-vault-namespace'], undefined);
    assert.match(String(request.headers.accept), /application\/json/);
    assert.equal(parseDataKey(detailed.material)?.length, 32);
  } finally {
    await vault.close();
  }
});

test('Vault KV v2 provider honours custom mount, field, namespace and URL-encodes every path segment', async () => {
  const customMaterial = 'vault-custom-field-material-sentinel-2468';
  const vault = await startMockVault(jsonVaultResponse(`\t${customMaterial} \n`, 'material'));
  try {
    const material = await resolveDataKeyMaterial(vaultEnv(vault.url, {
      VAULT_KV_MOUNT: 'team/kv',
      VAULT_KV_PATH: '/apps/prod key#1/data?x/',
      VAULT_KV_FIELD: 'material',
      VAULT_NAMESPACE: 'team-a/ns',
    }));
    assert.equal(material, customMaterial);
    assert.equal(vault.requests.length, 1);
    const request = vault.requests[0]!;
    assert.equal(request.method, 'GET');
    assert.equal(request.url, '/v1/team/kv/data/apps/prod%20key%231/data%3Fx');
    assert.equal(request.headers['x-vault-token'], VAULT_TOKEN);
    assert.equal(request.headers['x-vault-namespace'], 'team-a/ns');
  } finally {
    await vault.close();
  }
});

test('Vault KV v2 provider rejects plain HTTP unless VAULT_ALLOW_HTTP is explicitly true, before any request is sent', async () => {
  const vault = await startMockVault(jsonVaultResponse(VAULT_MATERIAL));
  try {
    const withoutOptIn = vaultEnv(vault.url);
    delete withoutOptIn.VAULT_ALLOW_HTTP;
    let error = await captureRejection(resolveDataKeyMaterial(withoutOptIn));
    assert.match(error.message, /VAULT_ALLOW_HTTP/);
    assert.match(error.message, /明文 HTTP|https/);
    error = await captureRejection(resolveDataKeyMaterial(vaultEnv(vault.url, { VAULT_ALLOW_HTTP: 'false' })));
    assert.match(error.message, /VAULT_ALLOW_HTTP/);
    assert.equal(vault.requests.length, 0);
    assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL], 'error.message');
  } finally {
    await vault.close();
  }
});

test('Vault provider validates its configuration and reads a custom CA file before touching the network', async () => {
  const missingCa = path.join(os.tmpdir(), `vantage-phase3-missing-ca-${process.pid}-${Date.now()}.pem`);
  const cases: { name: string; env: Record<string, string | undefined>; pattern: RegExp; forbidden?: string[] }[] = [
    { name: 'missing address', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_TOKEN }, pattern: /VAULT_ADDR/ },
    { name: 'malformed address', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'not a url', VAULT_TOKEN }, pattern: /VAULT_ADDR/ },
    { name: 'unsupported scheme', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'ftp://vault.invalid', VAULT_TOKEN }, pattern: /VAULT_ADDR/ },
    { name: 'plain http without opt-in', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'http://vault.invalid:8200', VAULT_TOKEN }, pattern: /VAULT_ALLOW_HTTP/ },
    {
      name: 'embedded credentials',
      env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault-user:super-secret-userinfo@vault.invalid:8200', VAULT_TOKEN },
      pattern: /内嵌凭据/,
      forbidden: ['vault-user', 'super-secret-userinfo'],
    },
    {
      name: 'query string in address',
      env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200?token=super-secret-query', VAULT_TOKEN },
      pattern: /查询参数|片段/,
      forbidden: ['super-secret-query'],
    },
    { name: 'missing token', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200' }, pattern: /VAULT_TOKEN/ },
    { name: 'blank token', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN: '   ' }, pattern: /VAULT_TOKEN/ },
    {
      name: 'control characters in token',
      env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN: `${VAULT_TOKEN}\r\nX-Injected: 1` },
      pattern: /VAULT_TOKEN/,
      forbidden: [VAULT_TOKEN, 'X-Injected'],
    },
    {
      name: 'control characters in namespace',
      env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN, VAULT_NAMESPACE: 'team\r\nX-Injected: 1' },
      pattern: /VAULT_NAMESPACE/,
      forbidden: [VAULT_TOKEN, 'X-Injected'],
    },
    { name: 'mount traversal', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN, VAULT_KV_MOUNT: '../secret' }, pattern: /VAULT_KV_MOUNT/ },
    { name: 'path traversal', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN, VAULT_KV_PATH: 'vantage/../data-key' }, pattern: /VAULT_KV_PATH/ },
    { name: 'empty mount segment', env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN, VAULT_KV_MOUNT: 'a//b' }, pattern: /VAULT_KV_MOUNT/ },
    {
      name: 'missing CA certificate file',
      env: { VANTAGE_KEY_PROVIDER: 'vault-kv', VAULT_ADDR: 'https://vault.invalid:8200', VAULT_TOKEN, VAULT_CA_CERT_FILE: missingCa },
      pattern: /VAULT_CA_CERT_FILE|CA 证书/,
    },
  ];
  for (const entry of cases) {
    const error = await captureRejection(resolveDataKeyMaterial(entry.env));
    assert.match(error.message, entry.pattern, entry.name);
    assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL, ...(entry.forbidden ?? [])], entry.name);
  }
});

test('Vault provider errors disclose only the HTTP status, never token, material or response body', async () => {
  for (const status of [301, 400, 403, 404, 500, 503]) {
    const vault = await startMockVault((_req, res) => {
      res.writeHead(status, { 'Content-Type': 'application/json', ...(status === 301 ? { Location: 'https://attacker.invalid/steal' } : {}) });
      res.end(JSON.stringify({ errors: [VAULT_TOKEN, VAULT_MATERIAL, RESPONSE_CANARY] }));
    });
    try {
      const error = await captureRejection(resolveDataKeyMaterial(vaultEnv(vault.url)));
      assert.match(error.message, new RegExp(`HTTP ${status}`));
      assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL, RESPONSE_CANARY, 'attacker.invalid'], `HTTP ${status}`);
      assert.equal(vault.requests.length, 1);
      assert.equal(vault.requests[0]!.headers['x-vault-token'], VAULT_TOKEN);
    } finally {
      await vault.close();
    }
  }
});

test('Vault provider rejects redirects without following them or sending the token to the Location host', async () => {
  const target = await startMockVault(jsonVaultResponse(VAULT_MATERIAL));
  const redirect = await startMockVault((_req, res) => {
    res.writeHead(302, { Location: `${target.url}/v1/secret/data/vantage/data-key` });
    res.end(JSON.stringify({ data: { data: { data_key: VAULT_MATERIAL } } }));
  });
  try {
    const error = await captureRejection(resolveDataKeyMaterial(vaultEnv(redirect.url)));
    assert.match(error.message, /HTTP 302/);
    assert.match(error.message, /不跟随重定向|仅接受 200/);
    assert.equal(redirect.requests.length, 1);
    assert.equal(target.requests.length, 0);
    assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL, RESPONSE_CANARY], 'redirect error');
  } finally {
    await redirect.close();
    await target.close();
  }
});

test('Vault provider rejects malformed, KV v1 or missing-field payloads without echoing them', async () => {
  const cases: { name: string; body: string; pattern: RegExp }[] = [
    { name: 'invalid JSON', body: `{"data":{"data":{"data_key":"${RESPONSE_CANARY}`, pattern: /JSON/ },
    { name: 'non-object payload', body: JSON.stringify([VAULT_MATERIAL]), pattern: /结构无效/ },
    { name: 'missing outer data', body: JSON.stringify({ data_key: VAULT_MATERIAL }), pattern: /KV v2/ },
    { name: 'KV v1 shape', body: JSON.stringify({ data: { data_key: VAULT_MATERIAL } }), pattern: /KV v2/ },
    { name: 'missing field', body: JSON.stringify({ data: { data: { other: VAULT_MATERIAL, [RESPONSE_CANARY]: 'x' } } }), pattern: /缺少字段/ },
    { name: 'numeric field', body: JSON.stringify({ data: { data: { data_key: 12345 } } }), pattern: /非空字符串/ },
    { name: 'object field', body: JSON.stringify({ data: { data: { data_key: { nested: VAULT_MATERIAL } } } }), pattern: /非空字符串/ },
    { name: 'null field', body: JSON.stringify({ data: { data: { data_key: null } } }), pattern: /非空字符串/ },
    { name: 'blank field', body: JSON.stringify({ data: { data: { data_key: '   ' } } }), pattern: /非空字符串/ },
  ];
  for (const entry of cases) {
    const vault = await startMockVault((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(entry.body);
    });
    try {
      const error = await captureRejection(resolveDataKeyMaterial(vaultEnv(vault.url)));
      assert.match(error.message, entry.pattern, entry.name);
      assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL, RESPONSE_CANARY], entry.name);
      assert.equal(vault.requests.length, 1);
    } finally {
      await vault.close();
    }
  }
});

test('Vault provider caps the response body at 256 KiB and does not leak oversized payloads', async () => {
  const hugeCanary = 'VAULT_OVERSIZE_CANARY_1e4b';
  const vault = await startMockVault((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ data: { data: { data_key: `${hugeCanary}${'A'.repeat(300 * 1024)}` } } }));
  });
  try {
    const error = await captureRejection(resolveDataKeyMaterial(vaultEnv(vault.url)));
    assert.match(error.message, /256|字节上限/);
    assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL, hugeCanary], 'oversized error');
  } finally {
    await vault.close();
  }
});

test('Vault provider times out a stalled response promptly without leaking secrets', async () => {
  const vault = await startMockVault((_req, res) => {
    const timer = setTimeout(() => {
      if (!res.destroyed && !res.writableEnded) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ data: { data: { data_key: VAULT_MATERIAL } } }));
      }
    }, 1500);
    res.on('close', () => clearTimeout(timer));
  });
  try {
    const startedAt = Date.now();
    const error = await captureRejection(resolveDataKeyMaterial(vaultEnv(vault.url, { VAULT_TIMEOUT_MS: '150' })));
    const elapsed = Date.now() - startedAt;
    assert.match(error.message, /超时/);
    assert.ok(elapsed < 1200, `timeout should fire well before the stalled response (took ${elapsed}ms)`);
    assertNoSecrets(error.message, [VAULT_TOKEN, VAULT_MATERIAL], 'timeout error');
  } finally {
    await vault.close();
  }
});

// ── rotation library ────────────────────────────────────────────────────────

interface StackFixture {
  name: string;
  description: string;
  composeYaml: string;
  createdAt: number;
  updatedAt: number;
  lastError: string | null;
}

interface RotationState {
  stacksRaw: string | null;
  stacks: StackFixture[];
  vault: { name: string; ciphertext: string; updated_at: number }[];
  users: {
    id: number;
    password_hash: string;
    totp_secret: string | null;
    totp_pending_secret: string | null;
    totp_pending_expires_at: number | null;
    totp_last_step: number | null;
    updated_at: number | null;
  }[];
  unrelatedKv: string | null;
}

function parseStacksLenient(raw: string | null): StackFixture[] {
  if (raw === null) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as StackFixture[]) : [];
  } catch {
    return [];
  }
}

function readState(dbPath: string): RotationState {
  const db = new DatabaseSync(dbPath);
  try {
    const stacksRaw = getKv(db, STACKS_KEY);
    const vaultRows = db.prepare('SELECT name, ciphertext, updated_at FROM vault_secrets ORDER BY name').all() as unknown as Record<string, unknown>[];
    const userRows = db.prepare(
      'SELECT id, password_hash, totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, updated_at FROM users ORDER BY id',
    ).all() as unknown as Record<string, unknown>[];
    return {
      stacksRaw,
      stacks: parseStacksLenient(stacksRaw),
      vault: vaultRows.map((row) => ({ name: String(row.name), ciphertext: String(row.ciphertext), updated_at: Number(row.updated_at) })),
      users: userRows.map((row) => ({
        id: Number(row.id),
        password_hash: String(row.password_hash),
        totp_secret: row.totp_secret === null ? null : String(row.totp_secret),
        totp_pending_secret: row.totp_pending_secret === null ? null : String(row.totp_pending_secret),
        totp_pending_expires_at: row.totp_pending_expires_at === null ? null : Number(row.totp_pending_expires_at),
        totp_last_step: row.totp_last_step === null ? null : Number(row.totp_last_step),
        updated_at: row.updated_at === null ? null : Number(row.updated_at),
      })),
      unrelatedKv: getKv(db, UNRELATED_KEY),
    };
  } finally {
    db.close();
  }
}

function seedRotationDb(): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-rotate-'));
  const dbPath = path.join(dir, 'vantage.sqlite');
  const db = openDatabase({ dbPath });
  try {
    const oldKey = parseDataKey(OLD_KEY)!;
    const mfa = (plaintext: string): string => encryptSecretWithContext(plaintext, oldKey, MFA_CONTEXT);
    const stacks: StackFixture[] = [
      {
        name: 'alpha',
        description: 'encrypted stack',
        composeYaml: encryptSecret(PLAINTEXT.composeEncrypted, oldKey),
        createdAt: 1000,
        updatedAt: 2000,
        lastError: null,
      },
      {
        name: 'beta',
        description: 'legacy plaintext stack',
        composeYaml: PLAINTEXT.composeLegacy,
        createdAt: 1500,
        updatedAt: 2500,
        lastError: 'last failure note',
      },
    ];
    setKv(db, STACKS_KEY, JSON.stringify(stacks));
    setKv(db, UNRELATED_KEY, UNRELATED_VALUE);
    const insertVault = db.prepare(
      'INSERT INTO vault_secrets(name, ciphertext, created_at, updated_at, created_by, updated_by) VALUES(?, ?, ?, ?, ?, ?)',
    );
    insertVault.run('api_token', encryptSecretWithContext(PLAINTEXT.vaultApiToken, oldKey, VAULT_CONTEXT), 110, 210, 1, 7);
    insertVault.run('db_password', encryptSecretWithContext(PLAINTEXT.vaultPassword, oldKey, VAULT_CONTEXT), 100, 200, 1, 1);
    const insertUser = db.prepare(
      `INSERT INTO users(username, password_hash, display_name, role, created_at, enabled, updated_at,
        totp_secret, totp_pending_secret, totp_pending_expires_at, totp_last_step, totp_enabled)
       VALUES(?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)`,
    );
    insertUser.run('alice', 'hash-alice', 'Alice', 'admin', 100, 150, mfa(PLAINTEXT.totpAlice), mfa(PLAINTEXT.totpAlicePending), 900000, 42, 1);
    insertUser.run('bob', 'hash-bob', 'Bob', 'operator', 200, 250, mfa(PLAINTEXT.totpBob), null, null, null, 1);
    insertUser.run('carol', 'hash-carol', 'Carol', 'viewer', 300, 350, null, null, null, null, 0);
    db.prepare('INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES(?, ?, ?, ?)').run('session-hash-fixture', 1, 1, 9_999_999_999_999);
  } finally {
    closeDatabase(db);
  }
  return { dir, dbPath };
}

function assertRawAbsent(dbPath: string, values: readonly string[]): void {
  for (const suffix of ['', '-wal', '-journal']) {
    const file = `${dbPath}${suffix}`;
    if (!fs.existsSync(file)) continue;
    const bytes = fs.readFileSync(file);
    for (const value of values) {
      assert.equal(bytes.includes(Buffer.from(value, 'utf8')), false, `${path.basename(file)} 的原始字节不应包含已替换的明文或旧密文。`);
    }
  }
}

/** Alters a significant base64url character inside the ciphertext so GCM authentication must fail. */
function tamperCiphertext(encoded: string): string {
  assert.ok(encoded.startsWith('enc:v1:'));
  const parts = encoded.slice('enc:v1:'.length).split(':');
  assert.equal(parts.length, 3);
  const [iv, tag, ciphertext] = parts as [string, string, string];
  assert.ok(ciphertext.length > 0);
  const replacement = ciphertext[0] === 'A' ? 'B' : 'A';
  return `enc:v1:${iv}:${tag}:${replacement}${ciphertext.slice(1)}`;
}

test('rotateDataKey re-encrypts Compose stacks, vault secrets and TOTP fields under the new key', () => {
  const fixture = seedRotationDb();
  try {
    const before = readState(fixture.dbPath);
    const oldKey = parseDataKey(OLD_KEY)!;
    const newKey = parseDataKey(NEW_KEY)!;
    const replacedCiphertexts = [
      ...before.stacks.map((stack) => stack.composeYaml).filter(isEncryptedSecret),
      ...before.vault.map((row) => row.ciphertext),
      ...before.users.flatMap((user) => [user.totp_secret, user.totp_pending_secret]).filter((value): value is string => value !== null),
    ];
    assert.equal(replacedCiphertexts.length, 6);

    const result = rotateDataKey(fixture.dbPath, OLD_KEY, NEW_KEY);
    assert.deepEqual(result, { composeStacks: 2, vaultSecrets: 2, totpSecrets: 3 });

    const after = readState(fixture.dbPath);
    assert.equal(after.unrelatedKv, UNRELATED_VALUE);

    const alphaBefore = before.stacks.find((stack) => stack.name === 'alpha')!;
    const alphaAfter = after.stacks.find((stack) => stack.name === 'alpha')!;
    assert.ok(isEncryptedSecret(alphaAfter.composeYaml));
    assert.notEqual(alphaAfter.composeYaml, alphaBefore.composeYaml);
    assert.equal(decryptSecret(alphaAfter.composeYaml, newKey), PLAINTEXT.composeEncrypted);
    assert.throws(() => decryptSecret(alphaAfter.composeYaml, oldKey));
    assert.deepEqual({ ...alphaAfter, composeYaml: '' }, { ...alphaBefore, composeYaml: '' });

    const betaBefore = before.stacks.find((stack) => stack.name === 'beta')!;
    assert.equal(isEncryptedSecret(betaBefore.composeYaml), false);
    const betaAfter = after.stacks.find((stack) => stack.name === 'beta')!;
    assert.ok(isEncryptedSecret(betaAfter.composeYaml));
    assert.equal(betaAfter.composeYaml.includes('COMPOSE_LEGACY_SENTINEL_9a2f'), false);
    assert.equal(decryptSecret(betaAfter.composeYaml, newKey), PLAINTEXT.composeLegacy);
    assert.throws(() => decryptSecret(betaAfter.composeYaml, oldKey));
    assert.deepEqual({ ...betaAfter, composeYaml: '' }, { ...betaBefore, composeYaml: '' });

    const expectedVault: Record<string, string> = { db_password: PLAINTEXT.vaultPassword, api_token: PLAINTEXT.vaultApiToken };
    assert.deepEqual(after.vault.map((row) => row.name), before.vault.map((row) => row.name));
    for (const rowBefore of before.vault) {
      const rowAfter = after.vault.find((row) => row.name === rowBefore.name)!;
      assert.notEqual(rowAfter.ciphertext, rowBefore.ciphertext);
      assert.equal(rowAfter.updated_at, rowBefore.updated_at);
      assert.equal(decryptSecretWithContext(rowAfter.ciphertext, newKey, VAULT_CONTEXT), expectedVault[rowBefore.name]);
      assert.throws(() => decryptSecretWithContext(rowAfter.ciphertext, oldKey, VAULT_CONTEXT));
      assert.throws(() => decryptSecret(rowAfter.ciphertext, newKey));
    }

    assert.deepEqual(after.users.map((user) => user.id), [1, 2, 3]);
    const aliceBefore = before.users.find((user) => user.id === 1)!;
    const aliceAfter = after.users.find((user) => user.id === 1)!;
    assert.notEqual(aliceAfter.totp_secret, aliceBefore.totp_secret);
    assert.notEqual(aliceAfter.totp_pending_secret, aliceBefore.totp_pending_secret);
    assert.equal(decryptSecretWithContext(aliceAfter.totp_secret!, newKey, MFA_CONTEXT), PLAINTEXT.totpAlice);
    assert.equal(decryptSecretWithContext(aliceAfter.totp_pending_secret!, newKey, MFA_CONTEXT), PLAINTEXT.totpAlicePending);
    assert.throws(() => decryptSecretWithContext(aliceAfter.totp_secret!, oldKey, MFA_CONTEXT));
    assert.throws(() => decryptSecretWithContext(aliceAfter.totp_secret!, newKey, VAULT_CONTEXT));
    assert.deepEqual(
      { ...aliceAfter, totp_secret: null, totp_pending_secret: null },
      { ...aliceBefore, totp_secret: null, totp_pending_secret: null },
    );

    const bobBefore = before.users.find((user) => user.id === 2)!;
    const bobAfter = after.users.find((user) => user.id === 2)!;
    assert.notEqual(bobAfter.totp_secret, bobBefore.totp_secret);
    assert.equal(bobAfter.totp_pending_secret, null);
    assert.equal(bobBefore.totp_pending_secret, null);
    assert.equal(decryptSecretWithContext(bobAfter.totp_secret!, newKey, MFA_CONTEXT), PLAINTEXT.totpBob);
    assert.throws(() => decryptSecretWithContext(bobAfter.totp_secret!, oldKey, MFA_CONTEXT));
    assert.equal(bobAfter.password_hash, 'hash-bob');
    assert.equal(bobAfter.updated_at, 250);
    assert.deepEqual({ ...bobAfter, totp_secret: null }, { ...bobBefore, totp_secret: null });

    const carolBefore = before.users.find((user) => user.id === 3)!;
    const carolAfter = after.users.find((user) => user.id === 3)!;
    assert.deepEqual(carolAfter, carolBefore);
    assert.equal(carolAfter.totp_secret, null);
    assert.equal(carolAfter.totp_pending_secret, null);

    // Neither plaintext, legacy plaintext nor any replaced ciphertext survives in the database or its WAL.
    assertRawAbsent(fixture.dbPath, [...replacedCiphertexts, ...ALL_PLAINTEXTS]);
    const verify = new DatabaseSync(fixture.dbPath, { readOnly: true });
    try {
      const integrity = verify.prepare('PRAGMA integrity_check').get() as { integrity_check?: string } | undefined;
      assert.equal(integrity?.integrity_check, 'ok');
      const sessions = verify.prepare('SELECT COUNT(*) AS n FROM sessions').get() as { n: number };
      assert.equal(Number(sessions.n), 1);
    } finally {
      verify.close();
    }
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});

test('rotateDataKey with the wrong old key fails safely and leaves every table unchanged', () => {
  const fixture = seedRotationDb();
  try {
    const before = readState(fixture.dbPath);
    const error = captureSyncError(() => rotateDataKey(fixture.dbPath, WRONG_KEY, NEW_KEY));
    assert.match(error.message, /无法轮换/);
    assert.match(error.message, /旧数据密钥|解密/);
    assertNoSecrets(error.message, [WRONG_KEY, NEW_KEY, OLD_KEY, ...ALL_PLAINTEXTS], 'wrong-old-key error');
    assert.deepEqual(readState(fixture.dbPath), before);
    assert.equal(readState(fixture.dbPath).stacks.find((stack) => stack.name === 'beta')!.composeYaml, PLAINTEXT.composeLegacy);
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});

test('rotateDataKey rolls back earlier stack and vault rewrites when a tampered TOTP ciphertext fails authentication', () => {
  const fixture = seedRotationDb();
  try {
    const original = readState(fixture.dbPath);
    const bob = original.users.find((user) => user.id === 2)!;
    assert.ok(bob.totp_secret !== null && isEncryptedSecret(bob.totp_secret));
    const tampered = tamperCiphertext(bob.totp_secret);
    const rawDb = new DatabaseSync(fixture.dbPath);
    try {
      rawDb.prepare('UPDATE users SET totp_secret = ? WHERE id = 2').run(tampered);
    } finally {
      rawDb.close();
    }
    const baseline = readState(fixture.dbPath);
    assert.equal(baseline.users.find((user) => user.id === 2)!.totp_secret, tampered);

    const error = captureSyncError(() => rotateDataKey(fixture.dbPath, OLD_KEY, NEW_KEY));
    assert.match(error.message, /无法轮换用户 2 的 totp_secret/);
    assert.match(error.message, /已回滚/);
    assertNoSecrets(error.message, [OLD_KEY, NEW_KEY, WRONG_KEY, tampered, ...ALL_PLAINTEXTS], 'tampered error');

    const after = readState(fixture.dbPath);
    assert.deepEqual(after, baseline);
    // Earlier tables processed in the same transaction must be bit-for-bit untouched.
    assert.equal(after.stacks.find((stack) => stack.name === 'alpha')!.composeYaml, original.stacks.find((stack) => stack.name === 'alpha')!.composeYaml);
    assert.equal(after.stacks.find((stack) => stack.name === 'beta')!.composeYaml, PLAINTEXT.composeLegacy);
    assert.deepEqual(after.vault, original.vault);
    assert.deepEqual(after.users.find((user) => user.id === 1), original.users.find((user) => user.id === 1));
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});

test('rotateDataKey refuses legacy plaintext TOTP fields and rolls back the whole rotation', () => {
  const fixture = seedRotationDb();
  try {
    const plaintextTotp = 'LEGACY_PLAINTEXT_TOTP_SENTINEL_31aa';
    const rawDb = new DatabaseSync(fixture.dbPath);
    try {
      rawDb.prepare('UPDATE users SET totp_secret = ? WHERE id = 3').run(plaintextTotp);
    } finally {
      rawDb.close();
    }
    const baseline = readState(fixture.dbPath);
    const error = captureSyncError(() => rotateDataKey(fixture.dbPath, OLD_KEY, NEW_KEY));
    assert.match(error.message, /无法轮换用户 3 的 totp_secret/);
    assert.match(error.message, /明文|enc:v1/);
    assertNoSecrets(error.message, [OLD_KEY, NEW_KEY, plaintextTotp, ...ALL_PLAINTEXTS], 'plaintext TOTP error');
    const after = readState(fixture.dbPath);
    assert.deepEqual(after, baseline);
    assert.equal(after.users.find((user) => user.id === 3)!.totp_secret, plaintextTotp);
    assert.equal(after.stacks.find((stack) => stack.name === 'beta')!.composeYaml, PLAINTEXT.composeLegacy);
    assert.deepEqual(after.vault, baseline.vault);
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});

test('rotateDataKey rejects the same, equivalent or invalid keys before writing anything', () => {
  const fixture = seedRotationDb();
  try {
    const before = readState(fixture.dbPath);
    const same = captureSyncError(() => rotateDataKey(fixture.dbPath, OLD_KEY, OLD_KEY));
    assert.match(same.message, /相同/);
    assertNoSecrets(same.message, [OLD_KEY, NEW_KEY], 'same-key error');
    const equivalent = captureSyncError(() => rotateDataKey(fixture.dbPath, OLD_KEY, OLD_KEY.toUpperCase()));
    assert.match(equivalent.message, /相同/);
    assertNoSecrets(equivalent.message, [OLD_KEY, NEW_KEY], 'equivalent-key error');

    const invalidOldMaterial = 'short-old';
    const invalidNewMaterial = 'short-new';
    const invalidOld = captureSyncError(() => rotateDataKey(fixture.dbPath, invalidOldMaterial, NEW_KEY));
    assert.match(invalidOld.message, /VANTAGE_DATA_KEY|无效|至少/);
    assertNoSecrets(invalidOld.message, [invalidOldMaterial, NEW_KEY], 'invalid old key error');
    const invalidNew = captureSyncError(() => rotateDataKey(fixture.dbPath, OLD_KEY, invalidNewMaterial));
    assert.match(invalidNew.message, /VANTAGE_DATA_KEY|无效|至少/);
    assertNoSecrets(invalidNew.message, [invalidNewMaterial, OLD_KEY], 'invalid new key error');

    assert.deepEqual(readState(fixture.dbPath), before);
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-missing-'));
  try {
    const missing = path.join(dir, 'absent.sqlite');
    const missingError = captureSyncError(() => rotateDataKey(missing, OLD_KEY, NEW_KEY));
    assert.match(missingError.message, /无法访问数据库文件/);
    assert.match(missingError.message, /ENOENT/);
    assertNoSecrets(missingError.message, [OLD_KEY, NEW_KEY], 'missing database error');
    assert.equal(fs.existsSync(missing), false);
    assert.equal(fs.existsSync(`${missing}-wal`), false);

    const memoryError = captureSyncError(() => rotateDataKey(':memory:', OLD_KEY, NEW_KEY));
    assert.match(memoryError.message, /内存数据库/);
    const emptyError = captureSyncError(() => rotateDataKey('   ', OLD_KEY, NEW_KEY));
    assert.match(emptyError.message, /不能为空/);
    assertNoSecrets(memoryError.message + emptyError.message, [OLD_KEY, NEW_KEY], 'path validation errors');

    const folder = path.join(dir, 'folder.sqlite');
    fs.mkdirSync(folder);
    const folderError = captureSyncError(() => rotateDataKey(folder, OLD_KEY, NEW_KEY));
    assert.match(folderError.message, /不是常规文件/);
    assertNoSecrets(folderError.message, [OLD_KEY, NEW_KEY], 'directory database error');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('rotateDataKey returns zero counts for an initialized database with no managed ciphertext', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-empty-'));
  try {
    const dbPath = path.join(dir, 'vantage.sqlite');
    const db = openDatabase({ dbPath });
    try {
      setKv(db, STACKS_KEY, '[]');
    } finally {
      closeDatabase(db);
    }
    assert.deepEqual(rotateDataKey(dbPath, OLD_KEY, NEW_KEY), { composeStacks: 0, vaultSecrets: 0, totpSecrets: 0 });
    const state = readState(dbPath);
    assert.equal(state.stacksRaw, '[]');
    assert.deepEqual(state.vault, []);
    assert.deepEqual(state.users, []);
    assertRawAbsent(dbPath, [OLD_KEY, NEW_KEY, 'enc:v1:']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('rotateDataKey rejects malformed stack payloads and rolls back without touching other tables', () => {
  const fixture = seedRotationDb();
  try {
    const oldKey = parseDataKey(OLD_KEY)!;
    const validEncrypted = encryptSecret(PLAINTEXT.composeEncrypted, oldKey);
    const variants: { name: string; value: string; pattern: RegExp }[] = [
      { name: 'non-JSON', value: '{not-json', pattern: /不是有效的 JSON/ },
      { name: 'non-array', value: JSON.stringify({ stacks: [] }), pattern: /不是数组/ },
      { name: 'non-object item', value: JSON.stringify(['stack']), pattern: /不是对象/ },
      { name: 'missing composeYaml', value: JSON.stringify([{ name: 'alpha' }]), pattern: /composeYaml 不是字符串/ },
      {
        name: 'numeric composeYaml after a valid item',
        value: JSON.stringify([{ name: 'alpha', composeYaml: validEncrypted }, { name: 'beta', composeYaml: 12345 }]),
        pattern: /composeYaml 不是字符串/,
      },
    ];
    for (const variant of variants) {
      const db = new DatabaseSync(fixture.dbPath);
      try {
        setKv(db, STACKS_KEY, variant.value);
      } finally {
        db.close();
      }
      const baseline = readState(fixture.dbPath);
      assert.equal(baseline.stacksRaw, variant.value);
      const error = captureSyncError(() => rotateDataKey(fixture.dbPath, OLD_KEY, NEW_KEY));
      assert.match(error.message, variant.pattern, variant.name);
      assert.match(error.message, /已回滚/, variant.name);
      assertNoSecrets(error.message, [OLD_KEY, NEW_KEY, validEncrypted, ...ALL_PLAINTEXTS], variant.name);
      assert.deepEqual(readState(fixture.dbPath), baseline, variant.name);
    }
    const finalState = readState(fixture.dbPath);
    assert.equal(finalState.vault.length, 2);
    for (const row of finalState.vault) {
      assert.ok(isEncryptedSecret(row.ciphertext));
      assert.equal(decryptSecretWithContext(row.ciphertext, oldKey, VAULT_CONTEXT).length > 0, true);
    }
    assert.ok(isEncryptedSecret(finalState.users.find((user) => user.id === 1)!.totp_secret!));
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});

// ── offline rotation CLI ────────────────────────────────────────────────────

test('rotation CLI derives the database path from VANTAGE_DB_PATH, VANTAGE_DATA_DIR, DATA_DIR or the data default', () => {
  assert.equal(
    resolveRotationDbPath({ VANTAGE_DB_PATH: 'custom/db.sqlite', VANTAGE_DATA_DIR: 'ignored', DATA_DIR: 'ignored-too' }),
    path.resolve('custom/db.sqlite'),
  );
  assert.equal(resolveRotationDbPath({ VANTAGE_DATA_DIR: 'var/vantage', DATA_DIR: 'ignored' }), path.resolve('var/vantage/vantage.sqlite'));
  assert.equal(resolveRotationDbPath({ DATA_DIR: 'legacy-data' }), path.resolve('legacy-data/vantage.sqlite'));
  assert.equal(resolveRotationDbPath({}), path.resolve('data/vantage.sqlite'));
  assert.equal(resolveRotationDbPath({ VANTAGE_DB_PATH: '   ', VANTAGE_DATA_DIR: '', DATA_DIR: '  ' }), path.resolve('data/vantage.sqlite'));
});

const CLI_SCRIPT = path.resolve(__dirname, '..', 'scripts', 'rotate-data-key.js');

function runCli(overrides: Record<string, string | undefined>): { status: number | null; stdout: string; stderr: string } {
  const env: Record<string, string | undefined> = { ...process.env };
  for (const name of ['VANTAGE_DB_PATH', 'VANTAGE_DATA_DIR', 'DATA_DIR', 'VANTAGE_DATA_KEY_OLD', 'VANTAGE_DATA_KEY_NEW']) delete env[name];
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) delete env[name];
    else env[name] = value;
  }
  const child = spawnSync(process.execPath, [CLI_SCRIPT], {
    env: env as NodeJS.ProcessEnv,
    encoding: 'utf8',
    timeout: 30_000,
    windowsHide: true,
  });
  return { status: child.status, stdout: child.stdout ?? '', stderr: child.stderr ?? '' };
}

test('rotation CLI prints only safe JSON on success and re-encrypts the database for the new key', () => {
  const fixture = seedRotationDb();
  try {
    const output = runCli({ VANTAGE_DB_PATH: fixture.dbPath, VANTAGE_DATA_KEY_OLD: OLD_KEY, VANTAGE_DATA_KEY_NEW: ` ${NEW_KEY} ` });
    assert.equal(output.status, 0, 'CLI should exit 0');
    assert.deepEqual(JSON.parse(output.stdout.trim()), { rotated: true, composeStacks: 2, vaultSecrets: 2, totpSecrets: 3 });
    assertNoSecrets(output.stdout, [OLD_KEY, NEW_KEY, ...ALL_PLAINTEXTS], 'CLI stdout');
    assertNoSecrets(output.stderr, [OLD_KEY, NEW_KEY, ...ALL_PLAINTEXTS], 'CLI stderr');
    assert.equal(output.stdout.includes('enc:v1:'), false);

    const oldKey = parseDataKey(OLD_KEY)!;
    const newKey = parseDataKey(NEW_KEY)!;
    const state = readState(fixture.dbPath);
    const alpha = state.stacks.find((stack) => stack.name === 'alpha')!;
    assert.equal(decryptSecret(alpha.composeYaml, newKey), PLAINTEXT.composeEncrypted);
    assert.throws(() => decryptSecret(alpha.composeYaml, oldKey));
    const beta = state.stacks.find((stack) => stack.name === 'beta')!;
    assert.ok(isEncryptedSecret(beta.composeYaml));
    assert.equal(decryptSecret(beta.composeYaml, newKey), PLAINTEXT.composeLegacy);
    const dbPassword = state.vault.find((row) => row.name === 'db_password')!;
    assert.equal(decryptSecretWithContext(dbPassword.ciphertext, newKey, VAULT_CONTEXT), PLAINTEXT.vaultPassword);
    assert.throws(() => decryptSecretWithContext(dbPassword.ciphertext, oldKey, VAULT_CONTEXT));
    const alice = state.users.find((user) => user.id === 1)!;
    assert.equal(decryptSecretWithContext(alice.totp_secret!, newKey, MFA_CONTEXT), PLAINTEXT.totpAlice);
    assert.equal(decryptSecretWithContext(alice.totp_pending_secret!, newKey, MFA_CONTEXT), PLAINTEXT.totpAlicePending);
    assert.throws(() => decryptSecretWithContext(alice.totp_secret!, oldKey, MFA_CONTEXT));
    assertRawAbsent(fixture.dbPath, [...ALL_PLAINTEXTS]);
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});

test('rotation CLI exits 1 with sanitized errors for missing keys or a wrong old key and changes nothing', () => {
  const fixture = seedRotationDb();
  try {
    const before = readState(fixture.dbPath);

    const missingOld = runCli({ VANTAGE_DB_PATH: fixture.dbPath, VANTAGE_DATA_KEY_NEW: NEW_KEY });
    assert.equal(missingOld.status, 1);
    assert.equal(missingOld.stdout, '');
    assert.match(missingOld.stderr, /VANTAGE_DATA_KEY_OLD/);
    assertNoSecrets(missingOld.stderr, [NEW_KEY, ...ALL_PLAINTEXTS], 'missing old key stderr');

    const missingNew = runCli({ VANTAGE_DB_PATH: fixture.dbPath, VANTAGE_DATA_KEY_OLD: OLD_KEY });
    assert.equal(missingNew.status, 1);
    assert.equal(missingNew.stdout, '');
    assert.match(missingNew.stderr, /VANTAGE_DATA_KEY_NEW/);
    assertNoSecrets(missingNew.stderr, [OLD_KEY, ...ALL_PLAINTEXTS], 'missing new key stderr');

    const wrongOld = runCli({ VANTAGE_DB_PATH: fixture.dbPath, VANTAGE_DATA_KEY_OLD: WRONG_KEY, VANTAGE_DATA_KEY_NEW: NEW_KEY });
    assert.equal(wrongOld.status, 1);
    assert.equal(wrongOld.stdout, '');
    assert.match(wrongOld.stderr, /vantage-rotate/);
    assert.match(wrongOld.stderr, /失败/);
    assertNoSecrets(wrongOld.stderr, [OLD_KEY, WRONG_KEY, NEW_KEY, ...ALL_PLAINTEXTS], 'wrong old key stderr');
    assertNoSecrets(wrongOld.stdout, [OLD_KEY, WRONG_KEY, NEW_KEY, ...ALL_PLAINTEXTS], 'wrong old key stdout');
    assert.deepEqual(readState(fixture.dbPath), before);
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true });
  }
});
