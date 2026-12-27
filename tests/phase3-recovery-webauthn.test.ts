import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign as signBytes, type KeyObject } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PublicKeyCredentialCreationOptionsJSON } from '@simplewebauthn/server';
import { changesOf, stageChange, startTestApp, type ApiResponse, type TestApp, type TestClient } from './helpers';
import { loadConfig } from '../server/config';
import { closeDatabase, openDatabase } from '../server/db';
import { seedUsers } from '../server/auth';
import { RecoveryService } from '../server/recovery';
import { generateTotpCode } from '../server/totp';
import type {
  AuthInfo,
  LoginChallenge,
  ManagedUser,
  MfaEnableResult,
  MfaRecoveryCodesResult,
  MfaSetupResult,
  MfaStatus,
  WebAuthnCredentialList,
  WebAuthnCredentialMetadata,
  WebAuthnRegistrationResult,
  WebAuthnRemoveResult,
  WebAuthnStepUpResult,
} from '../shared/types';

const DATA_KEY_HEX = '0123456789abcdef'.repeat(4);
const OTHER_DATA_KEY_HEX = 'fedcba9876543210'.repeat(4);
const EXTENDED = { Accept: 'application/json' };
const RECOVERY_PATTERN = /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$/;

function tempDatabase(): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-phase3-identity-'));
  return { dir, dbPath: path.join(dir, 'vantage.sqlite') };
}

function sha256(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

function sessionCookie(response: ApiResponse): string {
  const raw = (response.headers.getSetCookie?.() ?? []).find((value) => value.startsWith('vantage_session='));
  assert.ok(raw, 'response must issue a vantage_session cookie');
  return raw.split(';')[0]!;
}

function assertNoPlaintextInDatabase(dbPath: string, values: readonly string[]): void {
  for (const suffix of ['', '-wal', '-shm']) {
    const file = `${dbPath}${suffix}`;
    if (!fs.existsSync(file)) continue;
    const bytes = fs.readFileSync(file);
    for (const value of values) {
      if (!value) continue;
      assert.equal(bytes.includes(Buffer.from(value, 'utf8')), false, `${path.basename(file)} must not contain recovery code plaintext.`);
    }
  }
}

async function extendedStatus(client: TestClient): Promise<MfaStatus> {
  return (await client.request<MfaStatus>('/auth/mfa', { headers: EXTENDED })).body;
}

async function enableTotpWithRecovery(client: TestClient): Promise<{ secret: string; recoveryCodes: string[]; result: MfaEnableResult }> {
  const setup = await client.post<MfaSetupResult>('/auth/mfa/setup');
  assert.equal(setup.status, 200, setup.text);
  const code = generateTotpCode(setup.body.secret, Date.now());
  assert.ok(code);
  const enabled = await client.request<MfaEnableResult>('/auth/mfa/enable', { method: 'POST', body: { code }, headers: EXTENDED });
  assert.equal(enabled.status, 200, enabled.text);
  assert.equal(enabled.body.ok, true);
  assert.equal(enabled.body.enabled, true);
  assert.equal(enabled.body.recoveryCodes?.length, 10);
  return { secret: setup.body.secret, recoveryCodes: enabled.body.recoveryCodes!, result: enabled.body };
}

// ── Minimal CBOR + software ES256 authenticator (test-only; private keys never leave this file) ──

function cborHead(major: number, length: number): Buffer {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 256) return Buffer.from([(major << 5) | 24, length]);
  if (length < 65536) {
    const out = Buffer.alloc(3);
    out[0] = (major << 5) | 25;
    out.writeUInt16BE(length, 1);
    return out;
  }
  const out = Buffer.alloc(5);
  out[0] = (major << 5) | 26;
  out.writeUInt32BE(length, 1);
  return out;
}

function cborEncode(value: unknown): Buffer {
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('CBOR test encoder only supports integers');
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([cborHead(3, bytes.length), bytes]);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const bytes = Buffer.from(value);
    return Buffer.concat([cborHead(2, bytes.length), bytes]);
  }
  if (Array.isArray(value)) return Buffer.concat([cborHead(4, value.length), ...value.map(cborEncode)]);
  if (value instanceof Map) {
    const entries = [...value.entries()];
    return Buffer.concat([cborHead(5, entries.length), ...entries.flatMap(([key, item]) => [cborEncode(key), cborEncode(item)])]);
  }
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    return Buffer.concat([cborHead(5, entries.length), ...entries.flatMap(([key, item]) => [cborEncode(key), cborEncode(item)])]);
  }
  throw new Error('unsupported CBOR test value');
}

interface SoftwareAuthenticator {
  credentialId: string;
  privateKey: KeyObject;
  publicKeyCose: Buffer;
  counter: number;
}

function createSoftwareAuthenticator(): SoftwareAuthenticator {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x?: string; y?: string };
  assert.ok(jwk.x && jwk.y, 'P-256 public JWK coordinates are required');
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  assert.equal(x.length, 32);
  assert.equal(y.length, 32);
  const publicKeyCose = cborEncode(
    new Map<number, unknown>([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]),
  );
  return { credentialId: randomBytes(20).toString('base64url'), privateKey, publicKeyCose, counter: 0 };
}

function registrationResponse(
  options: PublicKeyCredentialCreationOptionsJSON,
  authenticator: SoftwareAuthenticator,
  origin = 'http://localhost:8799',
  rpId = 'localhost',
): Record<string, unknown> {
  const credentialId = Buffer.from(authenticator.credentialId, 'base64url');
  const rpIdHash = createHash('sha256').update(rpId).digest();
  const flags = Buffer.from([0x01 | 0x04 | 0x40]); // UP | UV | AT
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(authenticator.counter);
  const aaguid = Buffer.alloc(16);
  const idLength = Buffer.alloc(2);
  idLength.writeUInt16BE(credentialId.length);
  const authData = Buffer.concat([rpIdHash, flags, counter, aaguid, idLength, credentialId, authenticator.publicKeyCose]);
  const attestationObject = cborEncode(
    new Map<string, unknown>([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ]),
  );
  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin, crossOrigin: false }),
    'utf8',
  );
  return {
    id: authenticator.credentialId,
    rawId: authenticator.credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    response: {
      clientDataJSON: clientDataJSON.toString('base64url'),
      attestationObject: attestationObject.toString('base64url'),
      transports: ['internal'],
    },
  };
}

function authenticationResponse(
  options: { challenge: string },
  authenticator: SoftwareAuthenticator,
  origin = 'http://localhost:8799',
  rpId = 'localhost',
  userHandle?: string,
): Record<string, unknown> {
  authenticator.counter += 1;
  const rpIdHash = createHash('sha256').update(rpId).digest();
  const flags = Buffer.from([0x01 | 0x04]); // UP | UV
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(authenticator.counter);
  const authenticatorData = Buffer.concat([rpIdHash, flags, counter]);
  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin, crossOrigin: false }),
    'utf8',
  );
  const signature = signBytes('sha256', Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]), {
    key: authenticator.privateKey,
    dsaEncoding: 'der',
  });
  return {
    id: authenticator.credentialId,
    rawId: authenticator.credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    response: {
      clientDataJSON: clientDataJSON.toString('base64url'),
      authenticatorData: authenticatorData.toString('base64url'),
      signature: signature.toString('base64url'),
      ...(userHandle ? { userHandle: Buffer.from(userHandle, 'utf8').toString('base64url') } : {}),
    },
  };
}

async function registerPasskey(
  client: TestClient,
  authenticator: SoftwareAuthenticator,
  name?: string,
): Promise<WebAuthnRegistrationResult> {
  const options = await client.post<PublicKeyCredentialCreationOptionsJSON>('/auth/webauthn/register/options', name === undefined ? {} : { name });
  assert.equal(options.status, 200, options.text);
  assert.equal(typeof options.body.challenge, 'string');
  const verified = await client.post<WebAuthnRegistrationResult>('/auth/webauthn/register/verify', {
    response: registrationResponse(options.body, authenticator),
    ...(name === undefined ? {} : { name }),
  });
  assert.equal(verified.status, 200, verified.text);
  assert.equal(verified.body.verified, true);
  return verified.body;
}

// ── Config ──────────────────────────────────────────────────────────────────

test('Phase 3 config: MFA_ENFORCEMENT and WebAuthn defaults, validation and clamps', () => {
  const defaults = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:' });
  assert.equal(defaults.mfaPolicy, 'optional');
  assert.deepEqual(defaults.webauthn, {
    enabled: true,
    rpName: 'Vantage',
    rpId: 'localhost',
    origins: ['http://localhost:8787', 'http://localhost:8799'],
    timeoutMs: 60_000,
  });

  const custom = loadConfig({
    NODE_ENV: 'test',
    DB_PATH: ':memory:',
    MFA_ENFORCEMENT: ' ADMINS ',
    WEBAUTHN_ENABLED: 'yes',
    WEBAUTHN_RP_NAME: '  My Console  ',
    WEBAUTHN_RP_ID: 'Login.Example.COM',
    WEBAUTHN_ORIGINS: 'https://console.example.com, http://localhost:8787',
    WEBAUTHN_TIMEOUT_MS: '45000',
  });
  assert.equal(custom.mfaPolicy, 'admins');
  assert.deepEqual(custom.webauthn, {
    enabled: true,
    rpName: 'My Console',
    rpId: 'login.example.com',
    origins: ['https://console.example.com', 'http://localhost:8787'],
    timeoutMs: 45_000,
  });
  assert.equal(loadConfig({ NODE_ENV: 'test', WEBAUTHN_TIMEOUT_MS: '1' }).webauthn.timeoutMs, 10_000);
  assert.equal(loadConfig({ NODE_ENV: 'test', WEBAUTHN_TIMEOUT_MS: '99999999' }).webauthn.timeoutMs, 300_000);
  for (const policy of ['optional', 'admins', 'privileged', 'all'] as const) {
    assert.equal(loadConfig({ NODE_ENV: 'test', MFA_ENFORCEMENT: policy }).mfaPolicy, policy);
  }
  assert.throws(() => loadConfig({ NODE_ENV: 'test', MFA_ENFORCEMENT: 'everyone' }), /MFA_ENFORCEMENT/);

  for (const rpId of ['https://localhost', 'localhost/path', 'localhost:8787', 'bad host', 'local..host', 'user@localhost']) {
    assert.throws(() => loadConfig({ NODE_ENV: 'test', WEBAUTHN_RP_ID: rpId }), /WEBAUTHN_RP_ID/, rpId);
  }
  for (const origins of [
    'ftp://localhost:8787',
    'http://localhost:8787/path',
    'http://localhost:8787/',
    'https://user:pass@example.com',
    'http://localhost:8787?x=1',
    'not-a-url',
    '',
  ]) {
    assert.throws(() => loadConfig({ NODE_ENV: 'test', WEBAUTHN_ORIGINS: origins }), /WEBAUTHN_ORIGINS/, origins);
  }
  const disabled = loadConfig({
    NODE_ENV: 'test',
    WEBAUTHN_ENABLED: 'false',
    WEBAUTHN_RP_ID: 'https://not-valid/path',
    WEBAUTHN_ORIGINS: 'ftp://also-invalid',
  });
  assert.equal(disabled.webauthn.enabled, false);
});

// ── Recovery codes ──────────────────────────────────────────────────────────

test('Recovery codes: extended enable generates 10 hashed one-time codes; regenerate requires the password and replaces old codes', async () => {
  const { dir, dbPath } = tempDatabase();
  let app: TestApp | null = null;
  const rawValues: string[] = [];
  try {
    app = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const admin = await app.login();
    const adminId = (await admin.get<AuthInfo>('/auth/me')).body.user!.id;

    const legacyBefore = await admin.get<MfaStatus>('/auth/mfa');
    assert.deepEqual(legacyBefore.body, { available: true, enabled: false }, 'wildcard Accept keeps the Phase 2 shape');
    const before = await extendedStatus(admin);
    assert.deepEqual(before, {
      available: true,
      enabled: false,
      totpEnabled: false,
      passkeyCount: 0,
      recoveryCodesRemaining: 0,
      mfaMethods: [],
      policy: 'optional',
      enrollmentRequired: false,
    });

    const { recoveryCodes } = await enableTotpWithRecovery(admin);
    rawValues.push(...recoveryCodes);
    assert.equal(new Set(recoveryCodes).size, 10);
    for (const code of recoveryCodes) assert.match(code, RECOVERY_PATTERN);

    const rows = app.application.db
      .prepare('SELECT user_id, code_hash, used_at, created_at FROM mfa_recovery_codes ORDER BY code_hash')
      .all() as { user_id: number; code_hash: string; used_at: number | null; created_at: number }[];
    assert.equal(rows.length, 10);
    assert.deepEqual(new Set(rows.map((row) => row.code_hash)), new Set(recoveryCodes.map((code) => sha256(code.replace(/-/g, '')))));
    for (const row of rows) {
      assert.equal(row.user_id, adminId);
      assert.match(row.code_hash, /^[0-9a-f]{64}$/);
      assert.equal(row.used_at, null);
      assert.equal(typeof row.created_at, 'number');
    }
    const rawRows = JSON.stringify(rows);
    for (const code of recoveryCodes) {
      assert.equal(rawRows.includes(code), false, 'formatted recovery codes must never be persisted');
      assert.equal(rawRows.includes(code.replace(/-/g, '')), false, 'normalized recovery codes must never be persisted');
    }

    const legacyAfter = await admin.get<MfaStatus>('/auth/mfa');
    assert.deepEqual(legacyAfter.body, { available: true, enabled: true });
    const after = await extendedStatus(admin);
    assert.deepEqual(after, {
      available: true,
      enabled: true,
      totpEnabled: true,
      passkeyCount: 0,
      recoveryCodesRemaining: 10,
      mfaMethods: ['totp', 'recovery'],
      policy: 'optional',
      enrollmentRequired: false,
    });
    const me = await admin.get<AuthInfo>('/auth/me');
    assert.equal(me.body.user?.mfaEnabled, true);
    assert.equal(me.body.user?.mfaEnrollmentRequired, false);
    const managed = (await admin.get<{ users: ManagedUser[] }>('/admin/users')).body.users.find((user) => user.id === adminId)!;
    assert.equal(managed.mfaEnabled, true);
    assert.equal(managed.totpEnabled, true);
    assert.equal(managed.passkeyCount, 0);
    assert.equal(managed.recoveryCodesRemaining, 10);
    assert.equal(JSON.stringify(managed).includes(recoveryCodes[0]!), false);

    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'auth.mfa.enabled'));
    const rawAudit = JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all());
    for (const code of recoveryCodes) {
      assert.equal(rawAudit.includes(code), false);
      assert.equal(rawAudit.includes(code.replace(/-/g, '')), false);
      assert.equal(audit.text.includes(code), false);
    }

    // Regeneration: strict body, password check, replacement of every old code.
    const wrongPassword = await admin.post('/auth/mfa/recovery-codes/regenerate', { password: 'definitely-wrong' });
    assert.equal(wrongPassword.status, 401);
    assert.equal(wrongPassword.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal((await admin.post('/auth/mfa/recovery-codes/regenerate', {})).status, 400);
    assert.equal((await admin.post('/auth/mfa/recovery-codes/regenerate', { password: 'admin', extra: true })).status, 400);
    const regenerated = await admin.post<MfaRecoveryCodesResult>('/auth/mfa/recovery-codes/regenerate', { password: 'admin' });
    assert.equal(regenerated.status, 200, regenerated.text);
    rawValues.push(...regenerated.body.recoveryCodes);
    assert.equal(regenerated.body.remaining, 10);
    assert.equal(regenerated.body.recoveryCodes.length, 10);
    assert.equal(new Set(regenerated.body.recoveryCodes).size, 10);
    for (const code of regenerated.body.recoveryCodes) assert.match(code, RECOVERY_PATTERN);
    for (const code of regenerated.body.recoveryCodes) assert.equal(recoveryCodes.includes(code), false, 'old codes must be replaced');
    const regeneratedHashes = new Set(
      (app.application.db.prepare('SELECT code_hash, used_at FROM mfa_recovery_codes').all() as { code_hash: string; used_at: number | null }[]).map((row) => row.code_hash),
    );
    assert.equal(regeneratedHashes.size, 10);
    for (const code of recoveryCodes) assert.equal(regeneratedHashes.has(sha256(code.replace(/-/g, ''))), false);
    for (const code of regenerated.body.recoveryCodes) assert.equal(regeneratedHashes.has(sha256(code.replace(/-/g, ''))), true);
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 10);

    const auditAfter = await admin.get('/admin/audit?pageSize=100');
    const regenAudit = auditAfter.body.items.find((item: { action: string }) => item.action === 'auth.mfa.recovery_codes.regenerated');
    assert.ok(regenAudit);
    assert.equal(regenAudit.target, 'admin');
    const rawAuditAfter = JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all());
    for (const code of [...recoveryCodes, ...regenerated.body.recoveryCodes]) {
      assert.equal(rawAuditAfter.includes(code), false);
      assert.equal(rawAuditAfter.includes(code.replace(/-/g, '')), false);
      assert.equal(auditAfter.text.includes(code), false);
    }

    await app.close();
    app = null;
    assertNoPlaintextInDatabase(dbPath, rawValues.flatMap((code) => [code, code.replace(/-/g, '')]));
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Recovery login: challenge methods, normalized one-time use, attempt cap, expiry-safe failure handling and audit hygiene', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const { recoveryCodes } = await enableTotpWithRecovery(admin);

    const first = app.client();
    const challenge = await first.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(challenge.status, 200, challenge.text);
    assert.equal(challenge.body.mfaRequired, true);
    assert.deepEqual(challenge.body.methods, ['totp', 'recovery']);
    assert.equal(challenge.headers.get('set-cookie'), null, 'password stage must not issue a session cookie');
    const token = challenge.body.challengeToken;

    const wrong = await first.post('/auth/login/recovery', { challengeToken: token, recoveryCode: 'AAAA-BBBB-CCCC' });
    assert.equal(wrong.status, 401, wrong.text);
    assert.equal(wrong.body.error.code, 'MFA_INVALID_CODE');
    assert.equal(wrong.body.error.details.attemptsRemaining, 4);
    assert.equal(wrong.headers.get('set-cookie'), null);
    assert.equal((await first.get<AuthInfo>('/auth/me')).body.user, null);
    const malformed = await first.post('/auth/login/recovery', { challengeToken: token, recoveryCode: 'not-a-real-code' });
    assert.equal(malformed.status, 401);
    assert.equal(malformed.body.error.code, 'MFA_INVALID_CODE');
    assert.equal(malformed.body.error.details.attemptsRemaining, 3);
    const attemptsRow = app.application.db.prepare('SELECT attempts FROM mfa_challenges WHERE token_hash = ?').get(sha256(token)) as { attempts: number };
    assert.equal(attemptsRow.attempts, 2);
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 10, 'failed attempts never consume a code');

    // Lowercase, dash-free input is normalized before hashing.
    const normalizedInput = recoveryCodes[0]!.replace(/-/g, '').toLowerCase();
    const success = await first.post<AuthInfo>('/auth/login/recovery', { challengeToken: token, recoveryCode: normalizedInput });
    assert.equal(success.status, 200, success.text);
    assert.equal(success.body.user?.username, 'admin');
    assert.equal(success.body.user?.mfaEnabled, true);
    assert.equal(success.body.mode, 'demo');
    const cookieHeader = (success.headers.getSetCookie?.() ?? []).find((value) => value.startsWith('vantage_session=')) ?? '';
    assert.match(cookieHeader, /HttpOnly/i);
    assert.match(cookieHeader, /SameSite=Strict/i);
    first.cookie = sessionCookie(success);
    assert.equal((await first.get<AuthInfo>('/auth/me')).body.user?.username, 'admin');

    const usedHash = sha256(recoveryCodes[0]!.replace(/-/g, ''));
    const usedRow = app.application.db.prepare('SELECT used_at FROM mfa_recovery_codes WHERE code_hash = ?').get(usedHash) as { used_at: number | null };
    assert.equal(typeof usedRow.used_at, 'number');
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE token_hash = ?').get(sha256(token)) as { n: number }).n), 0);
    assert.equal((await extendedStatus(first)).recoveryCodesRemaining, 9);

    const tokenReplay = await app.client().post('/auth/login/recovery', { challengeToken: token, recoveryCode: recoveryCodes[1] });
    assert.equal(tokenReplay.status, 401);
    assert.equal(tokenReplay.body.error.code, 'MFA_CHALLENGE_INVALID');

    // The same code cannot be used for a fresh challenge.
    const second = app.client();
    const secondChallenge = await second.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.deepEqual(secondChallenge.body.methods, ['totp', 'recovery']);
    const codeReplay = await second.post('/auth/login/recovery', {
      challengeToken: secondChallenge.body.challengeToken,
      recoveryCode: recoveryCodes[0],
    });
    assert.equal(codeReplay.status, 401, codeReplay.text);
    assert.equal(codeReplay.body.error.code, 'MFA_INVALID_CODE');
    assert.equal(codeReplay.body.error.details.attemptsRemaining, 4);
    assert.equal(codeReplay.headers.get('set-cookie'), null);
    const secondSuccess = await second.post<AuthInfo>('/auth/login/recovery', {
      challengeToken: secondChallenge.body.challengeToken,
      recoveryCode: recoveryCodes[1],
    });
    assert.equal(secondSuccess.status, 200, secondSuccess.text);
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 8);

    // Five invalid attempts burn the challenge without burning any real code.
    const capped = app.client();
    const cappedChallenge = await capped.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const failed = await capped.post('/auth/login/recovery', {
        challengeToken: cappedChallenge.body.challengeToken,
        recoveryCode: `AAAA-BBBB-CCC${attempt}`,
      });
      assert.equal(failed.status, 401, `attempt ${attempt}: ${failed.text}`);
      assert.equal(failed.body.error.code, 'MFA_INVALID_CODE');
      assert.equal(failed.body.error.details.attemptsRemaining, 5 - attempt);
      assert.equal(failed.headers.get('set-cookie'), null);
    }
    assert.equal(
      Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE token_hash = ?').get(sha256(cappedChallenge.body.challengeToken)) as { n: number }).n),
      0,
    );
    const afterCap = await capped.post('/auth/login/recovery', {
      challengeToken: cappedChallenge.body.challengeToken,
      recoveryCode: recoveryCodes[2],
    });
    assert.equal(afterCap.status, 401);
    assert.equal(afterCap.body.error.code, 'MFA_CHALLENGE_INVALID');
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 8);

    const next = app.client();
    const nextChallenge = await next.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    const thirdSuccess = await next.post<AuthInfo>('/auth/login/recovery', {
      challengeToken: nextChallenge.body.challengeToken,
      recoveryCode: recoveryCodes[2],
    });
    assert.equal(thirdSuccess.status, 200, thirdSuccess.text);
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 7);

    // Invalid bodies and unknown tokens are rejected without leaking or creating sessions.
    assert.equal((await app.client().post('/auth/login/recovery', { challengeToken: 'x'.repeat(40), recoveryCode: recoveryCodes[3] })).status, 401);
    assert.equal((await app.client().post('/auth/login/recovery', { challengeToken: nextChallenge.body.challengeToken, recoveryCode: recoveryCodes[3] })).status, 401);
    assert.equal((await app.client().post('/auth/login/recovery', { challengeToken: nextChallenge.body.challengeToken })).status, 400);
    assert.equal((await app.client().post('/auth/login/recovery', { challengeToken: nextChallenge.body.challengeToken, recoveryCode: 'x', extra: true })).status, 400);

    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'auth.login.mfa.recovery.success'));
    const rawAudit = JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all());
    const rawDb = JSON.stringify(app.application.db.prepare('SELECT * FROM mfa_recovery_codes').all());
    for (const forbidden of [recoveryCodes[0]!, recoveryCodes[0]!.replace(/-/g, ''), normalizedInput, recoveryCodes[1]!, token, nextChallenge.body.challengeToken]) {
      assert.equal(rawAudit.includes(forbidden), false);
      assert.equal(audit.text.includes(forbidden), false);
    }
    for (const code of recoveryCodes) {
      assert.equal(rawDb.includes(code), false);
      assert.equal(rawDb.includes(code.replace(/-/g, '')), false);
    }
  } finally {
    await app.close();
  }
});

test('Recovery login is independent of VANTAGE_DATA_KEY (missing or wrong key) and regeneration still works', async () => {
  const { dir, dbPath } = tempDatabase();
  let app: TestApp | null = null;
  const rawValues: string[] = [];
  try {
    app = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: DATA_KEY_HEX });
    const admin = await app.login();
    const { recoveryCodes } = await enableTotpWithRecovery(admin);
    rawValues.push(...recoveryCodes);
    await app.close();
    app = null;

    // Missing key: TOTP verification fails closed, recovery login and regeneration remain available.
    app = await startTestApp({ DB_PATH: dbPath });
    const noKey = app.client();
    const noKeyChallenge = await noKey.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(noKeyChallenge.status, 200, noKeyChallenge.text);
    assert.equal(noKeyChallenge.body.mfaRequired, true);
    assert.deepEqual(noKeyChallenge.body.methods, ['totp', 'recovery']);
    const totpWithoutKey = await noKey.post('/auth/login/totp', { challengeToken: noKeyChallenge.body.challengeToken, code: '123456' });
    assert.equal(totpWithoutKey.status, 503);
    assert.equal(totpWithoutKey.body.error.code, 'MFA_UNAVAILABLE');
    assert.equal(totpWithoutKey.headers.get('set-cookie'), null);
    const recoveryWithoutKey = await noKey.post<AuthInfo>('/auth/login/recovery', {
      challengeToken: noKeyChallenge.body.challengeToken,
      recoveryCode: recoveryCodes[0],
    });
    assert.equal(recoveryWithoutKey.status, 200, recoveryWithoutKey.text);
    assert.equal(recoveryWithoutKey.body.user?.mfaEnabled, true);
    noKey.cookie = sessionCookie(recoveryWithoutKey);
    const noKeyStatus = await extendedStatus(noKey);
    assert.equal(noKeyStatus.available, false);
    assert.equal(noKeyStatus.enabled, true);
    assert.equal(noKeyStatus.totpEnabled, true);
    assert.equal(noKeyStatus.recoveryCodesRemaining, 9);
    assert.deepEqual(noKeyStatus.mfaMethods, ['totp', 'recovery']);
    const regenerated = await noKey.post<MfaRecoveryCodesResult>('/auth/mfa/recovery-codes/regenerate', { password: 'admin' });
    assert.equal(regenerated.status, 200, regenerated.text);
    assert.equal(regenerated.body.remaining, 10);
    assert.equal(regenerated.body.recoveryCodes.length, 10);
    rawValues.push(...regenerated.body.recoveryCodes);
    assert.equal((await extendedStatus(noKey)).recoveryCodesRemaining, 10);
    await app.close();
    app = null;

    // Wrong key: TOTP stays unavailable, but a regenerated code still logs in.
    app = await startTestApp({ DB_PATH: dbPath, VANTAGE_DATA_KEY: OTHER_DATA_KEY_HEX });
    const wrongKey = app.client();
    const wrongKeyChallenge = await wrongKey.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(wrongKeyChallenge.status, 200);
    assert.deepEqual(wrongKeyChallenge.body.methods, ['totp', 'recovery']);
    const recoveryWithWrongKey = await wrongKey.post<AuthInfo>('/auth/login/recovery', {
      challengeToken: wrongKeyChallenge.body.challengeToken,
      recoveryCode: regenerated.body.recoveryCodes[1]!.toLowerCase(),
    });
    assert.equal(recoveryWithWrongKey.status, 200, recoveryWithWrongKey.text);
    assert.equal(recoveryWithWrongKey.body.user?.username, 'admin');
    wrongKey.cookie = sessionCookie(recoveryWithWrongKey);
    const wrongKeyStatus = await extendedStatus(wrongKey);
    assert.equal(wrongKeyStatus.available, true);
    assert.equal(wrongKeyStatus.enabled, true);
    assert.equal(wrongKeyStatus.recoveryCodesRemaining, 9);
    await app.close();
    app = null;
    assertNoPlaintextInDatabase(dbPath, rawValues.flatMap((code) => [code, code.replace(/-/g, '')]));
  } finally {
    if (app) await app.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Recovery clearing: disabled accounts, self-service TOTP disable, admin reset and bootstrap password rotation', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const operatorId = (await operator.get<AuthInfo>('/auth/me')).body.user!.id;
    const { recoveryCodes: operatorCodes } = await enableTotpWithRecovery(operator);
    const beforeDisable = app.client();
    const pendingChallenge = await beforeDisable.post<LoginChallenge>('/auth/login', { username: 'operator', password: 'ops-demo' });
    assert.equal(pendingChallenge.status, 200);
    const disabled = await admin.put<ManagedUser>(`/admin/users/${operatorId}/status`, { enabled: false });
    assert.equal(disabled.status, 200, disabled.text);
    const blocked = await beforeDisable.post('/auth/login/recovery', {
      challengeToken: pendingChallenge.body.challengeToken,
      recoveryCode: operatorCodes[0],
    });
    assert.equal(blocked.status, 401);
    assert.equal(blocked.body.error.code, 'MFA_CHALLENGE_INVALID');
    assert.equal(blocked.headers.get('set-cookie'), null);
    const passwordAfterDisable = await app.client().post('/auth/login', { username: 'operator', password: 'ops-demo' });
    assert.equal(passwordAfterDisable.status, 401);
    assert.equal(passwordAfterDisable.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal((await admin.put<ManagedUser>(`/admin/users/${operatorId}/status`, { enabled: true })).status, 200);
    assert.equal(
      Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL').get(operatorId) as { n: number }).n),
      10,
      'disabled-account attempt must not consume a real recovery code',
    );

    // Admin reset clears TOTP recovery codes, pending challenges and sessions for the target.
    const reset = await admin.post(`/admin/users/${operatorId}/reset-mfa`);
    assert.equal(reset.status, 200, reset.text);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ?').get(operatorId) as { n: number }).n), 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE user_id = ?').get(operatorId) as { n: number }).n), 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(operatorId) as { n: number }).n), 0);
    const relogin = await app.client().post<AuthInfo>('/auth/login', { username: 'operator', password: 'ops-demo' });
    assert.equal(relogin.status, 200, relogin.text);
    assert.equal(relogin.body.mfaRequired, undefined);
    assert.equal(relogin.body.user?.mfaEnabled, false);

    // Self-service TOTP disable clears recovery codes when no passkey remains.
    const { secret, recoveryCodes: adminCodes } = await enableTotpWithRecovery(admin);
    const disableCode = generateTotpCode(secret, Date.now() + 30_000)!;
    const disabledTotp = await admin.post('/auth/mfa/disable', { password: 'admin', code: disableCode });
    assert.equal(disabledTotp.status, 200, disabledTotp.text);
    assert.deepEqual(disabledTotp.body, { ok: true, enabled: false });
    const adminId = (await admin.get<AuthInfo>('/auth/me')).body.user!.id;
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ?').get(adminId) as { n: number }).n), 0);
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 0);
    assert.equal((await extendedStatus(admin)).mfaMethods.length, 0);
    const rawAudit = JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all());
    for (const code of [...adminCodes, ...operatorCodes]) {
      assert.equal(rawAudit.includes(code), false);
      assert.equal(rawAudit.includes(code.replace(/-/g, '')), false);
    }
  } finally {
    await app.close();
  }

  // Bootstrap admin password rotation is the documented recovery path and clears recovery codes/passkeys too.
  const config = loadConfig({
    NODE_ENV: 'test',
    VYOS_MODE: 'live',
    DB_PATH: ':memory:',
    VYOS_API_URL: 'https://192.0.2.10',
    VYOS_API_KEY: 'k'.repeat(24),
    DASHBOARD_ADMIN_PASSWORD: 'initial-strong-password',
    VANTAGE_DATA_KEY: DATA_KEY_HEX,
  });
  const db = openDatabase(config);
  try {
    seedUsers(db, config);
    const admin = db.prepare("SELECT id FROM users WHERE username = 'admin'").get() as { id: number };
    new RecoveryService(db).generateRecoveryCodes(admin.id);
    db.prepare(
      `INSERT INTO webauthn_credentials(id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at)
       VALUES('bootstrap-cred', ?, 'cHVibGlj', 0, '[]', 'key', 'singleDevice', 0, ?, NULL)`,
    ).run(admin.id, Date.now());
    db.prepare('INSERT INTO mfa_challenges(token_hash, user_id, created_at, expires_at, attempts, ip) VALUES(?, ?, ?, ?, 0, NULL)').run(
      'bootstrap-challenge',
      admin.id,
      Date.now(),
      Date.now() + 60_000,
    );
    db.prepare('INSERT INTO sessions(token_hash, user_id, created_at, expires_at, ip, user_agent) VALUES(?, ?, ?, ?, NULL, NULL)').run(
      'bootstrap-session',
      admin.id,
      Date.now(),
      Date.now() + 60_000,
    );
    assert.equal(new RecoveryService(db).countRemaining(admin.id), 10);
    seedUsers(db, { ...config, adminPassword: 'rotated-strong-password' });
    assert.equal(new RecoveryService(db).countRemaining(admin.id), 0);
    assert.equal(Number((db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ?').get(admin.id) as { n: number }).n), 0);
    assert.equal(Number((db.prepare('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?').get(admin.id) as { n: number }).n), 0);
    assert.equal(Number((db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE user_id = ?').get(admin.id) as { n: number }).n), 0);
    assert.equal(Number((db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(admin.id) as { n: number }).n), 0);
  } finally {
    closeDatabase(db);
  }
});

// ── WebAuthn / passkeys ─────────────────────────────────────────────────────

test('WebAuthn lifecycle: real ES256 registration, first-factor recovery codes, metadata-only API, rename, ownership and deletion', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:' });
  try {
    assert.deepEqual((await app.client().get('/auth/webauthn/status')).body, { enabled: true }, 'public capability probe');

    const admin = await app.login();
    const adminId = (await admin.get<AuthInfo>('/auth/me')).body.user!.id;
    const empty = await admin.get<WebAuthnCredentialList>('/auth/webauthn/credentials');
    assert.equal(empty.status, 200);
    assert.deepEqual(empty.body, { available: true, credentials: [] });

    // Registration options are returned directly as PublicKeyCredentialCreationOptionsJSON.
    const options = await admin.post<PublicKeyCredentialCreationOptionsJSON>('/auth/webauthn/register/options', { name: '我的笔记本' });
    assert.equal(options.status, 200, options.text);
    assert.equal(options.body.rp.id, 'localhost');
    assert.equal(options.body.rp.name, 'Vantage');
    assert.equal(options.body.user.name, 'admin');
    assert.equal(options.body.user.displayName, '陈默');
    assert.equal(options.body.attestation, 'none');
    assert.equal(options.body.timeout, 60_000);
    assert.equal(options.body.authenticatorSelection?.residentKey, 'preferred');
    assert.equal(options.body.authenticatorSelection?.userVerification, 'preferred');
    assert.deepEqual(options.body.excludeCredentials, []);
    assert.equal(typeof options.body.challenge, 'string');
    assert.ok(options.body.challenge.length >= 32);
    assert.equal('options' in (options.body as unknown as Record<string, unknown>), false, 'registration options are not wrapped');

    const adminKey = createSoftwareAuthenticator();
    const attestation = registrationResponse(options.body, adminKey);
    const verified = await admin.post<WebAuthnRegistrationResult>('/auth/webauthn/register/verify', {
      response: attestation,
      name: '我的笔记本',
    });
    assert.equal(verified.status, 200, verified.text);
    assert.equal(verified.body.verified, true);
    assert.equal(verified.body.credential.id, adminKey.credentialId);
    assert.equal(verified.body.credential.name, '我的笔记本');
    assert.equal(verified.body.credential.deviceType, 'singleDevice');
    assert.equal(verified.body.credential.backedUp, false);
    assert.equal(verified.body.credential.lastUsedAt, null);
    assert.deepEqual(verified.body.credential.transports, ['internal']);
    assert.equal(typeof verified.body.credential.createdAt, 'number');
    assert.equal(verified.body.recoveryCodes?.length, 10);
    for (const code of verified.body.recoveryCodes!) assert.match(code, RECOVERY_PATTERN);
    assert.equal('publicKey' in verified.body.credential, false, 'credential metadata never exposes the public key');

    const row = app.application.db
      .prepare('SELECT * FROM webauthn_credentials WHERE id = ?')
      .get(adminKey.credentialId) as Record<string, unknown>;
    assert.equal(row.user_id, adminId);
    assert.equal(row.counter, 0);
    assert.equal(row.name, '我的笔记本');
    assert.equal(row.device_type, 'singleDevice');
    assert.equal(row.backed_up, 0);
    assert.equal(row.last_used_at, null);
    assert.equal(row.transports_json, '["internal"]');
    assert.equal(typeof row.public_key, 'string');
    assert.match(String(row.public_key), /^[A-Za-z0-9_-]+$/);
    assert.equal('publicKey' in row, false, 'only the public key is stored');
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ?').get(adminId) as { n: number }).n), 10);

    const status = await extendedStatus(admin);
    assert.deepEqual(status, {
      available: false,
      enabled: true,
      totpEnabled: false,
      passkeyCount: 1,
      recoveryCodesRemaining: 10,
      mfaMethods: ['passkey', 'recovery'],
      policy: 'optional',
      enrollmentRequired: false,
    }, 'passkeys work without VANTAGE_DATA_KEY; available only reflects TOTP key readiness');
    const me = await admin.get<AuthInfo>('/auth/me');
    assert.equal(me.body.user?.mfaEnabled, true);
    const managed = (await admin.get<{ users: ManagedUser[] }>('/admin/users')).body.users.find((user) => user.id === adminId)!;
    assert.equal(managed.mfaEnabled, true);
    assert.equal(managed.totpEnabled, false);
    assert.equal(managed.passkeyCount, 1);
    assert.equal(managed.recoveryCodesRemaining, 10);

    const auditText = await admin.get('/admin/audit?pageSize=100');
    assert.ok(auditText.body.items.some((item: { action: string }) => item.action === 'auth.webauthn.registered'));
    const rawAudit = JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all());
    assert.equal(rawAudit.includes(String(row.public_key)), false);
    assert.equal(auditText.text.includes(String(row.public_key)), false);
    for (const code of verified.body.recoveryCodes!) {
      assert.equal(rawAudit.includes(code), false);
      assert.equal(rawAudit.includes(code.replace(/-/g, '')), false);
      assert.equal(auditText.text.includes(code), false);
    }

    // Registration challenges are single-use and replaced by newer options; the same credential cannot be silently reused.
    const replay = await admin.post('/auth/webauthn/register/verify', { response: attestation });
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error.code, 'WEBAUTHN_VERIFICATION_FAILED');
    const secondOptions = await admin.post<PublicKeyCredentialCreationOptionsJSON>('/auth/webauthn/register/options', {});
    assert.equal(secondOptions.status, 200);
    const staleChallenge = await admin.post('/auth/webauthn/register/verify', { response: attestation });
    assert.equal(staleChallenge.status, 400);
    assert.equal(staleChallenge.body.error.code, 'WEBAUTHN_VERIFICATION_FAILED');
    const malformed = await admin.post('/auth/webauthn/register/verify', { response: { id: adminKey.credentialId } });
    assert.equal(malformed.status, 400);
    assert.equal(malformed.body.error.code, 'WEBAUTHN_VERIFICATION_FAILED');
    assert.equal((await admin.get<WebAuthnCredentialList>('/auth/webauthn/credentials')).body.credentials.length, 1);

    // A second user registers two passkeys: default name, only the first registration returns recovery codes, excludeCredentials lists existing keys.
    const operator = await app.login('operator', 'ops-demo');
    const operatorKey = createSoftwareAuthenticator();
    const operatorFirst = await registerPasskey(operator, operatorKey);
    assert.equal(operatorFirst.credential.name, '通行密钥');
    assert.equal(operatorFirst.recoveryCodes?.length, 10);
    const operatorSecondKey = createSoftwareAuthenticator();
    const secondOperatorOptions = await operator.post<PublicKeyCredentialCreationOptionsJSON>('/auth/webauthn/register/options', { name: '备用安全密钥' });
    assert.equal(secondOperatorOptions.status, 200);
    assert.deepEqual(
      secondOperatorOptions.body.excludeCredentials?.map((credential) => credential.id),
      [operatorKey.credentialId],
    );
    const operatorSecondResponse = await operator.post<WebAuthnRegistrationResult>('/auth/webauthn/register/verify', {
      response: registrationResponse(secondOperatorOptions.body, operatorSecondKey),
    });
    assert.equal(operatorSecondResponse.status, 200, operatorSecondResponse.text);
    assert.equal(operatorSecondResponse.body.credential.name, '备用安全密钥');
    assert.equal('recoveryCodes' in operatorSecondResponse.body, false, 'additional passkeys do not regenerate recovery codes');
    const operatorStatus = await extendedStatus(operator);
    assert.equal(operatorStatus.passkeyCount, 2);
    assert.equal(operatorStatus.recoveryCodesRemaining, 10);
    assert.deepEqual(operatorStatus.mfaMethods, ['passkey', 'recovery']);

    // Rename: strict body/name validation, ownership isolation, updated metadata and audit.
    for (const body of [{}, { name: '' }, { name: '   ' }, { name: 'x'.repeat(41) }, { name: 'bad\nname' }, { name: 'ok', extra: true }, { name: 42 }]) {
      const invalidRename = await admin.post(`/auth/webauthn/credentials/${adminKey.credentialId}/rename`, body);
      assert.equal(invalidRename.status, 400, JSON.stringify(body));
    }
    const otherRename = await admin.post(`/auth/webauthn/credentials/${operatorKey.credentialId}/rename`, { name: '劫持' });
    assert.equal(otherRename.status, 404);
    assert.equal(otherRename.body.error.code, 'WEBAUTHN_CREDENTIAL_NOT_FOUND');
    const renamed = await admin.post<WebAuthnCredentialMetadata>(`/auth/webauthn/credentials/${adminKey.credentialId}/rename`, {
      name: '  我的主通行密钥  ',
    });
    assert.equal(renamed.status, 200, renamed.text);
    assert.equal(renamed.body.id, adminKey.credentialId);
    assert.equal(renamed.body.name, '我的主通行密钥');
    assert.equal(renamed.body.createdAt, verified.body.credential.createdAt);
    assert.equal('publicKey' in renamed.body, false);
    const operatorList = await operator.get<WebAuthnCredentialList>('/auth/webauthn/credentials');
    assert.equal(operatorList.body.credentials.find((credential) => credential.id === operatorKey.credentialId)?.name, '通行密钥');
    const auditAfterRename = await admin.get('/admin/audit?pageSize=100');
    assert.ok(auditAfterRename.body.items.some((item: { action: string }) => item.action === 'auth.webauthn.renamed'));

    // Delete: password confirmation, ownership 404, last-factor recovery-code cleanup.
    const wrongPassword = await admin.post(`/auth/webauthn/credentials/${adminKey.credentialId}/delete`, { password: 'wrong-password' });
    assert.equal(wrongPassword.status, 401);
    assert.equal(wrongPassword.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal((await admin.post(`/auth/webauthn/credentials/${adminKey.credentialId}/delete`, {})).status, 400);
    assert.equal((await admin.post(`/auth/webauthn/credentials/${adminKey.credentialId}/delete`, { password: 'admin', extra: true })).status, 400);
    const foreignDelete = await admin.post(`/auth/webauthn/credentials/${operatorKey.credentialId}/delete`, { password: 'admin' });
    assert.equal(foreignDelete.status, 404);
    assert.equal(foreignDelete.body.error.code, 'WEBAUTHN_CREDENTIAL_NOT_FOUND');
    assert.equal((await operator.get<WebAuthnCredentialList>('/auth/webauthn/credentials')).body.credentials.length, 2);

    const removed = await admin.post<WebAuthnRemoveResult>(`/auth/webauthn/credentials/${adminKey.credentialId}/delete`, { password: 'admin' });
    assert.equal(removed.status, 200, removed.text);
    assert.deepEqual(removed.body, { ok: true, id: adminKey.credentialId, mfaEnabled: false });
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?').get(adminId) as { n: number }).n), 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ?').get(adminId) as { n: number }).n), 0);
    const afterRemove = await extendedStatus(admin);
    assert.equal(afterRemove.enabled, false);
    assert.equal(afterRemove.passkeyCount, 0);
    assert.equal(afterRemove.recoveryCodesRemaining, 0);
    assert.deepEqual(afterRemove.mfaMethods, []);
    assert.equal((await admin.get<AuthInfo>('/auth/me')).body.user?.mfaEnabled, false);
    const auditAfterRemove = await admin.get('/admin/audit?pageSize=100');
    assert.ok(auditAfterRemove.body.items.some((item: { action: string }) => item.action === 'auth.webauthn.removed'));

    // Admin reset wipes remaining passkeys and recovery codes for another user and revokes their sessions.
    const operatorId = (await admin.get<{ users: ManagedUser[] }>('/admin/users')).body.users.find((user) => user.username === 'operator')!.id;
    assert.ok(operatorId > 0);
    const reset = await admin.post(`/admin/users/${operatorId}/reset-mfa`);
    assert.equal(reset.status, 200, reset.text);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?').get(operatorId) as { n: number }).n), 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ?').get(operatorId) as { n: number }).n), 0);
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE user_id = ?').get(operatorId) as { n: number }).n), 0);
    assert.equal((await operator.get<AuthInfo>('/auth/me')).body.user, null, 'reset revokes the target session');
    const operatorRelogin = await app.client().post<AuthInfo>('/auth/login', { username: 'operator', password: 'ops-demo' });
    assert.equal(operatorRelogin.status, 200);
    assert.equal(operatorRelogin.body.mfaRequired, undefined);
    assert.equal(operatorRelogin.body.user?.mfaEnabled, false);
  } finally {
    await app.close();
  }
});

test('WebAuthn limits and availability: 10-credential cap and WEBAUTHN_ENABLED=false behavior', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:' });
  try {
    const viewer = await app.login('viewer', 'view-demo');
    const viewerId = (await viewer.get<AuthInfo>('/auth/me')).body.user!.id;
    const insert = app.application.db.prepare(
      `INSERT INTO webauthn_credentials(id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at)
       VALUES(?, ?, 'AAtest', 0, NULL, ?, 'singleDevice', 0, ?, NULL)`,
    );
    for (let index = 0; index < 10; index += 1) insert.run(`dummy-credential-${index}`, viewerId, `key-${index}`, 1000 + index);
    const list = await viewer.get<WebAuthnCredentialList>('/auth/webauthn/credentials');
    assert.equal(list.body.credentials.length, 10);
    const options = await viewer.post('/auth/webauthn/register/options', {});
    assert.equal(options.status, 409);
    assert.equal(options.body.error.code, 'WEBAUTHN_CREDENTIAL_LIMIT');
    const viewerStatus = await extendedStatus(viewer);
    assert.equal(viewerStatus.passkeyCount, 10);
    assert.equal(viewerStatus.enabled, true);
    assert.deepEqual(viewerStatus.mfaMethods, ['passkey']);
  } finally {
    await app.close();
  }

  const disabled = await startTestApp({ DB_PATH: ':memory:', WEBAUTHN_ENABLED: 'false' });
  try {
    assert.deepEqual((await disabled.client().get('/auth/webauthn/status')).body, { enabled: false });
    const admin = await disabled.login();
    const list = await admin.get<WebAuthnCredentialList>('/auth/webauthn/credentials');
    assert.equal(list.status, 200);
    assert.deepEqual(list.body, { available: false, credentials: [] });
    const options = await admin.post('/auth/webauthn/register/options', {});
    assert.equal(options.status, 503);
    assert.equal(options.body.error.code, 'WEBAUTHN_UNAVAILABLE');
    assert.equal((await admin.post('/auth/webauthn/register/verify', { response: {} })).body.error.code, 'WEBAUTHN_UNAVAILABLE');
    const authOptions = await disabled.client().post('/auth/webauthn/authenticate/options', {});
    assert.equal(authOptions.status, 503);
    assert.equal(authOptions.body.error.code, 'WEBAUTHN_UNAVAILABLE');
    const authVerify = await disabled.client().post('/auth/webauthn/authenticate/verify', { challengeId: 'x'.repeat(43), response: {} });
    assert.equal(authVerify.status, 503);
    assert.equal(authVerify.body.error.code, 'WEBAUTHN_UNAVAILABLE');
    // Password-only accounts are unaffected by the passkey feature toggle.
    const direct = await disabled.client().post<AuthInfo>('/auth/login', { username: 'operator', password: 'ops-demo' });
    assert.equal(direct.status, 200, direct.text);
    assert.equal(direct.body.user?.mfaEnabled, false);
  } finally {
    await disabled.close();
  }
});

test('Passkey password-stage login: challenge binding, wrong-owner rejection, counter update, single-use and no password-only session', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:' });
  try {
    const admin = await app.login();
    const adminKey = createSoftwareAuthenticator();
    const adminRegistration = await registerPasskey(admin, adminKey, '管理员通行密钥');
    assert.equal(adminRegistration.recoveryCodes?.length, 10);
    const operator = await app.login('operator', 'ops-demo');
    const operatorKey = createSoftwareAuthenticator();
    await registerPasskey(operator, operatorKey, '操作员通行密钥');

    const first = app.client();
    const passwordStage = await first.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(passwordStage.status, 200, passwordStage.text);
    assert.equal(passwordStage.body.mfaRequired, true);
    assert.deepEqual(passwordStage.body.methods, ['passkey', 'recovery']);
    assert.equal(passwordStage.headers.get('set-cookie'), null, 'passkey-only accounts never get a session from the password alone');
    assert.equal((await first.get<AuthInfo>('/auth/me')).body.user, null);

    const optionsResponse = await first.post<{ challengeId: string; options: { challenge: string; rpId: string; timeout: number; userVerification: string; allowCredentials?: { id: string; transports?: string[] }[] } }>(
      '/auth/webauthn/authenticate/options',
      { challengeToken: passwordStage.body.challengeToken },
    );
    assert.equal(optionsResponse.status, 200, optionsResponse.text);
    assert.equal(typeof optionsResponse.body.challengeId, 'string');
    assert.ok(optionsResponse.body.challengeId.length >= 32);
    assert.equal(optionsResponse.body.options.rpId, 'localhost');
    assert.equal(optionsResponse.body.options.timeout, 60_000);
    assert.equal(optionsResponse.body.options.userVerification, 'preferred');
    assert.deepEqual(optionsResponse.body.options.allowCredentials, [
      { id: adminKey.credentialId, transports: ['internal'], type: 'public-key' },
    ]);
    assert.equal(typeof optionsResponse.body.options.challenge, 'string');

    const assertion = authenticationResponse(optionsResponse.body.options, adminKey);
    const verified = await first.post<AuthInfo>('/auth/webauthn/authenticate/verify', {
      challengeId: optionsResponse.body.challengeId,
      response: assertion,
    });
    assert.equal(verified.status, 200, verified.text);
    assert.equal(verified.body.user?.username, 'admin');
    assert.equal(verified.body.user?.mfaEnabled, true);
    assert.equal(verified.body.mode, 'demo');
    const cookieHeader = (verified.headers.getSetCookie?.() ?? []).find((value) => value.startsWith('vantage_session=')) ?? '';
    assert.match(cookieHeader, /HttpOnly/i);
    assert.match(cookieHeader, /SameSite=Strict/i);
    first.cookie = sessionCookie(verified);
    assert.equal((await first.get<AuthInfo>('/auth/me')).body.user?.username, 'admin');

    const adminRow = app.application.db.prepare('SELECT counter, last_used_at FROM webauthn_credentials WHERE id = ?').get(adminKey.credentialId) as { counter: number; last_used_at: number | null };
    assert.equal(adminRow.counter, 1);
    assert.equal(typeof adminRow.last_used_at, 'number');
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM mfa_challenges WHERE token_hash = ?').get(sha256(passwordStage.body.challengeToken)) as { n: number }).n), 0);

    const replay = await app.client().post('/auth/webauthn/authenticate/verify', {
      challengeId: optionsResponse.body.challengeId,
      response: assertion,
    });
    assert.equal(replay.status, 401);
    assert.equal(replay.body.error.code, 'WEBAUTHN_LOGIN_FAILED');
    assert.equal(replay.headers.get('set-cookie'), null);
    assert.equal((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(adminKey.credentialId) as { counter: number }).counter, 1);

    // A valid passkey owned by another user cannot satisfy this password-stage challenge.
    const cross = app.client();
    const crossStage = await cross.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(crossStage.status, 200);
    const crossOptions = await cross.post<{ challengeId: string; options: { challenge: string } }>('/auth/webauthn/authenticate/options', {
      challengeToken: crossStage.body.challengeToken,
    });
    assert.equal(crossOptions.status, 200, crossOptions.text);
    const foreignAssertion = authenticationResponse(crossOptions.body.options, operatorKey);
    const crossAttempt = await cross.post('/auth/webauthn/authenticate/verify', {
      challengeId: crossOptions.body.challengeId,
      response: foreignAssertion,
    });
    assert.equal(crossAttempt.status, 401);
    assert.equal(crossAttempt.body.error.code, 'WEBAUTHN_LOGIN_FAILED');
    assert.equal(crossAttempt.headers.get('set-cookie'), null);
    const crossChallengeRow = app.application.db
      .prepare('SELECT attempts FROM mfa_challenges WHERE token_hash = ?')
      .get(sha256(crossStage.body.challengeToken)) as { attempts: number } | undefined;
    assert.equal(crossChallengeRow?.attempts, 1, 'wrong-owner attempt counts against the original MFA challenge');
    assert.equal((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(operatorKey.credentialId) as { counter: number }).counter, 0);
    assert.equal((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(adminKey.credentialId) as { counter: number }).counter, 1);

    // The same original MFA challenge still accepts the correct passkey until its attempt budget is spent.
    const retryOptions = await cross.post<{ challengeId: string; options: { challenge: string } }>('/auth/webauthn/authenticate/options', {
      challengeToken: crossStage.body.challengeToken,
    });
    assert.equal(retryOptions.status, 200, retryOptions.text);
    const retryAssertion = authenticationResponse(retryOptions.body.options, adminKey);
    const retrySuccess = await cross.post<AuthInfo>('/auth/webauthn/authenticate/verify', {
      challengeId: retryOptions.body.challengeId,
      response: retryAssertion,
    });
    assert.equal(retrySuccess.status, 200, retrySuccess.text);
    assert.equal(retrySuccess.body.user?.username, 'admin');
    assert.equal((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(adminKey.credentialId) as { counter: number }).counter, 2);

    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'auth.login.webauthn.success'));
    assert.equal(audit.text.includes(adminKey.credentialId), false, 'passkey audit does not include credential material');
  } finally {
    await app.close();
  }
});

test('Passkey second-factor attempt cap and usernameless discoverable login with replay/unknown-credential rejection', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:' });
  try {
    const admin = await app.login();
    const auth = createSoftwareAuthenticator();
    const registration = await registerPasskey(admin, auth, '平台通行密钥');
    const codes = registration.recoveryCodes!;

    const attacker = app.client();
    const stage = await attacker.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(stage.status, 200);
    assert.deepEqual(stage.body.methods, ['passkey', 'recovery']);
    const tokenHash = sha256(stage.body.challengeToken);
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const options = await attacker.post<{ challengeId: string; options: { challenge: string } }>('/auth/webauthn/authenticate/options', {
        challengeToken: stage.body.challengeToken,
      });
      assert.equal(options.status, 200, `attempt ${attempt}: ${options.text}`);
      const assertion = authenticationResponse(options.body.options, auth);
      const response = assertion.response as Record<string, unknown>;
      const badSignature = Buffer.from(String(response.signature), 'base64url');
      badSignature[badSignature.length - 1] = badSignature[badSignature.length - 1]! ^ 0xff;
      assertion.response = { ...response, signature: badSignature.toString('base64url') };
      const failed = await attacker.post('/auth/webauthn/authenticate/verify', { challengeId: options.body.challengeId, response: assertion });
      assert.equal(failed.status, 401, `attempt ${attempt}: ${failed.text}`);
      assert.equal(failed.body.error.code, 'WEBAUTHN_LOGIN_FAILED');
      assert.equal(failed.headers.get('set-cookie'), null);
      const row = app.application.db.prepare('SELECT attempts FROM mfa_challenges WHERE token_hash = ?').get(tokenHash) as { attempts: number } | undefined;
      if (attempt < 5) assert.equal(row?.attempts, attempt);
      else assert.equal(row, undefined, 'fifth failure burns the original MFA challenge');
    }
    assert.equal((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(auth.credentialId) as { counter: number }).counter, 0);
    const burnedOptions = await attacker.post('/auth/webauthn/authenticate/options', { challengeToken: stage.body.challengeToken });
    assert.equal(burnedOptions.status, 401);
    assert.equal(burnedOptions.body.error.code, 'MFA_CHALLENGE_INVALID');

    // Recovery remains a fallback after passkey failures.
    const fallback = app.client();
    const fallbackStage = await fallback.post<LoginChallenge>('/auth/login', { username: 'admin', password: 'admin' });
    assert.deepEqual(fallbackStage.body.methods, ['passkey', 'recovery']);
    const fallbackResult = await fallback.post<AuthInfo>('/auth/login/recovery', {
      challengeToken: fallbackStage.body.challengeToken,
      recoveryCode: codes[0],
    });
    assert.equal(fallbackResult.status, 200, fallbackResult.text);
    assert.equal((await extendedStatus(admin)).recoveryCodesRemaining, 9);

    // Usernameless / discoverable passkey login.
    const discover = app.client();
    const discoverOptions = await discover.post<{ challengeId: string; options: { challenge: string; rpId: string; userVerification: string; allowCredentials?: unknown[] } }>(
      '/auth/webauthn/authenticate/options',
      {},
    );
    assert.equal(discoverOptions.status, 200, discoverOptions.text);
    assert.equal(discoverOptions.body.options.rpId, 'localhost');
    assert.equal(discoverOptions.body.options.userVerification, 'required');
    assert.ok(Array.isArray(discoverOptions.body.options.allowCredentials));
    assert.equal(discoverOptions.body.options.allowCredentials!.length, 0);
    const discoverAssertion = authenticationResponse(discoverOptions.body.options, auth, 'http://localhost:8799', 'localhost', 'vantage-user:1');
    const discoverResult = await discover.post<AuthInfo>('/auth/webauthn/authenticate/verify', {
      challengeId: discoverOptions.body.challengeId,
      response: discoverAssertion,
    });
    assert.equal(discoverResult.status, 200, discoverResult.text);
    assert.equal(discoverResult.body.user?.username, 'admin');
    assert.equal(discoverResult.body.user?.mfaEnabled, true);
    assert.equal(discoverResult.body.user?.mfaEnrollmentRequired, false);
    discover.cookie = sessionCookie(discoverResult);
    assert.equal((await discover.get<AuthInfo>('/auth/me')).body.user?.username, 'admin');
    const usedRow = app.application.db.prepare('SELECT counter, last_used_at FROM webauthn_credentials WHERE id = ?').get(auth.credentialId) as { counter: number; last_used_at: number | null };
    assert.equal(usedRow.counter, 6);
    assert.equal(typeof usedRow.last_used_at, 'number');

    const discoverReplay = await app.client().post('/auth/webauthn/authenticate/verify', {
      challengeId: discoverOptions.body.challengeId,
      response: discoverAssertion,
    });
    assert.equal(discoverReplay.status, 401);
    assert.equal(discoverReplay.body.error.code, 'WEBAUTHN_LOGIN_FAILED');
    assert.equal(discoverReplay.headers.get('set-cookie'), null);
    assert.equal((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(auth.credentialId) as { counter: number }).counter, 6);

    const unknownOptions = await app.client().post<{ challengeId: string; options: { challenge: string } }>('/auth/webauthn/authenticate/options', {});
    assert.equal(unknownOptions.status, 200);
    const unknown = await app.client().post('/auth/webauthn/authenticate/verify', {
      challengeId: unknownOptions.body.challengeId,
      response: {
        id: randomBytes(24).toString('base64url'),
        rawId: randomBytes(24).toString('base64url'),
        type: 'public-key',
        clientExtensionResults: {},
        response: { clientDataJSON: 'e30', authenticatorData: 'e30', signature: 'e30' },
      },
    });
    assert.equal(unknown.status, 401);
    assert.equal(unknown.body.error.code, 'WEBAUTHN_LOGIN_FAILED');
    assert.equal(unknown.headers.get('set-cookie'), null);
    assert.equal((await app.client().post('/auth/webauthn/authenticate/verify', { challengeId: 'x'.repeat(43), response: {} })).status, 401);
    assert.equal((await app.client().post('/auth/webauthn/authenticate/options', { challengeToken: 'y'.repeat(40) })).status, 401);

    const audit = await admin.get('/admin/audit?pageSize=100');
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'auth.login.webauthn.success'));
    assert.ok(audit.body.items.some((item: { action: string }) => item.action === 'auth.login.mfa.recovery.success'));
  } finally {
    await app.close();
  }
});

// ── Passkey step-up for high-risk apply ─────────────────────────────────────

interface StepUpOptionsResponse {
  challengeId: string;
  options: {
    challenge: string;
    rpId: string;
    timeout: number;
    userVerification: string;
    allowCredentials?: { id: string; transports?: string[]; type?: string }[];
  };
}

async function issueStepUpToken(
  client: TestClient,
  authenticator: SoftwareAuthenticator,
  expectedCredentialIds?: string[],
): Promise<WebAuthnStepUpResult> {
  const options = await client.post<StepUpOptionsResponse>('/auth/webauthn/step-up/options', {});
  assert.equal(options.status, 200, options.text);
  assert.equal(options.body.options.rpId, 'localhost');
  assert.equal(options.body.options.timeout, 60_000);
  assert.equal(options.body.options.userVerification, 'required');
  assert.equal(typeof options.body.options.challenge, 'string');
  assert.equal(typeof options.body.challengeId, 'string');
  assert.ok(options.body.challengeId.length >= 32);
  if (expectedCredentialIds) {
    assert.deepEqual(
      (options.body.options.allowCredentials ?? []).map((credential) => credential.id).sort(),
      [...expectedCredentialIds].sort(),
    );
  }
  const allowEntry = options.body.options.allowCredentials?.find((credential) => credential.id === authenticator.credentialId);
  assert.ok(allowEntry, 'step-up options must allow the caller credential');
  assert.deepEqual(allowEntry.transports, ['internal']);
  const assertion = authenticationResponse(options.body.options, authenticator);
  const verified = await client.post<WebAuthnStepUpResult>('/auth/webauthn/step-up/verify', {
    challengeId: options.body.challengeId,
    response: assertion,
  });
  assert.equal(verified.status, 200, verified.text);
  return verified.body;
}

test('Passkey step-up for high-risk apply: passkey-only apply succeeds; missing, invalid, replayed, foreign and expired tokens are rejected', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:' });
  try {
    const admin = await app.login();
    const adminId = (await admin.get<AuthInfo>('/auth/me')).body.user!.id;
    const adminKey = createSoftwareAuthenticator();
    const registration = await registerPasskey(admin, adminKey, '管理员通行密钥');
    assert.equal(registration.recoveryCodes?.length, 10);
    const passkeyOnlyMe = await admin.get<AuthInfo>('/auth/me');
    assert.equal(passkeyOnlyMe.body.user?.mfaEnabled, true);
    assert.equal((await extendedStatus(admin)).totpEnabled, false, 'apply below is proven with a passkey-only account');

    // Preconditions: unauthenticated is 401, accounts without a passkey are rejected, body is strict.
    assert.equal((await app.client().post('/auth/webauthn/step-up/options', {})).status, 401);
    assert.equal(
      (await app.client().post('/auth/webauthn/step-up/verify', { challengeId: 'x'.repeat(43), response: {} })).status,
      401,
    );
    const operator = await app.login('operator', 'ops-demo');
    const noPasskey = await operator.post('/auth/webauthn/step-up/options', {});
    assert.equal(noPasskey.status, 409, noPasskey.text);
    assert.equal(noPasskey.body.error.code, 'MFA_NOT_ENABLED');
    assert.equal((await admin.post('/auth/webauthn/step-up/options', { extra: true })).status, 400);
    assert.equal((await admin.post('/auth/webauthn/step-up/verify', { challengeId: 'x'.repeat(43), response: {} })).status, 401);

    const change = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'Passkey step-up guard one',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.60',
      destinationPort: '445',
      log: false,
    });
    const rulesBefore = (await admin.get('/firewall')).body.chains.forward.rules.length;
    const staged = async (id: string) => (await changesOf(admin)).staged.find((item) => item.id === id)?.status === 'staged';
    const ruleDescriptions = async (): Promise<string[]> =>
      ((await admin.get('/firewall')).body.chains.forward.rules as { description: string }[]).map((rule) => rule.description);

    // Missing proof keeps the legacy 403 contract exactly; invalid passkey proofs are 400 MFA_PASSKEY_INVALID.
    const missing = await admin.post(`/changes/${change.id}/apply`, {});
    assert.equal(missing.status, 403, missing.text);
    assert.equal(missing.body.error.code, 'MFA_REQUIRED');
    assert.equal(missing.body.error.message, '此高风险操作需要身份验证器动态码。');
    assert.deepEqual(missing.body.error.details, { mfaRequired: true });
    for (const body of [
      { passkeyToken: 'x'.repeat(43) },
      { passkeyToken: 123 },
      { passkeyToken: 'x'.repeat(43), extra: true },
      { passkeyToken: 'x'.repeat(19) },
    ]) {
      const invalid = await admin.post(`/changes/${change.id}/apply`, body);
      assert.equal(invalid.status, 400, JSON.stringify(body));
      assert.equal(invalid.body.error.code, 'MFA_PASSKEY_INVALID');
    }
    const blank = await admin.post(`/changes/${change.id}/apply`, { passkeyToken: '   ' });
    assert.equal(blank.status, 403);
    assert.equal(blank.body.error.code, 'MFA_REQUIRED');
    assert.equal(await staged(change.id), true);
    assert.equal((await ruleDescriptions()).includes('Passkey step-up guard one'), false);

    // A passkey assertion for the authenticated account yields a short-lived opaque action token.
    const issuedAt = Date.now();
    const issued = await issueStepUpToken(admin, adminKey, [adminKey.credentialId]);
    const issuedAfter = Date.now();
    assert.match(issued.passkeyToken, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(issued.expiresAt >= issuedAt + 120_000 - 1000, true);
    assert.equal(issued.expiresAt <= issuedAfter + 120_000 + 1000, true);
    const tokenRows = app.application.db
      .prepare('SELECT token_hash, user_id, purpose, expires_at FROM webauthn_action_tokens')
      .all() as { token_hash: string; user_id: number; purpose: string; expires_at: number }[];
    assert.equal(tokenRows.length, 1);
    assert.equal(tokenRows[0]!.token_hash, sha256(issued.passkeyToken));
    assert.equal(tokenRows[0]!.user_id, adminId);
    assert.equal(tokenRows[0]!.purpose, 'changes.apply');
    assert.equal(tokenRows[0]!.expires_at, issued.expiresAt);
    assert.equal(JSON.stringify(tokenRows).includes(issued.passkeyToken), false, 'only the action token digest is stored');
    const credentialAfterStepUp = app.application.db
      .prepare('SELECT counter, last_used_at FROM webauthn_credentials WHERE id = ?')
      .get(adminKey.credentialId) as { counter: number; last_used_at: number | null };
    assert.equal(credentialAfterStepUp.counter, 1);
    assert.equal(typeof credentialAfterStepUp.last_used_at, 'number');

    const auditAfterStepUp = await admin.get('/admin/audit?pageSize=100');
    assert.ok(auditAfterStepUp.body.items.some((item: { action: string; target: string }) => item.action === 'auth.webauthn.step_up.success' && item.target === 'admin'));
    assert.equal(auditAfterStepUp.text.includes(issued.passkeyToken), false);
    assert.equal(JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all()).includes(issued.passkeyToken), false);

    // Valid action token is consumed atomically before the apply runs and the change is actually applied.
    const applied = await admin.post(`/changes/${change.id}/apply`, { passkeyToken: issued.passkeyToken });
    assert.equal(applied.status, 200, applied.text);
    assert.equal(applied.body.change.status, 'pending_confirm');
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM webauthn_action_tokens WHERE token_hash = ?').get(sha256(issued.passkeyToken)) as { n: number }).n), 0);
    assert.equal((await ruleDescriptions()).length, rulesBefore + 1);
    assert.equal((await ruleDescriptions()).includes('Passkey step-up guard one'), true);
    const confirmed = await admin.post(`/changes/${change.id}/confirm`, {});
    assert.equal(confirmed.status, 200, confirmed.text);
    assert.equal(confirmed.body.change.status, 'applied');

    // Replaying the consumed token on another staged change is rejected and never reaches the apply action.
    const second = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'Passkey step-up guard two',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.61',
      destinationPort: '446',
      log: false,
    });
    const replay = await admin.post(`/changes/${second.id}/apply`, { passkeyToken: issued.passkeyToken });
    assert.equal(replay.status, 400, replay.text);
    assert.equal(replay.body.error.code, 'MFA_PASSKEY_INVALID');
    assert.equal(await staged(second.id), true);
    assert.equal((await changesOf(admin)).pendingConfirm, null);
    assert.equal((await ruleDescriptions()).includes('Passkey step-up guard two'), false);
    const discardSecond = await admin.post(`/changes/${second.id}/discard`, {});
    assert.equal(discardSecond.status, 200, discardSecond.text);

    // Expired action tokens are rejected. Only the server-controlled expiry is changed in the database.
    const third = await stageChange(admin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'Passkey step-up guard three',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.62',
      destinationPort: '447',
      log: false,
    });
    const expiredToken = await issueStepUpToken(admin, adminKey);
    assert.notEqual(expiredToken.passkeyToken, issued.passkeyToken);
    app.application.db
      .prepare('UPDATE webauthn_action_tokens SET expires_at = ? WHERE token_hash = ?')
      .run(Date.now() - 1, sha256(expiredToken.passkeyToken));
    const expiredApply = await admin.post(`/changes/${third.id}/apply`, { passkeyToken: expiredToken.passkeyToken });
    assert.equal(expiredApply.status, 400, expiredApply.text);
    assert.equal(expiredApply.body.error.code, 'MFA_PASSKEY_INVALID');
    assert.equal(await staged(third.id), true);
    assert.equal((await ruleDescriptions()).includes('Passkey step-up guard three'), false);
    const discardThird = await admin.post(`/changes/${third.id}/discard`, {});
    assert.equal(discardThird.status, 200, discardThird.text);

    // A token issued to another administrator is rejected for this account and is not burned by the attempt.
    const created = await admin.post('/admin/users', {
      username: 'second-admin',
      displayName: '第二管理员',
      password: 'second-admin-strong-password',
      role: 'admin',
    });
    assert.equal(created.status, 201, created.text);
    const secondAdminId = created.body.id as number;
    const secondAdmin = await app.login('second-admin', 'second-admin-strong-password');
    const secondKey = createSoftwareAuthenticator();
    await registerPasskey(secondAdmin, secondKey, '第二管理员通行密钥');
    const foreignChange = await stageChange(secondAdmin, 'firewall.rule.add', {
      chain: 'forward',
      description: 'Passkey step-up guard foreign',
      action: 'drop',
      protocol: 'tcp',
      source: '10.20.30.0/24',
      destination: '10.10.10.63',
      destinationPort: '448',
      log: false,
    });
    const foreignToken = await issueStepUpToken(secondAdmin, secondKey, [secondKey.credentialId]);
    const crossUser = await admin.post(`/changes/${foreignChange.id}/apply`, { passkeyToken: foreignToken.passkeyToken });
    assert.equal(crossUser.status, 400, crossUser.text);
    assert.equal(crossUser.body.error.code, 'MFA_PASSKEY_INVALID');
    assert.equal(await staged(foreignChange.id), true);
    assert.equal(
      Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM webauthn_action_tokens WHERE token_hash = ?').get(sha256(foreignToken.passkeyToken)) as { n: number }).n),
      1,
      'another user cannot burn the owner token',
    );
    const foreignRow = app.application.db
      .prepare('SELECT user_id, purpose FROM webauthn_action_tokens WHERE token_hash = ?')
      .get(sha256(foreignToken.passkeyToken)) as { user_id: number; purpose: string };
    assert.equal(foreignRow.user_id, secondAdminId);
    assert.equal(foreignRow.purpose, 'changes.apply');

    // The rightful owner can still consume it once.
    const ownerApply = await secondAdmin.post(`/changes/${foreignChange.id}/apply`, { passkeyToken: foreignToken.passkeyToken });
    assert.equal(ownerApply.status, 200, ownerApply.text);
    assert.equal(ownerApply.body.change.status, 'pending_confirm');
    assert.equal(Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM webauthn_action_tokens WHERE token_hash = ?').get(sha256(foreignToken.passkeyToken)) as { n: number }).n), 0);
    assert.equal((await ruleDescriptions()).includes('Passkey step-up guard foreign'), true);
    const ownerReplay = await secondAdmin.post(`/changes/${foreignChange.id}/apply`, { passkeyToken: foreignToken.passkeyToken });
    assert.equal(ownerReplay.status, 400);
    assert.equal(ownerReplay.body.error.code, 'MFA_PASSKEY_INVALID');
  } finally {
    await app.close();
  }
});

test('Passkey step-up verification: challenge user binding, single-use, replacement, tampered assertions, TOTP-only and disabled feature guards', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const adminKey = createSoftwareAuthenticator();
    await registerPasskey(admin, adminKey, '管理员通行密钥');
    const created = await admin.post('/admin/users', {
      username: 'other-admin',
      displayName: '另一管理员',
      password: 'other-admin-strong-password',
      role: 'admin',
    });
    assert.equal(created.status, 201, created.text);
    const other = await app.login('other-admin', 'other-admin-strong-password');
    const otherKey = createSoftwareAuthenticator();
    await registerPasskey(other, otherKey, '另一管理员通行密钥');

    // TOTP-only users enabled for MFA still need a passkey for passkey step-up.
    const operator = await app.login('operator', 'ops-demo');
    await enableTotpWithRecovery(operator);
    const totpOnly = await operator.post('/auth/webauthn/step-up/options', {});
    assert.equal(totpOnly.status, 409, totpOnly.text);
    assert.equal(totpOnly.body.error.code, 'MFA_NOT_ENABLED');

    const actionTokenCount = (): number =>
      Number((app.application.db.prepare('SELECT COUNT(*) AS n FROM webauthn_action_tokens').get() as { n: number }).n);
    const counterOf = (id: string): number =>
      Number((app.application.db.prepare('SELECT counter FROM webauthn_credentials WHERE id = ?').get(id) as { counter: number }).counter);

    const options = await admin.post<StepUpOptionsResponse>('/auth/webauthn/step-up/options', {});
    assert.equal(options.status, 200, options.text);

    // Another authenticated user cannot answer or consume this challenge, even with a valid assertion for their own credential.
    const wrongUserAssertion = authenticationResponse(options.body.options, otherKey);
    const crossUser = await other.post('/auth/webauthn/step-up/verify', {
      challengeId: options.body.challengeId,
      response: wrongUserAssertion,
    });
    assert.equal(crossUser.status, 401, crossUser.text);
    assert.equal(crossUser.body.error.code, 'WEBAUTHN_STEP_UP_FAILED');
    assert.equal(actionTokenCount(), 0);
    assert.equal(counterOf(adminKey.credentialId), 0);
    assert.equal(counterOf(otherKey.credentialId), 0, 'another user cannot use the owner challenge to advance their counter');

    // The owner can still redeem the untouched challenge.
    const ownerAssertion = authenticationResponse(options.body.options, adminKey);
    const ownerVerified = await admin.post<WebAuthnStepUpResult>('/auth/webauthn/step-up/verify', {
      challengeId: options.body.challengeId,
      response: ownerAssertion,
    });
    assert.equal(ownerVerified.status, 200, ownerVerified.text);
    assert.equal(typeof ownerVerified.body.passkeyToken, 'string');
    assert.equal(actionTokenCount(), 1);
    assert.equal(counterOf(adminKey.credentialId), 1);

    // Verification challenges are single-use: replaying the same challengeId with a fresh assertion fails.
    const replayAssertion = authenticationResponse(options.body.options, adminKey);
    const replay = await admin.post('/auth/webauthn/step-up/verify', {
      challengeId: options.body.challengeId,
      response: replayAssertion,
    });
    assert.equal(replay.status, 401, replay.text);
    assert.equal(replay.body.error.code, 'WEBAUTHN_STEP_UP_FAILED');
    assert.equal(actionTokenCount(), 1);
    assert.equal(counterOf(adminKey.credentialId), 1);

    // A tampered assertion fails without issuing a token or advancing the counter, and the challenge is burned.
    const tamperedOptions = await admin.post<StepUpOptionsResponse>('/auth/webauthn/step-up/options', {});
    assert.equal(tamperedOptions.status, 200);
    const tampered = authenticationResponse(tamperedOptions.body.options, adminKey);
    const tamperedResponse = tampered.response as Record<string, unknown>;
    const signatureBytes = Buffer.from(String(tamperedResponse.signature), 'base64url');
    signatureBytes[signatureBytes.length - 1] = signatureBytes[signatureBytes.length - 1]! ^ 0xff;
    tampered.response = { ...tamperedResponse, signature: signatureBytes.toString('base64url') };
    const tamperedResult = await admin.post('/auth/webauthn/step-up/verify', {
      challengeId: tamperedOptions.body.challengeId,
      response: tampered,
    });
    assert.equal(tamperedResult.status, 401, tamperedResult.text);
    assert.equal(tamperedResult.body.error.code, 'WEBAUTHN_STEP_UP_FAILED');
    assert.equal(actionTokenCount(), 1);
    assert.equal(counterOf(adminKey.credentialId), 1);
    const burnedRetry = await admin.post('/auth/webauthn/step-up/verify', {
      challengeId: tamperedOptions.body.challengeId,
      response: authenticationResponse(tamperedOptions.body.options, adminKey),
    });
    assert.equal(burnedRetry.status, 401);
    assert.equal(burnedRetry.body.error.code, 'WEBAUTHN_STEP_UP_FAILED');
    assert.equal(actionTokenCount(), 1);

    // Starting a new step-up ceremony replaces the previous pending challenge; stale options cannot be redeemed.
    const staleOptions = await admin.post<StepUpOptionsResponse>('/auth/webauthn/step-up/options', {});
    const freshOptions = await admin.post<StepUpOptionsResponse>('/auth/webauthn/step-up/options', {});
    assert.equal(staleOptions.status, 200);
    assert.equal(freshOptions.status, 200);
    assert.notEqual(staleOptions.body.challengeId, freshOptions.body.challengeId);
    const staleResult = await admin.post('/auth/webauthn/step-up/verify', {
      challengeId: staleOptions.body.challengeId,
      response: authenticationResponse(staleOptions.body.options, adminKey),
    });
    assert.equal(staleResult.status, 401, staleResult.text);
    assert.equal(staleResult.body.error.code, 'WEBAUTHN_STEP_UP_FAILED');
    const freshResult = await admin.post<WebAuthnStepUpResult>('/auth/webauthn/step-up/verify', {
      challengeId: freshOptions.body.challengeId,
      response: authenticationResponse(freshOptions.body.options, adminKey),
    });
    assert.equal(freshResult.status, 200, freshResult.text);
    assert.equal(actionTokenCount(), 2);

    // Malformed step-up verify bodies are validation errors; a non-step-up challenge cannot be redeemed here.
    assert.equal((await admin.post('/auth/webauthn/step-up/verify', { challengeId: freshOptions.body.challengeId })).status, 400);
    assert.equal((await admin.post('/auth/webauthn/step-up/verify', { challengeId: freshOptions.body.challengeId, response: {}, extra: true })).status, 400);

    const audit = await admin.get('/admin/audit?pageSize=100');
    const stepUpAudits = audit.body.items.filter((item: { action: string }) => item.action === 'auth.webauthn.step_up.success');
    assert.ok(stepUpAudits.length >= 2);
    for (const token of [ownerVerified.body.passkeyToken, freshResult.body.passkeyToken]) {
      assert.equal(audit.text.includes(token), false);
      assert.equal(JSON.stringify(app.application.db.prepare('SELECT target, detail FROM audit_log').all()).includes(token), false);
      assert.equal(JSON.stringify(app.application.db.prepare('SELECT * FROM webauthn_action_tokens').all()).includes(token), false);
    }
  } finally {
    await app.close();
  }

  const disabled = await startTestApp({ DB_PATH: ':memory:', WEBAUTHN_ENABLED: 'false' });
  try {
    const admin = await disabled.login();
    const options = await admin.post('/auth/webauthn/step-up/options', {});
    assert.equal(options.status, 503, options.text);
    assert.equal(options.body.error.code, 'WEBAUTHN_UNAVAILABLE');
  } finally {
    await disabled.close();
  }
});
