import { randomBytes } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { AppConfig } from './config';
import { buildSessionUser, hashToken, loadUserMfaFacts, verifyPassword } from './auth';
import { withTransaction, type Db } from './db';
import { AppError, errorMessage } from './errors';
import { MFA_MAX_CHALLENGE_ATTEMPTS, recordMfaChallengeFailure } from './mfa';
import type { RecoveryService } from './recovery';
import type {
  MfaPolicy,
  SessionUser,
  WebAuthnCredentialMetadata,
  WebAuthnRegistrationResult,
  WebAuthnRemoveResult,
  WebAuthnStepUpResult,
} from '../shared/types';

export const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60_000;
export const WEBAUTHN_MAX_CHALLENGES = 5000;
export const WEBAUTHN_MAX_CREDENTIALS = 10;
/** Successful step-up assertions issue a single-use action token valid for two minutes. */
export const WEBAUTHN_STEP_UP_TOKEN_TTL_MS = 2 * 60_000;
const DEFAULT_CREDENTIAL_NAME = '通行密钥';

type WebAuthnConfig = Pick<AppConfig, 'webauthn' | 'mfaPolicy'>;
type WebAuthnPurpose = 'register' | 'login' | 'step-up';
export type WebAuthnActionPurpose = 'changes.apply';

interface WebAuthnChallengeEntry {
  challengeId: string;
  challenge: string;
  userId?: number;
  purpose: WebAuthnPurpose;
  expiresAt: number;
  /** Original password-stage challenge digest. Absent for usernameless/discoverable login. */
  mfaTokenHash?: string;
  /** Sanitized name proposed when registration options were created. */
  name?: string;
}

interface CredentialRow {
  id: string;
  user_id: number;
  public_key: string;
  counter: number;
  transports_json: string | null;
  name: string;
  device_type: string | null;
  backed_up: number;
  created_at: number;
  last_used_at: number | null;
}

interface UserIdentityRow {
  id: number;
  username: string;
  display_name: string;
  enabled: number;
  totp_enabled: number;
}

interface MfaChallengeLookup {
  token_hash: string;
  user_id: number;
  expires_at: number;
  attempts: number;
}

export interface WebAuthnAuthenticationOptionsResult {
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

function unavailable(): AppError {
  return new AppError(503, 'WEBAUTHN_UNAVAILABLE', '通行密钥功能当前不可用，请使用其他验证方式或联系管理员。');
}

function registrationFailed(): AppError {
  return new AppError(400, 'WEBAUTHN_VERIFICATION_FAILED', '通行密钥注册验证失败，请重试。');
}

function loginFailed(): AppError {
  return new AppError(401, 'WEBAUTHN_LOGIN_FAILED', '通行密钥验证失败，请重试或使用其他验证方式。');
}

function stepUpFailed(): AppError {
  return new AppError(401, 'WEBAUTHN_STEP_UP_FAILED', '通行密钥验证失败或已过期，请重新验证。');
}

function mfaChallengeInvalid(): AppError {
  return new AppError(401, 'MFA_CHALLENGE_INVALID', 'MFA 验证请求无效或已过期，请重新登录。');
}

function credentialNotFound(): AppError {
  return new AppError(404, 'WEBAUTHN_CREDENTIAL_NOT_FOUND', '通行密钥不存在。');
}

function credentialLimitReached(): AppError {
  return new AppError(409, 'WEBAUTHN_CREDENTIAL_LIMIT', `每个账号最多只能绑定 ${WEBAUTHN_MAX_CREDENTIALS} 个通行密钥。`);
}

function invalidCredentialName(): AppError {
  return new AppError(400, 'VALIDATION_ERROR', '通行密钥名称需要 1–40 个字符，且不能包含控制字符。');
}

/** Registration names are normalized up to 40 characters, falling back to the default label. */
function sanitizeRegistrationName(input: unknown): string {
  if (input === undefined || input === null) return DEFAULT_CREDENTIAL_NAME;
  if (typeof input !== 'string') throw invalidCredentialName();
  const cleaned = input.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 40).trim();
  return cleaned || DEFAULT_CREDENTIAL_NAME;
}

/** Renames require an explicit trimmed 1–40 character label without any control characters. */
function validateCredentialName(input: unknown): string {
  if (typeof input !== 'string') throw invalidCredentialName();
  if (/[\u0000-\u001f\u007f]/.test(input)) throw invalidCredentialName();
  const trimmed = input.trim();
  if (trimmed.length < 1 || trimmed.length > 40) throw invalidCredentialName();
  return trimmed;
}

function parseTransports(json: string | null): string[] {
  if (!json) return [];
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((value): value is string => typeof value === 'string' && value.length > 0 && value.length <= 32).slice(0, 8);
  } catch {
    return [];
  }
}

function toMetadata(row: CredentialRow): WebAuthnCredentialMetadata {
  return {
    id: row.id,
    name: row.name,
    createdAt: Number(row.created_at),
    lastUsedAt: row.last_used_at === null ? null : Number(row.last_used_at),
    deviceType: row.device_type,
    backedUp: Number(row.backed_up) === 1,
    transports: parseTransports(row.transports_json),
  };
}

/**
 * Passkeys / WebAuthn (FIDO2) for local users. Only credential public keys, counters and safe
 * metadata are stored; private keys never leave the authenticator. Registration and authentication
 * challenges live in a bounded in-memory map, expire after five minutes and are single-use.
 */
export class WebAuthnService {
  private readonly challenges = new Map<string, WebAuthnChallengeEntry>();
  private readonly registrationByUser = new Map<number, string>();
  private readonly loginByTokenHash = new Map<string, string>();
  private readonly stepUpByUser = new Map<number, string>();
  private readonly rpName: string;
  private readonly rpId: string;
  private readonly origins: string[];
  private readonly timeoutMs: number;
  private readonly enabled: boolean;
  private readonly policy: MfaPolicy;

  constructor(
    private readonly db: Db,
    config: WebAuthnConfig,
    private readonly recovery: RecoveryService,
  ) {
    this.rpName = config.webauthn.rpName;
    this.rpId = config.webauthn.rpId;
    this.origins = [...config.webauthn.origins];
    this.timeoutMs = config.webauthn.timeoutMs;
    this.enabled = config.webauthn.enabled;
    this.policy = config.mfaPolicy;
  }

  available(): boolean {
    return this.enabled;
  }

  list(userId: number): WebAuthnCredentialMetadata[] {
    const rows = this.db
      .prepare(
        `SELECT id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at
         FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC, id ASC`,
      )
      .all(userId) as unknown as CredentialRow[];
    return rows.map(toMetadata);
  }

  private countCredentials(userId: number): number {
    const row = this.db.prepare('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?').get(userId) as { n: number };
    return Number(row.n);
  }

  private credentialRows(userId: number): CredentialRow[] {
    return this.db
      .prepare(
        `SELECT id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at
         FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC, id ASC`,
      )
      .all(userId) as unknown as CredentialRow[];
  }

  private removeChallenge(challengeId: string): void {
    const entry = this.challenges.get(challengeId);
    if (!entry) return;
    this.challenges.delete(challengeId);
    if (entry.purpose === 'register' && entry.userId !== undefined && this.registrationByUser.get(entry.userId) === challengeId) {
      this.registrationByUser.delete(entry.userId);
    }
    if (entry.mfaTokenHash !== undefined && this.loginByTokenHash.get(entry.mfaTokenHash) === challengeId) {
      this.loginByTokenHash.delete(entry.mfaTokenHash);
    }
    if (entry.purpose === 'step-up' && entry.userId !== undefined && this.stepUpByUser.get(entry.userId) === challengeId) {
      this.stepUpByUser.delete(entry.userId);
    }
  }

  private cleanupChallenges(now: number): void {
    for (const [challengeId, entry] of this.challenges) {
      if (entry.expiresAt <= now) this.removeChallenge(challengeId);
    }
  }

  /** Drops expired in-memory WebAuthn challenges; also enforced lazily on every store/take. */
  cleanup(now: number = Date.now()): void {
    this.cleanupChallenges(now);
    this.db.prepare('DELETE FROM webauthn_action_tokens WHERE expires_at <= ?').run(now);
  }

  private storeChallenge(entry: WebAuthnChallengeEntry, now: number): void {
    this.cleanupChallenges(now);
    if (entry.purpose === 'register' && entry.userId !== undefined) {
      const previous = this.registrationByUser.get(entry.userId);
      if (previous !== undefined) this.removeChallenge(previous);
    }
    if (entry.purpose === 'step-up' && entry.userId !== undefined) {
      const previous = this.stepUpByUser.get(entry.userId);
      if (previous !== undefined) this.removeChallenge(previous);
    }
    if (entry.mfaTokenHash !== undefined) {
      const previous = this.loginByTokenHash.get(entry.mfaTokenHash);
      if (previous !== undefined) this.removeChallenge(previous);
    }
    while (this.challenges.size >= WEBAUTHN_MAX_CHALLENGES) {
      const oldest = this.challenges.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.removeChallenge(oldest);
    }
    this.challenges.set(entry.challengeId, entry);
    if (entry.purpose === 'register' && entry.userId !== undefined) this.registrationByUser.set(entry.userId, entry.challengeId);
    if (entry.purpose === 'step-up' && entry.userId !== undefined) this.stepUpByUser.set(entry.userId, entry.challengeId);
    if (entry.mfaTokenHash !== undefined) this.loginByTokenHash.set(entry.mfaTokenHash, entry.challengeId);
  }

  /** Pops the latest registration challenge for this user, consumed whether or not verification succeeds. */
  private takeRegistrationChallenge(userId: number, now: number): WebAuthnChallengeEntry | undefined {
    const challengeId = this.registrationByUser.get(userId);
    if (challengeId === undefined) return undefined;
    const entry = this.challenges.get(challengeId);
    this.removeChallenge(challengeId);
    if (!entry || entry.purpose !== 'register' || entry.expiresAt <= now) return undefined;
    return entry;
  }

  /** Pops an authentication challenge by opaque id, consumed whether or not verification succeeds. */
  private takeLoginChallenge(challengeId: string, now: number): WebAuthnChallengeEntry | undefined {
    const entry = this.challenges.get(challengeId);
    if (!entry || entry.purpose !== 'login') return undefined;
    this.removeChallenge(challengeId);
    if (entry.expiresAt <= now) return undefined;
    return entry;
  }

  /** Pops a step-up challenge only for the authenticated owner, consumed whether or not verification succeeds. */
  private takeStepUpChallenge(userId: number, challengeId: string, now: number): WebAuthnChallengeEntry | undefined {
    const entry = this.challenges.get(challengeId);
    if (!entry || entry.purpose !== 'step-up' || entry.userId !== userId) return undefined;
    this.removeChallenge(challengeId);
    if (entry.expiresAt <= now) return undefined;
    return entry;
  }

  /** Drops pending registration, login and step-up challenges for a user (reset/removal). */
  clearUserChallenges(userId: number): void {
    for (const [challengeId, entry] of [...this.challenges]) {
      if (entry.userId === userId) this.removeChallenge(challengeId);
    }
  }

  async beginRegistration(userId: number, rawName?: string): Promise<PublicKeyCredentialCreationOptionsJSON> {
    if (!this.available()) throw unavailable();
    const name = sanitizeRegistrationName(rawName);
    const user = this.db.prepare('SELECT id, username, display_name FROM users WHERE id = ?').get(userId) as
      | { id: number; username: string; display_name: string }
      | undefined;
    if (!user) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    const existing = this.credentialRows(userId);
    if (existing.length >= WEBAUTHN_MAX_CREDENTIALS) throw credentialLimitReached();
    const options = await generateRegistrationOptions({
      rpName: this.rpName,
      rpID: this.rpId,
      userName: user.username,
      userDisplayName: user.display_name,
      userID: Uint8Array.from(Buffer.from(`vantage-user:${user.id}`, 'utf8')),
      timeout: this.timeoutMs,
      attestationType: 'none',
      excludeCredentials: existing.map((row) => ({ id: row.id, transports: parseTransports(row.transports_json) })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    });
    const now = Date.now();
    const challengeId = randomBytes(32).toString('base64url');
    this.storeChallenge(
      { challengeId, challenge: options.challenge, userId, purpose: 'register', expiresAt: now + WEBAUTHN_CHALLENGE_TTL_MS, name },
      now,
    );
    return options;
  }

  async finishRegistration(
    userId: number,
    responseInput: unknown,
    rawName?: string,
    now: number = Date.now(),
  ): Promise<WebAuthnRegistrationResult> {
    if (!this.available()) throw unavailable();
    const entry = this.takeRegistrationChallenge(userId, now);
    if (!entry) throw registrationFailed();
    const user = this.db.prepare('SELECT id, username, display_name, enabled, totp_enabled FROM users WHERE id = ?').get(userId) as
      | UserIdentityRow
      | undefined;
    if (!user) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    if (this.countCredentials(userId) >= WEBAUTHN_MAX_CREDENTIALS) throw credentialLimitReached();
    let verified: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      verified = await verifyRegistrationResponse({
        response: responseInput as RegistrationResponseJSON,
        expectedChallenge: entry.challenge,
        expectedOrigin: this.origins,
        expectedRPID: this.rpId,
        requireUserVerification: true,
      });
    } catch {
      throw registrationFailed();
    }
    if (!verified.verified || !verified.registrationInfo) throw registrationFailed();
    const info = verified.registrationInfo;
    const credential = info.credential;
    if (!credential || typeof credential.id !== 'string' || credential.id.length === 0 || !(credential.publicKey instanceof Uint8Array)) {
      throw registrationFailed();
    }
    const createdAt = Date.now();
    const publicKey = Buffer.from(credential.publicKey).toString('base64url');
    const transports = Array.isArray(credential.transports)
      ? credential.transports.filter((value): value is string => typeof value === 'string').slice(0, 8)
      : [];
    const name = rawName === undefined ? (entry.name ?? DEFAULT_CREDENTIAL_NAME) : sanitizeRegistrationName(rawName);
    const counter = Number.isSafeInteger(credential.counter) && credential.counter >= 0 ? credential.counter : 0;
    let recoveryCodes: string[] | undefined;
    withTransaction(this.db, () => {
      const fresh = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!fresh) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
      const existingId = this.db.prepare('SELECT id FROM webauthn_credentials WHERE id = ?').get(credential.id);
      if (existingId) throw new AppError(409, 'WEBAUTHN_CREDENTIAL_EXISTS', '该通行密钥已注册，请使用其他通行密钥。');
      if (this.countCredentials(userId) >= WEBAUTHN_MAX_CREDENTIALS) throw credentialLimitReached();
      const primaryBefore = user.totp_enabled === 1 || this.countCredentials(userId) > 0;
      const recoveryBefore = this.recovery.countRemaining(userId);
      try {
        this.db
          .prepare(
            `INSERT INTO webauthn_credentials(id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at)
             VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
          )
          .run(
            credential.id,
            userId,
            publicKey,
            counter,
            JSON.stringify(transports),
            name,
            info.credentialDeviceType,
            info.credentialBackedUp ? 1 : 0,
            createdAt,
          );
      } catch (error) {
        if (/UNIQUE constraint failed: webauthn_credentials\.id/i.test(errorMessage(error))) {
          throw new AppError(409, 'WEBAUTHN_CREDENTIAL_EXISTS', '该通行密钥已注册，请使用其他通行密钥。');
        }
        throw error;
      }
      if (!primaryBefore && recoveryBefore === 0) {
        recoveryCodes = this.recovery.replaceCodes(userId, createdAt);
      }
    });
    const row = this.db
      .prepare(
        `SELECT id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at
         FROM webauthn_credentials WHERE id = ? AND user_id = ?`,
      )
      .get(credential.id, userId) as CredentialRow | undefined;
    if (!row) throw registrationFailed();
    const result: WebAuthnRegistrationResult = { verified: true, credential: toMetadata(row) };
    if (recoveryCodes) result.recoveryCodes = recoveryCodes;
    return result;
  }

  async beginAuthentication(challengeToken?: string, now: number = Date.now()): Promise<WebAuthnAuthenticationOptionsResult> {
    if (!this.available()) throw unavailable();
    if (challengeToken !== undefined) {
      if (typeof challengeToken !== 'string' || challengeToken.length < 20 || challengeToken.length > 256) throw mfaChallengeInvalid();
      const tokenHash = hashToken(challengeToken);
      const challenge = this.db
        .prepare('SELECT token_hash, user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?')
        .get(tokenHash) as MfaChallengeLookup | undefined;
      if (!challenge) throw mfaChallengeInvalid();
      if (challenge.expires_at <= now || Number(challenge.attempts) >= MFA_MAX_CHALLENGE_ATTEMPTS) {
        this.db.prepare('DELETE FROM mfa_challenges WHERE token_hash = ?').run(tokenHash);
        throw mfaChallengeInvalid();
      }
      const user = this.db.prepare('SELECT id, username, display_name, enabled, totp_enabled FROM users WHERE id = ?').get(challenge.user_id) as
        | UserIdentityRow
        | undefined;
      const credentials = user ? this.credentialRows(user.id) : [];
      if (!user || user.enabled !== 1 || credentials.length === 0) throw loginFailed();
      const options = await generateAuthenticationOptions({
        rpID: this.rpId,
        timeout: this.timeoutMs,
        userVerification: 'preferred',
        allowCredentials: credentials.map((row) => ({ id: row.id, transports: parseTransports(row.transports_json) })),
      });
      const challengeId = randomBytes(32).toString('base64url');
      this.storeChallenge(
        {
          challengeId,
          challenge: options.challenge,
          userId: user.id,
          purpose: 'login',
          expiresAt: now + WEBAUTHN_CHALLENGE_TTL_MS,
          mfaTokenHash: tokenHash,
        },
        now,
      );
      return { challengeId, options };
    }
    const options = await generateAuthenticationOptions({
      rpID: this.rpId,
      timeout: this.timeoutMs,
      userVerification: 'required',
      allowCredentials: [],
    });
    const challengeId = randomBytes(32).toString('base64url');
    this.storeChallenge(
      { challengeId, challenge: options.challenge, purpose: 'login', expiresAt: now + WEBAUTHN_CHALLENGE_TTL_MS },
      now,
    );
    return { challengeId, options };
  }

  /**
   * Verifies a passkey assertion. Challenges are popped before verification to prevent replay or
   * brute-force reuse. Password-stage flows are bound to the original MFA challenge and credential
   * owner; failures consume one of its five attempts. Discoverable flows identify the account from
   * the credential and require user verification.
   */
  async finishAuthentication(challengeId: string, responseInput: unknown, now: number = Date.now()): Promise<SessionUser> {
    if (!this.available()) throw unavailable();
    const entry = this.takeLoginChallenge(challengeId, now);
    if (!entry) throw loginFailed();
    const failureTokenHash = entry.mfaTokenHash;
    try {
      if (failureTokenHash !== undefined) {
        const mfaChallenge = this.db
          .prepare('SELECT token_hash, user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?')
          .get(failureTokenHash) as MfaChallengeLookup | undefined;
        if (
          !mfaChallenge ||
          mfaChallenge.user_id !== entry.userId ||
          mfaChallenge.expires_at <= now ||
          Number(mfaChallenge.attempts) >= MFA_MAX_CHALLENGE_ATTEMPTS
        ) {
          throw loginFailed();
        }
      }
      const candidate = responseInput !== null && typeof responseInput === 'object' ? (responseInput as { id?: unknown }) : {};
      const responseId = typeof candidate.id === 'string' ? candidate.id : '';
      if (responseId.length === 0 || responseId.length > 1024) throw loginFailed();
      const credential = this.db
        .prepare(
          `SELECT id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at
           FROM webauthn_credentials WHERE id = ?`,
        )
        .get(responseId) as CredentialRow | undefined;
      if (!credential) throw loginFailed();
      if (entry.mfaTokenHash !== undefined && entry.userId !== credential.user_id) throw loginFailed();
      const owner = this.db.prepare('SELECT id, username, display_name, enabled, totp_enabled FROM users WHERE id = ?').get(credential.user_id) as
        | UserIdentityRow
        | undefined;
      if (!owner || owner.enabled !== 1) throw loginFailed();
      const transports = parseTransports(credential.transports_json);
      const oldCounter = Number(credential.counter);
      let verified: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
      try {
        verified = await verifyAuthenticationResponse({
          response: responseInput as AuthenticationResponseJSON,
          expectedChallenge: entry.challenge,
          expectedOrigin: this.origins,
          expectedRPID: this.rpId,
          credential: {
            id: credential.id,
            publicKey: Uint8Array.from(Buffer.from(credential.public_key, 'base64url')),
            counter: oldCounter,
            ...(transports.length > 0 ? { transports } : {}),
          },
          requireUserVerification: true,
        });
      } catch {
        throw loginFailed();
      }
      if (!verified.verified) throw loginFailed();
      const info = verified.authenticationInfo;
      const newCounter = Number(info.newCounter);
      if (!Number.isSafeInteger(newCounter) || newCounter < 0) throw loginFailed();
      if (oldCounter > 0 && newCounter <= oldCounter) throw loginFailed();
      let sessionUser: SessionUser | null = null;
      const usedAt = Date.now();
      withTransaction(this.db, () => {
        const freshOwner = this.db.prepare('SELECT enabled FROM users WHERE id = ?').get(credential.user_id) as
          | { enabled: number }
          | undefined;
        if (!freshOwner || freshOwner.enabled !== 1) throw loginFailed();
        if (failureTokenHash !== undefined) {
          const freshChallenge = this.db
            .prepare('SELECT token_hash, user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?')
            .get(failureTokenHash) as MfaChallengeLookup | undefined;
          if (
            !freshChallenge ||
            freshChallenge.user_id !== credential.user_id ||
            freshChallenge.expires_at <= now ||
            Number(freshChallenge.attempts) >= MFA_MAX_CHALLENGE_ATTEMPTS
          ) {
            throw loginFailed();
          }
        }
        const update = this.db
          .prepare(
            `UPDATE webauthn_credentials
             SET counter = ?, last_used_at = ?, backed_up = ?, device_type = ?
             WHERE id = ? AND user_id = ? AND counter = ?`,
          )
          .run(
            newCounter,
            usedAt,
            info.credentialBackedUp ? 1 : 0,
            info.credentialDeviceType ?? credential.device_type,
            credential.id,
            credential.user_id,
            oldCounter,
          );
        if (Number(update.changes) !== 1) throw loginFailed();
        if (failureTokenHash !== undefined) {
          this.db.prepare('DELETE FROM mfa_challenges WHERE token_hash = ?').run(failureTokenHash);
        }
        sessionUser = buildSessionUser(this.db, { mfaPolicy: this.policy }, credential.user_id);
        if (!sessionUser || !sessionUser.enabled) throw loginFailed();
      });
      if (!sessionUser) throw loginFailed();
      return sessionUser;
    } catch {
      if (failureTokenHash !== undefined) recordMfaChallengeFailure(this.db, failureTokenHash);
      throw loginFailed();
    }
  }

  /**
   * Starts an authenticated high-risk step-up ceremony for the caller's own registered passkeys.
   * User verification is required; the pending challenge is single-use, user-bound and short-lived.
   */
  async beginStepUp(userId: number, now: number = Date.now()): Promise<WebAuthnAuthenticationOptionsResult> {
    if (!this.available()) throw unavailable();
    const user = this.db.prepare('SELECT id, username, display_name, enabled, totp_enabled FROM users WHERE id = ?').get(userId) as
      | UserIdentityRow
      | undefined;
    if (!user || user.enabled !== 1) throw new AppError(401, 'UNAUTHENTICATED', '请先登录控制台。');
    const credentials = this.credentialRows(userId);
    const facts = loadUserMfaFacts(this.db, userId, user.totp_enabled === 1);
    if (!facts.mfaEnabled || credentials.length === 0) {
      throw new AppError(409, 'MFA_NOT_ENABLED', '当前账号尚未绑定通行密钥，无法使用通行密钥完成高风险验证。');
    }
    const options = await generateAuthenticationOptions({
      rpID: this.rpId,
      timeout: this.timeoutMs,
      userVerification: 'required',
      allowCredentials: credentials.map((row) => ({ id: row.id, transports: parseTransports(row.transports_json) })),
    });
    const challengeId = randomBytes(32).toString('base64url');
    this.storeChallenge(
      { challengeId, challenge: options.challenge, userId, purpose: 'step-up', expiresAt: now + WEBAUTHN_CHALLENGE_TTL_MS },
      now,
    );
    return { challengeId, options };
  }

  /**
   * Verifies an owned passkey assertion for step-up and issues a short-lived action token bound to
   * the user and purpose `changes.apply`. Only the SHA-256 digest of the token is persisted.
   */
  async finishStepUp(userId: number, challengeId: string, responseInput: unknown, now: number = Date.now()): Promise<WebAuthnStepUpResult> {
    if (!this.available()) throw unavailable();
    const entry = this.takeStepUpChallenge(userId, challengeId, now);
    if (!entry) throw stepUpFailed();
    try {
      const candidate = responseInput !== null && typeof responseInput === 'object' ? (responseInput as { id?: unknown }) : {};
      const responseId = typeof candidate.id === 'string' ? candidate.id : '';
      if (responseId.length === 0 || responseId.length > 1024) throw stepUpFailed();
      const credential = this.db
        .prepare(
          `SELECT id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at
           FROM webauthn_credentials WHERE id = ?`,
        )
        .get(responseId) as CredentialRow | undefined;
      if (!credential || credential.user_id !== userId) throw stepUpFailed();
      const owner = this.db.prepare('SELECT id, username, display_name, enabled, totp_enabled FROM users WHERE id = ?').get(userId) as
        | UserIdentityRow
        | undefined;
      if (!owner || owner.enabled !== 1) throw stepUpFailed();
      const transports = parseTransports(credential.transports_json);
      const oldCounter = Number(credential.counter);
      let verified: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
      try {
        verified = await verifyAuthenticationResponse({
          response: responseInput as AuthenticationResponseJSON,
          expectedChallenge: entry.challenge,
          expectedOrigin: this.origins,
          expectedRPID: this.rpId,
          credential: {
            id: credential.id,
            publicKey: Uint8Array.from(Buffer.from(credential.public_key, 'base64url')),
            counter: oldCounter,
            ...(transports.length > 0 ? { transports } : {}),
          },
          requireUserVerification: true,
        });
      } catch {
        throw stepUpFailed();
      }
      if (!verified.verified) throw stepUpFailed();
      const info = verified.authenticationInfo;
      const newCounter = Number(info.newCounter);
      if (!Number.isSafeInteger(newCounter) || newCounter < 0) throw stepUpFailed();
      if (oldCounter > 0 && newCounter <= oldCounter) throw stepUpFailed();
      let result: WebAuthnStepUpResult | null = null;
      const usedAt = Date.now();
      withTransaction(this.db, () => {
        const freshOwner = this.db.prepare('SELECT enabled FROM users WHERE id = ?').get(userId) as { enabled: number } | undefined;
        if (!freshOwner || freshOwner.enabled !== 1) throw stepUpFailed();
        const update = this.db
          .prepare(
            `UPDATE webauthn_credentials
             SET counter = ?, last_used_at = ?, backed_up = ?, device_type = ?
             WHERE id = ? AND user_id = ? AND counter = ?`,
          )
          .run(
            newCounter,
            usedAt,
            info.credentialBackedUp ? 1 : 0,
            info.credentialDeviceType ?? credential.device_type,
            credential.id,
            userId,
            oldCounter,
          );
        if (Number(update.changes) !== 1) throw stepUpFailed();
        result = this.issueActionToken(userId, 'changes.apply', usedAt);
      });
      if (!result) throw stepUpFailed();
      return result;
    } catch {
      throw stepUpFailed();
    }
  }

  private issueActionToken(userId: number, purpose: WebAuthnActionPurpose, now: number): WebAuthnStepUpResult {
    this.db.prepare('DELETE FROM webauthn_action_tokens WHERE expires_at <= ?').run(now);
    const passkeyToken = randomBytes(32).toString('base64url');
    const expiresAt = now + WEBAUTHN_STEP_UP_TOKEN_TTL_MS;
    this.db
      .prepare('INSERT INTO webauthn_action_tokens(token_hash, user_id, purpose, expires_at) VALUES(?, ?, ?, ?)')
      .run(hashToken(passkeyToken), userId, purpose, expiresAt);
    return { passkeyToken, expiresAt };
  }

  /**
   * Atomically burns an action token only when its SHA-256 digest matches the user, purpose and
   * unexpired row. The conditional DELETE is the single-use gate; tokens of other users are untouched.
   */
  consumeActionToken(
    token: unknown,
    userId: number,
    purpose: WebAuthnActionPurpose,
    now: number = Date.now(),
  ): boolean {
    if (typeof token !== 'string' || token.length < 20 || token.length > 256) return false;
    const result = this.db
      .prepare('DELETE FROM webauthn_action_tokens WHERE token_hash = ? AND user_id = ? AND purpose = ? AND expires_at > ?')
      .run(hashToken(token), userId, purpose, now);
    return Number(result.changes) === 1;
  }

  /** Renames an owned credential without requiring the account password. */
  renameCredential(userId: number, id: string, rawName: unknown): WebAuthnCredentialMetadata {
    const name = validateCredentialName(rawName);
    const result = this.db.prepare('UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?').run(name, id, userId);
    if (Number(result.changes) !== 1) throw credentialNotFound();
    const row = this.db
      .prepare(
        `SELECT id, user_id, public_key, counter, transports_json, name, device_type, backed_up, created_at, last_used_at
         FROM webauthn_credentials WHERE id = ? AND user_id = ?`,
      )
      .get(id, userId) as CredentialRow | undefined;
    if (!row) throw credentialNotFound();
    return toMetadata(row);
  }

  /**
   * Removes an owned credential after password re-verification. When the last primary factor is
   * removed, MFA is fully disabled: recovery codes and login challenges are cleared as well.
   */
  removeCredential(userId: number, id: string, password: string): WebAuthnRemoveResult {
    const row = this.db.prepare('SELECT id, password_hash FROM users WHERE id = ?').get(userId) as
      | { id: number; password_hash: string }
      | undefined;
    if (!row) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    if (!verifyPassword(password, row.password_hash)) {
      throw new AppError(401, 'INVALID_CREDENTIALS', '密码不正确。');
    }
    const owned = this.db.prepare('SELECT id FROM webauthn_credentials WHERE id = ? AND user_id = ?').get(id, userId);
    if (!owned) throw credentialNotFound();
    let mfaEnabled = false;
    withTransaction(this.db, () => {
      const result = this.db.prepare('DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?').run(id, userId);
      if (Number(result.changes) !== 1) throw credentialNotFound();
      mfaEnabled = loadUserMfaFacts(this.db, userId).mfaEnabled;
      if (!mfaEnabled) {
        this.db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(userId);
        this.db.prepare('DELETE FROM mfa_challenges WHERE user_id = ?').run(userId);
        this.db.prepare('DELETE FROM webauthn_action_tokens WHERE user_id = ?').run(userId);
      }
    });
    if (!mfaEnabled) this.clearUserChallenges(userId);
    return { ok: true, id, mfaEnabled };
  }
}
