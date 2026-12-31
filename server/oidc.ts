import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto';
import express, { type Request, type Response, type Router } from 'express';
import { buildSessionUser, type AuthService } from './auth';
import { AuditTrail } from './audit/trail';
import { withTransaction, type Db } from './db';
import { AppError } from './errors';
import { isMfaPolicy } from './mfa-policy';
import { defaultPermissionsForRole } from '../shared/permissions';
import type { MfaPolicy, Role, SessionUser } from '../shared/types';

export interface OidcOptions {
  enabled: boolean;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  clientId: string;
  clientSecret: string | null;
  redirectUri: string;
  scopes: string;
  label: string;
  allowedEmailDomains: string[];
  autoProvision: boolean;
  defaultRole: 'viewer' | 'operator' | 'admin';
  adminEmails: string[];
  adminGroups: string[];
  groupClaim: string;
  requireEmailVerified: boolean;
  postLoginPath: string;
  allowHttp: boolean;
  timeoutMs: number;
  /** Optional override; otherwise the MFA policy is read from AuthService's application config. */
  mfaPolicy?: MfaPolicy;
}

export type OidcFailureReason =
  | 'state_invalid'
  | 'token_exchange_failed'
  | 'id_token_invalid'
  | 'email_not_allowed'
  | 'provision_denied'
  | 'account_disabled'
  | 'provider_unavailable';

const DEFAULT_SCOPES = 'openid profile email';
const DEFAULT_LABEL = '企业 SSO';
const DEFAULT_TIMEOUT_MS = 8000;
const MIN_TIMEOUT_MS = 1000;
const MAX_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 512 * 1024;
const DISCOVERY_TTL_MS = 60 * 60 * 1000;
const JWKS_TTL_MS = 60 * 60 * 1000;
const TRANSACTION_TTL_MS = 10 * 60 * 1000;
const MAX_TRANSACTIONS = 5000;
const STATE_COOKIE = 'vantage_oidc_state';
const STATE_COOKIE_PATH = '/api/auth/oidc';
const MAX_JWT_SEGMENT_LENGTH = 16 * 1024;
const MAX_JWT_LENGTH = MAX_JWT_SEGMENT_LENGTH * 3 + 2;
const EXP_SKEW_MS = 60_000;
const IAT_SKEW_MS = 120_000;
const NBF_SKEW_MS = 60_000;
const FAILURE_AUDIT_WINDOW_MS = 60_000;
const FAILURE_AUDIT_LIMIT = 5;
const FAILURE_AUDIT_MAX_KEYS = 5000;
const ROLES: readonly Role[] = ['viewer', 'operator', 'admin'];
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/;
const WHITESPACE_OR_CONTROL = /[\s\u0000-\u001f\u007f-\u009f]/;
const BASE64URL_SEGMENT = /^[A-Za-z0-9_-]+$/;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

interface AlgSpec {
  kty: 'RSA' | 'EC' | 'OKP';
  curves?: readonly string[];
  verifyAlgorithm: string | null;
}

// Only asymmetric JWS algorithms are accepted. In particular, "none" and HMAC algorithms can never be selected.
const SIGNING_ALGORITHMS: Readonly<Record<string, AlgSpec>> = {
  RS256: { kty: 'RSA', verifyAlgorithm: 'RSA-SHA256' },
  RS384: { kty: 'RSA', verifyAlgorithm: 'RSA-SHA384' },
  RS512: { kty: 'RSA', verifyAlgorithm: 'RSA-SHA512' },
  ES256: { kty: 'EC', curves: ['P-256'], verifyAlgorithm: 'SHA256' },
  ES384: { kty: 'EC', curves: ['P-384'], verifyAlgorithm: 'SHA384' },
  ES512: { kty: 'EC', curves: ['P-521'], verifyAlgorithm: 'SHA512' },
  EdDSA: { kty: 'OKP', curves: ['Ed25519', 'Ed448'], verifyAlgorithm: null },
};

type JsonObject = Record<string, unknown>;
type Jwk = JsonObject;
type FetchResponse = Awaited<ReturnType<typeof fetch>>;

interface DiscoveryDocument {
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
}

interface PendingTransaction {
  nonce: string;
  codeVerifier: string;
  expiresAt: number;
}

interface IdentityRow {
  id: number;
  enabled: number;
}

interface FailureAuditWindow {
  start: number;
  count: number;
}

class OidcFlowError extends Error {
  constructor(
    readonly reason: OidcFailureReason,
    message: string,
  ) {
    super(message);
    this.name = 'OidcFlowError';
  }
}

function envBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  const normalized = value.trim().toLowerCase();
  if (normalized === '') return fallback;
  return normalized === '1' || normalized === 'true' || normalized === 'yes' || normalized === 'on';
}

function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === 'localhost' || host === '[::1]' || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host);
}

function requiredEnv(env: Record<string, string | undefined>, name: string): string {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') throw new Error(`启用 OIDC 时必须设置 ${name}。`);
  return raw.trim();
}

function parseIssuer(raw: string, allowHttp: boolean): string {
  if (WHITESPACE_OR_CONTROL.test(raw) || raw.includes('\\')) throw new Error('OIDC_ISSUER_URL 包含无效字符。');
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('OIDC_ISSUER_URL 不是有效的 URL。');
  }
  const secure = url.protocol === 'https:';
  if (!secure && !(allowHttp && url.protocol === 'http:')) {
    throw new Error('OIDC_ISSUER_URL 必须使用 https；仅隔离测试环境可设置 OIDC_ALLOW_HTTP=true 允许 http。');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('OIDC_ISSUER_URL 不能包含凭据、查询参数或片段。');
  }
  return raw;
}

function parseRedirectUri(raw: string, allowHttp: boolean): string {
  if (WHITESPACE_OR_CONTROL.test(raw) || raw.includes('\\')) throw new Error('OIDC_REDIRECT_URI 包含无效字符。');
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('OIDC_REDIRECT_URI 不是有效的 URL。');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('OIDC_REDIRECT_URI 必须是绝对的 http(s) 地址。');
  }
  if (url.protocol === 'http:' && !allowHttp && !isLoopbackHostname(url.hostname)) {
    throw new Error('OIDC_REDIRECT_URI 必须使用 https（回环地址或显式允许 http 的隔离环境除外）。');
  }
  if (!url.hostname || url.username || url.password || url.hash) {
    throw new Error('OIDC_REDIRECT_URI 不能包含凭据或片段。');
  }
  return raw;
}

function parsePostLoginPath(raw: string): string {
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\') || CONTROL_CHARS.test(raw)) {
    throw new Error('OIDC_POST_LOGIN_PATH 必须是以单个 / 开头的站内路径，不能以 // 开头，也不能包含反斜杠或控制字符。');
  }
  return raw;
}

function csvLower(value: string | undefined): string[] {
  return [...new Set((value ?? '').split(',').map((item) => item.trim().toLowerCase()).filter(Boolean))];
}

function csvValues(value: string | undefined): string[] {
  return [...new Set((value ?? '').split(',').map((item) => item.trim()).filter(Boolean))];
}

function parseTimeout(value: string | undefined): number {
  if (value === undefined || value.trim() === '') return DEFAULT_TIMEOUT_MS;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return DEFAULT_TIMEOUT_MS;
  return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, parsed));
}

/** Parses and validates static SSO configuration without performing any network I/O. */
export function loadOidcOptions(env: Record<string, string | undefined> = process.env): OidcOptions {
  const disabled: OidcOptions = {
    enabled: false,
    issuer: '',
    authorizationEndpoint: '',
    tokenEndpoint: '',
    jwksUri: '',
    clientId: '',
    clientSecret: null,
    redirectUri: '',
    scopes: DEFAULT_SCOPES,
    label: DEFAULT_LABEL,
    allowedEmailDomains: [],
    autoProvision: true,
    defaultRole: 'viewer',
    adminEmails: [],
    adminGroups: [],
    groupClaim: 'groups',
    requireEmailVerified: true,
    postLoginPath: '/',
    allowHttp: false,
    timeoutMs: DEFAULT_TIMEOUT_MS,
  };
  if (!envBoolean(env.OIDC_ENABLED, false)) return disabled;

  const allowHttp = envBoolean(env.OIDC_ALLOW_HTTP, false);
  const issuer = parseIssuer(requiredEnv(env, 'OIDC_ISSUER_URL'), allowHttp);
  const redirectUri = parseRedirectUri(requiredEnv(env, 'OIDC_REDIRECT_URI'), allowHttp);
  const clientId = requiredEnv(env, 'OIDC_CLIENT_ID');
  if (clientId.length > 512 || CONTROL_CHARS.test(clientId)) {
    throw new Error('OIDC_CLIENT_ID 包含无效控制字符或长度超出限制。');
  }

  let clientSecret: string | null = null;
  if (env.OIDC_CLIENT_SECRET !== undefined) {
    const trimmed = env.OIDC_CLIENT_SECRET.trim();
    if (trimmed !== '') {
      if (trimmed.length > 4096 || CONTROL_CHARS.test(trimmed)) throw new Error('OIDC_CLIENT_SECRET 包含无效控制字符或长度超出限制。');
      clientSecret = trimmed;
    }
  }

  const rawScopes = (env.OIDC_SCOPES ?? '').trim() || DEFAULT_SCOPES;
  if (CONTROL_CHARS.test(rawScopes)) throw new Error('OIDC_SCOPES 包含无效控制字符。');
  const scopes = rawScopes.split(/\s+/).filter(Boolean).join(' ') || DEFAULT_SCOPES;
  const label = (env.OIDC_PROVIDER_LABEL ?? '').trim() || DEFAULT_LABEL;
  const rawRole = (env.OIDC_DEFAULT_ROLE ?? '').trim().toLowerCase() || 'viewer';
  if (!(ROLES as readonly string[]).includes(rawRole)) {
    throw new Error('OIDC_DEFAULT_ROLE 仅支持 viewer、operator 或 admin。');
  }
  const defaultRole = rawRole as Role;
  const groupClaim = (env.OIDC_GROUP_CLAIM ?? '').trim() || 'groups';
  if (CONTROL_CHARS.test(groupClaim)) throw new Error('OIDC_GROUP_CLAIM 包含无效控制字符。');
  const rawPostLoginPath = env.OIDC_POST_LOGIN_PATH;
  const postLoginPath = rawPostLoginPath === undefined || rawPostLoginPath === '' ? '/' : parsePostLoginPath(rawPostLoginPath);

  return {
    enabled: true,
    issuer,
    authorizationEndpoint: '',
    tokenEndpoint: '',
    jwksUri: '',
    clientId,
    clientSecret,
    redirectUri,
    scopes,
    label,
    allowedEmailDomains: csvLower(env.OIDC_ALLOWED_EMAIL_DOMAINS),
    autoProvision: envBoolean(env.OIDC_AUTO_PROVISION, true),
    defaultRole,
    adminEmails: csvLower(env.OIDC_ADMIN_EMAILS),
    adminGroups: csvValues(env.OIDC_ADMIN_GROUPS),
    groupClaim,
    requireEmailVerified: envBoolean(env.OIDC_REQUIRE_EMAIL_VERIFIED, true),
    postLoginPath,
    allowHttp,
    timeoutMs: parseTimeout(env.OIDC_TIMEOUT_MS),
  };
}

function isRecord(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function secureEquals(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function hashState(state: string): string {
  return createHash('sha256').update(state, 'utf8').digest('hex');
}

function formEncode(value: string): string {
  return encodeURIComponent(value)
    .replace(/[!'()*]/g, (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`)
    .replace(/%20/g, '+');
}

function normalizeEmailClaim(value: unknown): string {
  if (typeof value !== 'string') return '';
  const normalized = value.trim().toLowerCase();
  if (normalized.length > 254 || CONTROL_CHARS.test(normalized)) return '';
  return normalized;
}

function isValidEmail(email: string): boolean {
  if (email.length < 3 || email.length > 254 || !EMAIL_PATTERN.test(email)) return false;
  const domain = email.slice(email.lastIndexOf('@') + 1);
  if (domain.length === 0 || domain.length > 253) return false;
  return domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

function emailDomain(email: string): string {
  return email.slice(email.lastIndexOf('@') + 1);
}

function extractGroups(claims: JsonObject, claimName: string): string[] {
  if (!Object.prototype.hasOwnProperty.call(claims, claimName)) return [];
  const raw = claims[claimName];
  if (Array.isArray(raw)) {
    return raw.filter((item): item is string => typeof item === 'string').map((item) => item.trim()).filter(Boolean);
  }
  if (typeof raw === 'string') {
    return raw.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean);
  }
  return [];
}

function sanitizeDisplayText(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
}

function pickDisplayName(claims: JsonObject, email: string | null, subject: string): string {
  for (const candidate of [claims.name, claims.preferred_username]) {
    if (typeof candidate === 'string') {
      const cleaned = sanitizeDisplayText(candidate);
      if (cleaned) return cleaned.slice(0, 80);
    }
  }
  if (email) return email.slice(0, 80);
  return sanitizeDisplayText(subject).slice(0, 80) || 'OIDC User';
}

function deriveUsername(db: Db, issuer: string, subject: string): string {
  const digest = createHash('sha256').update(issuer, 'utf8').update('\n', 'utf8').update(subject, 'utf8').digest('hex');
  const base = `oidc_${digest.slice(0, 16)}`;
  let candidate = base;
  for (let suffix = 2; ; suffix += 1) {
    if (!db.prepare('SELECT 1 AS present FROM users WHERE username = ?').get(candidate)) return candidate;
    if (suffix > 1000) throw new OidcFlowError('provider_unavailable', 'unable to allocate a local username');
    candidate = `${base}_${suffix}`;
  }
}

async function readBodyLimited(response: FetchResponse, maxBytes: number): Promise<string> {
  const declared = response.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared.trim()) && Number(declared) > maxBytes) {
    try {
      await response.body?.cancel();
    } catch {
      // The size limit is authoritative even when cancelling the stream fails.
    }
    throw new Error('provider response exceeds size limit');
  }
  if (!response.body) {
    const buffer = Buffer.from(await response.arrayBuffer());
    if (buffer.byteLength > maxBytes) throw new Error('provider response exceeds size limit');
    return buffer.toString('utf8');
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // The size limit is authoritative even when cancelling the stream fails.
        }
        throw new Error('provider response exceeds size limit');
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Reading has already ended.
    }
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

function decodeJwtJson(segment: string): unknown {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(segment, 'base64url'));
  } catch {
    throw new OidcFlowError('id_token_invalid', 'invalid ID token encoding');
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new OidcFlowError('id_token_invalid', 'invalid ID token JSON');
  }
}

function selectCandidateKeys(keys: readonly Jwk[], alg: string, kid: string | undefined): Jwk[] {
  const spec = SIGNING_ALGORITHMS[alg];
  if (!spec) return [];
  const usable = keys.filter((key) => {
    if (key.kty !== spec.kty) return false;
    if (spec.curves && (typeof key.crv !== 'string' || !spec.curves.includes(key.crv))) return false;
    if (key.alg !== undefined && key.alg !== alg) return false;
    if (key.use !== undefined && key.use !== 'sig') return false;
    if (key.key_ops !== undefined && !(Array.isArray(key.key_ops) && key.key_ops.includes('verify'))) return false;
    if (key.kid !== undefined && typeof key.kid !== 'string') return false;
    return true;
  });
  if (kid !== undefined) return usable.filter((key) => key.kid === kid);
  return usable.length === 1 ? usable : [];
}

function verifyWithJwk(jwk: Jwk, spec: AlgSpec, data: Buffer, signature: Buffer): boolean {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: jwk as unknown as JsonWebKey, format: 'jwk' });
  } catch {
    return false;
  }
  try {
    if (spec.verifyAlgorithm === null) {
      if (spec.kty !== 'OKP') return false;
      return cryptoVerify(null, data, key, signature);
    }
    if (spec.kty === 'EC') {
      return cryptoVerify(spec.verifyAlgorithm, data, { key, dsaEncoding: 'ieee-p1363' }, signature);
    }
    return cryptoVerify(spec.verifyAlgorithm, data, key, signature);
  } catch {
    return false;
  }
}

/**
 * Generic OpenID Connect Authorization Code + PKCE relying party. State is held in-process,
 * discovery/JWKS documents are cached in-memory, and only user/identity records touch SQLite.
 */
export class OidcService {
  private readonly db: Db;
  private readonly options: OidcOptions;
  private readonly auth: AuthService;
  private readonly trail: AuditTrail;
  private readonly timeoutMs: number;
  private readonly mfaPolicy: MfaPolicy;
  private readonly postLoginPath: string;
  private readonly allowedDomains: ReadonlySet<string>;
  private readonly adminEmails: ReadonlySet<string>;
  private readonly adminGroups: ReadonlySet<string>;
  private readonly transactions = new Map<string, PendingTransaction>();
  private readonly failureAuditWindows = new Map<string, FailureAuditWindow>();
  private discoveryCache: { value: DiscoveryDocument; expiresAt: number } | null = null;
  private discoveryInFlight: Promise<DiscoveryDocument> | null = null;
  private jwksCache: { value: Jwk[]; expiresAt: number } | null = null;
  private jwksInFlight: Promise<Jwk[]> | null = null;

  constructor(db: Db, options: OidcOptions, auth: AuthService, trail?: AuditTrail) {
    this.db = db;
    this.options = options;
    this.auth = auth;
    this.trail = trail ?? new AuditTrail(db);
    this.timeoutMs = Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Number.isFinite(options.timeoutMs) ? Math.floor(options.timeoutMs) : DEFAULT_TIMEOUT_MS));
    const configuredPolicy = (auth as unknown as { config?: { mfaPolicy?: unknown } }).config?.mfaPolicy;
    this.mfaPolicy = isMfaPolicy(options.mfaPolicy) ? options.mfaPolicy : isMfaPolicy(configuredPolicy) ? configuredPolicy : 'optional';
    this.postLoginPath = parsePostLoginPath(options.postLoginPath);
    this.allowedDomains = new Set(options.allowedEmailDomains.map((item) => item.trim().toLowerCase()).filter(Boolean));
    this.adminEmails = new Set(options.adminEmails.map((item) => item.trim().toLowerCase()).filter(Boolean));
    this.adminGroups = new Set(options.adminGroups.map((item) => item.trim()).filter(Boolean));
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS oidc_identities (
        subject TEXT NOT NULL,
        issuer TEXT NOT NULL,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        email TEXT,
        created_at INTEGER NOT NULL,
        last_login_at INTEGER,
        PRIMARY KEY(issuer, subject)
      )`,
    );
  }

  router(): Router {
    const router = express.Router();
    router.use((_req, res, next) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Referrer-Policy', 'no-referrer');
      next();
    });

    router.get('/status', (_req, res) => {
      res.status(200).json({ enabled: this.options.enabled, label: this.options.label });
    });

    router.get('/start', async (req, res) => {
      if (!this.options.enabled) throw new AppError(404, 'OIDC_DISABLED', '企业 SSO 未启用。');
      try {
        const { location, state } = await this.beginAuthorization();
        res.cookie(STATE_COOKIE, state, {
          httpOnly: true,
          sameSite: 'lax',
          secure: this.cookieSecure(req),
          path: STATE_COOKIE_PATH,
          maxAge: TRANSACTION_TTL_MS,
        });
        const parsedRedirect = new URL(location);
        if (parsedRedirect.protocol !== 'https:' && parsedRedirect.protocol !== 'http:') {
          throw new OidcFlowError('provider_unavailable', 'OIDC authorization URL has an unsupported protocol');
        }
        res.redirect(302, parsedRedirect.toString());
      } catch (error) {
        const reason = this.safeReason(error);
        this.auditFailure(req.ip ?? null, reason);
        this.redirectFailure(res, reason);
      }
    });

    router.get('/callback', async (req, res) => {
      if (!this.options.enabled) throw new AppError(404, 'OIDC_DISABLED', '企业 SSO 未启用。');
      this.clearStateCookie(req, res);
      let user: SessionUser;
      try {
        user = await this.completeAuthorization(req);
      } catch (error) {
        const reason = this.safeReason(error);
        this.auditFailure(req.ip ?? null, reason);
        this.redirectFailure(res, reason);
        return;
      }
      this.auth.createSession(user, req, res);
      this.auditSuccess(req.ip ?? null, user);
      res.redirect(302, this.postLoginPath);
    });

    return router;
  }

  private safeReason(error: unknown): OidcFailureReason {
    return error instanceof OidcFlowError ? error.reason : 'provider_unavailable';
  }

  private cookieSecure(req: Request): boolean {
    if (req.secure) return true;
    try {
      return new URL(this.options.redirectUri).protocol === 'https:';
    } catch {
      return false;
    }
  }

  private clearStateCookie(req: Request, res: Response): void {
    res.clearCookie(STATE_COOKIE, {
      httpOnly: true,
      sameSite: 'lax',
      secure: this.cookieSecure(req),
      path: STATE_COOKIE_PATH,
    });
  }

  private redirectFailure(res: Response, reason: OidcFailureReason): void {
    res.redirect(302, `/login?sso_error=oidc_failed&reason=${encodeURIComponent(reason)}`);
  }

  private pruneTransactions(now: number): void {
    for (const [key, transaction] of this.transactions) {
      if (transaction.expiresAt <= now) this.transactions.delete(key);
    }
  }

  private async beginAuthorization(): Promise<{ location: string; state: string }> {
    const discovery = await this.getDiscovery();
    const now = Date.now();
    this.pruneTransactions(now);
    while (this.transactions.size >= MAX_TRANSACTIONS) {
      const oldest = this.transactions.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.transactions.delete(oldest);
    }
    const state = randomBytes(32).toString('base64url');
    const nonce = randomBytes(32).toString('base64url');
    const codeVerifier = randomBytes(48).toString('base64url');
    const codeChallenge = createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
    this.transactions.set(hashState(state), { nonce, codeVerifier, expiresAt: now + TRANSACTION_TTL_MS });

    const authorizeUrl = new URL(discovery.authorizationEndpoint);
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('client_id', this.options.clientId);
    authorizeUrl.searchParams.set('redirect_uri', this.options.redirectUri);
    authorizeUrl.searchParams.set('scope', this.options.scopes);
    authorizeUrl.searchParams.set('state', state);
    authorizeUrl.searchParams.set('nonce', nonce);
    authorizeUrl.searchParams.set('code_challenge', codeChallenge);
    authorizeUrl.searchParams.set('code_challenge_method', 'S256');
    return { location: authorizeUrl.toString(), state };
  }

  private queryString(value: unknown): string | null {
    return typeof value === 'string' && value.length > 0 ? value : null;
  }

  private async completeAuthorization(req: Request): Promise<SessionUser> {
    const query = req.query as Record<string, unknown>;
    const state = this.queryString(query.state);
    const cookies = req.cookies as Record<string, unknown> | undefined;
    const cookieState = this.queryString(cookies?.[STATE_COOKIE]);
    if (!state || !cookieState || state.length > 512 || !secureEquals(state, cookieState)) {
      throw new OidcFlowError('state_invalid', 'OIDC state is missing or does not match the initiating browser');
    }
    const transactionKey = hashState(state);
    const transaction = this.transactions.get(transactionKey);
    if (!transaction) throw new OidcFlowError('state_invalid', 'OIDC state is unknown or already used');
    // Consume the transaction before any provider or database work so a callback can never be replayed.
    this.transactions.delete(transactionKey);
    if (transaction.expiresAt <= Date.now()) throw new OidcFlowError('state_invalid', 'OIDC state has expired');

    if (query.error !== undefined) throw new OidcFlowError('provider_unavailable', 'identity provider returned an authorization error');
    const code = this.queryString(query.code);
    if (!code || code.length > 8192 || CONTROL_CHARS.test(code)) {
      throw new OidcFlowError('token_exchange_failed', 'authorization code is missing or invalid');
    }

    const discovery = await this.getDiscovery();
    const idToken = await this.exchangeCode(code, transaction.codeVerifier, discovery);
    const claims = await this.verifyIdToken(idToken, transaction.nonce);
    return this.resolveIdentity(claims);
  }

  private async getDiscovery(): Promise<DiscoveryDocument> {
    if (this.discoveryCache && this.discoveryCache.expiresAt > Date.now()) return this.discoveryCache.value;
    if (!this.discoveryInFlight) {
      this.discoveryInFlight = this.fetchDiscovery()
        .then((value) => {
          this.discoveryCache = { value, expiresAt: Date.now() + DISCOVERY_TTL_MS };
          return value;
        })
        .finally(() => {
          this.discoveryInFlight = null;
        });
    }
    return this.discoveryInFlight;
  }

  private async fetchDiscovery(): Promise<DiscoveryDocument> {
    let issuerUrl: URL;
    try {
      issuerUrl = new URL(this.options.issuer);
    } catch {
      throw new OidcFlowError('provider_unavailable', 'issuer configuration is invalid');
    }
    const discoveryUrl = `${this.options.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
    const document = await this.fetchJson(discoveryUrl, { method: 'GET', headers: { Accept: 'application/json' } }, 'provider_unavailable');
    if (!isRecord(document) || document.issuer !== this.options.issuer) {
      throw new OidcFlowError('provider_unavailable', 'discovery issuer does not match configuration');
    }
    return {
      authorizationEndpoint: this.resolveEndpoint(document.authorization_endpoint, issuerUrl),
      tokenEndpoint: this.resolveEndpoint(document.token_endpoint, issuerUrl),
      jwksUri: this.resolveEndpoint(document.jwks_uri, issuerUrl),
    };
  }

  private resolveEndpoint(value: unknown, issuerUrl: URL): string {
    if (typeof value !== 'string' || value.length === 0 || value.length > 2048) {
      throw new OidcFlowError('provider_unavailable', 'discovery endpoint is invalid');
    }
    if (WHITESPACE_OR_CONTROL.test(value) || value.includes('\\')) {
      throw new OidcFlowError('provider_unavailable', 'discovery endpoint contains invalid characters');
    }
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      throw new OidcFlowError('provider_unavailable', 'discovery endpoint is not a URL');
    }
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && this.options.allowHttp)) {
      throw new OidcFlowError('provider_unavailable', 'discovery endpoint uses a disallowed scheme');
    }
    if (url.username || url.password || url.hash) {
      throw new OidcFlowError('provider_unavailable', 'discovery endpoint contains credentials or a fragment');
    }
    // Authorization, token and JWKS endpoints must stay on the configured issuer's origin.
    // This keeps the client secret and authorization codes away from unrelated hosts.
    if (url.origin !== issuerUrl.origin) {
      throw new OidcFlowError('provider_unavailable', 'discovery endpoint is cross-origin');
    }
    return url.href;
  }

  private async fetchJson(url: string, init: RequestInit, failureReason: OidcFailureReason): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      let response: FetchResponse;
      try {
        response = await fetch(url, { ...init, redirect: 'error', signal: controller.signal });
      } catch {
        throw new OidcFlowError(failureReason, 'provider request failed');
      }
      if (response.status !== 200) {
        try {
          await response.body?.cancel();
        } catch {
          // Only the status code matters; provider error bodies are never surfaced.
        }
        throw new OidcFlowError(failureReason, 'provider returned a non-200 response');
      }
      let text: string;
      try {
        text = await readBodyLimited(response, MAX_RESPONSE_BYTES);
      } catch {
        throw new OidcFlowError(failureReason, 'provider response could not be read');
      }
      try {
        return JSON.parse(text) as unknown;
      } catch {
        throw new OidcFlowError(failureReason, 'provider returned invalid JSON');
      }
    } finally {
      clearTimeout(timer);
    }
  }

  private async exchangeCode(code: string, codeVerifier: string, discovery: DiscoveryDocument): Promise<string> {
    const body = new URLSearchParams();
    body.set('grant_type', 'authorization_code');
    body.set('code', code);
    body.set('redirect_uri', this.options.redirectUri);
    body.set('client_id', this.options.clientId);
    body.set('code_verifier', codeVerifier);
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    };
    const secret = this.options.clientSecret;
    if (secret) {
      const credentials = `${formEncode(this.options.clientId)}:${formEncode(secret)}`;
      headers.Authorization = `Basic ${Buffer.from(credentials, 'utf8').toString('base64')}`;
    }
    const response = await this.fetchJson(discovery.tokenEndpoint, { method: 'POST', headers, body: body.toString() }, 'token_exchange_failed');
    if (!isRecord(response)) throw new OidcFlowError('token_exchange_failed', 'token response is not an object');
    if (response.token_type !== undefined) {
      if (typeof response.token_type !== 'string' || response.token_type.trim().toLowerCase() !== 'bearer') {
        throw new OidcFlowError('token_exchange_failed', 'token response has an unsupported token_type');
      }
    }
    if (typeof response.id_token !== 'string' || response.id_token.length === 0) {
      throw new OidcFlowError('token_exchange_failed', 'token response did not include an ID token');
    }
    return response.id_token;
  }

  private async getJwks(forceRefresh = false): Promise<Jwk[]> {
    if (!forceRefresh && this.jwksCache && this.jwksCache.expiresAt > Date.now()) return this.jwksCache.value;
    if (!this.jwksInFlight) {
      this.jwksInFlight = this.fetchJwks()
        .then((value) => {
          this.jwksCache = { value, expiresAt: Date.now() + JWKS_TTL_MS };
          return value;
        })
        .finally(() => {
          this.jwksInFlight = null;
        });
    }
    return this.jwksInFlight;
  }

  private async fetchJwks(): Promise<Jwk[]> {
    const discovery = await this.getDiscovery();
    const document = await this.fetchJson(discovery.jwksUri, { method: 'GET', headers: { Accept: 'application/json' } }, 'provider_unavailable');
    if (!isRecord(document) || !Array.isArray(document.keys)) {
      throw new OidcFlowError('provider_unavailable', 'JWKS document is invalid');
    }
    return document.keys.filter((key): key is Jwk => isRecord(key));
  }

  private async verifyIdToken(idToken: string, expectedNonce: string): Promise<JsonObject> {
    const invalid = (message: string): OidcFlowError => new OidcFlowError('id_token_invalid', message);
    if (typeof idToken !== 'string' || idToken.length === 0 || idToken.length > MAX_JWT_LENGTH) throw invalid('ID token size is invalid');
    const segments = idToken.split('.');
    if (segments.length !== 3) throw invalid('ID token is not a compact JWS');
    const headerSegment = segments[0]!;
    const payloadSegment = segments[1]!;
    const signatureSegment = segments[2]!;
    for (const segment of [headerSegment, payloadSegment, signatureSegment]) {
      if (segment.length === 0 || segment.length > MAX_JWT_SEGMENT_LENGTH || !BASE64URL_SEGMENT.test(segment)) {
        throw invalid('ID token contains an invalid segment');
      }
    }

    const header = decodeJwtJson(headerSegment);
    if (!isRecord(header)) throw invalid('ID token header is not an object');
    if (Object.prototype.hasOwnProperty.call(header, 'crit')) throw invalid('ID token uses unsupported critical headers');
    const alg = header.alg;
    if (typeof alg !== 'string' || !Object.prototype.hasOwnProperty.call(SIGNING_ALGORITHMS, alg)) {
      throw invalid('ID token uses an unsupported signing algorithm');
    }
    const spec = SIGNING_ALGORITHMS[alg]!;
    let kid: string | undefined;
    if (header.kid !== undefined) {
      if (typeof header.kid !== 'string' || header.kid.length === 0 || header.kid.length > 512) throw invalid('ID token key id is invalid');
      kid = header.kid;
    }

    const signingInput = Buffer.from(`${headerSegment}.${payloadSegment}`, 'ascii');
    const signature = Buffer.from(signatureSegment, 'base64url');
    let keys = await this.getJwks(false);
    let candidates = selectCandidateKeys(keys, alg, kid);
    if (candidates.length === 0) {
      // A key may have rotated since the JWKS was cached; retry the fetch once for this token.
      keys = await this.getJwks(true);
      candidates = selectCandidateKeys(keys, alg, kid);
    }
    if (candidates.length === 0) throw invalid('no matching signing key is published');
    let verified = false;
    for (const candidate of candidates) {
      if (verifyWithJwk(candidate, spec, signingInput, signature)) {
        verified = true;
        break;
      }
    }
    if (!verified) throw invalid('ID token signature verification failed');

    const claims = decodeJwtJson(payloadSegment);
    if (!isRecord(claims)) throw invalid('ID token claims are not an object');
    this.validateClaims(claims, expectedNonce);
    return claims;
  }

  private validateClaims(claims: JsonObject, expectedNonce: string): void {
    const invalid = (message: string): OidcFlowError => new OidcFlowError('id_token_invalid', message);
    if (claims.iss !== this.options.issuer) throw invalid('ID token issuer mismatch');
    if (typeof claims.sub !== 'string' || claims.sub.length === 0 || claims.sub.length > 255 || claims.sub.trim().length === 0) {
      throw invalid('ID token subject is invalid');
    }

    const audience = claims.aud;
    let audiences: string[];
    if (typeof audience === 'string') {
      audiences = [audience];
    } else if (Array.isArray(audience) && audience.length > 0 && audience.every((item): item is string => typeof item === 'string')) {
      audiences = audience;
    } else {
      throw invalid('ID token audience is invalid');
    }
    if (!audiences.includes(this.options.clientId)) throw invalid('ID token audience does not include this client');
    if (audiences.length > 1 && claims.azp !== this.options.clientId) throw invalid('ID token authorized party is missing or invalid');
    if (claims.azp !== undefined && claims.azp !== this.options.clientId) throw invalid('ID token authorized party mismatch');

    const now = Date.now();
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) throw invalid('ID token expiry is invalid');
    if (!(now < claims.exp * 1000 + EXP_SKEW_MS)) throw invalid('ID token has expired');
    if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat)) throw invalid('ID token issued-at time is invalid');
    if (claims.iat * 1000 > now + IAT_SKEW_MS) throw invalid('ID token was issued in the future');
    if (claims.nbf !== undefined) {
      if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf)) throw invalid('ID token not-before time is invalid');
      if (now + NBF_SKEW_MS < claims.nbf * 1000) throw invalid('ID token is not valid yet');
    }
    if (typeof claims.nonce !== 'string' || !secureEquals(claims.nonce, expectedNonce)) throw invalid('ID token nonce mismatch');
  }

  private initialRole(claims: JsonObject, email: string | null): Role {
    if (email && this.adminEmails.has(email)) return 'admin';
    if (this.adminGroups.size > 0) {
      const groups = extractGroups(claims, this.options.groupClaim.trim() || 'groups');
      if (groups.some((group) => this.adminGroups.has(group))) return 'admin';
    }
    return ROLES.includes(this.options.defaultRole) ? this.options.defaultRole : 'viewer';
  }

  private emailAllowed(email: string | null): boolean {
    if (this.allowedDomains.size === 0) return true;
    if (!email || !isValidEmail(email)) return false;
    return this.allowedDomains.has(emailDomain(email));
  }

  private toSessionUser(userId: number): SessionUser | null {
    const user = buildSessionUser(this.db, { mfaPolicy: this.mfaPolicy }, userId);
    return user && user.enabled ? user : null;
  }

  private resolveIdentity(claims: JsonObject): SessionUser {
    const now = Date.now();
    const issuer = this.options.issuer;
    const subject = claims.sub as string;
    const normalizedEmail = normalizeEmailClaim(claims.email);
    const validEmail = normalizedEmail && isValidEmail(normalizedEmail) ? normalizedEmail : null;
    const existing = this.db
      .prepare(
        `SELECT u.id, u.enabled
         FROM oidc_identities i JOIN users u ON u.id = i.user_id
         WHERE i.issuer = ? AND i.subject = ?`,
      )
      .get(issuer, subject) as IdentityRow | undefined;

    if (existing) {
      if (existing.enabled !== 1) throw new OidcFlowError('account_disabled', 'linked local account is disabled');
      // The linked subject is the authentication anchor. Email verification is enforced when an
      // identity is first linked; domain restrictions remain an access policy on every login.
      if (!this.emailAllowed(validEmail)) throw new OidcFlowError('email_not_allowed', 'email domain is not allowed');
      this.db
        .prepare('UPDATE oidc_identities SET last_login_at = ?, email = ? WHERE issuer = ? AND subject = ?')
        .run(now, validEmail, issuer, subject);
      const user = this.toSessionUser(existing.id);
      if (!user) throw new OidcFlowError('account_disabled', 'linked local account is unavailable');
      return user;
    }

    if (!this.options.autoProvision) throw new OidcFlowError('provision_denied', 'automatic provisioning is disabled');
    if (this.options.requireEmailVerified) {
      if (!validEmail || claims.email_verified !== true) {
        throw new OidcFlowError('email_not_allowed', 'a verified email address is required for provisioning');
      }
    }
    if (!this.emailAllowed(validEmail)) throw new OidcFlowError('email_not_allowed', 'email domain is not allowed');

    // An unusable/malformed email is not stored and can never trigger the admin-email mapping.
    const role = this.initialRole(claims, validEmail);
    const displayName = pickDisplayName(claims, validEmail, subject);
    const passwordHash = `oidc$${randomBytes(32).toString('hex')}`;
    const userId = withTransaction(this.db, () => {
      const username = deriveUsername(this.db, issuer, subject);
      const result = this.db
        .prepare(
          `INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled)
           VALUES(?, ?, ?, ?, ?, ?, 1)`,
        )
        .run(username, passwordHash, displayName, role, now, now);
      const newUserId = Number(result.lastInsertRowid);
      if (role !== 'admin') {
        const insertPermission = this.db.prepare(
          'INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)',
        );
        for (const permission of defaultPermissionsForRole(role)) insertPermission.run(newUserId, permission, now);
      }
      this.db
        .prepare('INSERT INTO oidc_identities(subject, issuer, user_id, email, created_at, last_login_at) VALUES(?, ?, ?, ?, ?, ?)')
        .run(subject, issuer, newUserId, validEmail, now, now);
      return newUserId;
    });
    const user = this.toSessionUser(userId);
    if (!user) throw new OidcFlowError('provider_unavailable', 'provisioned user could not be loaded');
    return user;
  }

  private auditSuccess(ip: string | null, user: SessionUser): void {
    let issuerHost = 'unknown';
    try {
      issuerHost = new URL(this.options.issuer).host;
    } catch {
      // Configuration was already validated when discovery ran.
    }
    try {
      this.trail.log({
        actorId: user.id,
        actorName: user.displayName,
        action: 'auth.oidc.login.success',
        target: user.username,
        detail: `issuer=${issuerHost}`.slice(0, 300),
        ip,
      });
    } catch {
      // The local session is already established; an audit sink failure must not turn it into a failed redirect.
    }
  }

  private auditFailure(ip: string | null, reason: OidcFailureReason): void {
    const now = Date.now();
    const key = ip ?? 'unknown';
    if (this.failureAuditWindows.size >= FAILURE_AUDIT_MAX_KEYS) {
      for (const [existingKey, window] of this.failureAuditWindows) {
        if (now - window.start >= FAILURE_AUDIT_WINDOW_MS) this.failureAuditWindows.delete(existingKey);
      }
    }
    let window = this.failureAuditWindows.get(key);
    if (!window || now - window.start >= FAILURE_AUDIT_WINDOW_MS) {
      if (!window && this.failureAuditWindows.size >= FAILURE_AUDIT_MAX_KEYS) return;
      window = { start: now, count: 0 };
      this.failureAuditWindows.set(key, window);
    }
    if (window.count >= FAILURE_AUDIT_LIMIT) return;
    window.count += 1;
    try {
      this.trail.log({
        actorName: 'OIDC SSO',
        action: 'auth.oidc.login.failure',
        target: 'oidc',
        result: 'failure',
        detail: `reason=${reason}`,
        ip,
      });
    } catch {
      // Authentication failures must still redirect cleanly even if auditing is unavailable.
    }
  }
}
