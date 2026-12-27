import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { AuthService, requireAuth } from '../server/auth';
import { AuditTrail } from '../server/audit/trail';
import { loadConfig } from '../server/config';
import { closeDatabase, openDatabase, type Db } from '../server/db';
import { AppError } from '../server/errors';
import { OidcService, loadOidcOptions, type OidcFailureReason, type OidcOptions } from '../server/oidc';
import { PERMISSIONS } from '../shared/permissions';
import type { SessionUser } from '../shared/types';

type SigningAlg = 'RS256' | 'RS384' | 'RS512' | 'ES256' | 'ES384' | 'ES512' | 'EdDSA';

interface SigningKey {
  alg: SigningAlg;
  kid: string;
  privateKey: KeyObject;
  jwk: Record<string, unknown>;
}

function makeSigningKey(alg: SigningAlg, kid: string): SigningKey {
  let privateKey: KeyObject;
  let publicKey: KeyObject;
  if (alg === 'RS256' || alg === 'RS384' || alg === 'RS512') {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
  } else if (alg === 'EdDSA') {
    const pair = generateKeyPairSync('ed25519');
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
  } else {
    const curve = alg === 'ES256' ? 'P-256' : alg === 'ES384' ? 'P-384' : 'P-521';
    const pair = generateKeyPairSync('ec', { namedCurve: curve });
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
  }
  const jwk = publicKey.export({ format: 'jwk' }) as unknown as Record<string, unknown>;
  return { alg, kid, privateKey, jwk: { ...jwk, kid, use: 'sig' } };
}

const KEYS = {
  rs256: makeSigningKey('RS256', 'rsa-256'),
  rs384: makeSigningKey('RS384', 'rsa-384'),
  rs512: makeSigningKey('RS512', 'rsa-512'),
  es256: makeSigningKey('ES256', 'ec-256'),
  es384: makeSigningKey('ES384', 'ec-384'),
  es512: makeSigningKey('ES512', 'ec-521'),
  eddsa: makeSigningKey('EdDSA', 'ed-25519'),
  rogue: makeSigningKey('RS256', 'rsa-256'),
  unknown: makeSigningKey('RS256', 'unpublished-key'),
};
const PUBLISHED_KEYS: Record<string, unknown>[] = [
  KEYS.rs256.jwk,
  KEYS.rs384.jwk,
  KEYS.rs512.jwk,
  KEYS.es256.jwk,
  KEYS.es384.jwk,
  KEYS.es512.jwk,
  KEYS.eddsa.jwk,
];

function signCompactJwt(key: SigningKey, header: Record<string, unknown>, payload: Record<string, unknown>): string {
  const encodedHeader = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'ascii');
  let signature: Buffer;
  if (key.alg === 'RS256') signature = cryptoSign('RSA-SHA256', signingInput, key.privateKey);
  else if (key.alg === 'RS384') signature = cryptoSign('RSA-SHA384', signingInput, key.privateKey);
  else if (key.alg === 'RS512') signature = cryptoSign('RSA-SHA512', signingInput, key.privateKey);
  else if (key.alg === 'ES256') signature = cryptoSign('SHA256', signingInput, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  else if (key.alg === 'ES384') signature = cryptoSign('SHA384', signingInput, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  else if (key.alg === 'ES512') signature = cryptoSign('SHA512', signingInput, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  else signature = cryptoSign(null, signingInput, key.privateKey);
  return `${encodedHeader}.${encodedPayload}.${signature.toString('base64url')}`;
}

interface ApprovalOverrides {
  claims?: Record<string, unknown>;
  signingKey?: SigningKey;
  header?: Record<string, unknown>;
  idTokenOverride?: string | ((defaultToken: string) => string);
  /** Undefined means the default Bearer value; null omits token_type entirely. */
  tokenType?: string | null;
  omitIdToken?: boolean;
}

interface PendingAuthorization {
  code: string;
  nonce: string;
  codeChallenge: string;
  redirectUri: string;
  clientId: string;
  signingKey: SigningKey;
  claims: Record<string, unknown>;
  header: Record<string, unknown>;
  idTokenOverride?: string | ((defaultToken: string) => string);
  tokenType?: string | null;
  omitIdToken: boolean;
}

interface TokenRequestRecord {
  code: string;
  codeVerifier: string;
  grantType: string;
  redirectUri: string;
  clientId: string;
  authorization: string | undefined;
  contentType: string | undefined;
  body: string;
}

type TokenBehavior = 'normal' | 'status500' | 'invalidJson' | 'oversize' | 'hang';

const PROVIDER_BODY_SENTINEL = 'SENTINEL_RAW_PROVIDER_BODY_9f3b';

interface FakeIdpOptions {
  clientId?: string;
  clientSecret?: string | null;
  jwksKeys?: Record<string, unknown>[];
}

class FakeIdp {
  readonly clientId: string;
  readonly clientSecret: string | null;
  jwksKeys: Record<string, unknown>[];
  activeSigningKey: SigningKey = KEYS.rs256;
  issuer = '';
  discoveryRequests = 0;
  jwksRequests = 0;
  tokenRequests: TokenRequestRecord[] = [];
  discoveryStatus = 200;
  discoveryRawBody: string | null = null;
  discoveryOverride: Record<string, unknown> = {};
  jwksStatus = 200;
  jwksRawBody: string | null = null;
  tokenBehavior: TokenBehavior = 'normal';
  private readonly pending = new Map<string, PendingAuthorization>();
  private server: Server | null = null;

  constructor(options: FakeIdpOptions = {}) {
    this.clientId = options.clientId ?? 'vantage-test-client';
    this.clientSecret = options.clientSecret === undefined ? 'test-client-secret' : options.clientSecret;
    this.jwksKeys = options.jwksKeys ?? PUBLISHED_KEYS;
  }

  async listen(): Promise<void> {
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch(() => {
        if (!res.headersSent) {
          res.statusCode = 500;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({ error: 'fake_idp_internal_error' }));
        } else {
          res.destroy();
        }
      });
    });
    this.server.listen(0, '127.0.0.1');
    await once(this.server, 'listening');
    this.issuer = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  async close(): Promise<void> {
    const server = this.server;
    this.server = null;
    if (!server) return;
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  approve(authorizeLocation: string, overrides: ApprovalOverrides = {}): { code: string; state: string; nonce: string } {
    const url = new URL(authorizeLocation);
    const state = url.searchParams.get('state') ?? '';
    const nonce = url.searchParams.get('nonce') ?? '';
    const codeChallenge = url.searchParams.get('code_challenge') ?? '';
    const code = `code-${randomBytes(16).toString('hex')}`;
    this.pending.set(code, {
      code,
      nonce,
      codeChallenge,
      redirectUri: url.searchParams.get('redirect_uri') ?? '',
      clientId: url.searchParams.get('client_id') ?? '',
      signingKey: overrides.signingKey ?? this.activeSigningKey,
      claims: overrides.claims ?? {},
      header: overrides.header ?? {},
      idTokenOverride: overrides.idTokenOverride,
      tokenType: overrides.tokenType,
      omitIdToken: overrides.omitIdToken ?? false,
    });
    return { code, state, nonce };
  }

  private json(res: ServerResponse, status: number, value: unknown): void {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(value));
  }

  private async readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      total += buffer.byteLength;
      if (total > 1024 * 1024) throw new Error('fake IdP request too large');
      chunks.push(buffer);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
    if (req.method === 'GET' && pathname === '/.well-known/openid-configuration') {
      this.discoveryRequests += 1;
      if (this.discoveryStatus !== 200) {
        this.json(res, this.discoveryStatus, { error: 'discovery_failed', detail: PROVIDER_BODY_SENTINEL });
        return;
      }
      if (this.discoveryRawBody !== null) {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(this.discoveryRawBody);
        return;
      }
      this.json(res, 200, {
        issuer: this.issuer,
        authorization_endpoint: `${this.issuer}/authorize`,
        token_endpoint: `${this.issuer}/token`,
        jwks_uri: `${this.issuer}/jwks`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'none'],
        ...this.discoveryOverride,
      });
      return;
    }
    if (req.method === 'GET' && pathname === '/jwks') {
      this.jwksRequests += 1;
      if (this.jwksStatus !== 200) {
        this.json(res, this.jwksStatus, { error: 'jwks_failed', detail: PROVIDER_BODY_SENTINEL });
        return;
      }
      if (this.jwksRawBody !== null) {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json');
        res.end(this.jwksRawBody);
        return;
      }
      this.json(res, 200, { keys: this.jwksKeys });
      return;
    }
    if (req.method === 'POST' && pathname === '/token') {
      const body = await this.readBody(req);
      this.handleToken(req, res, body);
      return;
    }
    this.json(res, 404, { error: 'not_found' });
  }

  private handleToken(req: IncomingMessage, res: ServerResponse, body: string): void {
    const form = new URLSearchParams(body);
    const authorization = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined;
    const contentType = typeof req.headers['content-type'] === 'string' ? req.headers['content-type'] : undefined;
    this.tokenRequests.push({
      code: form.get('code') ?? '',
      codeVerifier: form.get('code_verifier') ?? '',
      grantType: form.get('grant_type') ?? '',
      redirectUri: form.get('redirect_uri') ?? '',
      clientId: form.get('client_id') ?? '',
      authorization,
      contentType,
      body,
    });
    if (this.tokenBehavior === 'hang') return;
    if (this.tokenBehavior === 'status500') {
      this.json(res, 500, { error: 'server_error', detail: PROVIDER_BODY_SENTINEL });
      return;
    }
    if (this.tokenBehavior === 'invalidJson') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html');
      res.end(`<html>${PROVIDER_BODY_SENTINEL}</html>`);
      return;
    }
    if (this.tokenBehavior === 'oversize') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ id_token: 'A'.repeat(600 * 1024), detail: PROVIDER_BODY_SENTINEL }));
      return;
    }
    if (!contentType?.toLowerCase().startsWith('application/x-www-form-urlencoded')) {
      this.json(res, 400, { error: 'invalid_request' });
      return;
    }
    if (this.clientSecret !== null) {
      const expected = `Basic ${Buffer.from(`${this.clientId}:${this.clientSecret}`, 'utf8').toString('base64')}`;
      if (authorization !== expected) {
        this.json(res, 401, { error: 'invalid_client' });
        return;
      }
    } else if (authorization !== undefined) {
      this.json(res, 400, { error: 'unexpected_client_authentication' });
      return;
    }
    const code = form.get('code') ?? '';
    const pending = this.pending.get(code);
    if (!pending) {
      this.json(res, 400, { error: 'invalid_grant' });
      return;
    }
    if (
      form.get('grant_type') !== 'authorization_code' ||
      form.get('redirect_uri') !== pending.redirectUri ||
      form.get('client_id') !== this.clientId ||
      form.get('client_id') !== pending.clientId
    ) {
      this.json(res, 400, { error: 'invalid_request' });
      return;
    }
    const verifier = form.get('code_verifier') ?? '';
    const expectedChallenge = createHash('sha256').update(verifier, 'ascii').digest('base64url');
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || expectedChallenge !== pending.codeChallenge) {
      this.json(res, 400, { error: 'invalid_grant', detail: 'pkce' });
      return;
    }
    this.pending.delete(code);
    const nowSeconds = Math.floor(Date.now() / 1000);
    const claims: Record<string, unknown> = {
      iss: this.issuer,
      sub: 'alice-subject',
      aud: this.clientId,
      exp: nowSeconds + 300,
      iat: nowSeconds,
      nonce: pending.nonce,
      email: 'alice@example.com',
      email_verified: true,
      name: 'Alice Example',
      ...pending.claims,
    };
    const header: Record<string, unknown> = {
      typ: 'JWT',
      alg: pending.signingKey.alg,
      kid: pending.signingKey.kid,
      ...pending.header,
    };
    const defaultToken = signCompactJwt(pending.signingKey, header, claims);
    let idToken = defaultToken;
    if (pending.idTokenOverride !== undefined) {
      idToken = typeof pending.idTokenOverride === 'function' ? pending.idTokenOverride(defaultToken) : pending.idTokenOverride;
    }
    const tokenResponse: Record<string, unknown> = { access_token: 'opaque-access-token', expires_in: 300 };
    if (pending.tokenType !== null) tokenResponse.token_type = pending.tokenType ?? 'Bearer';
    if (!pending.omitIdToken) tokenResponse.id_token = idToken;
    this.json(res, 200, tokenResponse);
  }
}

interface OidcTestApp {
  base: string;
  db: Db;
  auth: AuthService;
  trail: AuditTrail;
  oidc: OidcService;
  options: OidcOptions;
  idp: FakeIdp;
  request(path: string, init?: RequestInit): Promise<HttpResult>;
  close(): Promise<void>;
}

interface HttpResult {
  status: number;
  headers: Headers;
  body: string;
  json: any;
}

async function closeHttpServer(server: Server): Promise<void> {
  server.closeAllConnections?.();
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function createOidcApp(
  idp: FakeIdp,
  envOverrides: Record<string, string | undefined> = {},
  configOverrides: Record<string, string | undefined> = {},
): Promise<OidcTestApp> {
  const app = express();
  app.disable('x-powered-by');
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const config = loadConfig({
    NODE_ENV: 'test',
    DB_PATH: ':memory:',
    DEMO_SIMULATION: 'false',
    DEMO_SEED_FLOWS: 'false',
    ...configOverrides,
  });
  const db = openDatabase(config);
  try {
    const auth = new AuthService(db, config);
    const trail = new AuditTrail(db);
    const env: Record<string, string | undefined> = {
      OIDC_ENABLED: 'true',
      OIDC_ISSUER_URL: idp.issuer,
      OIDC_CLIENT_ID: idp.clientId,
      OIDC_REDIRECT_URI: `${base}/api/auth/oidc/callback`,
      OIDC_ALLOW_HTTP: 'true',
      ...(idp.clientSecret !== null ? { OIDC_CLIENT_SECRET: idp.clientSecret } : {}),
      ...envOverrides,
    };
    const options = loadOidcOptions(env);
    const oidc = new OidcService(db, options, auth, trail);
    app.use(express.json({ limit: '1mb' }));
    app.use(cookieParser());
    app.use((req, _res, next) => {
      req.user = auth.resolveSession(req);
      next();
    });
    app.use('/api/auth/oidc', oidc.router());
    app.get('/api/auth/me', (req, res) => {
      res.json({ user: req.user ?? null });
    });
    app.get('/api/protected', requireAuth, (req, res) => {
      res.json({ ok: true, user: req.user });
    });
    app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
      if (error instanceof AppError) {
        res.status(error.status).json({ error: { code: error.code, message: error.message } });
        return;
      }
      res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'test internal error' } });
    });
    let closed = false;
    return {
      base,
      db,
      auth,
      trail,
      oidc,
      options,
      idp,
      request: async (path: string, init: RequestInit = {}): Promise<HttpResult> => {
        const response = await fetch(`${base}${path}`, { redirect: 'manual', ...init });
        const body = await response.text();
        let json: any;
        try {
          json = JSON.parse(body);
        } catch {
          json = undefined;
        }
        return { status: response.status, headers: response.headers, body, json };
      },
      close: async () => {
        if (closed) return;
        closed = true;
        await closeHttpServer(server);
        closeDatabase(db);
      },
    };
  } catch (error) {
    await closeHttpServer(server);
    closeDatabase(db);
    throw error;
  }
}

interface StartedLogin {
  response: HttpResult;
  authorizeUrl: URL;
  state: string;
  stateCookie: string;
  nonce: string;
  codeChallenge: string;
}

function cookiePair(raw: string): string {
  return raw.split(';', 1)[0] ?? '';
}

function cookieValue(raw: string): string {
  const pair = cookiePair(raw);
  return pair.slice(pair.indexOf('=') + 1);
}

async function startLogin(app: OidcTestApp): Promise<StartedLogin> {
  const response = await app.request('/api/auth/oidc/start');
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const location = response.headers.get('location');
  assert.ok(location, 'start must redirect to the authorization endpoint');
  const authorizeUrl = new URL(location);
  const rawCookie = response.headers.getSetCookie().find((cookie) => cookie.startsWith('vantage_oidc_state='));
  assert.ok(rawCookie, 'start must bind state to the browser with a transient cookie');
  assert.match(rawCookie, /HttpOnly/i);
  assert.match(rawCookie, /SameSite=Lax/i);
  assert.match(rawCookie, /Path=\/api\/auth\/oidc(?:;|$)/);
  assert.match(rawCookie, /Max-Age=600(?:;|$)/);
  const state = cookieValue(rawCookie);
  assert.equal(authorizeUrl.searchParams.get('state'), state);
  return {
    response,
    authorizeUrl,
    state,
    stateCookie: `vantage_oidc_state=${state}`,
    nonce: authorizeUrl.searchParams.get('nonce') ?? '',
    codeChallenge: authorizeUrl.searchParams.get('code_challenge') ?? '',
  };
}

function approveFor(app: OidcTestApp, idp: FakeIdp, start: StartedLogin, overrides: ApprovalOverrides = {}): { code: string; state: string; nonce: string } {
  const url = start.authorizeUrl;
  assert.equal(`${url.origin}${url.pathname}`, `${idp.issuer}/authorize`);
  assert.equal(url.searchParams.get('response_type'), 'code');
  assert.equal(url.searchParams.get('client_id'), app.options.clientId);
  assert.equal(url.searchParams.get('redirect_uri'), app.options.redirectUri);
  assert.equal(url.searchParams.get('scope'), app.options.scopes);
  assert.equal(url.searchParams.get('state'), start.state);
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('prompt'), null);
  assert.match(start.codeChallenge, /^[A-Za-z0-9_-]{43}$/);
  assert.match(start.nonce, /^[A-Za-z0-9_-]{43}$/);
  return idp.approve(url.toString(), overrides);
}

async function callbackRequest(
  app: OidcTestApp,
  params: { code?: string; state?: string; error?: string },
  cookie?: string,
): Promise<HttpResult> {
  const query = new URLSearchParams();
  if (params.code !== undefined) query.set('code', params.code);
  if (params.state !== undefined) query.set('state', params.state);
  if (params.error !== undefined) query.set('error', params.error);
  const headers: Record<string, string> = {};
  if (cookie) headers.Cookie = cookie;
  return app.request(`/api/auth/oidc/callback?${query.toString()}`, { headers });
}

interface SuccessfulLogin {
  start: StartedLogin;
  issued: { code: string; state: string; nonce: string };
  response: HttpResult;
  sessionCookie: string;
}

async function loginWithIdp(app: OidcTestApp, idp: FakeIdp, overrides: ApprovalOverrides = {}): Promise<SuccessfulLogin> {
  const start = await startLogin(app);
  const issued = approveFor(app, idp, start, overrides);
  const response = await callbackRequest(app, { code: issued.code, state: start.state }, start.stateCookie);
  assertSuccessfulCallback(response);
  const sessionCookie = extractSessionCookie(response);
  return { start, issued, response, sessionCookie };
}

function assertFailureRedirect(response: HttpResult, reason: OidcFailureReason, expectClearedStateCookie = true): void {
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), `/login?sso_error=oidc_failed&reason=${reason}`);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const cookies = response.headers.getSetCookie();
  if (expectClearedStateCookie) {
    assert.ok(
      cookies.some((cookie) => cookie.startsWith('vantage_oidc_state=;')),
      'callback must clear the transient state cookie',
    );
  }
  assert.ok(
    !cookies.some((cookie) => /^vantage_session=[^;]+/.test(cookie)),
    'failed callback must not issue a session cookie',
  );
}

function assertSuccessfulCallback(response: HttpResult, expectedLocation = '/'): void {
  assert.equal(response.status, 302, `expected successful redirect, got ${response.status} ${response.body}`);
  assert.equal(response.headers.get('location'), expectedLocation);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const raw = response.headers.getSetCookie().find((cookie) => cookie.startsWith('vantage_session='));
  assert.ok(raw, 'successful callback must set the session cookie');
  assert.match(raw, /HttpOnly/i);
  assert.match(raw, /SameSite=Strict/i);
  assert.match(raw, /Path=\/api(?:;|$)/);
  assert.match(cookieValue(raw), /^[A-Za-z0-9_-]{40,}$/);
  const cleared = response.headers.getSetCookie().find((cookie) => cookie.startsWith('vantage_oidc_state='));
  assert.ok(cleared, 'successful callback must clear the transient state cookie');
  assert.equal(cookieValue(cleared), '');
}

function extractSessionCookie(response: HttpResult): string {
  const raw = response.headers.getSetCookie().find((cookie) => cookie.startsWith('vantage_session='));
  assert.ok(raw, 'expected a session cookie');
  return cookiePair(raw);
}

function countRows(db: Db, table: 'users' | 'oidc_identities' | 'sessions' | 'user_permissions', where = ''): number {
  const row = db.prepare(`SELECT COUNT(*) AS n FROM ${table} ${where}`).get() as { n: number };
  return Number(row.n);
}

function attemptedLogin(app: OidcTestApp, idp: FakeIdp, overrides: ApprovalOverrides = {}): Promise<HttpResult> {
  return (async () => {
    const start = await startLogin(app);
    const issued = approveFor(app, idp, start, overrides);
    return callbackRequest(app, { code: issued.code, state: start.state }, start.stateCookie);
  })();
}

test('OIDC options: disabled defaults, required fields and static validation', () => {
  const defaults = loadOidcOptions({});
  assert.deepEqual(defaults, {
    enabled: false,
    issuer: '',
    authorizationEndpoint: '',
    tokenEndpoint: '',
    jwksUri: '',
    clientId: '',
    clientSecret: null,
    redirectUri: '',
    scopes: 'openid profile email',
    label: '企业 SSO',
    allowedEmailDomains: [],
    autoProvision: true,
    defaultRole: 'viewer',
    adminEmails: [],
    adminGroups: [],
    groupClaim: 'groups',
    requireEmailVerified: true,
    postLoginPath: '/',
    allowHttp: false,
    timeoutMs: 8000,
  });
  assert.deepEqual(loadOidcOptions({ OIDC_ENABLED: 'false', OIDC_ISSUER_URL: 'http://unused', OIDC_CLIENT_ID: 'x' }), defaults);

  const base = {
    OIDC_ENABLED: 'true',
    OIDC_ISSUER_URL: 'https://idp.example.com/realms/main',
    OIDC_CLIENT_ID: 'vantage-client',
    OIDC_REDIRECT_URI: 'https://console.example.com/api/auth/oidc/callback',
  };
  for (const missing of ['OIDC_ISSUER_URL', 'OIDC_CLIENT_ID', 'OIDC_REDIRECT_URI']) {
    const env = { ...base, [missing]: '' };
    assert.throws(() => loadOidcOptions(env), new RegExp(missing));
  }

  const full = loadOidcOptions({
    ...base,
    OIDC_ISSUER_URL: 'https://idp.example.com/realms/main',
    OIDC_CLIENT_SECRET: '  client-secret-value  ',
    OIDC_SCOPES: 'openid email groups',
    OIDC_PROVIDER_LABEL: 'Corp SSO',
    OIDC_ALLOWED_EMAIL_DOMAINS: ' Example.COM, corp.example.org ,,example.com',
    OIDC_AUTO_PROVISION: 'false',
    OIDC_DEFAULT_ROLE: 'OPERATOR',
    OIDC_ADMIN_EMAILS: 'Admin@Example.com, ops@example.com',
    OIDC_ADMIN_GROUPS: 'sre-admins, netops',
    OIDC_GROUP_CLAIM: 'roles',
    OIDC_REQUIRE_EMAIL_VERIFIED: 'false',
    OIDC_POST_LOGIN_PATH: '/overview?tab=1',
    OIDC_TIMEOUT_MS: '999999',
  });
  assert.equal(full.enabled, true);
  assert.equal(full.issuer, 'https://idp.example.com/realms/main');
  assert.equal(full.clientId, 'vantage-client');
  assert.equal(full.clientSecret, 'client-secret-value');
  assert.equal(full.redirectUri, 'https://console.example.com/api/auth/oidc/callback');
  assert.equal(full.scopes, 'openid email groups');
  assert.equal(full.label, 'Corp SSO');
  assert.deepEqual(full.allowedEmailDomains, ['example.com', 'corp.example.org']);
  assert.equal(full.autoProvision, false);
  assert.equal(full.defaultRole, 'operator');
  assert.deepEqual(full.adminEmails, ['admin@example.com', 'ops@example.com']);
  assert.deepEqual(full.adminGroups, ['sre-admins', 'netops']);
  assert.equal(full.groupClaim, 'roles');
  assert.equal(full.requireEmailVerified, false);
  assert.equal(full.postLoginPath, '/overview?tab=1');
  assert.equal(full.timeoutMs, 30000);
  assert.equal(loadOidcOptions({ ...base, OIDC_CLIENT_SECRET: '', OIDC_TIMEOUT_MS: '10' }).clientSecret, null);
  assert.equal(loadOidcOptions({ ...base, OIDC_TIMEOUT_MS: '1' }).timeoutMs, 1000);
  assert.equal(loadOidcOptions({ ...base, OIDC_TIMEOUT_MS: 'not-a-number' }).timeoutMs, 8000);
  assert.equal(loadOidcOptions({ ...base, OIDC_TIMEOUT_MS: '4321' }).timeoutMs, 4321);

  for (const issuer of ['http://idp.example.com', 'ftp://idp.example.com', 'not-a-url', 'https://user:pass@idp.example.com', 'https://idp.example.com?x=1', 'https://idp.example.com/#frag']) {
    assert.throws(() => loadOidcOptions({ ...base, OIDC_ISSUER_URL: issuer }), /OIDC_ISSUER_URL/);
  }
  assert.equal(loadOidcOptions({ ...base, OIDC_ISSUER_URL: 'http://127.0.0.1:8080', OIDC_ALLOW_HTTP: 'true', OIDC_REDIRECT_URI: 'http://127.0.0.1:3000/api/auth/oidc/callback' }).issuer, 'http://127.0.0.1:8080');

  for (const redirect of ['http://dash.example.com/api/auth/oidc/callback', '/relative/callback', 'javascript:alert(1)', 'https://dash.example.com/cb#frag', 'https://user:pass@dash.example.com/cb']) {
    assert.throws(() => loadOidcOptions({ ...base, OIDC_REDIRECT_URI: redirect }), /OIDC_REDIRECT_URI/);
  }
  for (const loopback of ['http://127.0.0.1:3000/api/auth/oidc/callback', 'http://localhost:3000/callback', 'http://[::1]:3000/callback']) {
    assert.equal(loadOidcOptions({ ...base, OIDC_REDIRECT_URI: loopback }).redirectUri, loopback);
  }
  assert.equal(loadOidcOptions({ ...base, OIDC_REDIRECT_URI: 'http://dash.example.com/cb', OIDC_ALLOW_HTTP: 'true' }).redirectUri, 'http://dash.example.com/cb');

  for (const badClient of ['bad\nclient', 'bad\u0000client', 'bad\u007fclient']) {
    assert.throws(() => loadOidcOptions({ ...base, OIDC_CLIENT_ID: badClient }), /OIDC_CLIENT_ID/);
  }
  assert.throws(() => loadOidcOptions({ ...base, OIDC_DEFAULT_ROLE: 'root' }), /OIDC_DEFAULT_ROLE/);
  assert.equal(loadOidcOptions({ ...base, OIDC_DEFAULT_ROLE: '' }).defaultRole, 'viewer');
  for (const badPath of ['overview', '//evil.example', '/\\evil.example', '/foo\\bar', '/ok\r\nLocation: https://evil.example', '/ok\u0000']) {
    assert.throws(() => loadOidcOptions({ ...base, OIDC_POST_LOGIN_PATH: badPath }), /OIDC_POST_LOGIN_PATH/);
  }
  assert.equal(loadOidcOptions({ ...base, OIDC_POST_LOGIN_PATH: '' }).postLoginPath, '/');
  assert.equal(loadOidcOptions({ ...base, OIDC_ENABLED: 'TRUE', OIDC_AUTO_PROVISION: '0', OIDC_REQUIRE_EMAIL_VERIFIED: 'off' }).autoProvision, false);
});

test('OIDC login: discovery, PKCE S256, Basic token exchange, RS256 verification and viewer provisioning', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const status = await app.request('/api/auth/oidc/status');
    assert.equal(status.status, 200);
    assert.deepEqual(status.json, { enabled: true, label: '企业 SSO' });
    assert.equal(status.body.includes(idp.issuer), false);
    assert.equal(status.body.includes(app.options.clientId), false);
    assert.equal(status.body.includes('secret'), false);
    assert.equal(idp.discoveryRequests, 0, '/status must not trigger network discovery');

    const start = await startLogin(app);
    assert.equal(idp.discoveryRequests, 1);
    assert.equal(start.response.headers.get('pragma'), 'no-cache');
    assert.equal(start.authorizeUrl.searchParams.get('response_type'), 'code');
    assert.equal(start.authorizeUrl.searchParams.get('client_id'), app.options.clientId);
    assert.equal(start.authorizeUrl.searchParams.get('redirect_uri'), app.options.redirectUri);
    assert.equal(start.authorizeUrl.searchParams.get('scope'), 'openid profile email');
    assert.equal(start.authorizeUrl.searchParams.get('code_challenge_method'), 'S256');
    assert.match(start.state, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(start.response.headers.getSetCookie().some((cookie) => /;\s*Secure/i.test(cookie)), false);

    const issued = approveFor(app, idp, start, {
      claims: {
        sub: 'alice-subject',
        email: '  Alice@Example.COM  ',
        email_verified: true,
        name: '  Alice   Zhang  ',
        preferred_username: 'alice-preferred',
      },
    });
    const callback = await callbackRequest(app, { code: issued.code, state: issued.state }, start.stateCookie);
    assertSuccessfulCallback(callback);
    const sessionCookie = extractSessionCookie(callback);

    assert.equal(idp.tokenRequests.length, 1);
    const tokenRequest = idp.tokenRequests[0]!;
    assert.equal(tokenRequest.grantType, 'authorization_code');
    assert.equal(tokenRequest.code, issued.code);
    assert.equal(tokenRequest.redirectUri, app.options.redirectUri);
    assert.equal(tokenRequest.clientId, app.options.clientId);
    assert.equal(tokenRequest.codeVerifier.length, 64);
    assert.match(tokenRequest.codeVerifier, /^[A-Za-z0-9_-]{64}$/);
    assert.equal(createHash('sha256').update(tokenRequest.codeVerifier, 'ascii').digest('base64url'), start.codeChallenge);
    assert.equal(tokenRequest.authorization, `Basic ${Buffer.from(`${idp.clientId}:${idp.clientSecret}`).toString('base64')}`);
    assert.match(tokenRequest.contentType ?? '', /^application\/x-www-form-urlencoded/);
    assert.equal(idp.jwksRequests, 1);

    const expectedUsername = `oidc_${createHash('sha256').update(`${idp.issuer}\nalice-subject`, 'utf8').digest('hex').slice(0, 16)}`;
    const user = app.db.prepare('SELECT * FROM users').get() as Record<string, any>;
    assert.equal(user.username, expectedUsername);
    assert.match(user.username, /^oidc_[0-9a-f]{16}$/);
    assert.equal(user.display_name, 'Alice Zhang');
    assert.equal(user.role, 'viewer');
    assert.equal(user.enabled, 1);
    assert.match(user.password_hash, /^oidc\$[0-9a-f]{64}$/);
    assert.equal(typeof user.created_at, 'number');
    assert.equal(typeof user.updated_at, 'number');
    assert.equal(countRows(app.db, 'users'), 1);
    assert.equal(countRows(app.db, 'user_permissions'), 0);
    assert.equal(app.auth.verifyCredentials(user.username, user.password_hash), null);
    assert.equal(app.auth.verifyCredentials(user.username, 'admin'), null);

    const identity = app.db.prepare('SELECT * FROM oidc_identities').get() as Record<string, any>;
    assert.equal(identity.subject, 'alice-subject');
    assert.equal(identity.issuer, idp.issuer);
    assert.equal(identity.user_id, user.id);
    assert.equal(identity.email, 'alice@example.com');
    assert.equal(identity.created_at, user.created_at);
    assert.equal(identity.last_login_at, user.created_at);

    const me = await app.request('/api/auth/me', { headers: { Cookie: sessionCookie } });
    assert.equal(me.status, 200);
    assert.equal(me.json.user.id, user.id);
    assert.equal(me.json.user.username, user.username);
    assert.equal(me.json.user.displayName, 'Alice Zhang');
    assert.equal(me.json.user.role, 'viewer');
    assert.equal(me.json.user.enabled, true);
    assert.deepEqual(me.json.user.permissions, []);
    assert.equal(me.json.user.mfaEnabled, false);
    assert.equal(me.json.user.password_hash, undefined);
    const protectedResponse = await app.request('/api/protected', { headers: { Cookie: sessionCookie } });
    assert.equal(protectedResponse.status, 200);
    assert.equal(protectedResponse.json.user.id, user.id);

    const audit = app.db.prepare('SELECT * FROM audit_log').all() as Record<string, any>[];
    assert.equal(audit.length, 1);
    assert.equal(audit[0]!.action, 'auth.oidc.login.success');
    assert.equal(audit[0]!.result, 'success');
    assert.equal(audit[0]!.actor_id, user.id);
    assert.equal(audit[0]!.actor_name, 'Alice Zhang');
    assert.equal(audit[0]!.target, user.username);
    assert.equal(audit[0]!.detail, `issuer=127.0.0.1:${(new URL(idp.issuer)).port}`);
    assert.equal(JSON.stringify(audit[0]).includes('opaque-access-token'), false);

    const sessionsBefore = countRows(app.db, 'sessions');
    const replay = await callbackRequest(app, { code: issued.code, state: issued.state }, start.stateCookie);
    assertFailureRedirect(replay, 'state_invalid');
    assert.equal(countRows(app.db, 'sessions'), sessionsBefore);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC relogin: linked identity updates email/login time but keeps local role, display name and grants', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp, { OIDC_ADMIN_EMAILS: 'boss@example.com', OIDC_ADMIN_GROUPS: 'sre-admins' });
  try {
    const first = await loginWithIdp(app, idp, {
      claims: { sub: 'bob-subject', email: 'bob@example.com', name: 'Bob Old', groups: ['users'] },
    });
    const original = app.db.prepare('SELECT id, username, role, display_name FROM users').get() as Record<string, any>;
    assert.equal(original.role, 'viewer');
    assert.equal(original.display_name, 'Bob Old');

    app.db.prepare("UPDATE users SET role = 'operator', display_name = 'Local Bob', updated_at = 222 WHERE id = ?").run(original.id);
    app.db.prepare("INSERT INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, 'changes.apply', NULL, 222)").run(original.id);
    app.db.prepare('UPDATE oidc_identities SET last_login_at = 111 WHERE user_id = ?').run(original.id);
    const before = app.db.prepare('SELECT created_at FROM oidc_identities WHERE user_id = ?').get(original.id) as { created_at: number };

    // This email and group would grant admin on first provisioning; an established identity must keep its local role.
    const second = await loginWithIdp(app, idp, {
      claims: { sub: 'bob-subject', email: 'BOSS@Example.com', name: 'Bob New', groups: ['sre-admins'] },
    });
    assert.notEqual(second.sessionCookie, first.sessionCookie);
    assert.equal(countRows(app.db, 'users'), 1);
    assert.equal(countRows(app.db, 'oidc_identities'), 1);
    const updated = app.db.prepare('SELECT id, username, role, display_name, updated_at FROM users WHERE id = ?').get(original.id) as Record<string, any>;
    assert.equal(updated.id, original.id);
    assert.equal(updated.username, original.username);
    assert.equal(updated.role, 'operator');
    assert.equal(updated.display_name, 'Local Bob');
    assert.equal(updated.updated_at, 222);
    const identity = app.db.prepare('SELECT * FROM oidc_identities WHERE user_id = ?').get(original.id) as Record<string, any>;
    assert.equal(identity.email, 'boss@example.com');
    assert.equal(identity.created_at, before.created_at);
    assert.ok(identity.last_login_at > 111);

    const me = await app.request('/api/auth/me', { headers: { Cookie: second.sessionCookie } });
    assert.equal(me.json.user.id, original.id);
    assert.equal(me.json.user.role, 'operator');
    assert.equal(me.json.user.displayName, 'Local Bob');
    assert.deepEqual(me.json.user.permissions, ['changes.apply']);
    const successAudits = app.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'auth.oidc.login.success'").get() as { n: number };
    assert.equal(Number(successAudits.n), 2);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC provisioning: admin email/group mapping, custom group claim, string groups and default role', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp, {
    OIDC_ADMIN_EMAILS: 'Root@Example.com, second-admin@example.com',
    OIDC_ADMIN_GROUPS: 'sre-admins, netops',
    OIDC_GROUP_CLAIM: 'roles',
    OIDC_DEFAULT_ROLE: 'operator',
  });
  try {
    await loginWithIdp(app, idp, {
      claims: { sub: 'email-admin', email: 'ROOT@example.com', name: undefined, preferred_username: 'root-user', roles: ['viewers'] },
    });
    await loginWithIdp(app, idp, {
      claims: { sub: 'array-admin', email: 'dev1@example.com', name: '群组管理员', roles: ['viewers', 'sre-admins'] },
    });
    await loginWithIdp(app, idp, {
      claims: { sub: 'string-admin', email: 'ops@example.com', name: undefined, preferred_username: undefined, roles: 'viewers, netops' },
    });
    await loginWithIdp(app, idp, {
      // The default `groups` claim is ignored because OIDC_GROUP_CLAIM is `roles`.
      claims: { sub: 'default-operator', email: 'dev2@example.com', name: undefined, preferred_username: undefined, groups: ['sre-admins'], roles: 'viewers' },
    });

    const rows = app.db.prepare('SELECT username, role, display_name, password_hash FROM users ORDER BY id').all() as Record<string, any>[];
    assert.deepEqual(rows.map((row) => row.role), ['admin', 'admin', 'admin', 'operator']);
    assert.equal(rows[0]!.display_name, 'root-user');
    assert.equal(rows[1]!.display_name, '群组管理员');
    assert.equal(rows[2]!.display_name, 'ops@example.com');
    assert.equal(rows[3]!.display_name, 'dev2@example.com');
    for (const row of rows) assert.match(row.password_hash, /^oidc\$[0-9a-f]{64}$/);

    const admins = app.db.prepare("SELECT id FROM users WHERE role = 'admin' ORDER BY id").all() as { id: number }[];
    assert.equal(admins.length, 3);
    const adminPermissions = app.db.prepare("SELECT COUNT(*) AS n FROM user_permissions WHERE user_id = ?").get(admins[0]!.id) as { n: number };
    assert.equal(Number(adminPermissions.n), 0, 'admin permissions are implicit and not stored');
    const operator = rows[3]!;
    const operatorRow = app.db.prepare('SELECT id FROM users WHERE username = ?').get(operator.username) as { id: number };
    const operatorPermissions = app.db.prepare('SELECT permission FROM user_permissions WHERE user_id = ?').all(operatorRow.id) as { permission: string }[];
    assert.deepEqual(operatorPermissions.map((row) => row.permission), ['containers.managed.operate']);

    const emailAdminSession = await loginWithIdp(app, idp, {
      claims: { sub: 'email-admin', email: 'root@example.com', roles: [] },
    });
    const me = await app.request('/api/auth/me', { headers: { Cookie: emailAdminSession.sessionCookie } });
    assert.equal(me.json.user.role, 'admin');
    assert.deepEqual(me.json.user.permissions, [...PERMISSIONS]);
    assert.equal(countRows(app.db, 'users'), 4, 'relogin must not create a second account');
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC identity policy: email domain allowlist, verified boolean and bounded sanitized failure audits', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp, {
    OIDC_ALLOWED_EMAIL_DOMAINS: 'Example.COM, corp.example',
    OIDC_ADMIN_EMAILS: 'admin@example.com',
  });
  try {
    const rejectedClaims: Record<string, unknown>[] = [
      { email: 'user@evil.example', email_verified: true },
      { email: 'user@sub.example.com', email_verified: true },
      { email: 'user@example.com', email_verified: false },
      { email: 'user@example.com', email_verified: 'true' },
      { email: undefined, email_verified: true },
      { email: 'not-an-email', email_verified: true },
    ];
    for (let i = 0; i < rejectedClaims.length; i += 1) {
      const response = await attemptedLogin(app, idp, { claims: { sub: `rejected-${i}`, ...rejectedClaims[i] } });
      assertFailureRedirect(response, 'email_not_allowed');
      assert.equal(response.headers.get('location')?.includes('evil.example'), false);
    }
    assert.equal(countRows(app.db, 'users'), 0);
    assert.equal(countRows(app.db, 'oidc_identities'), 0);
    assert.equal(countRows(app.db, 'sessions'), 0);

    const failures = app.db.prepare("SELECT * FROM audit_log WHERE action = 'auth.oidc.login.failure' ORDER BY id").all() as Record<string, any>[];
    assert.equal(failures.length, 5, 'failure auditing is bounded per source and minute');
    for (const failure of failures) {
      assert.equal(failure.result, 'failure');
      assert.equal(failure.target, 'oidc');
      assert.equal(failure.detail, 'reason=email_not_allowed');
      assert.equal(failure.ip, '127.0.0.1');
      assert.equal(JSON.stringify(failure).includes('evil.example'), false);
      assert.equal(JSON.stringify(failure).includes('user@'), false);
    }

    const success = await loginWithIdp(app, idp, {
      claims: { sub: 'allowed-user', email: '  Some.User@EXAMPLE.com ', email_verified: true, name: 'Allowed User' },
    });
    assertSuccessfulCallback(success.response);
    const identity = app.db.prepare('SELECT email FROM oidc_identities WHERE subject = ?').get('allowed-user') as { email: string };
    assert.equal(identity.email, 'some.user@example.com');
    const user = app.db.prepare('SELECT role FROM users').get() as { role: string };
    assert.equal(user.role, 'viewer');
    const auditCount = app.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'auth.oidc.login.success'").get() as { n: number };
    assert.equal(Number(auditCount.n), 1);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC provisioning: autoProvision=false denies new users but allows an already linked identity', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const first = await loginWithIdp(app, idp, { claims: { sub: 'existing-subject', email: 'existing@example.com' } });
    assertSuccessfulCallback(first.response);
    assert.equal(countRows(app.db, 'users'), 1);
    app.options.autoProvision = false;

    const denied = await attemptedLogin(app, idp, { claims: { sub: 'brand-new-subject', email: 'new@example.com' } });
    assertFailureRedirect(denied, 'provision_denied');
    assert.equal(countRows(app.db, 'users'), 1);
    assert.equal(countRows(app.db, 'oidc_identities'), 1);
    assert.equal(countRows(app.db, 'sessions'), 1);

    const relogin = await loginWithIdp(app, idp, { claims: { sub: 'existing-subject', email: 'existing2@example.com' } });
    assertSuccessfulCallback(relogin.response);
    assert.equal(countRows(app.db, 'users'), 1);
    assert.equal(countRows(app.db, 'sessions'), 2);
    const identity = app.db.prepare('SELECT email FROM oidc_identities WHERE subject = ?').get('existing-subject') as { email: string };
    assert.equal(identity.email, 'existing2@example.com');
    const failure = app.db.prepare("SELECT * FROM audit_log WHERE action = 'auth.oidc.login.failure'").get() as Record<string, any>;
    assert.equal(failure.detail, 'reason=provision_denied');
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC provisioning: a disabled linked user is rejected with account_disabled', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const first = await loginWithIdp(app, idp, { claims: { sub: 'disabled-subject', email: 'disabled@example.com' } });
    assertSuccessfulCallback(first.response);
    const user = app.db.prepare('SELECT id FROM users').get() as { id: number };
    app.db.prepare('UPDATE users SET enabled = 0 WHERE id = ?').run(user.id);
    app.db.prepare('UPDATE oidc_identities SET last_login_at = 111 WHERE user_id = ?').run(user.id);
    const sessionsBefore = countRows(app.db, 'sessions');

    const blocked = await attemptedLogin(app, idp, { claims: { sub: 'disabled-subject', email: 'disabled@example.com' } });
    assertFailureRedirect(blocked, 'account_disabled');
    assert.equal(countRows(app.db, 'sessions'), sessionsBefore);
    assert.equal(countRows(app.db, 'users'), 1);
    const identity = app.db.prepare('SELECT last_login_at FROM oidc_identities WHERE user_id = ?').get(user.id) as { last_login_at: number };
    assert.equal(identity.last_login_at, 111);
    const failure = app.db.prepare("SELECT * FROM audit_log WHERE action = 'auth.oidc.login.failure'").get() as Record<string, any>;
    assert.equal(failure.detail, 'reason=account_disabled');
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC ID token validation: signature, nonce, issuer, audience, expiry, nbf, iat and algorithm checks', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const nowSeconds = Math.floor(Date.now() / 1000);
    const cases: { name: string; overrides: ApprovalOverrides }[] = [
      { name: 'signature by an unpublished key with the published kid', overrides: { signingKey: KEYS.rogue } },
      { name: 'wrong nonce', overrides: { claims: { nonce: 'not-the-issued-nonce' } } },
      { name: 'missing nonce', overrides: { claims: { nonce: undefined } } },
      { name: 'wrong issuer', overrides: { claims: { iss: 'https://issuer.evil.example' } } },
      { name: 'wrong audience', overrides: { claims: { aud: 'another-client' } } },
      { name: 'expired beyond skew', overrides: { claims: { exp: nowSeconds - 3600 } } },
      { name: 'expiry as a string', overrides: { claims: { exp: String(nowSeconds + 3600) } } },
      { name: 'nbf in the future', overrides: { claims: { nbf: nowSeconds + 3600 } } },
      { name: 'iat in the future beyond skew', overrides: { claims: { iat: nowSeconds + 3600 } } },
      { name: 'missing iat', overrides: { claims: { iat: undefined } } },
      { name: 'alg=none', overrides: { header: { alg: 'none' } } },
      { name: 'HMAC algorithm confusion', overrides: { header: { alg: 'HS256' } } },
      { name: 'unknown kid', overrides: { header: { kid: 'not-published' } } },
      { name: 'multiple audiences without azp', overrides: { claims: { aud: [idp.clientId, 'another-client'] } } },
      { name: 'wrong azp', overrides: { claims: { aud: [idp.clientId, 'another-client'], azp: 'another-client' } } },
      { name: 'missing subject', overrides: { claims: { sub: undefined } } },
      { name: 'oversized subject', overrides: { claims: { sub: 's'.repeat(256) } } },
    ];
    for (const entry of cases) {
      const response = await attemptedLogin(app, idp, { ...entry.overrides, claims: { sub: 'validation-subject', ...(entry.overrides.claims ?? {}) } });
      assertFailureRedirect(response, 'id_token_invalid');
    }
    // A failed signature check must not have persisted any identity or session.
    assert.equal(countRows(app.db, 'users'), 0);
    assert.equal(countRows(app.db, 'oidc_identities'), 0);
    assert.equal(countRows(app.db, 'sessions'), 0);
    const failures = app.db.prepare("SELECT * FROM audit_log WHERE action = 'auth.oidc.login.failure'").all() as Record<string, any>[];
    assert.equal(failures.length, 5);
    for (const failure of failures) assert.equal(failure.detail, 'reason=id_token_invalid');

    // Legitimate multi-audience tokens with matching azp and tokens slightly inside the clock skew remain accepted.
    const multiAudience = await loginWithIdp(app, idp, {
      claims: { sub: 'multi-audience', aud: [idp.clientId, 'another-client'], azp: idp.clientId },
    });
    assertSuccessfulCallback(multiAudience.response);
    const skewed = await loginWithIdp(app, idp, {
      claims: { sub: 'clock-skew', exp: nowSeconds - 5, iat: nowSeconds + 30, nbf: nowSeconds + 30 },
    });
    assertSuccessfulCallback(skewed.response);
    assert.equal(countRows(app.db, 'users'), 2);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC token exchange: failures are classified safely and provider bodies or tokens never leak', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const attempts: { behavior: TokenBehavior; overrides?: ApprovalOverrides }[] = [
      { behavior: 'status500' },
      { behavior: 'invalidJson' },
      { behavior: 'oversize' },
      { behavior: 'normal', overrides: { tokenType: 'MAC' } },
      { behavior: 'normal', overrides: { omitIdToken: true } },
    ];
    for (const attempt of attempts) {
      idp.tokenBehavior = attempt.behavior;
      const response = await attemptedLogin(app, idp, attempt.overrides ?? {});
      assertFailureRedirect(response, 'token_exchange_failed');
      assert.equal(response.headers.get('location')?.includes('SENTINEL'), false);
      assert.equal(response.headers.get('location')?.includes('opaque-access-token'), false);
      assert.equal(countRows(app.db, 'sessions'), 0);
    }
    assert.equal(idp.tokenRequests.length, 5);
    const audits = app.db.prepare('SELECT * FROM audit_log ORDER BY id').all() as Record<string, any>[];
    assert.equal(audits.length, 5);
    for (const audit of audits) {
      assert.equal(audit.action, 'auth.oidc.login.failure');
      assert.equal(audit.detail, 'reason=token_exchange_failed');
      const serialized = JSON.stringify(audit);
      assert.equal(serialized.includes(PROVIDER_BODY_SENTINEL), false);
      assert.equal(serialized.includes('opaque-access-token'), false);
    }
    assert.equal(countRows(app.db, 'users'), 0);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC callback: state must match the initiating browser cookie, is single-use, and expires', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    // Missing cookie with a valid query state is rejected.
    const startA = await startLogin(app);
    const issuedA = approveFor(app, idp, startA);
    const noCookie = await callbackRequest(app, { code: issuedA.code, state: startA.state });
    assertFailureRedirect(noCookie, 'state_invalid');

    // A different browser cookie cannot redeem the state, nor consume the legitimate pending transaction.
    const wrongCookie = await callbackRequest(
      app,
      { code: issuedA.code, state: startA.state },
      `vantage_oidc_state=${'A'.repeat(43)}`,
    );
    assertFailureRedirect(wrongCookie, 'state_invalid');
    assert.equal(idp.tokenRequests.length, 0, 'state failures must happen before any network call');

    // The legitimate browser can still finish the original flow once, then the state is gone.
    const legit = await callbackRequest(app, { code: issuedA.code, state: startA.state }, startA.stateCookie);
    assertSuccessfulCallback(legit);
    assert.equal(idp.tokenRequests.length, 1);
    const replay = await callbackRequest(app, { code: issuedA.code, state: startA.state }, startA.stateCookie);
    assertFailureRedirect(replay, 'state_invalid');
    assert.equal(idp.tokenRequests.length, 1);

    // Unknown state with a matching arbitrary cookie.
    const unknown = await callbackRequest(app, { code: 'code-x', state: 'unknown-state-value' }, 'vantage_oidc_state=unknown-state-value');
    assertFailureRedirect(unknown, 'state_invalid');

    // Expired transaction is consumed and rejected without calling the token endpoint.
    const startExpired = await startLogin(app);
    const issuedExpired = approveFor(app, idp, startExpired);
    const transactions = (app.oidc as unknown as { transactions: Map<string, { expiresAt: number }> }).transactions;
    const key = createHash('sha256').update(startExpired.state, 'utf8').digest('hex');
    const pending = transactions.get(key);
    assert.ok(pending);
    pending.expiresAt = Date.now() - 1;
    const expired = await callbackRequest(app, { code: issuedExpired.code, state: startExpired.state }, startExpired.stateCookie);
    assertFailureRedirect(expired, 'state_invalid');
    assert.equal(transactions.has(key), false);
    assert.equal(idp.tokenRequests.length, 1);

    // Provider error responses are sanitized and also consume the transaction.
    const startError = await startLogin(app);
    const providerError = await callbackRequest(
      app,
      { state: startError.state, error: 'access_denied' },
      startError.stateCookie,
    );
    assertFailureRedirect(providerError, 'provider_unavailable');
    assert.equal(providerError.body.includes('access_denied'), false);
    assert.equal(providerError.headers.get('location')?.includes('access_denied'), false);
    const errorAudits = app.db.prepare("SELECT * FROM audit_log WHERE action = 'auth.oidc.login.failure'").all() as Record<string, any>[];
    assert.ok(errorAudits.length <= 5, 'failure audits stay bounded for this source');
    for (const audit of errorAudits) assert.equal(JSON.stringify(audit).includes('access_denied'), false);

    // A valid state/cookie with no code cannot be exchanged.
    const startMissingCode = await startLogin(app);
    const missingCode = await callbackRequest(app, { state: startMissingCode.state }, startMissingCode.stateCookie);
    assertFailureRedirect(missingCode, 'token_exchange_failed');
    assert.equal(idp.tokenRequests.length, 1);

    const sessions = countRows(app.db, 'sessions');
    assert.equal(sessions, 1);
    assert.equal(countRows(app.db, 'users'), 1);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC discovery and JWKS: strict same-origin endpoints, failure handling and retry after provider recovery', async () => {
  const idp = new FakeIdp();
  const other = new FakeIdp();
  await idp.listen();
  await other.listen();
  const app = await createOidcApp(idp);
  try {
    const crossOriginFields: Record<string, string>[] = [
      { authorization_endpoint: `${other.issuer}/authorize` },
      { token_endpoint: `${other.issuer}/token` },
      { jwks_uri: `${other.issuer}/jwks` },
      { issuer: 'https://issuer.evil.example' },
    ];
    for (const override of crossOriginFields) {
      idp.discoveryOverride = override;
      const response = await app.request('/api/auth/oidc/start');
      assertFailureRedirect(response, 'provider_unavailable', false);
      assert.equal(response.headers.getSetCookie().some((cookie) => cookie.startsWith('vantage_oidc_state=')), false);
      assert.equal(response.body.includes(PROVIDER_BODY_SENTINEL), false);
    }
    assert.equal(idp.discoveryRequests, 4, 'failed discovery responses must not be cached');

    idp.discoveryOverride = {};
    idp.discoveryStatus = 500;
    const statusFailure = await app.request('/api/auth/oidc/start');
    assertFailureRedirect(statusFailure, 'provider_unavailable', false);
    assert.equal(statusFailure.body.includes(PROVIDER_BODY_SENTINEL), false);

    idp.discoveryStatus = 200;
    idp.discoveryRawBody = '{"issuer":';
    const malformed = await app.request('/api/auth/oidc/start');
    assertFailureRedirect(malformed, 'provider_unavailable', false);
    idp.discoveryRawBody = null;

    // JWKS failures happen during callback and abort the login without provisioning anyone.
    idp.jwksStatus = 500;
    const jwksFailure = await attemptedLogin(app, idp);
    assertFailureRedirect(jwksFailure, 'provider_unavailable');
    assert.equal(countRows(app.db, 'users'), 0);
    assert.equal(countRows(app.db, 'sessions'), 0);

    idp.jwksStatus = 200;
    idp.jwksRawBody = JSON.stringify({ keys: 'not-an-array' });
    const badJwks = await attemptedLogin(app, idp);
    assertFailureRedirect(badJwks, 'provider_unavailable');
    idp.jwksRawBody = null;

    const recovered = await loginWithIdp(app, idp);
    assertSuccessfulCallback(recovered.response);
    assert.equal(countRows(app.db, 'users'), 1);
    const failureAudits = app.db.prepare("SELECT * FROM audit_log WHERE action = 'auth.oidc.login.failure'").all() as Record<string, any>[];
    assert.equal(failureAudits.length, 5, 'provider failures are audited at most five times per source per minute');
    for (const audit of failureAudits) {
      assert.equal(audit.detail, 'reason=provider_unavailable');
      assert.equal(JSON.stringify(audit).includes(PROVIDER_BODY_SENTINEL), false);
    }
  } finally {
    await app.close();
    await idp.close();
    await other.close();
  }
});

test('OIDC crypto: RS/ES/EdDSA algorithms verify, single-key no-kid tokens work, and public PKCE clients omit secrets', async () => {
  const idp = new FakeIdp({ jwksKeys: [KEYS.rs256.jwk, KEYS.rs384.jwk, KEYS.rs512.jwk, KEYS.es256.jwk, KEYS.es384.jwk, KEYS.es512.jwk, KEYS.eddsa.jwk] });
  await idp.listen();
  const app = await createOidcApp(idp);
  const publicIdp = new FakeIdp({ clientId: 'public-pkce-client', clientSecret: null, jwksKeys: [KEYS.rs256.jwk] });
  await publicIdp.listen();
  const publicApp = await createOidcApp(publicIdp);
  try {
    const keys: SigningKey[] = [KEYS.rs256, KEYS.rs384, KEYS.rs512, KEYS.es256, KEYS.es384, KEYS.es512, KEYS.eddsa];
    for (const key of keys) {
      const response = await attemptedLogin(app, idp, {
        signingKey: key,
        claims: { sub: `algorithm-${key.alg}`, email: `${key.alg.toLowerCase()}@example.com`, name: `User ${key.alg}` },
      });
      assertSuccessfulCallback(response);
      assert.equal(extractSessionCookie(response).startsWith('vantage_session='), true);
    }
    assert.equal(countRows(app.db, 'users'), keys.length);
    assert.equal(idp.jwksRequests, 1, 'JWKS is cached across logins');

    assert.equal(publicApp.options.clientSecret, null);
    const publicLogin = await loginWithIdp(publicApp, publicIdp, {
      claims: { sub: 'public-client-user', email: 'public@example.com', name: 'Public User' },
      header: { kid: undefined },
      tokenType: null,
    });
    assertSuccessfulCallback(publicLogin.response);
    assert.equal(publicIdp.tokenRequests.length, 1);
    assert.equal(publicIdp.tokenRequests[0]!.authorization, undefined, 'public clients must not send an Authorization header');
    assert.equal(publicIdp.tokenRequests[0]!.clientId, 'public-pkce-client');
    assert.equal(publicIdp.jwksRequests, 1);
    assert.equal(countRows(publicApp.db, 'users'), 1);
  } finally {
    await publicApp.close();
    await app.close();
    await publicIdp.close();
    await idp.close();
  }
});

test('OIDC discovery and JWKS are promise-deduplicated and cached across logins', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const starts = await Promise.all([startLogin(app), startLogin(app), startLogin(app)]);
    assert.equal(idp.discoveryRequests, 1, 'concurrent starts share one discovery request');
    assert.equal(new Set(starts.map((start) => start.state)).size, 3);
    assert.equal(new Set(starts.map((start) => start.nonce)).size, 3);
    assert.equal(new Set(starts.map((start) => start.codeChallenge)).size, 3);

    const issued = approveFor(app, idp, starts[0]!);
    const first = await callbackRequest(app, { code: issued.code, state: starts[0]!.state }, starts[0]!.stateCookie);
    assertSuccessfulCallback(first);
    assert.equal(idp.discoveryRequests, 1);
    assert.equal(idp.jwksRequests, 1);

    const second = await loginWithIdp(app, idp, { claims: { sub: 'second-cached-user', email: 'second@example.com' } });
    assertSuccessfulCallback(second.response);
    assert.equal(idp.discoveryRequests, 1);
    assert.equal(idp.jwksRequests, 1, 'JWKS is reused from cache');
    assert.equal(idp.tokenRequests.length, 2);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC flags: requireEmailVerified=false permits missing/invalid email and falls back for the display name', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp, {
    OIDC_REQUIRE_EMAIL_VERIFIED: 'false',
    OIDC_ADMIN_EMAILS: 'boss@example.com',
  });
  try {
    const noEmail = await loginWithIdp(app, idp, {
      claims: { sub: 'no-email-subject', email: undefined, email_verified: undefined, name: undefined, preferred_username: undefined },
    });
    assertSuccessfulCallback(noEmail.response);
    const rowA = app.db.prepare("SELECT u.display_name, u.role, i.email FROM users u JOIN oidc_identities i ON i.user_id = u.id WHERE i.subject = 'no-email-subject'").get() as Record<string, any>;
    assert.equal(rowA.display_name, 'no-email-subject');
    assert.equal(rowA.role, 'viewer');
    assert.equal(rowA.email, null);

    const unverified = await loginWithIdp(app, idp, {
      claims: { sub: 'unverified-subject', email: 'boss@example.com', email_verified: false, name: '   ', preferred_username: 'preferred-name' },
    });
    assertSuccessfulCallback(unverified.response);
    const rowB = app.db.prepare("SELECT u.display_name, u.role, i.email FROM users u JOIN oidc_identities i ON i.user_id = u.id WHERE i.subject = 'unverified-subject'").get() as Record<string, any>;
    assert.equal(rowB.display_name, 'preferred-name');
    // Verification is explicitly optional, so a configured admin email maps to admin by email as documented.
    assert.equal(rowB.role, 'admin');
    assert.equal(rowB.email, 'boss@example.com');

    const invalidEmail = await loginWithIdp(app, idp, {
      claims: { sub: 'invalid-email-subject', email: 'not-an-email', email_verified: false, name: 'Invalid Email User', preferred_username: 'ignored' },
    });
    assertSuccessfulCallback(invalidEmail.response);
    const rowC = app.db.prepare("SELECT u.display_name, u.role, i.email FROM users u JOIN oidc_identities i ON i.user_id = u.id WHERE i.subject = 'invalid-email-subject'").get() as Record<string, any>;
    assert.equal(rowC.display_name, 'Invalid Email User');
    assert.equal(rowC.role, 'viewer');
    assert.equal(rowC.email, null);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC provisioning: generated username collision uses a suffix without linking the existing local account', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const issuer = idp.issuer;
    const subject = 'collision-subject';
    const base = `oidc_${createHash('sha256').update(`${issuer}\n${subject}`, 'utf8').digest('hex').slice(0, 16)}`;
    const now = Date.now();
    app.db.prepare("INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled) VALUES(?, 'not-a-real-hash', 'Local Collision', 'admin', ?, ?, 1)").run(base, now, now);
    const original = app.db.prepare('SELECT id FROM users WHERE username = ?').get(base) as { id: number };

    const login = await loginWithIdp(app, idp, { claims: { sub: subject, email: 'collision@example.com', name: 'OIDC Collision' } });
    assertSuccessfulCallback(login.response);
    const rows = app.db.prepare('SELECT id, username, role, display_name FROM users ORDER BY id').all() as Record<string, any>[];
    assert.equal(rows.length, 2);
    assert.equal(rows[0]!.id, original.id);
    assert.equal(rows[0]!.username, base);
    assert.equal(rows[0]!.role, 'admin');
    assert.equal(rows[0]!.display_name, 'Local Collision');
    assert.equal(rows[1]!.username, `${base}_2`);
    assert.equal(rows[1]!.role, 'viewer');
    assert.equal(rows[1]!.display_name, 'OIDC Collision');
    const identity = app.db.prepare('SELECT user_id FROM oidc_identities WHERE subject = ?').get(subject) as { user_id: number };
    assert.equal(identity.user_id, rows[1]!.id);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC session: MFA enrollment is reflected in the SessionUser passed to AuthService.createSession', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp);
  try {
    const captured: SessionUser[] = [];
    const originalCreate = app.auth.createSession.bind(app.auth);
    app.auth.createSession = (user: SessionUser, req: Request, res: Response): void => {
      captured.push(user);
      originalCreate(user, req, res);
    };
    await loginWithIdp(app, idp, { claims: { sub: 'mfa-user', email: 'mfa@example.com' } });
    assert.equal(captured.length, 1);
    assert.equal(captured[0]!.mfaEnabled, false);
    assert.equal(captured[0]!.mfaEnrollmentRequired, false);
    const user = app.db.prepare('SELECT id FROM users').get() as { id: number };
    app.db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(user.id);
    await loginWithIdp(app, idp, { claims: { sub: 'mfa-user', email: 'mfa@example.com' } });
    assert.equal(captured.length, 2);
    assert.equal(captured[1]!.mfaEnabled, true);
    const now = Date.now();
    app.db.prepare('UPDATE users SET totp_enabled = 0 WHERE id = ?').run(user.id);
    app.db.prepare("INSERT INTO webauthn_credentials(id, user_id, public_key, counter, name, created_at) VALUES('cred-1', ?, 'pk', 0, 'Passkey', ?)").run(user.id, now);
    await loginWithIdp(app, idp, { claims: { sub: 'mfa-user', email: 'mfa@example.com' } });
    assert.equal(captured.length, 3);
    assert.equal(captured[2]!.mfaEnabled, true);
    assert.equal(captured[2]!.enabled, true);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC session: MFA enrollment requirements follow the server MFA policy', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp, { OIDC_ADMIN_EMAILS: 'admin@example.com' }, { MFA_ENFORCEMENT: 'admins' });
  try {
    const captured: SessionUser[] = [];
    const originalCreate = app.auth.createSession.bind(app.auth);
    app.auth.createSession = (user: SessionUser, req: Request, res: Response): void => {
      captured.push(user);
      originalCreate(user, req, res);
    };

    await loginWithIdp(app, idp, { claims: { sub: 'policy-viewer', email: 'viewer@example.com' } });
    assert.equal(captured[0]!.role, 'viewer');
    assert.equal(captured[0]!.mfaEnrollmentRequired, false);

    const adminLogin = await loginWithIdp(app, idp, { claims: { sub: 'policy-admin', email: 'admin@example.com' } });
    assert.equal(captured[1]!.role, 'admin');
    assert.equal(captured[1]!.mfaEnabled, false);
    assert.equal(captured[1]!.mfaEnrollmentRequired, true);
    const me = await app.request('/api/auth/me', { headers: { Cookie: adminLogin.sessionCookie } });
    assert.equal(me.json.user.role, 'admin');
    assert.equal(me.json.user.mfaEnrollmentRequired, true);

    const admin = app.db.prepare("SELECT id FROM users WHERE role = 'admin'").get() as { id: number };
    app.db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(admin.id);
    await loginWithIdp(app, idp, { claims: { sub: 'policy-admin', email: 'admin@example.com' } });
    assert.equal(captured[2]!.mfaEnabled, true);
    assert.equal(captured[2]!.mfaEnrollmentRequired, false);
  } finally {
    await app.close();
    await idp.close();
  }
});

test('OIDC disabled: status stays available while start/callback reject with OIDC_DISABLED', async () => {
  const options = loadOidcOptions({ OIDC_ENABLED: 'false' });
  const config = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:', DEMO_SIMULATION: 'false', DEMO_SEED_FLOWS: 'false' });
  const db = openDatabase(config);
  const app = express();
  app.use(cookieParser());
  const service = new OidcService(db, options, new AuthService(db, config), new AuditTrail(db));
  app.use('/api/auth/oidc', service.router());
  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (error instanceof AppError) {
      res.status(error.status).json({ error: { code: error.code, message: error.message } });
      return;
    }
    res.status(500).json({ error: { code: 'INTERNAL_ERROR' } });
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const status = await fetch(`${base}/api/auth/oidc/status`);
    assert.equal(status.status, 200);
    assert.deepEqual(await status.json(), { enabled: false, label: '企业 SSO' });
    const start = await fetch(`${base}/api/auth/oidc/start`, { redirect: 'manual' });
    assert.equal(start.status, 404);
    const startBody = await start.json() as any;
    assert.equal(startBody.error.code, 'OIDC_DISABLED');
    const callback = await fetch(`${base}/api/auth/oidc/callback?code=x&state=y`, { redirect: 'manual' });
    assert.equal(callback.status, 404);
    const callbackBody = await callback.json() as any;
    assert.equal(callbackBody.error.code, 'OIDC_DISABLED');
  } finally {
    await closeHttpServer(server);
    closeDatabase(db);
  }
});

test('OIDC timeout: a hanging token endpoint is aborted and reported as token_exchange_failed', async () => {
  const idp = new FakeIdp();
  await idp.listen();
  const app = await createOidcApp(idp, { OIDC_TIMEOUT_MS: '1000' });
  try {
    idp.tokenBehavior = 'hang';
    const startedAt = Date.now();
    const response = await attemptedLogin(app, idp);
    const elapsed = Date.now() - startedAt;
    assertFailureRedirect(response, 'token_exchange_failed');
    assert.ok(elapsed >= 900, `expected the 1000ms timeout to elapse, got ${elapsed}ms`);
    assert.ok(elapsed < 5000, `timeout took too long: ${elapsed}ms`);
    assert.equal(countRows(app.db, 'sessions'), 0);
    assert.equal(countRows(app.db, 'users'), 0);
  } finally {
    await app.close();
    await idp.close();
  }
});
