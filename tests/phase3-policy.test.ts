import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, type TestClient } from './helpers';
import { isMfaEnrollmentRequired, MFA_PRIVILEGED_PERMISSIONS } from '../server/mfa-policy';
import { generateTotpCode } from '../server/totp';
import type { Permission } from '../shared/permissions';
import type { AuthInfo, MfaEnableResult, MfaSetupResult, MfaStatus, Role } from '../shared/types';

const DATA_KEY_HEX = '0123456789abcdef'.repeat(4);
const EXTENDED = { Accept: 'application/json' };
const ENROLLMENT_MESSAGE = '当前安全策略要求先绑定多因素认证。';

async function extendedStatus(client: TestClient): Promise<MfaStatus> {
  return (await client.request<MfaStatus>('/auth/mfa', { headers: EXTENDED })).body;
}

async function enableTotpExtended(client: TestClient): Promise<{ secret: string; recoveryCodes: string[] }> {
  const setup = await client.post<MfaSetupResult>('/auth/mfa/setup');
  assert.equal(setup.status, 200, setup.text);
  const code = generateTotpCode(setup.body.secret, Date.now());
  assert.ok(code);
  const enabled = await client.request<MfaEnableResult>('/auth/mfa/enable', { method: 'POST', body: { code }, headers: EXTENDED });
  assert.equal(enabled.status, 200, enabled.text);
  assert.equal(enabled.body.recoveryCodes?.length, 10);
  return { secret: setup.body.secret, recoveryCodes: enabled.body.recoveryCodes! };
}

function assertEnrollmentBlocked(response: { status: number; body: any }, label: string): void {
  assert.equal(response.status, 403, `${label}: ${JSON.stringify(response.body)}`);
  assert.equal(response.body.error.code, 'MFA_ENROLLMENT_REQUIRED', label);
  assert.equal(response.body.error.message, ENROLLMENT_MESSAGE, label);
  assert.deepEqual(response.body.error.details, { enrollmentRequired: true }, label);
}

const ALL_ROLES: Role[] = ['admin', 'operator', 'viewer'];
const HIGH_RISK: Permission[] = [
  'changes.apply',
  'compose.deploy',
  'compose.yaml.read',
  'containers.unmanaged.read',
  'containers.unmanaged.logs',
  'containers.unmanaged.operate',
  'containers.unmanaged.admin',
];

// ── Pure policy matrix ──────────────────────────────────────────────────────

test('MFA policy helper: exact privileged permission set, role tiers, enrollment state and disabled accounts', () => {
  assert.deepEqual([...MFA_PRIVILEGED_PERMISSIONS].sort(), [...HIGH_RISK].sort());
  assert.equal(MFA_PRIVILEGED_PERMISSIONS.has('containers.managed.operate'), false);

  const viewer = (permissions: Permission[] = [], changes: Partial<{ enabled: boolean; mfaEnabled: boolean }> = {}) => ({
    role: 'viewer' as const,
    permissions,
    enabled: changes.enabled ?? true,
    mfaEnabled: changes.mfaEnabled ?? false,
  });

  // optional: never requires enrollment.
  for (const role of ALL_ROLES) {
    assert.equal(isMfaEnrollmentRequired('optional', { role, permissions: HIGH_RISK, enabled: true, mfaEnabled: false }), false);
  }
  // admins: only the admin role.
  for (const role of ALL_ROLES) {
    assert.equal(isMfaEnrollmentRequired('admins', { role, permissions: HIGH_RISK, enabled: true, mfaEnabled: false }), role === 'admin');
  }
  // privileged: admin/operator roles, or any effective high-risk permission (viewer is normally not high risk).
  for (const role of ALL_ROLES) {
    assert.equal(isMfaEnrollmentRequired('privileged', { role, permissions: [], enabled: true, mfaEnabled: false }), role === 'admin' || role === 'operator');
  }
  assert.equal(isMfaEnrollmentRequired('privileged', viewer([])), false);
  assert.equal(isMfaEnrollmentRequired('privileged', viewer(['containers.managed.operate'])), false);
  for (const permission of HIGH_RISK) {
    assert.equal(isMfaEnrollmentRequired('privileged', viewer([permission])), true, permission);
  }
  assert.equal(isMfaEnrollmentRequired('privileged', viewer(['containers.managed.operate', 'compose.deploy'])), true);
  // all: every enabled user regardless of role or permissions.
  for (const role of ALL_ROLES) {
    assert.equal(isMfaEnrollmentRequired('all', { role, permissions: [], enabled: true, mfaEnabled: false }), true);
    assert.equal(isMfaEnrollmentRequired('all', { role, permissions: [], enabled: false, mfaEnabled: false }), false, 'disabled accounts cannot enroll');
  }
  // A primary factor always satisfies every policy.
  for (const role of ALL_ROLES) {
    assert.equal(isMfaEnrollmentRequired('all', { role, permissions: HIGH_RISK, enabled: true, mfaEnabled: true }), false);
    assert.equal(isMfaEnrollmentRequired('privileged', { role, permissions: HIGH_RISK, enabled: true, mfaEnabled: true }), false);
    assert.equal(isMfaEnrollmentRequired('admins', { role, permissions: HIGH_RISK, enabled: true, mfaEnabled: true }), false);
  }
});

// ── Optional (default) ──────────────────────────────────────────────────────

test('MFA policy optional (default): no account is flagged and existing API access is unchanged', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:' });
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    for (const [client, username] of [[admin, 'admin'], [operator, 'operator'], [viewer, 'viewer']] as const) {
      const me = await client.get<AuthInfo>('/auth/me');
      assert.equal(me.body.user?.username, username);
      assert.equal(me.body.user?.mfaEnabled, false);
      assert.equal(me.body.user?.mfaEnrollmentRequired, false, username);
      assert.equal((await extendedStatus(client)).policy, 'optional');
      assert.equal((await extendedStatus(client)).enrollmentRequired, false);
      assert.equal((await client.get('/overview')).status, 200, username);
    }
    assert.equal((await admin.get('/admin/users')).status, 200);
    assert.equal((await admin.get('/changes')).status, 200);
    assert.equal((await operator.get('/changes')).status, 200);
  } finally {
    await app.close();
  }
});

// ── admins ──────────────────────────────────────────────────────────────────

test('MFA policy admins: restricted admin reaches only self-service enrollment routes until TOTP is bound', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', MFA_ENFORCEMENT: 'admins', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    for (const client of [operator, viewer]) {
      const me = await client.get<AuthInfo>('/auth/me');
      assert.equal(me.body.user?.mfaEnrollmentRequired, false);
      assert.equal((await client.get('/overview')).status, 200);
    }

    const restricted = app.client();
    const login = await restricted.post<AuthInfo>('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(login.status, 200, login.text);
    assert.equal(login.body.mfaRequired, undefined, 'password-stage login itself is never blocked');
    assert.equal(login.body.user?.mfaEnabled, false);
    assert.equal(login.body.user?.mfaEnrollmentRequired, true);
    assert.ok((login.headers.getSetCookie?.() ?? []).some((value) => value.startsWith('vantage_session=')), 'restricted user still gets a session for self-service');
    restricted.cookie = login.headers.getSetCookie!().find((value) => value.startsWith('vantage_session='))!.split(';')[0]!;

    const me = await restricted.get<AuthInfo>('/auth/me');
    assert.equal(me.status, 200);
    assert.equal(me.body.user?.username, 'admin');
    assert.equal(me.body.user?.mfaEnrollmentRequired, true);
    const status = await extendedStatus(restricted);
    assert.deepEqual(status, {
      available: true,
      enabled: false,
      totpEnabled: false,
      passkeyCount: 0,
      recoveryCodesRemaining: 0,
      mfaMethods: [],
      policy: 'admins',
      enrollmentRequired: true,
    });

    // Protected reads/writes across the API are rejected with the stable enrollment error.
    for (const path of ['/overview', '/interfaces', '/clients', '/firewall', '/changes', '/admin/users', '/admin/audit', '/admin/secrets', '/audit/flows']) {
      assertEnrollmentBlocked(await restricted.get(path), `GET ${path}`);
    }
    assertEnrollmentBlocked(await restricted.post('/changes', {}), 'POST /changes');
    assertEnrollmentBlocked(await restricted.post('/admin/users', { username: 'blocked', password: 'long-enough-password', role: 'viewer' }), 'POST /admin/users');
    assertEnrollmentBlocked(await restricted.get('/api-does-not-exist'), 'authenticated unknown API stays behind the gate');

    // Self-service MFA and passkey routes remain reachable while restricted.
    assert.equal((await restricted.get('/auth/mfa')).status, 200);
    const regenerateBefore = await restricted.post('/auth/mfa/recovery-codes/regenerate', { password: 'admin' });
    assert.equal(regenerateBefore.status, 409, regenerateBefore.text);
    assert.equal(regenerateBefore.body.error.code, 'MFA_NOT_ENABLED');
    assert.equal((await restricted.get('/auth/webauthn/credentials')).status, 200);
    const registerOptions = await restricted.post('/auth/webauthn/register/options', { name: '受限期间绑定' });
    assert.equal(registerOptions.status, 200, registerOptions.text);
    assert.equal(typeof registerOptions.body.challenge, 'string');
    const badVerify = await restricted.post('/auth/webauthn/register/verify', { response: { id: 'x' } });
    assert.equal(badVerify.status, 400, badVerify.text);
    assert.equal(badVerify.body.error.code, 'WEBAUTHN_VERIFICATION_FAILED');
    const foreignRename = await restricted.post('/auth/webauthn/credentials/not-a-credential/rename', { name: 'x' });
    assert.equal(foreignRename.status, 404, foreignRename.text);
    const foreignDelete = await restricted.post('/auth/webauthn/credentials/not-a-credential/delete', { password: 'admin' });
    assert.equal(foreignDelete.status, 404, foreignDelete.text);
    assertEnrollmentBlocked(await restricted.get('/overview'), 'still blocked before enrollment completes');

    // Public endpoints and logout are never blocked; logout works for a restricted session.
    const publicClient = app.client();
    assert.equal((await publicClient.get('/health')).status, 200);
    assert.equal((await publicClient.get('/meta')).status, 200);
    assert.deepEqual((await publicClient.get('/auth/webauthn/status')).body, { enabled: true });
    assert.equal((await publicClient.get('/overview')).status, 401, 'unauthenticated calls stay 401');
    const restrictedSecond = await app.login();
    await restrictedSecond.get('/overview');
    assertEnrollmentBlocked(await restrictedSecond.get('/overview'), 'second restricted session');
    const logout = await restrictedSecond.post('/auth/logout', {});
    assert.equal(logout.status, 200, logout.text);
    assert.equal((await restrictedSecond.get<AuthInfo>('/auth/me')).body.user, null);

    // Complete TOTP enrollment through the allowed routes.
    const { secret, recoveryCodes } = await enableTotpExtended(restricted);
    assert.equal(secret.length, 32);
    assert.equal(recoveryCodes.length, 10);
    const unlockedMe = await restricted.get<AuthInfo>('/auth/me');
    assert.equal(unlockedMe.body.user?.mfaEnabled, true);
    assert.equal(unlockedMe.body.user?.mfaEnrollmentRequired, false);
    const unlockedStatus = await extendedStatus(restricted);
    assert.equal(unlockedStatus.enabled, true);
    assert.equal(unlockedStatus.totpEnabled, true);
    assert.equal(unlockedStatus.mfaMethods.includes('totp'), true);
    assert.equal(unlockedStatus.mfaMethods.includes('recovery'), true);
    assert.equal(unlockedStatus.recoveryCodesRemaining, 10);
    assert.equal(unlockedStatus.policy, 'admins');
    assert.equal(unlockedStatus.enrollmentRequired, false);
    for (const path of ['/overview', '/admin/users', '/admin/audit', '/changes', '/admin/secrets']) {
      assert.equal((await restricted.get(path)).status, 200, `GET ${path} after enrollment`);
    }
    const created = await restricted.post('/admin/users', { username: 'after-enroll', displayName: 'After', password: 'long-enough-password', role: 'viewer' });
    assert.equal(created.status, 201, created.text);
    // The new viewer is not privileged under admins and keeps normal password-only access.
    const newViewer = await app.login('after-enroll', 'long-enough-password');
    assert.equal((await newViewer.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await newViewer.get('/overview')).status, 200);
    // Unaffected users were never restricted by admin enrollment.
    assert.equal((await operator.get('/overview')).status, 200);
    assert.equal((await viewer.get('/overview')).status, 200);
  } finally {
    await app.close();
  }
});

// ── privileged ──────────────────────────────────────────────────────────────

test('MFA policy privileged: high-risk permissions on a viewer trigger enrollment dynamically; enrolling restores access', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', MFA_ENFORCEMENT: 'privileged', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const admin = await app.login();
    const operator = await app.login('operator', 'ops-demo');
    const viewer = await app.login('viewer', 'view-demo');
    const adminMe = await admin.get<AuthInfo>('/auth/me');
    assert.equal(adminMe.body.user?.mfaEnrollmentRequired, true, 'admin role is privileged');
    assertEnrollmentBlocked(await admin.get('/overview'), 'restricted admin');
    const operatorMe = await operator.get<AuthInfo>('/auth/me');
    assert.equal(operatorMe.body.user?.mfaEnrollmentRequired, true, 'operator role is privileged even with default permissions');
    assertEnrollmentBlocked(await operator.get('/overview'), 'restricted operator');
    assert.equal((await viewer.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false, 'plain viewer is not privileged');
    assert.equal((await viewer.get('/overview')).status, 200);

    const viewerId = (await viewer.get<AuthInfo>('/auth/me')).body.user!.id;
    const setViewerPermissions = (permissions: string[]): void => {
      app.application.db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(viewerId);
      const insert = app.application.db.prepare(
        'INSERT INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)',
      );
      for (const permission of permissions) insert.run(viewerId, permission, Date.now());
    };

    // Non-privileged permission keeps the viewer unrestricted.
    setViewerPermissions(['containers.managed.operate']);
    assert.equal((await viewer.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await viewer.get('/overview')).status, 200);

    // Every effective high-risk permission flips the flag on the existing session without re-login.
    for (const permission of HIGH_RISK) {
      setViewerPermissions([permission]);
      const me = await viewer.get<AuthInfo>('/auth/me');
      assert.equal(me.body.user?.mfaEnrollmentRequired, true, `viewer granted ${permission}`);
      const status = await extendedStatus(viewer);
      assert.equal(status.policy, 'privileged');
      assert.equal(status.enrollmentRequired, true);
      assertEnrollmentBlocked(await viewer.get('/overview'), `viewer GET /overview with ${permission}`);
      assertEnrollmentBlocked(await viewer.get('/admin/users'), `viewer GET /admin/users with ${permission}`);
    }

    // Revoking the grant immediately restores ordinary access again.
    setViewerPermissions([]);
    assert.equal((await viewer.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await viewer.get('/overview')).status, 200);
    setViewerPermissions(['containers.managed.operate', 'compose.deploy']);
    assert.equal((await viewer.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, true, 'one high-risk grant among others is enough');
    setViewerPermissions(['containers.managed.operate']);
    assert.equal((await viewer.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);

    // The operator role itself is privileged regardless of stored grants, but enrolling satisfies the policy.
    const operatorId = operatorMe.body.user!.id;
    app.application.db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(operatorId);
    assert.equal((await operator.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, true);
    const enabled = await enableTotpExtended(operator);
    assert.equal(enabled.recoveryCodes.length, 10);
    const after = await operator.get<AuthInfo>('/auth/me');
    assert.equal(after.body.user?.mfaEnabled, true);
    assert.equal(after.body.user?.mfaEnrollmentRequired, false);
    assert.equal((await operator.get('/overview')).status, 200);
    const afterStatus = await extendedStatus(operator);
    assert.equal(afterStatus.enrollmentRequired, false);
    assert.equal(afterStatus.enabled, true);
    // Enrolling one privileged account must not silently satisfy the policy for another restricted account.
    assert.equal((await admin.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, true);
  } finally {
    await app.close();
  }
});

// ── all ─────────────────────────────────────────────────────────────────────

test('MFA policy all: every enabled user is restricted until enrolled; admin reset forces re-enrollment', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', MFA_ENFORCEMENT: 'all', VANTAGE_DATA_KEY: DATA_KEY_HEX });
  try {
    const adminStage = await app.client().post<AuthInfo>('/auth/login', { username: 'admin', password: 'admin' });
    const operatorStage = await app.client().post<AuthInfo>('/auth/login', { username: 'operator', password: 'ops-demo' });
    const viewerStage = await app.client().post<AuthInfo>('/auth/login', { username: 'viewer', password: 'view-demo' });
    for (const [response, username] of [[adminStage, 'admin'], [operatorStage, 'operator'], [viewerStage, 'viewer']] as const) {
      assert.equal(response.status, 200, `${username}: ${response.text}`);
      assert.equal(response.body.mfaRequired, undefined);
      assert.equal(response.body.user?.username, username);
      assert.equal(response.body.user?.mfaEnabled, false);
      assert.equal(response.body.user?.mfaEnrollmentRequired, true, username);
    }
    const cookieOf = (response: typeof adminStage): string => response.headers.getSetCookie!().find((value) => value.startsWith('vantage_session='))!.split(';')[0]!;
    const admin = app.client();
    admin.cookie = cookieOf(adminStage);
    const operator = app.client();
    operator.cookie = cookieOf(operatorStage);
    const viewer = app.client();
    viewer.cookie = cookieOf(viewerStage);

    for (const [client, username] of [[admin, 'admin'], [operator, 'operator'], [viewer, 'viewer']] as const) {
      assertEnrollmentBlocked(await client.get('/overview'), `${username} restricted /overview`);
      assertEnrollmentBlocked(await client.get('/changes'), `${username} restricted /changes`);
      const me = await client.get<AuthInfo>('/auth/me');
      assert.equal(me.body.user?.mfaEnrollmentRequired, true, `${username} /auth/me remains available`);
      const status = await extendedStatus(client);
      assert.equal(status.policy, 'all');
      assert.equal(status.enrollmentRequired, true);
    }

    // Admin and operator enroll with TOTP; each gains access independently.
    const adminCodes = await enableTotpExtended(admin);
    assert.equal(adminCodes.recoveryCodes.length, 10);
    assert.equal((await admin.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await admin.get('/admin/users')).status, 200);
    assert.equal((await extendedStatus(admin)).enrollmentRequired, false);

    const operatorId = (await operator.get<AuthInfo>('/auth/me')).body.user!.id;
    const operatorCodes = await enableTotpExtended(operator);
    assert.equal(operatorCodes.recoveryCodes.length, 10);
    assert.equal((await operator.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await operator.get('/overview')).status, 200);
    assertEnrollmentBlocked(await viewer.get('/overview'), 'viewer still owes enrollment');

    // Admin reset wipes the operator's factors and sessions. The next password login is restricted again.
    const reset = await admin.post(`/admin/users/${operatorId}/reset-mfa`);
    assert.equal(reset.status, 200, reset.text);
    assert.equal((await operator.get<AuthInfo>('/auth/me')).body.user, null, 'reset revoked the old operator session');
    const relogin = await app.client().post<AuthInfo>('/auth/login', { username: 'operator', password: 'ops-demo' });
    assert.equal(relogin.status, 200, relogin.text);
    assert.equal(relogin.body.mfaRequired, undefined);
    assert.equal(relogin.body.user?.mfaEnabled, false);
    assert.equal(relogin.body.user?.mfaEnrollmentRequired, true, 'reset user must re-enroll on next login');
    operator.cookie = cookieOf(relogin as typeof adminStage);
    assertEnrollmentBlocked(await operator.get('/overview'), 'post-reset restricted operator');
    const resetStatus = await extendedStatus(operator);
    assert.equal(resetStatus.enabled, false);
    assert.equal(resetStatus.totpEnabled, false);
    assert.equal(resetStatus.recoveryCodesRemaining, 0);
    assert.equal(resetStatus.enrollmentRequired, true);

    // Re-enrollment through the self-service routes restores access under the same policy.
    const reenrolled = await enableTotpExtended(operator);
    assert.equal(reenrolled.recoveryCodes.length, 10);
    assert.notEqual(reenrolled.secret, operatorCodes.secret, 're-enrollment uses a fresh TOTP secret');
    for (const code of reenrolled.recoveryCodes) assert.equal(operatorCodes.recoveryCodes.includes(code), false, 're-enrollment issues fresh recovery codes');
    assert.equal((await operator.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await operator.get('/overview')).status, 200);
    assert.equal((await extendedStatus(operator)).enrollmentRequired, false);
    // Other accounts' flags are independent.
    assert.equal((await admin.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assertEnrollmentBlocked(await viewer.get('/overview'), 'viewer remains restricted after operator re-enrollment');
  } finally {
    await app.close();
  }
});

// ── Fail closed when enrollment cannot be completed with TOTP ────────────────

test('MFA policy fails closed without VANTAGE_DATA_KEY: restricted user keeps enrollment error and TOTP setup returns 503', async () => {
  const app = await startTestApp({ DB_PATH: ':memory:', MFA_ENFORCEMENT: 'admins' });
  try {
    const admin = await app.login();
    const me = await admin.get<AuthInfo>('/auth/me');
    assert.equal(me.body.user?.mfaEnrollmentRequired, true);
    assert.deepEqual(await extendedStatus(admin), {
      available: false,
      enabled: false,
      totpEnabled: false,
      passkeyCount: 0,
      recoveryCodesRemaining: 0,
      mfaMethods: [],
      policy: 'admins',
      enrollmentRequired: true,
    });
    const setup = await admin.post('/auth/mfa/setup');
    assert.equal(setup.status, 503);
    assert.equal(setup.body.error.code, 'MFA_UNAVAILABLE');
    assertEnrollmentBlocked(await admin.get('/overview'), 'missing key cannot bypass enrollment policy');
    assertEnrollmentBlocked(await admin.get('/admin/users'), 'missing key cannot bypass admin API gate');
    // Passkey enrollment remains available as the key-independent path and the route is reachable.
    const passkeyOptions = await admin.post('/auth/webauthn/register/options', { name: '无数据密钥时的通行密钥' });
    assert.equal(passkeyOptions.status, 200, passkeyOptions.text);
    assert.equal(typeof passkeyOptions.body.challenge, 'string');
    // Unprivileged accounts under the admins policy are unaffected by the missing key.
    const operator = await app.login('operator', 'ops-demo');
    assert.equal((await operator.get<AuthInfo>('/auth/me')).body.user?.mfaEnrollmentRequired, false);
    assert.equal((await operator.get('/overview')).status, 200);
  } finally {
    await app.close();
  }
});
