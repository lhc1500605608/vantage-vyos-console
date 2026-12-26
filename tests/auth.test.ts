import test from 'node:test';
import assert from 'node:assert/strict';
import { startTestApp, stageChange } from './helpers';

test('authentication: demo metadata, session cookie and logout', async () => {
  const app = await startTestApp();
  try {
    const anon = app.client();
    const meta = await anon.get('/meta');
    assert.equal(meta.status, 200);
    assert.equal(meta.body.mode, 'demo');
    assert.equal(meta.body.demoAccounts.length, 3);

    const denied = await anon.get('/overview');
    assert.equal(denied.status, 401);
    assert.equal(denied.body.error.code, 'UNAUTHENTICATED');

    const bad = await anon.post('/auth/login', { username: 'admin', password: 'definitely-wrong' });
    assert.equal(bad.status, 401);
    assert.equal(bad.body.error.code, 'INVALID_CREDENTIALS');
    assert.equal(anon.cookie, '');

    const login = await anon.post('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(login.status, 200);
    assert.equal(login.body.user.role, 'admin');
    assert.match(login.headers.get('set-cookie') ?? '', /HttpOnly/i);
    assert.match(login.headers.get('set-cookie') ?? '', /SameSite=Strict/i);
    assert.match(anon.cookie, /^vantage_session=/);
    assert.equal(login.body.user.password_hash, undefined);

    const me = await anon.get('/auth/me');
    assert.equal(me.body.user.username, 'admin');

    const logout = await anon.post('/auth/logout');
    assert.equal(logout.status, 200);
    assert.equal(anon.cookie, '');
    const afterLogout = await anon.get('/auth/me');
    assert.equal(afterLogout.body.user, null);
    const overview = await anon.get('/overview');
    assert.equal(overview.status, 401);
  } finally {
    await app.close();
  }
});

test('authentication: repeated failures trigger throttling without revealing account existence', async () => {
  const app = await startTestApp();
  try {
    const client = app.client();
    for (let i = 0; i < 5; i += 1) {
      const response = await client.post('/auth/login', { username: 'admin', password: `wrong-${i}` });
      assert.equal(response.status, 401);
      assert.equal(response.body.error.message, '用户名或密码不正确。');
    }
    const blocked = await client.post('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error.code, 'LOGIN_THROTTLED');
    assert.ok(blocked.body.error.details.retryAfter > 0);

    const unknown = await client.post('/auth/login', { username: 'ghost', password: 'x' });
    assert.equal(unknown.status, 401);
    assert.equal(unknown.body.error.message, '用户名或密码不正确。');
  } finally {
    await app.close();
  }
});

test('authentication: rotating usernames or source addresses cannot bypass throttles', async () => {
  const app = await startTestApp({ TRUST_PROXY: 'true' });
  try {
    const rotatingNames = app.client();
    for (let i = 0; i < 20; i += 1) {
      const response = await rotatingNames.post('/auth/login', { username: `probe-${i}`, password: 'wrong' });
      assert.equal(response.status, 401, `attempt ${i + 1} should still be evaluated`);
    }
    const ipBlocked = await rotatingNames.post('/auth/login', { username: 'admin', password: 'admin' });
    assert.equal(ipBlocked.status, 429, 'one source cannot keep spending password hashes across arbitrary usernames');
    assert.equal(ipBlocked.body.error.code, 'LOGIN_THROTTLED');

    for (let i = 0; i < 5; i += 1) {
      const attacker = app.client();
      const response = await attacker.request('/auth/login', {
        method: 'POST',
        body: { username: 'admin', password: `wrong-${i}` },
        headers: { 'X-Forwarded-For': '198.51.100.10' },
      });
      assert.equal(response.status, 401);
    }
    const sameSource = app.client();
    const locallyLocked = await sameSource.request('/auth/login', {
      method: 'POST',
      body: { username: 'admin', password: 'admin' },
      headers: { 'X-Forwarded-For': '198.51.100.10' },
    });
    assert.equal(locallyLocked.status, 429, 'repeated failures lock that source/account pair');
    const legitimate = app.client();
    const otherSource = await legitimate.request('/auth/login', {
      method: 'POST',
      body: { username: 'admin', password: 'admin' },
      headers: { 'X-Forwarded-For': '198.51.100.20' },
    });
    assert.equal(otherSource.status, 200, 'one noisy source must not lock the administrator out everywhere');

    for (let i = 0; i < 20; i += 1) {
      const distributed = app.client();
      const response = await distributed.request('/auth/login', {
        method: 'POST',
        body: { username: 'operator', password: `wrong-${i}` },
        headers: { 'X-Forwarded-For': `203.0.113.${i + 1}` },
      });
      assert.equal(response.status, 401);
    }
    const lockedAcrossIps = app.client();
    const blocked = await lockedAcrossIps.request('/auth/login', {
      method: 'POST',
      body: { username: 'operator', password: 'ops-demo' },
      headers: { 'X-Forwarded-For': '203.0.113.200' },
    });
    assert.equal(blocked.status, 429, 'a sustained distributed attack raises the account-wide threshold');
  } finally {
    await app.close();
  }
});

test('authentication: total login work is rate limited even for repeated valid logins', async () => {
  const app = await startTestApp();
  try {
    const client = app.client();
    for (let i = 0; i < 30; i += 1) {
      const response = await client.post('/auth/login', { username: 'viewer', password: 'view-demo' });
      assert.equal(response.status, 200);
    }
    const limited = await client.post('/auth/login', { username: 'viewer', password: 'view-demo' });
    assert.equal(limited.status, 429);
    assert.equal(limited.body.error.code, 'LOGIN_RATE_LIMITED');
    assert.ok(limited.body.error.details.retryAfter > 0);
  } finally {
    await app.close();
  }
});

test('authorization: RBAC separates staging, applying and read-only access', async () => {
  const app = await startTestApp();
  try {
    const viewer = await app.login('viewer', 'view-demo');
    assert.equal((await viewer.get('/overview')).status, 200);
    const viewerStage = await viewer.post('/changes', {
      type: 'firewall.rule.toggle',
      payload: { chain: 'forward', id: 30, enabled: false },
    });
    assert.equal(viewerStage.status, 403);
    assert.equal(viewerStage.body.error.code, 'FORBIDDEN');

    const operator = await app.login('operator', 'ops-demo');
    const change = await stageChange(operator, 'firewall.rule.toggle', { chain: 'forward', id: 30, enabled: false });
    assert.equal(change.status, 'staged');
    assert.equal(change.actorName, '周奕');

    const operatorApply = await operator.post(`/changes/${change.id}/apply`);
    assert.equal(operatorApply.status, 403);
    const operatorConfirm = await operator.post(`/changes/${change.id}/confirm`);
    assert.equal(operatorConfirm.status, 403);

    // A second operator-staged change is rejected while the first is still pending.
    const second = await operator.post('/changes', {
      type: 'route.toggle',
      payload: { destination: '172.16.99.0/24', enabled: false },
    });
    assert.equal(second.status, 409);
    assert.equal(second.body.error.code, 'CHANGE_IN_PROGRESS');

    const admin = await app.login('admin', 'admin');
    const applied = await admin.post(`/changes/${change.id}/apply`);
    assert.equal(applied.status, 200);
    assert.equal(applied.body.change.status, 'pending_confirm');

    const viewerConfirm = await viewer.post(`/changes/${change.id}/confirm`);
    assert.equal(viewerConfirm.status, 403);
    const confirmed = await admin.post(`/changes/${change.id}/confirm`);
    assert.equal(confirmed.status, 200);
    assert.equal(confirmed.body.change.status, 'applied');

    const firewall = await viewer.get('/firewall');
    const rule30 = firewall.body.chains.forward.rules.find((rule: any) => rule.id === 30);
    assert.equal(rule30.enabled, false);
  } finally {
    await app.close();
  }
});

test('security: cross-origin writes are rejected while same-origin writes pass', async () => {
  const app = await startTestApp();
  try {
    const admin = await app.login();
    const payload = { type: 'route.toggle', payload: { destination: '172.16.99.0/24', enabled: false } };
    const csrf = await admin.request('/changes', { method: 'POST', body: payload, origin: 'https://evil.example' });
    assert.equal(csrf.status, 403);
    assert.equal(csrf.body.error.code, 'CSRF_FAILED');
    assert.equal((await admin.get('/changes')).body.staged.length, 0);

    const sameOrigin = await admin.request('/changes', { method: 'POST', body: payload, origin: app.base });
    assert.equal(sameOrigin.status, 201);
    assert.equal(sameOrigin.body.change.status, 'staged');
    const stagedId = sameOrigin.body.change.id;
    assert.equal((await admin.post(`/changes/${stagedId}/discard`, {})).status, 200);

    const invalidJson = await admin.request('/changes', { method: 'POST', rawBody: '{broken' });
    assert.equal(invalidJson.status, 400);
    assert.equal(invalidJson.body.error.code, 'INVALID_JSON');

    const wrongType = await admin.request('/changes', {
      method: 'POST',
      rawBody: JSON.stringify(payload),
      headers: { 'Content-Type': 'text/plain' },
    });
    assert.equal(wrongType.status, 415);

    const disguisedType = await admin.request('/changes', {
      method: 'POST',
      rawBody: JSON.stringify(payload),
      headers: { 'Content-Type': 'text/plain; charset=application/json' },
    });
    assert.equal(disguisedType.status, 415, 'the media type is parsed, not substring-matched');

    const acceptedCharset = await admin.request('/changes', {
      method: 'POST',
      rawBody: JSON.stringify(payload),
      headers: { 'Content-Type': 'Application/JSON; charset=utf-8' },
    });
    assert.equal(acceptedCharset.status, 201, 'a real application/json charset parameter remains supported');
  } finally {
    await app.close();
  }
});
