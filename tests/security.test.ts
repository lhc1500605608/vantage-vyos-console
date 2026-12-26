import test from 'node:test';
import assert from 'node:assert/strict';
import { redactConfigText } from '../server/redact';
import { startTestApp } from './helpers';

test('config snapshot redaction hides credentials while preserving ordinary configuration', () => {
  const source = [
    "set interfaces ethernet eth0 description 'WAN uplink'",
    "set interfaces pppoe pppoe0 authentication password 'pppoe-secret'",
    "set service https api keys id vyos-client key 'api-secret-value'",
    "set container name homepage environment HOMEPAGE_ALLOWED_HOSTS value '10.0.0.1:3000'",
    "set container name vyos-client environment VYOS_API_KEY value 'container-secret'",
    "set system login user vyos authentication encrypted-password '$6$rounds=1000$salt$hash'",
    "set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'",
    "set service wireguard wg0 private-key 'wireguard-private'",
    "set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'",
    "set service wireguard wg0 peer laptop pre-shared-key 'wireguard-psk'",
    "set firewall ipv4 forward filter rule 10 description 'password policy for guests'",
    "set protocols static route 10.30.0.0/24 next-hop '10.10.10.2'",
  ].join('\n');
  const redacted = redactConfigText(source);
  for (const secret of ['pppoe-secret', 'api-secret-value', 'container-secret', "10.0.0.1:3000", '$6$rounds=1000$salt$hash', 'wireguard-private', 'wireguard-psk']) {
    assert.equal(redacted.includes(secret), false, `secret leaked: ${secret}`);
  }
  assert.ok(redacted.includes("set interfaces pppoe pppoe0 authentication password '<redacted>'"));
  assert.ok(redacted.includes("set service https api keys id vyos-client key '<redacted>'"));
  assert.ok(redacted.includes("set container name vyos-client environment VYOS_API_KEY value '<redacted>'"));
  assert.ok(redacted.includes("set system login user vyos authentication encrypted-password '<redacted>'"));
  assert.ok(redacted.includes("set service wireguard wg0 private-key '<redacted>'"));
  assert.ok(redacted.includes("set service wireguard wg0 peer laptop pre-shared-key '<redacted>'"));
  assert.ok(redacted.includes("set interfaces ethernet eth0 description 'WAN uplink'"));
  assert.ok(redacted.includes("set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'"), 'public keys are not secrets');
  assert.ok(redacted.includes("set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'"));
  assert.ok(redacted.includes("set firewall ipv4 forward filter rule 10 description 'password policy for guests'"));
  assert.ok(redacted.includes("set protocols static route 10.30.0.0/24 next-hop '10.10.10.2'"));
  assert.equal(redacted.split('\n').length, source.split('\n').length, 'line numbers in the snapshot stay stable');
});

test('admin-only evidence: audit trail and running config reject operator and viewer', async () => {
  const app = await startTestApp();
  try {
    for (const [username, password] of [['viewer', 'view-demo'], ['operator', 'ops-demo']] as const) {
      const client = await app.login(username, password);
      const audit = await client.get('/admin/audit');
      assert.equal(audit.status, 403, `${username} must not read the admin audit trail`);
      const config = await client.get('/config/running');
      assert.equal(config.status, 403, `${username} must not export the running config`);
    }
    const admin = await app.login();
    const audit = await admin.get('/admin/audit');
    assert.equal(audit.status, 200);
    assert.ok(Array.isArray(audit.body.items));
    const config = await admin.get<{ text: string }>('/config/running');
    assert.equal(config.status, 200);
    assert.match(config.body.text, /Vantage 运行配置预览/);
    const deniedStandalone = app.client();
    assert.equal((await deniedStandalone.get('/admin/audit')).status, 401);
    assert.equal((await deniedStandalone.get('/config/running')).status, 401);
  } finally {
    await app.close();
  }
});
