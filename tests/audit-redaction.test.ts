import test from 'node:test';
import assert from 'node:assert/strict';
import { redactConfigText } from '../server/redact';

function assertNoLeak(text: string, secrets: string[]): void {
  for (const secret of secrets) {
    assert.equal(text.includes(secret), false, `sensitive value leaked: ${secret}`);
  }
}

test('multiline single-quoted PEM material redacts continuation lines until the closing quote', () => {
  const publicKeyLine =
    "set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'";
  const pemHeader = '-----BEGIN ' + 'PRIVATE KEY-----';
  const pemFooter = '-----END ' + 'PRIVATE KEY-----';
  const source = [
    `set pki key-pair edge-vpn private key '${pemHeader}`,
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7secretlineone',
    'MIIEprivatebodysecondlinewithplus+slash/andequals=',
    `${pemFooter}'`,
    "set interfaces ethernet eth0 description 'WAN uplink'",
    publicKeyLine,
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, ['BEGIN PRIVATE KEY', 'MIIEvQIBADAN', 'secretlineone', 'privatebodysecondline', 'END PRIVATE KEY']);
  assert.equal(lines.length, source.split('\n').length, 'line numbers in the snapshot stay stable');
  assert.equal(lines[0], 'set <redacted-unparseable>');
  assert.deepEqual(lines.slice(1, 4), ['<redacted-continuation>', '<redacted-continuation>', '<redacted-continuation>']);
  assert.equal(lines[4], "set interfaces ethernet eth0 description 'WAN uplink'");
  assert.equal(lines[5], publicKeyLine, 'the SSH public key after the multiline value is still visible');
});

test('multiline double-quoted values handle escaped quotes and apostrophes inside the value', () => {
  const source = [
    'set pki key-pair edge-vpn private key "-----BEGIN ENCRYPTED PRIVATE KEY-----',
    'double-secret-line-with-\\"escaped-quote\\" and it\'s still inside',
    'double-secret-line-two',
    '-----END ENCRYPTED PRIVATE KEY-----"',
    "set system host-name 'edge-router'",
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, ['BEGIN ENCRYPTED', 'double-secret-line', 'escaped-quote', 'END ENCRYPTED']);
  assert.equal(lines.length, source.split('\n').length);
  assert.equal(lines.filter((line) => line === '<redacted-continuation>').length, 3);
  assert.equal(lines[0], 'set <redacted-unparseable>');
  assert.equal(lines[4], "set system host-name 'edge-router'");
});

test('unterminated multiline values redact until the next valid set command and resume normal parsing', () => {
  const source = [
    "set interfaces pppoe pppoe0 authentication password 'truncated-secret-material",
    'leaked-continuation-alpha',
    'leaked-continuation-beta',
    "set service https api keys id public-keys key 'api-secret-after-truncated-value'",
    "set interfaces ethernet eth0 description 'keep me visible'",
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, [
    'truncated-secret-material',
    'leaked-continuation-alpha',
    'leaked-continuation-beta',
    'api-secret-after-truncated-value',
  ]);
  assert.equal(lines.length, source.split('\n').length);
  assert.equal(lines.filter((line) => line === '<redacted-continuation>').length, 2);
  assert.equal(lines[3], "set service https api keys id public-keys key '<redacted>'");
  assert.equal(lines[4], "set interfaces ethernet eth0 description 'keep me visible'");
});

test('a second malformed set line restarts multiline redaction instead of leaking later secret lines', () => {
  const source = [
    "set interfaces pppoe pppoe0 authentication password 'first-unterminated-secret",
    "set interfaces pppoe pppoe1 authentication password 'second-unterminated-secret",
    'continuation-after-two-malformed-set-lines-secret',
    "set service ssh port '2222'",
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, [
    'first-unterminated-secret',
    'second-unterminated-secret',
    'continuation-after-two-malformed-set-lines-secret',
  ]);
  assert.deepEqual(lines, [
    'set <redacted-unparseable>',
    'set <redacted-unparseable>',
    '<redacted-continuation>',
    "set service ssh port '2222'",
  ]);
});

test('backslash continuations and CRLF endings stay redacted without changing line count', () => {
  const source = [
    "set system login user vyos authentication password 'crlf-secret-first",
    'crlf-secret-second-line',
    "crlf-secret-third-line'",
    "set service ssh port '2222'",
    "set system login user vyos authentication password 'part-one' \\",
    'backslash-secret-continuation',
    "set service ssh",
  ].join('\r\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, ['crlf-secret-first', 'crlf-secret-second', 'crlf-secret-third', 'backslash-secret-continuation']);
  assert.equal(lines.length, source.split('\n').length);
  assert.equal(lines[0], 'set <redacted-unparseable>\r');
  assert.equal(lines[1], '<redacted-continuation>\r');
  assert.equal(lines[2], '<redacted-continuation>\r');
  assert.equal(lines[3], "set service ssh port '2222'\r");
  assert.equal(lines[4], 'set <redacted-unparseable>\r');
  assert.equal(lines[5], '<redacted-continuation>\r');
  assert.equal(lines[6], 'set service ssh');
});

test('private key-pair values stay redacted despite public-keys tokens and public-key exemptions stay narrow', () => {
  const sshPublicKey =
    "set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'";
  const source = [
    "set pki key-pair public-keys private key 'pki-collision-private-material'",
    "set pki key-pair edge private key 'plain-key-pair-private-material'",
    "set service https api keys id public-keys key 'api-id-collision-secret'",
    "set service https api keys id app public-keys ops key 'nested-api-public-keys-secret'",
    sshPublicKey,
    "set system login user vyos authentication public-keys tango-desktop type 'ssh-ed25519'",
    "set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'",
    "set pki key-pair edge public-key 'pki-public-certificate-material'",
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, [
    'pki-collision-private-material',
    'plain-key-pair-private-material',
    'api-id-collision-secret',
    'nested-api-public-keys-secret',
  ]);
  assert.equal(lines[0], "set pki key-pair public-keys private key '<redacted>'");
  assert.equal(lines[1], "set pki key-pair edge private key '<redacted>'");
  assert.equal(lines[2], "set service https api keys id public-keys key '<redacted>'");
  assert.equal(lines[3], "set service https api keys id app public-keys ops key '<redacted>'");
  assert.equal(lines[4], sshPublicKey, 'ordinary SSH public keys are preserved');
  assert.equal(lines[5], "set system login user vyos authentication public-keys tango-desktop type 'ssh-ed25519'");
  assert.equal(lines[6], "set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'");
  assert.equal(lines[7], "set pki key-pair edge public-key 'pki-public-certificate-material'");
});

test('embedded URI passwords are redacted for any scheme while ordinary URLs are untouched', () => {
  const source = [
    "set system config-management commit-archive location 'scp://backup-user:scp-secret-pass@203.0.113.5/vyos/archive'",
    "set system config-management commit-archive location 'sftp://backup-user:sftp-secret-pass@203.0.113.6/vyos/archive'",
    "set firewall ipv4 name WAN rule 10 description 'mirror https://svc:https-secret-pass@example.test:8443/v1?x=1'",
    "set interfaces ethernet eth0 description 'portal https://example.com:8443/login?next=http://example.org/path'",
    "set service some url 'ssh://git@github.com/org/repo.git'",
    "set service some mailto 'smtp://mail.example.test:587'",
    "set service some ftp 'ftp://example.test/pub/file.iso'",
    '# mirror list scp://alpha:multi-secret-one@host1/a and ftp://beta:multi-secret-two@host2/b',
    '# uppercase SCP://carol:upper-secret-pass@host3/c',
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, [
    'scp-secret-pass',
    'sftp-secret-pass',
    'https-secret-pass',
    'multi-secret-one',
    'multi-secret-two',
    'upper-secret-pass',
  ]);
  assert.equal(
    lines[0],
    "set system config-management commit-archive location 'scp://backup-user:<redacted>@203.0.113.5/vyos/archive'",
  );
  assert.equal(
    lines[1],
    "set system config-management commit-archive location 'sftp://backup-user:<redacted>@203.0.113.6/vyos/archive'",
  );
  assert.equal(
    lines[2],
    "set firewall ipv4 name WAN rule 10 description 'mirror https://svc:<redacted>@example.test:8443/v1?x=1'",
  );
  assert.equal(
    lines[3],
    "set interfaces ethernet eth0 description 'portal https://example.com:8443/login?next=http://example.org/path'",
    'normal URLs including host ports stay untouched',
  );
  assert.equal(lines[4], "set service some url 'ssh://git@github.com/org/repo.git'", 'username-only userinfo is not a password');
  assert.equal(lines[5], "set service some mailto 'smtp://mail.example.test:587'");
  assert.equal(lines[6], "set service some ftp 'ftp://example.test/pub/file.iso'");
  assert.equal(lines[7], '# mirror list scp://alpha:<redacted>@host1/a and ftp://beta:<redacted>@host2/b');
  assert.equal(lines[8], '# uppercase SCP://carol:<redacted>@host3/c');
  assert.equal(lines.length, source.split('\n').length);
});

test('psk and *-hash leaves are redacted while unrelated hash-named leaves remain visible', () => {
  const source = [
    "set interfaces wireguard wg0 peer laptop psk 'wireguard-psk-secret'",
    "set vpn ipsec site-to-site peer branch psk 'ipsec-psk-secret'",
    "set interfaces wireguard wg0 peer laptop custom-psk 'suffix-psk-secret'",
    "set system login user vyos authentication password-hash 'sha512-password-hash-secret'",
    "set system login user vyos authentication encrypted-hash 'encrypted-hash-secret'",
    "set service custom bare-hash 'bare-hash-secret'",
    "set system conntrack hash-size '65536'",
    "set load-balancing wan hash-policy 'source-address'",
    "set service dns forwarding cache-size '10000'",
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, [
    'wireguard-psk-secret',
    'ipsec-psk-secret',
    'suffix-psk-secret',
    'sha512-password-hash-secret',
    'encrypted-hash-secret',
    'bare-hash-secret',
  ]);
  assert.equal(lines[0], "set interfaces wireguard wg0 peer laptop psk '<redacted>'");
  assert.equal(lines[1], "set vpn ipsec site-to-site peer branch psk '<redacted>'");
  assert.equal(lines[2], "set interfaces wireguard wg0 peer laptop custom-psk '<redacted>'");
  assert.equal(lines[3], "set system login user vyos authentication password-hash '<redacted>'");
  assert.equal(lines[4], "set system login user vyos authentication encrypted-hash '<redacted>'");
  assert.equal(lines[5], "set service custom bare-hash '<redacted>'");
  assert.equal(lines[6], "set system conntrack hash-size '65536'");
  assert.equal(lines[7], "set load-balancing wan hash-policy 'source-address'");
  assert.equal(lines[8], "set service dns forwarding cache-size '10000'");
  assert.equal(lines.length, source.split('\n').length);
});

test('existing single-line redaction behavior remains intact', () => {
  const source = [
    'set service ssh',
    "set firewall ipv4 forward filter rule 10 description 'password policy for guests'",
    "set interfaces pppoe pppoe0 authentication password 'correct horse battery staple'",
    "set interfaces pppoe pppoe0 authentication password 'it'\\''s a long passphrase'",
    "set system login radius-server 192.0.2.20 key 'radius shared secret with spaces'",
    "set interfaces pppoe pppoe0 authentication password 'extra-token-secret-value' trailing",
    "set container name vyos-client environment VYOS_API_KEY value 'container-secret'",
  ].join('\n');
  const redacted = redactConfigText(source);
  const lines = redacted.split('\n');

  assertNoLeak(redacted, [
    'correct horse',
    'battery staple',
    'long passphrase',
    'radius shared secret',
    'extra-token-secret-value',
    'container-secret',
  ]);
  assert.equal(lines[0], 'set service ssh');
  assert.equal(lines[1], "set firewall ipv4 forward filter rule 10 description 'password policy for guests'");
  assert.equal(lines[2], "set interfaces pppoe pppoe0 authentication password '<redacted>'");
  assert.equal(lines[3], "set interfaces pppoe pppoe0 authentication password '<redacted>'");
  assert.equal(lines[4], "set system login radius-server 192.0.2.20 key '<redacted>'");
  assert.equal(lines[5], 'set <redacted-unparseable>');
  assert.equal(lines[6], "set container name vyos-client environment VYOS_API_KEY value '<redacted>'");
  assert.equal(lines.length, source.split('\n').length);
});
