package redact

import (
	"strings"
	"testing"
)

func assertNoLeak(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Errorf("sensitive value leaked: %q in:\n%s", secret, text)
		}
	}
}

func assertLines(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("line count mismatch: got %d want %d\ngot:  %q\nwant: %q", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}

func TestMultilineSingleQuotedPEM(t *testing.T) {
	publicKeyLine := "set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'"
	pemHeader := "-----BEGIN " + "PRIVATE KEY-----"
	pemFooter := "-----END " + "PRIVATE KEY-----"
	source := strings.Join([]string{
		"set pki key-pair edge-vpn private key '" + pemHeader,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7secretlineone",
		"MIIEprivatebodysecondlinewithplus+slash/andequals=",
		pemFooter + "'",
		"set interfaces ethernet eth0 description 'WAN uplink'",
		publicKeyLine,
	}, "\n")
	redacted := RedactConfigText(source)
	lines := strings.Split(redacted, "\n")
	assertNoLeak(t, redacted, "BEGIN PRIVATE KEY", "MIIEvQIBADAN", "secretlineone", "privatebodysecondline", "END PRIVATE KEY")
	assertLines(t, lines, []string{
		"set <redacted-unparseable>",
		"<redacted-continuation>",
		"<redacted-continuation>",
		"<redacted-continuation>",
		"set interfaces ethernet eth0 description 'WAN uplink'",
		publicKeyLine,
	})
}

func TestMultilineDoubleQuoted(t *testing.T) {
	source := strings.Join([]string{
		`set pki key-pair edge-vpn private key "-----BEGIN ENCRYPTED PRIVATE KEY-----`,
		`double-secret-line-with-\"escaped-quote\" and it's still inside`,
		`double-secret-line-two`,
		`-----END ENCRYPTED PRIVATE KEY-----"`,
		"set system host-name 'edge-router'",
	}, "\n")
	redacted := RedactConfigText(source)
	lines := strings.Split(redacted, "\n")
	assertNoLeak(t, redacted, "BEGIN ENCRYPTED", "double-secret-line", "escaped-quote", "END ENCRYPTED")
	assertLines(t, lines, []string{
		"set <redacted-unparseable>",
		"<redacted-continuation>",
		"<redacted-continuation>",
		"<redacted-continuation>",
		"set system host-name 'edge-router'",
	})
}

func TestUnterminatedMultilineUntilNextSet(t *testing.T) {
	source := strings.Join([]string{
		"set interfaces pppoe pppoe0 authentication password 'truncated-secret-material",
		"leaked-continuation-alpha",
		"leaked-continuation-beta",
		"set service https api keys id public-keys key 'api-secret-after-truncated-value'",
		"set interfaces ethernet eth0 description 'keep me visible'",
	}, "\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "truncated-secret-material", "leaked-continuation-alpha", "leaked-continuation-beta", "api-secret-after-truncated-value")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set <redacted-unparseable>",
		"<redacted-continuation>",
		"<redacted-continuation>",
		"set service https api keys id public-keys key '<redacted>'",
		"set interfaces ethernet eth0 description 'keep me visible'",
	})
}

func TestSecondMalformedSetRestartsMultiline(t *testing.T) {
	source := strings.Join([]string{
		"set interfaces pppoe pppoe0 authentication password 'first-unterminated-secret",
		"set interfaces pppoe pppoe1 authentication password 'second-unterminated-secret",
		"continuation-after-two-malformed-set-lines-secret",
		"set service ssh port '2222'",
	}, "\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "first-unterminated-secret", "second-unterminated-secret", "continuation-after-two-malformed-set-lines-secret")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set <redacted-unparseable>",
		"set <redacted-unparseable>",
		"<redacted-continuation>",
		"set service ssh port '2222'",
	})
}

func TestBackslashContinuationAndCRLF(t *testing.T) {
	source := strings.Join([]string{
		"set system login user vyos authentication password 'crlf-secret-first",
		"crlf-secret-second-line",
		"crlf-secret-third-line'",
		"set service ssh port '2222'",
		"set system login user vyos authentication password 'part-one' \\",
		"backslash-secret-continuation",
		"set service ssh",
	}, "\r\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "crlf-secret-first", "crlf-secret-second", "crlf-secret-third", "backslash-secret-continuation")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set <redacted-unparseable>\r",
		"<redacted-continuation>\r",
		"<redacted-continuation>\r",
		"set service ssh port '2222'\r",
		"set <redacted-unparseable>\r",
		"<redacted-continuation>\r",
		"set service ssh",
	})
}

func TestPrivateKeyAndPublicKeysExemptions(t *testing.T) {
	sshPublicKey := "set system login user vyos authentication public-keys tango-desktop key 'AAAAC3NzaC1lZDI1NTE5AAAAIPublicKeyMaterial'"
	source := strings.Join([]string{
		"set pki key-pair public-keys private key 'pki-collision-private-material'",
		"set pki key-pair edge private key 'plain-key-pair-private-material'",
		"set service https api keys id public-keys key 'api-id-collision-secret'",
		"set service https api keys id app public-keys ops key 'nested-api-public-keys-secret'",
		sshPublicKey,
		"set system login user vyos authentication public-keys tango-desktop type 'ssh-ed25519'",
		"set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'",
		"set pki key-pair edge public-key 'pki-public-certificate-material'",
	}, "\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "pki-collision-private-material", "plain-key-pair-private-material", "api-id-collision-secret", "nested-api-public-keys-secret")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set pki key-pair public-keys private key '<redacted>'",
		"set pki key-pair edge private key '<redacted>'",
		"set service https api keys id public-keys key '<redacted>'",
		"set service https api keys id app public-keys ops key '<redacted>'",
		sshPublicKey,
		"set system login user vyos authentication public-keys tango-desktop type 'ssh-ed25519'",
		"set service wireguard wg0 peer laptop public-key 'wireguard-peer-public'",
		"set pki key-pair edge public-key 'pki-public-certificate-material'",
	})
}

func TestEmbeddedURICredentials(t *testing.T) {
	source := strings.Join([]string{
		"set system config-management commit-archive location 'scp://backup-user:scp-secret-pass@203.0.113.5/vyos/archive'",
		"set system config-management commit-archive location 'sftp://backup-user:sftp-secret-pass@203.0.113.6/vyos/archive'",
		"set firewall ipv4 name WAN rule 10 description 'mirror https://svc:https-secret-pass@example.test:8443/v1?x=1'",
		"set interfaces ethernet eth0 description 'portal https://example.com:8443/login?next=http://example.org/path'",
		"set service some url 'ssh://git@github.com/org/repo.git'",
		"set service some mailto 'smtp://mail.example.test:587'",
		"set service some ftp 'ftp://example.test/pub/file.iso'",
		"# mirror list scp://alpha:multi-secret-one@host1/a and ftp://beta:multi-secret-two@host2/b",
		"# uppercase SCP://carol:upper-secret-pass@host3/c",
	}, "\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "scp-secret-pass", "sftp-secret-pass", "https-secret-pass", "multi-secret-one", "multi-secret-two", "upper-secret-pass")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set system config-management commit-archive location 'scp://backup-user:<redacted>@203.0.113.5/vyos/archive'",
		"set system config-management commit-archive location 'sftp://backup-user:<redacted>@203.0.113.6/vyos/archive'",
		"set firewall ipv4 name WAN rule 10 description 'mirror https://svc:<redacted>@example.test:8443/v1?x=1'",
		"set interfaces ethernet eth0 description 'portal https://example.com:8443/login?next=http://example.org/path'",
		"set service some url 'ssh://git@github.com/org/repo.git'",
		"set service some mailto 'smtp://mail.example.test:587'",
		"set service some ftp 'ftp://example.test/pub/file.iso'",
		"# mirror list scp://alpha:<redacted>@host1/a and ftp://beta:<redacted>@host2/b",
		"# uppercase SCP://carol:<redacted>@host3/c",
	})
}

func TestPSKAndHashLeaves(t *testing.T) {
	source := strings.Join([]string{
		"set interfaces wireguard wg0 peer laptop psk 'wireguard-psk-secret'",
		"set vpn ipsec site-to-site peer branch psk 'ipsec-psk-secret'",
		"set interfaces wireguard wg0 peer laptop custom-psk 'suffix-psk-secret'",
		"set system login user vyos authentication password-hash 'sha512-password-hash-secret'",
		"set system login user vyos authentication encrypted-hash 'encrypted-hash-secret'",
		"set service custom bare-hash 'bare-hash-secret'",
		"set system conntrack hash-size '65536'",
		"set load-balancing wan hash-policy 'source-address'",
		"set service dns forwarding cache-size '10000'",
	}, "\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "wireguard-psk-secret", "ipsec-psk-secret", "suffix-psk-secret", "sha512-password-hash-secret", "encrypted-hash-secret", "bare-hash-secret")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set interfaces wireguard wg0 peer laptop psk '<redacted>'",
		"set vpn ipsec site-to-site peer branch psk '<redacted>'",
		"set interfaces wireguard wg0 peer laptop custom-psk '<redacted>'",
		"set system login user vyos authentication password-hash '<redacted>'",
		"set system login user vyos authentication encrypted-hash '<redacted>'",
		"set service custom bare-hash '<redacted>'",
		"set system conntrack hash-size '65536'",
		"set load-balancing wan hash-policy 'source-address'",
		"set service dns forwarding cache-size '10000'",
	})
}

func TestSingleLineRedaction(t *testing.T) {
	source := strings.Join([]string{
		"set service ssh",
		"set firewall ipv4 forward filter rule 10 description 'password policy for guests'",
		"set interfaces pppoe pppoe0 authentication password 'correct horse battery staple'",
		`set interfaces pppoe pppoe0 authentication password 'it'\''s a long passphrase'`,
		"set system login radius-server 192.0.2.20 key 'radius shared secret with spaces'",
		"set interfaces pppoe pppoe0 authentication password 'extra-token-secret-value' trailing",
		"set container name vyos-client environment VYOS_API_KEY value 'container-secret'",
	}, "\n")
	redacted := RedactConfigText(source)
	assertNoLeak(t, redacted, "correct horse", "battery staple", "long passphrase", "radius shared secret", "extra-token-secret-value", "container-secret")
	assertLines(t, strings.Split(redacted, "\n"), []string{
		"set service ssh",
		"set firewall ipv4 forward filter rule 10 description 'password policy for guests'",
		"set interfaces pppoe pppoe0 authentication password '<redacted>'",
		"set interfaces pppoe pppoe0 authentication password '<redacted>'",
		"set system login radius-server 192.0.2.20 key '<redacted>'",
		"set <redacted-unparseable>",
		"set container name vyos-client environment VYOS_API_KEY value '<redacted>'",
	})
}
