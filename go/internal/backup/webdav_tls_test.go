package backup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testTLSCertSpec struct {
	caCN        string
	leafCN      string
	dnsNames    []string
	ipAddresses []net.IP
	notBefore   time.Time
	notAfter    time.Time
}

func testCertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// newTestSignedCertificate creates a private-CA-signed leaf whose TLS chain
// contains only the leaf, matching a NAS that does not send its root CA.
func newTestSignedCertificate(t *testing.T, spec testTLSCertSpec) (tls.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTemplate := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: spec.caCN, Organization: []string{"Tango Test"}},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          leafSerial,
		Subject:               pkix.Name{CommonName: spec.leafCN, Organization: []string{"Tango Test"}},
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              spec.dnsNames,
		IPAddresses:           spec.ipAddresses,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, leafDER
}

func newTestTLSWebDAVServer(t *testing.T, cert tls.Certificate, hits *int) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		*hits++
		w.WriteHeader(http.StatusCreated)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func newPinTestService(t *testing.T, store SnapshotSource, dir string) *Service {
	t.Helper()
	svc := NewService(ServiceOptions{
		Dir:        dir,
		Keep:       10,
		Passphrase: []byte(testPassphrase),
		Source:     store,
		KDF:        fastKDF(),
	})
	t.Cleanup(svc.Close)
	return svc
}

func TestWebDAVPinnedCertificateTrustAndFailureCodes(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	validCert, validDER := newTestSignedCertificate(t, testTLSCertSpec{
		caCN: "Tango NAS LAN Root CA", leafCN: "Tango NAS Valid",
		dnsNames: []string{"nas.test"}, ipAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
	})
	pin := testCertFingerprint(validDER)
	if len(pin) != 64 || pin != strings.ToLower(pin) {
		t.Fatalf("test fingerprint shape: %q", pin)
	}
	var hits int
	server := newTestTLSWebDAVServer(t, validCert, &hits)

	pinned, code, err := NewWebDAVConfigWithPin(server.URL+"/pinned/", "pin-user", "pin-pass", pin)
	if err != nil || code != "" || pinned.TLSPin() != pin {
		t.Fatalf("NewWebDAVConfigWithPin = %+v code=%q err=%v", pinned, code, err)
	}
	plain, _, err := NewWebDAVConfig(server.URL+"/untrusted/", "pin-user", "pin-pass")
	if err != nil {
		t.Fatalf("NewWebDAVConfig: %v", err)
	}

	// InsecureSkipVerify is enabled only when a valid pin is configured, and
	// then VerifyConnection is mandatory. Unpinned uploads keep normal checks.
	plainTLS, err := plain.tlsConfig()
	if err != nil {
		t.Fatalf("plain tlsConfig: %v", err)
	}
	if plainTLS.InsecureSkipVerify || plainTLS.VerifyConnection != nil || plainTLS.ServerName != "127.0.0.1" {
		t.Fatalf("unpinned tlsConfig weakened verification: %+v", plainTLS)
	}
	pinnedTLS, err := pinned.tlsConfig()
	if err != nil {
		t.Fatalf("pinned tlsConfig: %v", err)
	}
	if !pinnedTLS.InsecureSkipVerify || pinnedTLS.VerifyConnection == nil || pinnedTLS.ServerName != "127.0.0.1" {
		t.Fatalf("pinned tlsConfig missing custom verification: %+v", pinnedTLS)
	}

	store, _ := newTestStore(t, targetNative)
	svc := newPinTestService(t, store, filepath.Join(t.TempDir(), "backups"))

	// Pin matches leaf, hostname and validity: private-CA server is trusted.
	summary, err := svc.RunWithWebDAV(ctx, pinned)
	if err != nil {
		t.Fatalf("pinned RunWithWebDAV: %v", err)
	}
	if summary.UploadStatus != "ok" || summary.UploadCode != "" || summary.UploadTarget != server.URL || hits != 1 {
		t.Fatalf("pinned run summary=%+v hits=%d", summary, hits)
	}

	// Without a pin the private CA is still untrusted and classified as TLS.
	noPinSummary, err := svc.RunWithWebDAV(ctx, plain)
	if err != nil {
		t.Fatalf("unpinned RunWithWebDAV returned local failure error: %v", err)
	}
	if noPinSummary.UploadStatus != "failed" || noPinSummary.UploadCode != UploadCodeTLS || hits != 1 {
		t.Fatalf("unpinned private-CA summary=%+v hits=%d, want %s", noPinSummary, hits, UploadCodeTLS)
	}

	// Wrong pin is reported distinctly and never reaches HTTP.
	wrongPin := strings.Repeat("0", 64)
	if pin == wrongPin {
		wrongPin = strings.Repeat("f", 64)
	}
	wrongPinCfg, _, err := NewWebDAVConfigWithPin(server.URL+"/wrong-pin/", "pin-user", "pin-pass", wrongPin)
	if err != nil {
		t.Fatalf("wrong pin config: %v", err)
	}
	wrongPinSummary, err := svc.RunWithWebDAV(ctx, wrongPinCfg)
	if err != nil {
		t.Fatalf("wrong-pin RunWithWebDAV returned local failure error: %v", err)
	}
	if wrongPinSummary.UploadStatus != "failed" || wrongPinSummary.UploadCode != UploadCodeTLSPin || hits != 1 {
		t.Fatalf("wrong-pin summary=%+v hits=%d, want %s", wrongPinSummary, hits, UploadCodeTLSPin)
	}

	// Matching pin but wrong hostname must fail TLS verification.
	wrongHostCert, wrongHostDER := newTestSignedCertificate(t, testTLSCertSpec{
		caCN: "Tango NAS LAN Root CA", leafCN: "Wrong Host",
		dnsNames:  []string{"other.example.test"},
		notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour),
	})
	var wrongHostHits int
	wrongHostServer := newTestTLSWebDAVServer(t, wrongHostCert, &wrongHostHits)
	wrongHostCfg, _, err := NewWebDAVConfigWithPin(wrongHostServer.URL+"/host/", "pin-user", "pin-pass", testCertFingerprint(wrongHostDER))
	if err != nil {
		t.Fatalf("wrong-host config: %v", err)
	}
	wrongHostSummary, err := svc.RunWithWebDAV(ctx, wrongHostCfg)
	if err != nil {
		t.Fatalf("wrong-host RunWithWebDAV returned local failure error: %v", err)
	}
	if wrongHostSummary.UploadStatus != "failed" || wrongHostSummary.UploadCode != UploadCodeTLS || wrongHostHits != 0 {
		t.Fatalf("wrong-host summary=%+v hits=%d, want %s", wrongHostSummary, wrongHostHits, UploadCodeTLS)
	}

	// Matching pin but expired leaf certificate must fail TLS verification.
	expiredCert, expiredDER := newTestSignedCertificate(t, testTLSCertSpec{
		caCN: "Tango NAS LAN Root CA", leafCN: "Expired NAS",
		dnsNames: []string{"nas.test"}, ipAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: now.Add(-72 * time.Hour), notAfter: now.Add(-24 * time.Hour),
	})
	var expiredHits int
	expiredServer := newTestTLSWebDAVServer(t, expiredCert, &expiredHits)
	expiredCfg, _, err := NewWebDAVConfigWithPin(expiredServer.URL+"/expired/", "pin-user", "pin-pass", testCertFingerprint(expiredDER))
	if err != nil {
		t.Fatalf("expired config: %v", err)
	}
	expiredSummary, err := svc.RunWithWebDAV(ctx, expiredCfg)
	if err != nil {
		t.Fatalf("expired RunWithWebDAV returned local failure error: %v", err)
	}
	if expiredSummary.UploadStatus != "failed" || expiredSummary.UploadCode != UploadCodeTLS || expiredHits != 0 {
		t.Fatalf("expired summary=%+v hits=%d, want %s", expiredSummary, expiredHits, UploadCodeTLS)
	}
}

func TestProbeWebDAVCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-2 * time.Hour)
	notAfter := now.Add(48 * time.Hour)
	cert, der := newTestSignedCertificate(t, testTLSCertSpec{
		caCN: "Tango NAS LAN Root CA", leafCN: "Tango NAS Test",
		dnsNames: []string{"nas.test", "dav.test"}, ipAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		notBefore: notBefore, notAfter: notAfter,
	})
	var httpHits int
	server := newTestTLSWebDAVServer(t, cert, &httpHits)

	info, err := ProbeWebDAVCertificate(context.Background(), server.URL+"/private-dav-path/")
	if err != nil {
		t.Fatalf("ProbeWebDAVCertificate: %v", err)
	}
	wantFingerprint := testCertFingerprint(der)
	if info.SHA256 != wantFingerprint || len(info.SHA256) != 64 || info.SHA256 != strings.ToLower(info.SHA256) {
		t.Fatalf("probe fingerprint=%q want=%q", info.SHA256, wantFingerprint)
	}
	if !strings.Contains(info.Subject, "Tango NAS Test") || !strings.Contains(info.Issuer, "Tango NAS LAN Root CA") {
		t.Fatalf("probe subject=%q issuer=%q", info.Subject, info.Issuer)
	}
	if !info.NotBefore.Equal(notBefore) || !info.NotAfter.Equal(notAfter) {
		t.Fatalf("probe validity=%v..%v want %v..%v", info.NotBefore, info.NotAfter, notBefore, notAfter)
	}
	sans := strings.Join(info.SANs, ",")
	for _, want := range []string{"nas.test", "dav.test", "127.0.0.1"} {
		if !strings.Contains(sans, want) {
			t.Fatalf("probe SANs=%v missing %q", info.SANs, want)
		}
	}
	// The probe performs a TLS handshake only: no HTTP request reaches the server.
	if httpHits != 0 {
		t.Fatalf("probe issued %d HTTP requests, want 0", httpHits)
	}

	// Invalid WebDAV URLs are refused before any network connection.
	for _, raw := range []string{
		"http://dav.example.com/private-dav-path/?token=secret",
		"https://user:pass@dav.example.com/private-dav-path/",
		"https://dav.example.com/private-dav-path/?token=secret",
		"https://dav.example.com/../private-dav-path/",
	} {
		_, err := ProbeWebDAVCertificate(context.Background(), raw)
		var werr *WebDAVError
		if !errors.As(err, &werr) || (werr.Code != WebDAVCodeInvalidURL && werr.Code != WebDAVCodeInsecureURL) {
			t.Fatalf("probe invalid URL %q err=%v", raw, err)
		}
		for _, forbidden := range []string{"user:pass", "private-dav-path", "token=secret", "dav.example.com"} {
			if strings.Contains(werr.Message, forbidden) {
				t.Fatalf("probe error leaked %q: %q", forbidden, werr.Message)
			}
		}
	}

	// A peer that accepts TCP but never completes TLS hits the bounded timeout.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	release := make(chan struct{})
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		<-release
	}()
	probeCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	_, err = ProbeWebDAVCertificate(probeCtx, "https://"+listener.Addr().String()+"/dav/")
	cancel()
	close(release)
	var timeoutErr *WebDAVError
	if !errors.As(err, &timeoutErr) || timeoutErr.Code != WebDAVProbeCodeTimeout {
		t.Fatalf("silent peer probe = %v, want %s", err, WebDAVProbeCodeTimeout)
	}
}
