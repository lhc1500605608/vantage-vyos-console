package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// WebDAV environment variables. They are read only by root-owned guardd or
	// the root CLI; credentials are never returned through status APIs.
	EnvWebDAVURL          = "VANTAGE_BACKUP_WEBDAV_URL"
	EnvWebDAVUsername     = "VANTAGE_BACKUP_WEBDAV_USERNAME"
	EnvWebDAVPasswordFile = "VANTAGE_BACKUP_WEBDAV_PASSWORD_FILE"
	EnvWebDAVPassword     = "VANTAGE_BACKUP_WEBDAV_PASSWORD"

	// WebDAV settings codes (static, admin-safe).
	WebDAVCodeDisabled    = "WEBDAV_DISABLED"
	WebDAVCodeReady       = "WEBDAV_READY"
	WebDAVCodeInvalidURL  = "WEBDAV_INVALID_URL"
	WebDAVCodeInsecureURL = "WEBDAV_INSECURE_URL"
	WebDAVCodeBadUsername = "WEBDAV_INVALID_USERNAME"
	WebDAVCodeNoPassword  = "WEBDAV_MISSING_PASSWORD"
	WebDAVCodeAmbiguousPW = "WEBDAV_AMBIGUOUS_PASSWORD"
	WebDAVCodePasswordFle = "WEBDAV_PASSWORD_FILE"
	WebDAVCodePasswordEmp = "WEBDAV_PASSWORD_EMPTY"
	WebDAVCodeBadTLSPin   = "WEBDAV_INVALID_TLS_PIN"

	// Upload failure codes (static, safe to log/return).
	UploadCodeOK         = "OK"
	UploadCodeConfig     = "WEBDAV_CONFIG"
	UploadCodeAuth       = "WEBDAV_AUTH"
	UploadCodeRedirect   = "WEBDAV_REDIRECT"
	UploadCodeTimeout    = "WEBDAV_TIMEOUT"
	UploadCodeTLS        = "WEBDAV_TLS"
	UploadCodeTLSPin     = "WEBDAV_TLS_PIN"
	UploadCodeNetwork    = "WEBDAV_NETWORK"
	UploadCodeHTTPStatus = "WEBDAV_HTTP_STATUS"
	UploadCodeLocalFile  = "WEBDAV_LOCAL_FILE"

	// Certificate probe failure codes (static, safe to return).
	WebDAVProbeCodeTLS     = "WEBDAV_PROBE_TLS"
	WebDAVProbeCodeTimeout = "WEBDAV_PROBE_TIMEOUT"
	WebDAVProbeCodeNetwork = "WEBDAV_PROBE_NETWORK"

	maxWebDAVURLLength       = 2048
	maxWebDAVResponseBytes   = 4 << 10
	maxWebDAVWireBytes       = 64 << 10
	defaultWebDAVUploadLimit = 60 * time.Second
	defaultWebDAVProbeLimit  = 8 * time.Second
)

var (
	// ErrInvalidWebDAV reports an invalid per-run WebDAV destination without
	// carrying its URL, username or password.
	ErrInvalidWebDAV = errors.New("WebDAV destination is invalid")

	errWebDAVTLSPinMismatch  = errors.New("WebDAV TLS leaf certificate pin mismatch")
	errWebDAVTLSVerification = errors.New("WebDAV TLS leaf certificate verification failed")
)

// WebDAVConfig is a validated WebDAV destination. URL has no userinfo, query
// or fragment and always names a directory (trailing slash). Username and
// password are optional; when a username is set the upload uses Basic Auth.
// TLSPin optionally pins the SHA-256 of the presented leaf certificate DER.
// Its JSON form exists only for the peer-credentialed backup IPC request.
type WebDAVConfig struct {
	url      *url.URL
	username string
	password []byte
	tlsPin   string
	timeout  time.Duration
}

// Target returns the redacted destination (scheme://host[:port]), never the
// path or credentials.
func (c *WebDAVConfig) Target() string {
	if c == nil || c.url == nil {
		return ""
	}
	return c.url.Scheme + "://" + c.url.Host
}

// DirectoryURL returns the full normalized destination including its path.
// It is for encrypted persistence and the Unix-socket IPC request only and
// must never be placed in status, logs or API responses.
func (c *WebDAVConfig) DirectoryURL() string {
	if c == nil || c.url == nil {
		return ""
	}
	return c.url.String()
}

// Username returns the normalized Basic Auth username (empty means no auth).
func (c *WebDAVConfig) Username() string {
	if c == nil {
		return ""
	}
	return c.username
}

// TLSPin returns the optional normalized leaf-certificate SHA-256 fingerprint
// (64 lowercase hex characters; empty means normal CA verification).
func (c *WebDAVConfig) TLSPin() string {
	if c == nil {
		return ""
	}
	return c.tlsPin
}

type webDAVWire struct {
	URL      string `json:"url"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	TLSPin   string `json:"tlsPin,omitempty"`
}

// MarshalJSON serializes the ephemeral IPC destination. Responses and status
// views never embed WebDAVConfig, so credentials cannot reach API clients.
func (c WebDAVConfig) MarshalJSON() ([]byte, error) {
	if c.url == nil {
		return nil, ErrInvalidWebDAV
	}
	return json.Marshal(webDAVWire{URL: c.url.String(), Username: c.username, Password: string(c.password), TLSPin: c.tlsPin})
}

// UnmarshalJSON strictly validates a per-run WebDAV destination received over
// the backup IPC socket. Errors are static and never echo its fields.
func (c *WebDAVConfig) UnmarshalJSON(raw []byte) error {
	if len(raw) > maxWebDAVWireBytes {
		return ErrInvalidWebDAV
	}
	var wire webDAVWire
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return ErrInvalidWebDAV
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ErrInvalidWebDAV
	}
	cfg, _, err := NewWebDAVConfigWithPin(wire.URL, wire.Username, wire.Password, wire.TLSPin)
	if err != nil {
		return ErrInvalidWebDAV
	}
	*c = *cfg
	return nil
}

func validateWebDAVTLSPin(raw string) (string, error) {
	pin := strings.TrimSpace(raw)
	if pin == "" {
		return "", nil
	}
	if len(pin) != sha256.Size*2 || pin != strings.ToLower(pin) {
		return "", errors.New("WebDAV TLS pin must be 64 lowercase hex characters")
	}
	if _, err := hex.DecodeString(pin); err != nil {
		return "", errors.New("WebDAV TLS pin must be 64 lowercase hex characters")
	}
	return pin, nil
}

// NewWebDAVConfig validates and normalizes a per-run WebDAV destination with
// normal CA verification (no certificate pin).
func NewWebDAVConfig(rawURL, username, password string) (*WebDAVConfig, string, error) {
	return NewWebDAVConfigWithPin(rawURL, username, password, "")
}

// NewWebDAVConfigWithPin validates and normalizes a per-run WebDAV
// destination. HTTPS is mandatory except for loopback test hosts; embedded
// credentials, query strings, fragments and dot segments are refused.
// Credentials are optional, and a password requires a username. A non-empty
// tlsPin must be the lowercase SHA-256 of the leaf certificate DER; when set,
// uploads trust only that exact leaf (with validity and hostname checks)
// instead of the system CA pool. The returned code is a stable WebDAV
// settings code and the error text is static and secret-free.
func NewWebDAVConfigWithPin(rawURL, username, password, tlsPin string) (*WebDAVConfig, string, error) {
	u, code, err := validateWebDAVURL(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, code, err
	}
	user := strings.TrimSpace(username)
	if user != "" {
		validated, err := validateWebDAVUsername(user)
		if err != nil {
			return nil, WebDAVCodeBadUsername, err
		}
		user = validated
	}
	if len(password) > MaxPassphraseBytes || !utf8.ValidString(password) {
		return nil, WebDAVCodePasswordEmp, errors.New("WebDAV password is invalid or exceeds the safety limit")
	}
	if user == "" && password != "" {
		return nil, WebDAVCodeBadUsername, errors.New("WebDAV password requires a username")
	}
	pin, err := validateWebDAVTLSPin(tlsPin)
	if err != nil {
		return nil, WebDAVCodeBadTLSPin, err
	}
	return &WebDAVConfig{
		url:      u,
		username: user,
		password: []byte(password),
		tlsPin:   pin,
		timeout:  defaultWebDAVUploadLimit,
	}, "", nil
}

// WebDAVCertificate is the safe certificate preview returned by the admin
// probe endpoint. It describes the presented leaf only and carries no
// credentials, HTTP response or URL path.
type WebDAVCertificate struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	SHA256    string    `json:"sha256"`
	SANs      []string  `json:"sans"`
}

func webDAVCertificateSANs(cert *x509.Certificate) []string {
	sans := []string{}
	seen := map[string]bool{}
	add := func(value string) {
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		sans = append(sans, value)
	}
	for _, name := range cert.DNSNames {
		add(name)
	}
	for _, ip := range cert.IPAddresses {
		add(ip.String())
	}
	for _, email := range cert.EmailAddresses {
		add(email)
	}
	for _, uri := range cert.URIs {
		add(uri.String())
	}
	return sans
}

// ProbeWebDAVCertificate validates rawURL with the WebDAV URL rules and
// returns the leaf certificate presented by the TLS server. It never performs
// an HTTP request and never sends credentials. TLS verification is disabled
// only on this diagnostic connection so an untrusted/private-CA certificate
// can be inspected before the administrator explicitly pins its fingerprint.
func ProbeWebDAVCertificate(ctx context.Context, rawURL string) (WebDAVCertificate, error) {
	u, code, err := validateWebDAVURL(strings.TrimSpace(rawURL))
	if err != nil {
		return WebDAVCertificate{}, newWebDAVError(code, err.Error())
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, defaultWebDAVProbeLimit)
	defer cancel()
	dialer := net.Dialer{Timeout: defaultWebDAVProbeLimit}
	conn, err := dialer.DialContext(probeCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return WebDAVCertificate{}, newWebDAVError(WebDAVProbeCodeTimeout, "WebDAV certificate probe timed out")
		}
		return WebDAVCertificate{}, newWebDAVError(WebDAVProbeCodeNetwork, "WebDAV certificate probe could not connect")
	}
	defer conn.Close()
	if deadline, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// #nosec G402 -- inspection-only connection: no HTTP request, credentials
	// or application data is sent; uploads never trust a certificate this way.
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host, MinVersion: tls.VersionTLS12})
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return WebDAVCertificate{}, newWebDAVError(WebDAVProbeCodeTimeout, "WebDAV certificate probe timed out")
		}
		return WebDAVCertificate{}, newWebDAVError(WebDAVProbeCodeTLS, "WebDAV TLS handshake failed during certificate probe")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return WebDAVCertificate{}, newWebDAVError(WebDAVProbeCodeTLS, "WebDAV server presented no certificate")
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	return WebDAVCertificate{
		Subject:   leaf.Subject.String(),
		Issuer:    leaf.Issuer.String(),
		NotBefore: leaf.NotBefore.UTC(),
		NotAfter:  leaf.NotAfter.UTC(),
		SHA256:    hex.EncodeToString(sum[:]),
		SANs:      webDAVCertificateSANs(leaf),
	}, nil
}

// WebDAVSettings is the parsed result of the WebDAV environment. It is safe to
// expose through status APIs: it never contains the URL path, username or
// password.
type WebDAVSettings struct {
	Configured bool
	Ready      bool
	Target     string
	Code       string
	Notice     string
	Config     *WebDAVConfig
}

// IsLoopbackWebDAVHost reports whether host is a loopback literal that may use
// plain http in tests and local deployments.
func isLoopbackWebDAVHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func validateWebDAVURL(raw string) (*url.URL, string, error) {
	if raw == "" || len(raw) > maxWebDAVURLLength || strings.ContainsAny(raw, "\x00\r\n\t ") {
		return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL is missing or invalid")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL is invalid")
	}
	if u.User != nil {
		return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL must not embed credentials; use the username and password variables")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL must not contain a query or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !isLoopbackWebDAVHost(u.Hostname()) {
			return nil, WebDAVCodeInsecureURL, errors.New("WebDAV URL must use HTTPS (plain http is allowed only for loopback hosts)")
		}
	default:
		return nil, WebDAVCodeInsecureURL, errors.New("WebDAV URL must use HTTPS")
	}
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL path must be absolute")
	}
	if strings.ContainsAny(u.Path, "\\\x00\r\n") {
		return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL path contains unsupported characters")
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == ".." || segment == "." {
			return nil, WebDAVCodeInvalidURL, errors.New("WebDAV URL path must not contain dot segments")
		}
	}
	// Normalize: lowercase scheme and a trailing slash so archive names are
	// appended as direct children of this directory.
	normalized := *u
	normalized.Scheme = scheme
	normalized.RawQuery = ""
	normalized.Fragment = ""
	if !strings.HasSuffix(normalized.Path, "/") {
		normalized.Path += "/"
	}
	normalized.RawPath = ""
	return &normalized, "", nil
}

func validateWebDAVUsername(raw string) (string, error) {
	username := strings.TrimSpace(raw)
	if username == "" || len(username) > 255 || !utf8.ValidString(username) || controlCharRe.MatchString(username) || strings.Contains(username, ":") {
		return "", errors.New("WebDAV username is invalid")
	}
	return username, nil
}

// LoadWebDAVSettings parses the root-only WebDAV configuration from env. When
// VANTAGE_BACKUP_WEBDAV_URL is unset the destination is simply disabled.
// Invalid configuration never disables local backups: it yields
// Configured=true, Ready=false, a static code/notice and no Config.
func LoadWebDAVSettings(env func(string) string) WebDAVSettings {
	if env == nil {
		env = func(string) string { return "" }
	}
	rawURL := strings.TrimSpace(env(EnvWebDAVURL))
	if rawURL == "" {
		return WebDAVSettings{Code: WebDAVCodeDisabled, Notice: "未配置 WebDAV。"}
	}
	result := WebDAVSettings{Configured: true}
	fail := func(code, notice string) WebDAVSettings {
		result.Ready = false
		result.Code = code
		result.Notice = notice
		result.Config = nil
		return result
	}
	u, code, err := validateWebDAVURL(rawURL)
	if err != nil {
		return fail(code, err.Error())
	}
	result.Target = u.Scheme + "://" + u.Host
	username, err := validateWebDAVUsername(env(EnvWebDAVUsername))
	if err != nil {
		return fail(WebDAVCodeBadUsername, "WebDAV username is missing or invalid (no control characters or ':').")
	}
	passFile := strings.TrimSpace(env(EnvWebDAVPasswordFile))
	passEnv := env(EnvWebDAVPassword)
	var password []byte
	switch {
	case passFile != "" && passEnv != "":
		return fail(WebDAVCodeAmbiguousPW, "Both VANTAGE_BACKUP_WEBDAV_PASSWORD_FILE and VANTAGE_BACKUP_WEBDAV_PASSWORD are set; configure exactly one.")
	case passFile != "":
		read, readErr := readWebDAVPasswordFile(passFile)
		if readErr != nil {
			if strings.Contains(readErr.Error(), "is empty") {
				return fail(WebDAVCodePasswordEmp, "The configured WebDAV password file is empty.")
			}
			return fail(WebDAVCodePasswordFle, "The configured WebDAV password file is unusable: it must be an owner-only 0600 regular file containing a non-empty password.")
		}
		password = read
	case passEnv != "":
		password = []byte(passEnv)
	default:
		return fail(WebDAVCodeNoPassword, "VANTAGE_BACKUP_WEBDAV_PASSWORD_FILE or VANTAGE_BACKUP_WEBDAV_PASSWORD is required when a WebDAV URL is configured.")
	}
	if len(password) == 0 || len(password) > MaxPassphraseBytes {
		zeroBytes(password)
		return fail(WebDAVCodePasswordEmp, "The configured WebDAV password is empty or exceeds the safety limit.")
	}
	result.Ready = true
	result.Code = WebDAVCodeReady
	result.Notice = "WebDAV upload is enabled for successful backup archives."
	result.Config = &WebDAVConfig{
		url:      u,
		username: username,
		password: password,
		timeout:  defaultWebDAVUploadLimit,
	}
	return result
}

// Clear zeroes any in-memory credentials held by the settings.
func (s *WebDAVSettings) Clear() {
	if s == nil {
		return
	}
	if s.Config != nil {
		zeroBytes(s.Config.password)
		s.Config.password = nil
	}
	s.Config = nil
	s.Ready = false
}

// WebDAVError carries a static upload failure code. Its text never includes
// the destination URL, path, username, password or raw network errors.
type WebDAVError struct {
	Code    string
	Message string
}

func (e *WebDAVError) Error() string { return e.Message }

func newWebDAVError(code, message string) *WebDAVError {
	return &WebDAVError{Code: code, Message: message}
}

func (c *WebDAVConfig) clone() (*WebDAVConfig, error) {
	if c == nil || c.url == nil {
		return nil, newWebDAVError(UploadCodeConfig, "WebDAV destination is not configured correctly")
	}
	if _, _, err := validateWebDAVURL(c.url.String()); err != nil {
		return nil, newWebDAVError(UploadCodeConfig, "WebDAV destination is not configured correctly")
	}
	if c.username != "" {
		if _, err := validateWebDAVUsername(c.username); err != nil {
			return nil, newWebDAVError(UploadCodeConfig, "WebDAV destination is not configured correctly")
		}
	}
	if len(c.password) > MaxPassphraseBytes || (c.username == "" && len(c.password) > 0) {
		return nil, newWebDAVError(UploadCodeConfig, "WebDAV destination is not configured correctly")
	}
	if _, err := validateWebDAVTLSPin(c.tlsPin); err != nil {
		return nil, newWebDAVError(UploadCodeConfig, "WebDAV destination is not configured correctly")
	}
	return c, nil
}

func isWebDAVTLSHandshakeError(err error) bool {
	var certErr *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	var unknownErr x509.UnknownAuthorityError
	var invalidErr x509.CertificateInvalidError
	var recordErr tls.RecordHeaderError
	var alertErr tls.AlertError
	return errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &unknownErr) ||
		errors.As(err, &invalidErr) || errors.As(err, &recordErr) || errors.As(err, &alertErr)
}

func (c *WebDAVConfig) tlsConfig() (*tls.Config, error) {
	hostname := c.url.Hostname()
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: hostname}
	if c.tlsPin == "" {
		return cfg, nil
	}
	pin, err := hex.DecodeString(c.tlsPin)
	if err != nil || len(pin) != sha256.Size {
		return nil, newWebDAVError(UploadCodeConfig, "WebDAV destination is not configured correctly")
	}
	// #nosec G402 -- standard CA verification is replaced by leaf validity,
	// hostname verification and a constant-time SHA-256 pin check below.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errWebDAVTLSVerification
		}
		leaf := state.PeerCertificates[0]
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return errWebDAVTLSVerification
		}
		if err := leaf.VerifyHostname(hostname); err != nil {
			return errWebDAVTLSVerification
		}
		sum := sha256.Sum256(leaf.Raw)
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			return errWebDAVTLSPinMismatch
		}
		return nil
	}
	return cfg, nil
}

// uploadArchive streams one managed archive to the WebDAV directory with an
// HTTPS PUT and Basic Auth. Redirects are never followed, proxies are not
// used, and the whole exchange is bounded by the config timeout and ctx.
// Without a TLS pin, normal CA + hostname verification is mandatory. With a
// pin, only the exact leaf (valid at the current time and matching the URL
// host) is trusted; every other certificate is refused. Errors are static
// WebDAVError values.
func (c *WebDAVConfig) uploadArchive(ctx context.Context, localPath, name string) error {
	if _, err := c.clone(); err != nil {
		return err
	}
	if !IsManagedBackupName(name) || !strings.HasSuffix(name, ArchiveExtension) {
		return newWebDAVError(UploadCodeConfig, "only managed backup archives can be uploaded")
	}
	before, err := os.Lstat(localPath)
	if err != nil || before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > int64(MaxArchiveBytes) {
		return newWebDAVError(UploadCodeLocalFile, "local backup archive is unavailable or failed safety checks")
	}
	f, err := os.Open(localPath)
	if err != nil {
		return newWebDAVError(UploadCodeLocalFile, "local backup archive could not be opened")
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Size() != before.Size() {
		return newWebDAVError(UploadCodeLocalFile, "local backup archive changed while being opened")
	}
	target := *c.url
	target.Path = c.url.Path + name
	target.RawPath = ""

	timeout := c.timeout
	if timeout <= 0 || timeout > defaultWebDAVUploadLimit {
		timeout = defaultWebDAVUploadLimit
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tlsConfig, err := c.tlsConfig()
	if err != nil {
		return err
	}

	transport := &http.Transport{
		// No proxy: Basic Auth must only ever reach the configured host.
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never follow a redirect: this keeps Basic Auth from leaking to
			// another origin or path and treats redirects as upload failure.
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, target.String(), f)
	if err != nil {
		return newWebDAVError(UploadCodeConfig, "WebDAV upload request could not be built")
	}
	req.ContentLength = before.Size()
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set("User-Agent", "vantage-backup/1")
	if c.username != "" {
		req.SetBasicAuth(c.username, string(c.password))
	}
	resp, err := client.Do(req)
	if err != nil {
		switch {
		case errors.Is(reqCtx.Err(), context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return newWebDAVError(UploadCodeTimeout, "WebDAV upload timed out")
		case errors.Is(err, errWebDAVTLSPinMismatch):
			return newWebDAVError(UploadCodeTLSPin, "WebDAV TLS leaf certificate does not match the configured fingerprint")
		case errors.Is(err, errWebDAVTLSVerification), isWebDAVTLSHandshakeError(err):
			return newWebDAVError(UploadCodeTLS, "WebDAV TLS certificate verification failed")
		default:
			return newWebDAVError(UploadCodeNetwork, "WebDAV upload failed: network error")
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebDAVResponseBytes))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return newWebDAVError(UploadCodeRedirect, "WebDAV upload was redirected; redirects are refused")
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return newWebDAVError(UploadCodeAuth, "WebDAV upload was rejected: authentication or permission failure")
	default:
		return newWebDAVError(UploadCodeHTTPStatus, fmt.Sprintf("WebDAV upload failed with HTTP status %d", resp.StatusCode))
	}
}

func uploadCodeForError(err error) string {
	var werr *WebDAVError
	if errors.As(err, &werr) && uploadCodeRe.MatchString(werr.Code) {
		return werr.Code
	}
	return UploadCodeNetwork
}
