// Package settings stores Vantage-only system preferences (container registry
// mirrors and the rootless Podman pull proxy) and renders the files Podman
// consumes. It never writes VyOS configuration or talks to the VyOS API.
package settings

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"vantage/internal/auth"
	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	RegistryOfficial = "official"
	RegistryMirror   = "mirror"
	RegistryCustom   = "custom"

	// PresetMirrorLocation is the tested domestic Docker Hub mirror.
	PresetMirrorLocation = "docker.m.daocloud.io"
	// ProxyPasswordContext is the AES-GCM AAD for the stored proxy password.
	ProxyPasswordContext = "vantage.system-settings.proxy.v1"

	kvKey             = "vantage.systemSettings.v1"
	registriesRelPath = ".config/containers/registries.conf"
	proxyEnvFileName  = "podman-proxy.env"

	maxProxyURLLength      = 2048
	maxNoProxyLength       = 2048
	maxNoProxyEntries      = 128
	maxUsernameLength      = 256
	maxPasswordLength      = 1024
	maxRegistryHostLength  = 300
	managedFileHeader      = "# Managed by Vantage System Settings. Manual edits are overwritten when settings are saved.\n"
	proxyCredentialsErrMsg = "无法解密已保存的代理凭据；请恢复原 VANTAGE_DATA_KEY 后重启服务，或清除代理凭据。"
)

// RegistryConfig is the persisted registry-source selection.
type RegistryConfig struct {
	Mode   string `json:"mode"`
	Custom string `json:"custom,omitempty"`
}

type storedProxy struct {
	HTTPProxy   string `json:"httpProxy"`
	HTTPSProxy  string `json:"httpsProxy"`
	NoProxy     string `json:"noProxy"`
	Username    string `json:"username"`
	PasswordEnc string `json:"passwordEnc,omitempty"`
}

type storedConfig struct {
	Registry        RegistryConfig `json:"registry"`
	Proxy           storedProxy    `json:"proxy"`
	RestartRequired bool           `json:"restartRequired"`
	UpdatedAt       int64          `json:"updatedAt"`
}

// RegistryView is the public registry selection plus the server-provided preset.
type RegistryView struct {
	Mode         string `json:"mode"`
	PresetMirror string `json:"presetMirror"`
	Custom       string `json:"custom"`
}

// ProxyView is the redacted public proxy configuration. The password is never returned.
type ProxyView struct {
	HTTPProxy          string `json:"httpProxy"`
	HTTPSProxy         string `json:"httpsProxy"`
	NoProxy            string `json:"noProxy"`
	Username           string `json:"username"`
	PasswordConfigured bool   `json:"passwordConfigured"`
}

// SystemSettings is the GET /api/settings/system response and PUT response.
type SystemSettings struct {
	Registry             RegistryView `json:"registry"`
	Proxy                ProxyView    `json:"proxy"`
	RestartRequired      bool         `json:"restartRequired"`
	CredentialsAvailable bool         `json:"credentialsAvailable"`
	UpdatedAt            *int64       `json:"updatedAt"`
}

// Update is the PUT /api/settings/system request body (full replacement).
type Update struct {
	Registry RegistryInput `json:"registry"`
	Proxy    ProxyInput    `json:"proxy"`
}

type RegistryInput struct {
	Mode   string `json:"mode"`
	Custom string `json:"custom"`
}

type ProxyInput struct {
	HTTPProxy        string `json:"httpProxy"`
	HTTPSProxy       string `json:"httpsProxy"`
	NoProxy          string `json:"noProxy"`
	Username         string `json:"username"`
	Password         string `json:"password"`
	ClearCredentials bool   `json:"clearCredentials"`
}

// Service owns settings persistence and the generated Podman files.
type Service struct {
	db      *sql.DB
	key     []byte
	dataDir string
	now     func() time.Time

	mu sync.RWMutex
}

// New builds the settings service. An invalid VANTAGE_DATA_KEY fails fast, matching
// the other modules that parse it; an absent key still allows URL-only proxy config
// and registry selection, but rejects saving proxy credentials.
func New(cfg *config.Config, st *store.Store) (*Service, error) {
	if cfg == nil {
		return nil, errors.New("settings: nil config")
	}
	if st == nil || st.DB() == nil {
		return nil, errors.New("settings: nil store")
	}
	key, err := auth.ParseDataKey(cfg.VantageDataKey)
	if err != nil {
		return nil, err
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		return nil, errors.New("settings: DATA_DIR is required")
	}
	return &Service{db: st.DB(), key: key, dataDir: dataDir, now: time.Now}, nil
}

func validationError(format string, args ...any) error {
	return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", fmt.Sprintf(format, args...))
}

func (s *Service) registriesPath() string {
	return filepath.Join(s.dataDir, ".config", "containers", "registries.conf")
}

func (s *Service) proxyEnvPath() string {
	return filepath.Join(s.dataDir, proxyEnvFileName)
}

func (s *Service) public(st storedConfig, stored bool) SystemSettings {
	var updated *int64
	if stored {
		value := st.UpdatedAt
		updated = &value
	}
	return SystemSettings{
		Registry: RegistryView{
			Mode:         st.Registry.Mode,
			PresetMirror: PresetMirrorLocation,
			Custom:       st.Registry.Custom,
		},
		Proxy: ProxyView{
			HTTPProxy:          st.Proxy.HTTPProxy,
			HTTPSProxy:         st.Proxy.HTTPSProxy,
			NoProxy:            st.Proxy.NoProxy,
			Username:           st.Proxy.Username,
			PasswordConfigured: st.Proxy.PasswordEnc != "",
		},
		RestartRequired:      st.RestartRequired,
		CredentialsAvailable: s.key != nil,
		UpdatedAt:            updated,
	}
}

func (s *Service) loadStored() (storedConfig, bool, error) {
	raw, ok, err := store.GetKv(s.db, kvKey)
	if err != nil || !ok {
		return storedConfig{}, false, err
	}
	var st storedConfig
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return storedConfig{}, false, nil
	}
	registry, err := normalizeRegistry(RegistryInput{Mode: st.Registry.Mode, Custom: st.Registry.Custom})
	if err != nil {
		registry = RegistryConfig{Mode: RegistryOfficial}
	}
	st.Registry = registry
	return st, true, nil
}

// Get returns the stored settings, or defaults that adopt an existing manually
// written registries.conf mirror until the first save takes ownership.
func (s *Service) Get() (SystemSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok, err := s.loadStored()
	if err != nil {
		return SystemSettings{}, err
	}
	if !ok {
		return s.public(storedConfig{Registry: s.importRegistry()}, false), nil
	}
	return s.public(st, true), nil
}

// importRegistry reads the mirror of a pre-existing registries.conf so the UI
// reflects the effective source instead of silently resetting a manual mirror.
func (s *Service) importRegistry() RegistryConfig {
	data, ok, err := readFileIfExists(s.registriesPath())
	if err != nil || !ok {
		return RegistryConfig{Mode: RegistryOfficial}
	}
	mirror := firstMirrorLocation(string(data))
	if mirror == "" {
		return RegistryConfig{Mode: RegistryOfficial}
	}
	normalized, err := normalizeRegistryHost(mirror)
	if err != nil {
		return RegistryConfig{Mode: RegistryOfficial}
	}
	if normalized == PresetMirrorLocation {
		return RegistryConfig{Mode: RegistryMirror}
	}
	return RegistryConfig{Mode: RegistryCustom, Custom: normalized}
}

// firstMirrorLocation extracts the first location inside a [[registry.mirror]] table.
func firstMirrorLocation(text string) string {
	inMirror := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			header := strings.NewReplacer(" ", "", "\t", "").Replace(line)
			inMirror = header == "[[registry.mirror]]"
			continue
		}
		if !inMirror {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "location" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) < 2 || (value[0] != '"' && value[0] != '\'') {
			continue
		}
		quote := value[0]
		if end := strings.IndexByte(value[1:], quote); end >= 0 {
			location := value[1 : 1+end]
			if location != "" {
				return location
			}
		}
	}
	return ""
}

// Save validates the full update, generates both Podman files atomically and
// only then commits the stored settings. File/DB failures roll back best-effort.
func (s *Service) Save(in Update) (SystemSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	registry, err := normalizeRegistry(in.Registry)
	if err != nil {
		return SystemSettings{}, err
	}
	prev, hasPrev, err := s.loadStored()
	if err != nil {
		return SystemSettings{}, err
	}
	var prevProxy storedProxy
	if hasPrev {
		prevProxy = prev.Proxy
	}
	proxy, err := s.normalizeProxy(in.Proxy, prevProxy)
	if err != nil {
		return SystemSettings{}, err
	}
	password, err := s.decryptPassword(proxy.PasswordEnc)
	if err != nil {
		return SystemSettings{}, err
	}
	registriesData, err := RenderRegistries(registry)
	if err != nil {
		return SystemSettings{}, err
	}
	envData, err := RenderProxyEnv(proxy, password)
	if err != nil {
		return SystemSettings{}, err
	}

	oldRegistries, registriesExisted, err := readFileIfExists(s.registriesPath())
	if err != nil {
		return SystemSettings{}, fileError("读取镜像源配置", err)
	}
	oldEnv, envExisted, err := readFileIfExists(s.proxyEnvPath())
	if err != nil {
		return SystemSettings{}, fileError("读取代理配置", err)
	}
	regsChanged := !registriesExisted || !bytes.Equal(oldRegistries, registriesData)
	envChanged := false
	if envData == nil {
		envChanged = envExisted
	} else {
		envChanged = !envExisted || !bytes.Equal(oldEnv, envData)
	}

	rollback := func() {
		if regsChanged {
			restoreFile(s.registriesPath(), oldRegistries, registriesExisted)
		}
		if envChanged {
			restoreFile(s.proxyEnvPath(), oldEnv, envExisted)
		}
	}

	if regsChanged {
		if err := writeFileAtomic(s.registriesPath(), registriesData, 0o600); err != nil {
			rollback()
			return SystemSettings{}, fileError("写入镜像源配置", err)
		}
	}
	if envChanged {
		if envData == nil {
			if err := os.Remove(s.proxyEnvPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
				rollback()
				return SystemSettings{}, fileError("移除代理配置", err)
			}
		} else if err := writeFileAtomic(s.proxyEnvPath(), envData, 0o600); err != nil {
			rollback()
			return SystemSettings{}, fileError("写入代理配置", err)
		}
	}

	next := storedConfig{
		Registry:        registry,
		Proxy:           proxy,
		RestartRequired: prev.RestartRequired || regsChanged || envChanged,
		UpdatedAt:       s.now().UnixMilli(),
	}
	raw, err := json.Marshal(next)
	if err != nil {
		rollback()
		return SystemSettings{}, err
	}
	if err := store.SetKv(s.db, kvKey, string(raw)); err != nil {
		rollback()
		return SystemSettings{}, err
	}
	return s.public(next, true), nil
}

// AckRestart clears the admin-visible "restart Podman" reminder. It never touches
// the generated files or restarts any service.
func (s *Service) AckRestart() (SystemSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok, err := s.loadStored()
	if err != nil {
		return SystemSettings{}, err
	}
	if !ok {
		return s.public(storedConfig{Registry: s.importRegistry()}, false), nil
	}
	if st.RestartRequired {
		st.RestartRequired = false
		raw, err := json.Marshal(st)
		if err != nil {
			return SystemSettings{}, err
		}
		if err := store.SetKv(s.db, kvKey, string(raw)); err != nil {
			return SystemSettings{}, err
		}
	}
	return s.public(st, true), nil
}

func (s *Service) encryptPassword(plain string) (string, error) {
	if s.key == nil {
		return "", validationError("当前服务未配置 VANTAGE_DATA_KEY，无法保存代理账号密码；可仅填写代理地址。")
	}
	encrypted, err := auth.EncryptSecretWithContext(plain, s.key, ProxyPasswordContext)
	if err != nil {
		return "", errors.New("settings: encrypt proxy password failed")
	}
	return encrypted, nil
}

func (s *Service) decryptPassword(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if s.key == nil {
		return "", model.NewAppError(http.StatusConflict, "PROXY_CREDENTIALS_UNAVAILABLE", proxyCredentialsErrMsg)
	}
	plain, err := auth.DecryptSecretWithContext(encoded, s.key, ProxyPasswordContext)
	if err != nil {
		return "", model.NewAppError(http.StatusConflict, "PROXY_CREDENTIALS_UNAVAILABLE", proxyCredentialsErrMsg)
	}
	return plain, nil
}

func normalizeRegistry(in RegistryInput) (RegistryConfig, error) {
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	switch mode {
	case RegistryOfficial, RegistryMirror:
		return RegistryConfig{Mode: mode}, nil
	case RegistryCustom:
		host, err := normalizeRegistryHost(in.Custom)
		if err != nil {
			return RegistryConfig{}, err
		}
		return RegistryConfig{Mode: mode, Custom: host}, nil
	default:
		return RegistryConfig{}, validationError("镜像源模式无效，仅支持 Docker 官方、国内镜像或自定义源。")
	}
}

func normalizeRegistryHost(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", validationError("请填写自定义镜像源地址。")
	}
	if len(value) > maxRegistryHostLength {
		return "", validationError("自定义镜像源地址过长。")
	}
	if hasUnsafeURLChars(value) || strings.ContainsAny(value, "/\\?#@[]") {
		return "", validationError("自定义镜像源仅支持主机名或主机名:端口（例如 mirror.example.com:5000），不能包含协议、路径或凭据。")
	}
	host, port := value, ""
	if strings.Count(value, ":") > 1 {
		return "", validationError("自定义镜像源地址无效，请使用主机名或主机名:端口。")
	}
	if index := strings.LastIndex(value, ":"); index >= 0 {
		host, port = value[:index], value[index+1:]
		if !validPort(port) {
			return "", validationError("自定义镜像源的端口无效，必须在 1–65535 之间。")
		}
	}
	if !validHost(host) {
		return "", validationError("自定义镜像源主机名无效，请使用字母、数字、点和连字符组成的主机名（例如 mirror.example.com）。")
	}
	host = strings.ToLower(host)
	if port != "" {
		return host + ":" + port, nil
	}
	return host, nil
}

func normalizeProxyURL(raw, label string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if len(value) > maxProxyURLLength {
		return "", validationError("%s过长。", label)
	}
	if hasUnsafeURLChars(value) {
		return "", validationError("%s不能包含空白或控制字符。", label)
	}
	parsed, err := url.Parse(value)
	if err != nil || !parsed.IsAbs() || parsed.Opaque != "" || parsed.Host == "" || parsed.Hostname() == "" {
		return "", validationError("%s格式无效，请输入如 http://proxy.example.com:8080 的地址。", label)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" && scheme != "socks5" {
		return "", validationError("%s仅支持 http://、https:// 或 socks5://。", label)
	}
	if parsed.User != nil {
		return "", validationError("%s不能包含账号密码，请使用下方的代理用户名和密码字段。", label)
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || (parsed.RawPath != "" && parsed.RawPath != "/") {
		return "", validationError("%s仅支持协议、主机和端口，不能包含路径、查询参数或片段。", label)
	}
	if !validHost(parsed.Hostname()) {
		return "", validationError("%s的主机名无效。", label)
	}
	if port := parsed.Port(); port != "" {
		if !validPort(port) {
			return "", validationError("%s的端口无效，必须在 1–65535 之间。", label)
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return "", validationError("%s的端口无效，必须在 1–65535 之间。", label)
	}
	parsed.Scheme = scheme
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = ""
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return parsed.String(), nil
}

func normalizeNoProxy(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if len(value) > maxNoProxyLength {
		return "", validationError("不代理地址列表过长。")
	}
	seen := map[string]bool{}
	entries := make([]string, 0, 8)
	for _, part := range strings.Split(value, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if len(token) > 255 || !validNoProxyToken(token) {
			return "", validationError("不代理地址列表格式无效，请填写逗号分隔的主机名、IP、CIDR 或域名后缀（如 localhost,127.0.0.1,.local）。")
		}
		if strings.Contains(token, "/") {
			if _, _, err := net.ParseCIDR(token); err != nil {
				return "", validationError("不代理地址列表包含无效的 CIDR：%s。", token)
			}
		}
		key := strings.ToLower(token)
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, token)
		if len(entries) > maxNoProxyEntries {
			return "", validationError("不代理地址列表最多支持 %d 项。", maxNoProxyEntries)
		}
	}
	return strings.Join(entries, ","), nil
}

func validNoProxyToken(token string) bool {
	for _, r := range token {
		if r > unicode.MaxASCII {
			return false
		}
		isLetter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		isDigit := r >= '0' && r <= '9'
		if isLetter || isDigit {
			continue
		}
		switch r {
		case '*', '.', '-', '_', ':', '/', '[', ']':
			continue
		default:
			return false
		}
	}
	return true
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := 0; index < len(label); index++ {
			char := label[index]
			if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-') {
				return false
			}
		}
	}
	return true
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for index := 0; index < len(port); index++ {
		if port[index] < '0' || port[index] > '9' {
			return false
		}
	}
	value, err := strconv.Atoi(port)
	return err == nil && value >= 1 && value <= 65535
}

func hasUnsafeURLChars(value string) bool {
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateCredential(raw string, max int, label string) error {
	if !utf8.ValidString(raw) {
		return validationError("%s包含无效字符。", label)
	}
	if utf8.RuneCountInString(raw) > max {
		return validationError("%s不能超过 %d 个字符。", label, max)
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return validationError("%s不能包含换行或控制字符。", label)
		}
	}
	return nil
}

// normalizeProxy validates the proxy update and resolves password keep/replace/clear
// semantics against the previously stored credentials.
func (s *Service) normalizeProxy(in ProxyInput, prev storedProxy) (storedProxy, error) {
	httpProxy, err := normalizeProxyURL(in.HTTPProxy, "HTTP 代理地址")
	if err != nil {
		return storedProxy{}, err
	}
	httpsProxy, err := normalizeProxyURL(in.HTTPSProxy, "HTTPS 代理地址")
	if err != nil {
		return storedProxy{}, err
	}
	noProxy, err := normalizeNoProxy(in.NoProxy)
	if err != nil {
		return storedProxy{}, err
	}
	username := strings.TrimSpace(in.Username)
	if err := validateCredential(username, maxUsernameLength, "代理用户名"); err != nil {
		return storedProxy{}, err
	}
	if err := validateCredential(in.Password, maxPasswordLength, "代理密码"); err != nil {
		return storedProxy{}, err
	}
	if in.ClearCredentials && (username != "" || in.Password != "") {
		return storedProxy{}, validationError("清除代理凭据时不能同时填写代理用户名或密码。")
	}
	hasProxy := httpProxy != "" || httpsProxy != ""
	if !hasProxy {
		if username != "" || in.Password != "" {
			return storedProxy{}, validationError("配置代理凭据前请先填写至少一个代理地址。")
		}
		// Removing every proxy also drops remembered credentials and bypass rules.
		return storedProxy{}, nil
	}
	next := storedProxy{HTTPProxy: httpProxy, HTTPSProxy: httpsProxy, NoProxy: noProxy}
	if in.ClearCredentials {
		return next, nil
	}
	switch {
	case in.Password != "":
		if username == "" {
			return storedProxy{}, validationError("填写代理密码时必须同时填写代理用户名。")
		}
		encrypted, err := s.encryptPassword(in.Password)
		if err != nil {
			return storedProxy{}, err
		}
		next.Username = username
		next.PasswordEnc = encrypted
	case username != "":
		existing := prev.PasswordEnc != ""
		if existing && prev.Username == username {
			next.Username = username
			next.PasswordEnc = prev.PasswordEnc
			return next, nil
		}
		if existing && prev.Username != username {
			return storedProxy{}, validationError("修改代理用户名时请同时输入新密码。")
		}
		return storedProxy{}, validationError("填写代理用户名时必须同时填写代理密码。")
	default:
		// Empty username without a new password clears any stored credentials.
		next.Username = ""
		next.PasswordEnc = ""
	}
	return next, nil
}

// RenderRegistries renders the rootless Podman registries.conf content for a mode.
func RenderRegistries(registry RegistryConfig) ([]byte, error) {
	normalized, err := normalizeRegistry(RegistryInput{Mode: registry.Mode, Custom: registry.Custom})
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	out.WriteString(managedFileHeader)
	out.WriteString("unqualified-search-registries = [\"docker.io\"]\n\n")
	out.WriteString("[[registry]]\nlocation = \"docker.io\"\n")
	mirror := ""
	switch normalized.Mode {
	case RegistryMirror:
		mirror = PresetMirrorLocation
	case RegistryCustom:
		mirror = normalized.Custom
	}
	if mirror != "" {
		out.WriteString("\n[[registry.mirror]]\nlocation = \"" + mirror + "\"\n")
	}
	return []byte(out.String()), nil
}

// RenderProxyEnv renders the systemd EnvironmentFile consumed by vantage-podman.service.
// It returns nil when no proxy URL is configured. Credentials are embedded only in
// the proxy URLs (percent-encoded), never in NO_PROXY.
func RenderProxyEnv(proxy storedProxy, password string) ([]byte, error) {
	if proxy.HTTPProxy == "" && proxy.HTTPSProxy == "" {
		return nil, nil
	}
	if password != "" && proxy.Username == "" {
		return nil, errors.New("settings: proxy password without username")
	}
	var out strings.Builder
	out.WriteString(managedFileHeader)
	writeProxy := func(key, raw string) error {
		if raw == "" {
			return nil
		}
		value := raw
		if password != "" {
			withCredentials, err := embedProxyCredentials(raw, proxy.Username, password)
			if err != nil {
				return err
			}
			value = withCredentials
		}
		if !envValueSafe(value) {
			return errors.New("settings: generated proxy value is not safe for EnvironmentFile")
		}
		out.WriteString(key + "=" + value + "\n")
		return nil
	}
	if err := writeProxy("HTTP_PROXY", proxy.HTTPProxy); err != nil {
		return nil, err
	}
	if err := writeProxy("HTTPS_PROXY", proxy.HTTPSProxy); err != nil {
		return nil, err
	}
	if proxy.NoProxy != "" {
		if !envValueSafe(proxy.NoProxy) {
			return nil, errors.New("settings: generated NO_PROXY value is not safe for EnvironmentFile")
		}
		out.WriteString("NO_PROXY=" + proxy.NoProxy + "\n")
	}
	return []byte(out.String()), nil
}

// embedProxyCredentials adds percent-encoded userinfo using only unreserved
// characters so the result is always safe inside a systemd EnvironmentFile.
func embedProxyCredentials(raw, username, password string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", errors.New("settings: invalid proxy URL")
	}
	return parsed.Scheme + "://" + strictUserinfoEscape(username) + ":" + strictUserinfoEscape(password) + "@" + parsed.Host, nil
}

func strictUserinfoEscape(value string) string {
	const hexDigits = "0123456789ABCDEF"
	var out strings.Builder
	for index := 0; index < len(value); index++ {
		char := value[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '.' || char == '_' || char == '~' {
			out.WriteByte(char)
			continue
		}
		out.WriteByte('%')
		out.WriteByte(hexDigits[char>>4])
		out.WriteByte(hexDigits[char&0x0f])
	}
	return out.String()
}

func envValueSafe(value string) bool {
	for _, r := range value {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\'' || r == '\\' || r == '`' || r == '#' {
			return false
		}
	}
	return true
}

func readFileIfExists(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vantage-settings-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	// The temp file already carried perm before rename; re-tightening is best-effort.
	_ = os.Chmod(path, perm)
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}

// restoreFile puts back a pre-save file snapshot; it is best-effort only.
func restoreFile(path string, data []byte, existed bool) {
	if existed {
		if err := writeFileAtomic(path, data, 0o600); err != nil {
			log.Printf("[vantage] settings: restore %s failed: %v", filepath.Base(path), err)
		}
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[vantage] settings: remove %s failed: %v", filepath.Base(path), err)
	}
}

func fileError(action string, err error) error {
	log.Printf("[vantage] settings: %s failed: %v", action, err)
	return model.NewAppError(http.StatusInternalServerError, "SETTINGS_WRITE_FAILED", action+"失败，请检查 Vantage 数据目录权限。")
}
