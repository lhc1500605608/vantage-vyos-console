package httpapi

import (
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"vantage/internal/model"
)

type oidcOptions struct {
	Enabled               bool
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
	ClientID              string
	ClientSecret          string
	RedirectURI           string
	Scopes                string
	Label                 string
	AllowedEmailDomains   []string
	AutoProvision         bool
	DefaultRole           model.Role
	AdminEmails           []string
	AdminGroups           []string
	GroupClaim            string
	RequireEmailVerified  bool
	PostLoginPath         string
	AllowHTTP             bool
	TimeoutMs             int
}

const (
	oidcDefaultScopes    = "openid profile email"
	oidcDefaultLabel     = "企业 SSO"
	oidcDefaultTimeoutMs = 8000
	oidcMinTimeoutMs     = 1000
	oidcMaxTimeoutMs     = 30000
)

var oidcControlCharsRe = regexp.MustCompile(`[\x00-\x1f\x7f-\x9f]`)

// loadOIDCOptions mirrors server/oidc.ts loadOidcOptions. Disabled unless OIDC_ENABLED=true.
func loadOIDCOptions() (oidcOptions, error) {
	disabled := oidcOptions{
		Enabled: false, Scopes: oidcDefaultScopes, Label: oidcDefaultLabel, AutoProvision: true,
		DefaultRole: model.RoleViewer, GroupClaim: "groups", RequireEmailVerified: true,
		PostLoginPath: "/", TimeoutMs: oidcDefaultTimeoutMs,
	}
	env := os.Getenv
	enabledRaw, _ := os.LookupEnv("OIDC_ENABLED")
	if !oidcEnvBool(enabledRaw, false) {
		return disabled, nil
	}
	allowHTTP := oidcEnvBool(env("OIDC_ALLOW_HTTP"), false)
	required := func(name string) (string, error) {
		raw := env(name)
		if strings.TrimSpace(raw) == "" {
			return "", errors.New("启用 OIDC 时必须设置 " + name + "。")
		}
		return strings.TrimSpace(raw), nil
	}
	issuerRaw, err := required("OIDC_ISSUER_URL")
	if err != nil {
		return disabled, err
	}
	issuer, err := parseOIDCIssuer(issuerRaw, allowHTTP)
	if err != nil {
		return disabled, err
	}
	redirectRaw, err := required("OIDC_REDIRECT_URI")
	if err != nil {
		return disabled, err
	}
	redirectURI, err := parseOIDCRedirectURI(redirectRaw, allowHTTP)
	if err != nil {
		return disabled, err
	}
	clientID, err := required("OIDC_CLIENT_ID")
	if err != nil {
		return disabled, err
	}
	if utf8.RuneCountInString(clientID) > 512 || oidcControlCharsRe.MatchString(clientID) {
		return disabled, errors.New("OIDC_CLIENT_ID 包含无效控制字符或长度超出限制。")
	}
	clientSecret := ""
	if raw, ok := os.LookupEnv("OIDC_CLIENT_SECRET"); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			if utf8.RuneCountInString(trimmed) > 4096 || oidcControlCharsRe.MatchString(trimmed) {
				return disabled, errors.New("OIDC_CLIENT_SECRET 包含无效控制字符或长度超出限制。")
			}
			clientSecret = trimmed
		}
	}
	rawScopes := strings.TrimSpace(env("OIDC_SCOPES"))
	if rawScopes == "" {
		rawScopes = oidcDefaultScopes
	}
	if oidcControlCharsRe.MatchString(rawScopes) {
		return disabled, errors.New("OIDC_SCOPES 包含无效控制字符。")
	}
	scopes := strings.Join(strings.Fields(rawScopes), " ")
	if scopes == "" {
		scopes = oidcDefaultScopes
	}
	label := strings.TrimSpace(env("OIDC_PROVIDER_LABEL"))
	if label == "" {
		label = oidcDefaultLabel
	}
	rawRole := strings.ToLower(strings.TrimSpace(env("OIDC_DEFAULT_ROLE")))
	if rawRole == "" {
		rawRole = "viewer"
	}
	if !model.IsRole(rawRole) {
		return disabled, errors.New("OIDC_DEFAULT_ROLE 仅支持 viewer、operator 或 admin。")
	}
	groupClaim := strings.TrimSpace(env("OIDC_GROUP_CLAIM"))
	if groupClaim == "" {
		groupClaim = "groups"
	}
	if oidcControlCharsRe.MatchString(groupClaim) {
		return disabled, errors.New("OIDC_GROUP_CLAIM 包含无效控制字符。")
	}
	postLoginPath := "/"
	if rawPost, ok := os.LookupEnv("OIDC_POST_LOGIN_PATH"); ok && rawPost != "" {
		if err := validateOIDCPostLoginPath(rawPost); err != nil {
			return disabled, err
		}
		postLoginPath = rawPost
	}
	return oidcOptions{
		Enabled:              true,
		Issuer:               issuer,
		ClientID:             clientID,
		ClientSecret:         clientSecret,
		RedirectURI:          redirectURI,
		Scopes:               scopes,
		Label:                label,
		AllowedEmailDomains:  csvLowerUnique(env("OIDC_ALLOWED_EMAIL_DOMAINS")),
		AutoProvision:        oidcEnvBool(env("OIDC_AUTO_PROVISION"), true),
		DefaultRole:          model.Role(rawRole),
		AdminEmails:          csvLowerUnique(env("OIDC_ADMIN_EMAILS")),
		AdminGroups:          csvUnique(env("OIDC_ADMIN_GROUPS")),
		GroupClaim:           groupClaim,
		RequireEmailVerified: oidcEnvBool(env("OIDC_REQUIRE_EMAIL_VERIFIED"), true),
		PostLoginPath:        postLoginPath,
		AllowHTTP:            allowHTTP,
		TimeoutMs:            parseOIDCTimeout(env("OIDC_TIMEOUT_MS")),
	}, nil
}

func oidcEnvBool(value string, fallback bool) bool {
	if value == "" {
		return fallback
	}
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return fallback
	}
	return normalized == "1" || normalized == "true" || normalized == "yes" || normalized == "on"
}

func oidcHasWhitespaceOrControl(value string) bool {
	for _, r := range value {
		if r <= 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\u00a0' || r == '\u2028' || r == '\u2029' || r == '\ufeff' {
			return true
		}
	}
	return false
}

func parseOIDCIssuer(raw string, allowHTTP bool) (string, error) {
	if oidcHasWhitespaceOrControl(raw) || strings.Contains(raw, `\`) {
		return "", errors.New("OIDC_ISSUER_URL 包含无效字符。")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("OIDC_ISSUER_URL 不是有效的 URL。")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return "", errors.New("OIDC_ISSUER_URL 必须使用 https；仅隔离测试环境可设置 OIDC_ALLOW_HTTP=true 允许 http。")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("OIDC_ISSUER_URL 不能包含凭据、查询参数或片段。")
	}
	return raw, nil
}

func oidcIsLoopbackHostname(host string) bool {
	h := strings.ToLower(host)
	h = strings.Trim(h, "[]")
	if h == "localhost" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 127
	}
	return ip.Equal(net.IPv6loopback)
}

func parseOIDCRedirectURI(raw string, allowHTTP bool) (string, error) {
	if oidcHasWhitespaceOrControl(raw) || strings.Contains(raw, `\`) {
		return "", errors.New("OIDC_REDIRECT_URI 包含无效字符。")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("OIDC_REDIRECT_URI 不是有效的 URL。")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("OIDC_REDIRECT_URI 必须是绝对的 http(s) 地址。")
	}
	hostname := u.Hostname()
	if scheme == "http" && !allowHTTP && !oidcIsLoopbackHostname(hostname) {
		return "", errors.New("OIDC_REDIRECT_URI 必须使用 https（回环地址或显式允许 http 的隔离环境除外）。")
	}
	if hostname == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", errors.New("OIDC_REDIRECT_URI 不能包含凭据或片段。")
	}
	return raw, nil
}

func validateOIDCPostLoginPath(raw string) error {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, `\`) || oidcControlCharsRe.MatchString(raw) {
		return errors.New("OIDC_POST_LOGIN_PATH 必须是以单个 / 开头的站内路径，不能以 // 开头，也不能包含反斜杠或控制字符。")
	}
	return nil
}

func csvLowerUnique(raw string) []string {
	return csvUniqueTransform(raw, strings.ToLower)
}

func csvUnique(raw string) []string {
	return csvUniqueTransform(raw, func(s string) string { return s })
}

func csvUniqueTransform(raw string, transform func(string) string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		item = transform(item)
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func parseOIDCTimeout(raw string) int {
	if strings.TrimSpace(raw) == "" {
		return oidcDefaultTimeoutMs
	}
	v := jsIntOIDC(raw)
	if v < oidcMinTimeoutMs {
		return oidcMinTimeoutMs
	}
	if v > oidcMaxTimeoutMs {
		return oidcMaxTimeoutMs
	}
	return v
}
