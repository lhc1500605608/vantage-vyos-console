package router

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"vantage/internal/changes"
)

const maxVyosResponseBytes = 8 * 1024 * 1024

// TransportResponse is the raw HTTP-ish response returned by a VyosTransport.
type TransportResponse struct {
	Status int
	Body   string
}

// VyosTransport abstracts the VyOS HTTP API transport (HTTPS with optional
// insecure TLS in lab setups, or plain HTTP only when explicitly allowed).
type VyosTransport interface {
	Post(ctx context.Context, endpoint string, form map[string]string) (TransportResponse, error)
	Get(ctx context.Context, endpoint string) (TransportResponse, error)
}

// RouterAPIError mirrors Node's RouterApiError: a stable code, a message and an
// optional HTTP status (0 when the request never produced a response).
type RouterAPIError struct {
	Code    string
	Message string
	Status  int
}

func (e *RouterAPIError) Error() string { return e.Message }

// TransportOptions configures HTTPTransport.
type TransportOptions struct {
	TimeoutMs   int
	TLSInsecure bool
	AllowHTTP   bool
}

// HTTPTransport is the default VyosTransport speaking to the VyOS HTTPS API.
type HTTPTransport struct {
	base      *url.URL
	allowHTTP bool
	client    *http.Client
}

// NewHTTPTransport validates the base URL and builds the HTTP transport.
func NewHTTPTransport(baseURL string, opts TransportOptions) (*HTTPTransport, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("VyOS API 地址只支持 HTTPS。")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, errors.New("VyOS API 地址只支持 HTTPS。")
	}
	if scheme == "http" && !opts.AllowHTTP {
		return nil, errors.New("已拒绝明文 HTTP 连接 VyOS API。")
	}
	if !strings.HasSuffix(parsed.Path, "/") {
		parsed.Path += "/"
	}
	timeout := time.Duration(opts.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if scheme == "https" {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: opts.TLSInsecure} //nolint:gosec // explicit operator opt-in for lab routers with self-signed certs
		transport.TLSClientConfig = tlsConfig
	}
	return &HTTPTransport{
		base:      parsed,
		allowHTTP: opts.AllowHTTP,
		client:    &http.Client{Timeout: timeout, Transport: transport},
	}, nil
}

func (t *HTTPTransport) request(ctx context.Context, method, endpoint string, payload *string) (TransportResponse, error) {
	relative, err := url.Parse(strings.TrimPrefix(endpoint, "/"))
	if err != nil {
		return TransportResponse{}, &RouterAPIError{Code: "BAD_ENDPOINT", Message: "无效的 VyOS API 路径。"}
	}
	target := t.base.ResolveReference(relative)
	if target.Scheme != t.base.Scheme || target.Host != t.base.Host {
		return TransportResponse{}, &RouterAPIError{Code: "BAD_ENDPOINT", Message: "拒绝访问 VyOS API 以外的地址。"}
	}
	if target.Scheme == "http" && !t.allowHTTP {
		return TransportResponse{}, &RouterAPIError{Code: "INSECURE_TRANSPORT", Message: "已拒绝非 HTTPS 的 VyOS API 请求。"}
	}
	var body io.Reader
	if payload != nil {
		body = strings.NewReader(*payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return TransportResponse{}, &RouterAPIError{Code: "BAD_ENDPOINT", Message: "无效的 VyOS API 路径。"}
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return TransportResponse{}, &RouterAPIError{Code: "NETWORK_ERROR", Message: "无法连接 VyOS API：" + err.Error()}
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxVyosResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return TransportResponse{}, &RouterAPIError{Code: "NETWORK_ERROR", Message: "读取 VyOS API 响应失败：" + err.Error()}
	}
	if len(raw) > maxVyosResponseBytes {
		return TransportResponse{}, &RouterAPIError{Code: "NETWORK_ERROR", Message: "VyOS API 响应体超过安全上限。"}
	}
	return TransportResponse{Status: resp.StatusCode, Body: string(raw)}, nil
}

// Post implements VyosTransport.
func (t *HTTPTransport) Post(ctx context.Context, endpoint string, form map[string]string) (TransportResponse, error) {
	values := url.Values{}
	for key, value := range form {
		values.Set(key, value)
	}
	payload := values.Encode()
	return t.request(ctx, http.MethodPost, endpoint, &payload)
}

// Get implements VyosTransport.
func (t *HTTPTransport) Get(ctx context.Context, endpoint string) (TransportResponse, error) {
	return t.request(ctx, http.MethodGet, endpoint, nil)
}

// VyosClientOptions configures VyosClient.
type VyosClientOptions struct {
	BaseURL     string
	APIKey      string
	TimeoutMs   int
	TLSInsecure bool
	AllowHTTP   bool
	Transport   VyosTransport
}

// VyosClient is a port of server/vyos/client.ts.
type VyosClient struct {
	transport VyosTransport
	apiKey    string
}

// NewVyosClient builds a client; a nil Transport uses the HTTP transport.
func NewVyosClient(opts VyosClientOptions) (*VyosClient, error) {
	transport := opts.Transport
	if transport == nil {
		httpTransport, err := NewHTTPTransport(opts.BaseURL, TransportOptions{TimeoutMs: opts.TimeoutMs, TLSInsecure: opts.TLSInsecure, AllowHTTP: opts.AllowHTTP})
		if err != nil {
			return nil, err
		}
		transport = httpTransport
	}
	return &VyosClient{transport: transport, apiKey: opts.APIKey}, nil
}

func errorText(value any, fallback string) string {
	switch v := value.(type) {
	case string:
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return truncateRunes(trimmed, 600)
		}
	case nil:
		return fallback
	default:
		if raw, err := json.Marshal(v); err == nil {
			return truncateRunes(string(raw), 600)
		}
	}
	return fallback
}

type apiEnvelope struct {
	Success *bool `json:"success"`
	Data    any   `json:"data"`
	Error   any   `json:"error"`
}

func (c *VyosClient) call(ctx context.Context, endpoint string, data any) (any, error) {
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	response, err := c.transport.Post(ctx, endpoint, map[string]string{"key": c.apiKey, "data": string(encoded)})
	if err != nil {
		var apiErr *RouterAPIError
		if errors.As(err, &apiErr) {
			return nil, err
		}
		return nil, &RouterAPIError{Code: "NETWORK_ERROR", Message: "无法连接 VyOS API：" + err.Error()}
	}
	var parsed apiEnvelope
	dec := json.NewDecoder(bytes.NewReader([]byte(response.Body)))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		return nil, &RouterAPIError{Code: "INVALID_RESPONSE", Message: fmt.Sprintf("VyOS API 返回了非 JSON 响应（HTTP %d）。", response.Status), Status: response.Status}
	}
	if response.Status < 200 || response.Status >= 300 {
		message := errorText(parsed.Error, fmt.Sprintf("VyOS API 返回 HTTP %d", response.Status))
		if response.Status == http.StatusUnauthorized || response.Status == http.StatusForbidden {
			return nil, &RouterAPIError{Code: "AUTH_FAILED", Message: fmt.Sprintf("VyOS API 拒绝了认证（HTTP %d），请检查 API Key 与 HTTPS 配置。", response.Status), Status: response.Status}
		}
		return nil, &RouterAPIError{Code: "HTTP_ERROR", Message: message, Status: response.Status}
	}
	if parsed.Success == nil || !*parsed.Success {
		return nil, &RouterAPIError{Code: "API_ERROR", Message: errorText(parsed.Error, "VyOS API 返回失败。"), Status: response.Status}
	}
	return parsed.Data, nil
}

// VyosInfo is the optional metadata returned by GET /info.
type VyosInfo struct {
	Version  string
	Hostname string
	Banner   string
}

func asWireString(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return ""
}

// Info fetches optional router metadata; failures are swallowed like in Node.
func (c *VyosClient) Info(ctx context.Context) VyosInfo {
	response, err := c.transport.Get(ctx, "info")
	if err != nil || response.Status < 200 || response.Status >= 300 {
		return VyosInfo{}
	}
	var parsed struct {
		Success bool `json:"success"`
		Data    struct {
			Version  string `json:"version"`
			Hostname string `json:"hostname"`
			Banner   string `json:"banner"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(response.Body), &parsed); err != nil || !parsed.Success {
		return VyosInfo{}
	}
	return VyosInfo{Version: parsed.Data.Version, Hostname: parsed.Data.Hostname, Banner: parsed.Data.Banner}
}

type vyosCommand struct {
	Op    string   `json:"op"`
	Path  []string `json:"path"`
	Value *string  `json:"value,omitempty"`
}

func commandsFromOps(ops []changes.VyosOp) []vyosCommand {
	commands := make([]vyosCommand, 0, len(ops))
	for _, op := range ops {
		commands = append(commands, vyosCommand{Op: op.Op, Path: op.Path, Value: op.Value})
	}
	return commands
}

// Configure submits operations, optionally under commit-confirm (minutes).
func (c *VyosClient) Configure(ctx context.Context, ops []changes.VyosOp, confirmMinutes int) (any, error) {
	commands := commandsFromOps(ops)
	if confirmMinutes > 0 {
		return c.call(ctx, "configure", map[string]any{"commands": commands, "confirm_time": confirmMinutes})
	}
	return c.call(ctx, "configure", commands)
}

var confirmFallbackPattern = regexp.MustCompile(`(?i)not a valid operation|confirm|op\b`)

// ConfirmConfigure confirms a pending commit-confirm on the router.
func (c *VyosClient) ConfirmConfigure(ctx context.Context) (any, error) {
	data, err := c.call(ctx, "config-file", map[string]any{"op": "confirm"})
	if err != nil {
		var apiErr *RouterAPIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusBadRequest && confirmFallbackPattern.MatchString(apiErr.Message) {
			return c.call(ctx, "configure", map[string]any{"op": "confirm"})
		}
		return nil, err
	}
	return data, nil
}

// SaveConfig persists the running configuration to the boot configuration.
func (c *VyosClient) SaveConfig(ctx context.Context) (any, error) {
	return c.call(ctx, "config-file", map[string]any{"op": "save"})
}

var emptyConfigPattern = regexp.MustCompile(`(?i)empty|not found|does not exist`)

// ShowConfig retrieves the running configuration as a JSON object.
func (c *VyosClient) ShowConfig(ctx context.Context, path []string) (map[string]any, error) {
	if path == nil {
		path = []string{}
	}
	data, err := c.call(ctx, "retrieve", map[string]any{"op": "showConfig", "path": path})
	if err != nil {
		var apiErr *RouterAPIError
		if errors.As(err, &apiErr) && emptyConfigPattern.MatchString(apiErr.Message) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	if obj, ok := data.(map[string]any); ok {
		return obj, nil
	}
	return map[string]any{}, nil
}

// Show runs a VyOS operational command (for example configuration commands).
func (c *VyosClient) Show(ctx context.Context, path []string) (any, error) {
	return c.call(ctx, "show", map[string]any{"op": "show", "path": path})
}
