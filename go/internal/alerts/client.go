package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vantage/internal/config"
)

const (
	maxWebhookResponseBytes = 8 << 10
	maxWebhookRequestBytes  = 256 << 10
	maxWebhookRedirects     = 2
)

// errRedirectRejected marks a redirect that leaves the original origin, drops
// HTTPS to HTTP or exceeds the redirect limit. It is a permanent delivery
// failure: retrying cannot make a cross-origin redirect safe.
var errRedirectRejected = errors.New("webhook redirect rejected")

var errWebhookBodyTooLarge = errors.New("webhook body too large")

// newHTTPClient builds the only HTTP client used for webhook delivery. It uses
// the standard library transport with a total timeout, bounded connection reuse
// and a same-origin HTTPS-only redirect policy.
func newHTTPClient(cfg config.AlertsConfig) *http.Client {
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	dialTimeout := timeout
	if dialTimeout > 10*time.Second {
		dialTimeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   dialTimeout,
			ResponseHeaderTimeout: timeout,
			ExpectContinueTimeout: time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 || len(via) >= maxWebhookRedirects {
				return errRedirectRejected
			}
			origin := via[0].URL
			next := req.URL
			if !strings.EqualFold(next.Scheme, origin.Scheme) || !strings.EqualFold(next.Host, origin.Host) {
				return errRedirectRejected
			}
			if strings.EqualFold(origin.Scheme, "https") && !strings.EqualFold(next.Scheme, "https") {
				return errRedirectRejected
			}
			return nil
		},
	}
}

// attemptOutcome is the sanitized result of one delivery attempt. errText never
// includes the webhook URL, query string, response body or signing secret.
type attemptOutcome struct {
	success    bool
	retryable  bool
	permanent  bool
	httpStatus *int
	errText    string
	retryAfter time.Duration
}

func (s *Service) postWebhook(ctx context.Context, channel channelRecord, eventID string, payload []byte) attemptOutcome {
	body, err := buildWebhookBody(channel, payload)
	if err != nil {
		if errors.Is(err, errWebhookBodyTooLarge) {
			return attemptOutcome{permanent: true, errText: "custom webhook body too large"}
		}
		return attemptOutcome{permanent: true, errText: "invalid webhook request body"}
	}
	method := channel.Method
	if method == "" {
		method = ChannelMethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, channel.URL, bytes.NewReader(body))
	if err != nil {
		return attemptOutcome{permanent: true, errText: "invalid webhook request"}
	}
	at := s.now()
	for key, value := range signatureHeaders(channel.Secret, eventID, at, body) {
		req.Header.Set(key, value)
	}
	req.Header.Set("Content-Type", webhookContentType(channel))
	for _, header := range channel.Headers {
		if strings.EqualFold(header.Name, "Content-Type") {
			continue
		}
		req.Header.Set(header.Name, header.Value)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookResponseBytes))
			_ = resp.Body.Close()
		}
		if errors.Is(err, errRedirectRejected) {
			return attemptOutcome{permanent: true, errText: "redirect rejected (cross-origin, downgrade or too many redirects)"}
		}
		if isTimeoutError(err) {
			return attemptOutcome{retryable: true, errText: fmt.Sprintf("request timeout after %dms", s.cfg.TimeoutMs)}
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return attemptOutcome{retryable: true, errText: "request canceled"}
		}
		return attemptOutcome{retryable: true, errText: "network error"}
	}
	responseBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxWebhookResponseBytes+1))
	_ = resp.Body.Close()
	status := resp.StatusCode
	if status >= 200 && status < 300 {
		// PushPlus returns HTTP 200 even when its API rejects the token or
		// request. Treat a non-200 JSON business code as a delivery failure.
		if isPushPlusSend(channel.URL) {
			var envelope struct {
				Code *int `json:"code"`
			}
			if json.Unmarshal(responseBody, &envelope) == nil && envelope.Code != nil && *envelope.Code != 200 {
				return attemptOutcome{permanent: true, httpStatus: &status, errText: fmt.Sprintf("PushPlus code %d", *envelope.Code)}
			}
		}
		return attemptOutcome{success: true, httpStatus: &status}
	}
	errText := fmt.Sprintf("HTTP %d", status)
	if status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 {
		return attemptOutcome{
			retryable: true, httpStatus: &status, errText: errText,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), s.now()),
		}
	}
	// Any other non-2xx (notably 3xx redirects that were not followed and
	// permanent 4xx such as 400/401/403/404/410/422) will not succeed on retry.
	return attemptOutcome{permanent: true, httpStatus: &status, errText: errText + " (permanent)"}
}

func isPushPlusSend(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	path := strings.TrimRight(parsed.Path, "/")
	return (host == "www.pushplus.plus" || host == "pushplus.plus") && path == "/send"
}

func webhookContentType(channel channelRecord) string {
	for _, header := range channel.Headers {
		if strings.EqualFold(header.Name, "Content-Type") && header.Value != "" {
			return header.Value
		}
	}
	switch channel.BodyMode {
	case BodyModeForm:
		return "application/x-www-form-urlencoded"
	case BodyModeText:
		return "text/plain; charset=utf-8"
	default:
		return "application/json"
	}
}

func buildWebhookBody(channel channelRecord, payload []byte) ([]byte, error) {
	mode := channel.BodyMode
	if mode == "" {
		mode = BodyModeVantage
	}
	if mode == BodyModeVantage {
		return payload, nil
	}
	switch mode {
	case BodyModeJSON, BodyModeForm, BodyModeText:
	default:
		return nil, errors.New("unsupported webhook body mode")
	}
	var event StoredEvent
	if err := json.Unmarshal(payload, &event); err != nil {
		return nil, err
	}
	return renderWebhookBody(mode, channel.BodyTemplate, event, payload)
}

func jsonTemplateValue(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) < 2 {
		return ""
	}
	return string(encoded[1 : len(encoded)-1])
}

// renderWebhookBody substitutes {{name}} placeholders in one pass. Replacement
// values are never rescanned, so event text containing "{{...}}" stays literal.
// JSON mode inserts JSON-escaped string contents for scalar placeholders and
// the original event JSON for {{payload}}. Form mode URL-encodes every value.
func renderWebhookBody(mode, template string, event StoredEvent, payload []byte) ([]byte, error) {
	if template == "" {
		return nil, errors.New("empty webhook body template")
	}
	if len(template) > maxChannelBodyTemplateBytes {
		return nil, errWebhookBodyTooLarge
	}
	values := map[string]string{
		"id":        event.ID,
		"event":     event.Event,
		"severity":  event.Severity,
		"title":     event.Title,
		"message":   event.Message,
		"timestamp": strconv.FormatInt(event.Timestamp, 10),
		"instance":  event.Instance,
		"hostname":  event.Hostname,
		"payload":   string(payload),
	}
	switch mode {
	case BodyModeJSON:
		for _, key := range []string{"id", "event", "severity", "title", "message", "timestamp", "instance", "hostname"} {
			values[key] = jsonTemplateValue(values[key])
		}
	case BodyModeForm:
		for key, value := range values {
			values[key] = url.QueryEscape(value)
		}
	case BodyModeText:
	default:
		return nil, errors.New("unsupported webhook body mode")
	}

	var out strings.Builder
	appendPart := func(part string) error {
		if len(part) > maxWebhookRequestBytes-out.Len() {
			return errWebhookBodyTooLarge
		}
		out.WriteString(part)
		return nil
	}
	rest := template
	for len(rest) > 0 {
		start := strings.Index(rest, "{{")
		if start < 0 {
			if err := appendPart(rest); err != nil {
				return nil, err
			}
			break
		}
		if err := appendPart(rest[:start]); err != nil {
			return nil, err
		}
		closeRel := strings.Index(rest[start+2:], "}}")
		if closeRel < 0 {
			if err := appendPart(rest[start:]); err != nil {
				return nil, err
			}
			break
		}
		end := start + 2 + closeRel + 2
		token := rest[start+2 : end-2]
		part := rest[start:end]
		if replacement, ok := values[token]; ok {
			part = replacement
		}
		if err := appendPart(part); err != nil {
			return nil, err
		}
		rest = rest[end:]
	}
	return []byte(out.String()), nil
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return true
	}
	return false
}

// parseRetryAfter accepts only a bounded delta-seconds value. HTTP-date values
// are ignored in favour of the bounded exponential backoff.
func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds <= 0 {
		return 0
	}
	if seconds > 3600 {
		seconds = 3600
	}
	return time.Duration(seconds) * time.Second
}

// backoffDelay is exponential from RetryBaseSeconds, capped at RetryMaxSeconds.
func (s *Service) backoffDelay(attempts int, retryAfter time.Duration) time.Duration {
	base := time.Duration(s.cfg.RetryBaseSeconds) * time.Second
	maxDelay := time.Duration(s.cfg.RetryMaxSeconds) * time.Second
	delay := base
	if attempts > 1 {
		if attempts-1 > 30 {
			delay = maxDelay
		} else {
			delay = base << uint(attempts-1)
		}
	}
	if delay <= 0 || delay > maxDelay {
		delay = maxDelay
	}
	if retryAfter > delay {
		delay = retryAfter
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	return delay
}
