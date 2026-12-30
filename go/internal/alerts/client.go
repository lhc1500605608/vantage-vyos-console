package alerts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

func (s *Service) postWebhook(ctx context.Context, channel channelRecord, eventID string, body []byte) attemptOutcome {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, channel.URL, bytes.NewReader(body))
	if err != nil {
		return attemptOutcome{permanent: true, errText: "invalid webhook request"}
	}
	at := s.now()
	for key, value := range signatureHeaders(channel.Secret, eventID, at, body) {
		req.Header.Set(key, value)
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
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookResponseBytes))
		_ = resp.Body.Close()
	}()
	status := resp.StatusCode
	if status >= 200 && status < 300 {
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
