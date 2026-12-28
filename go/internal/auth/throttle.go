package auth

import (
	"math"
	"sync"
	"time"

	"vantage/internal/model"
)

type attempt struct {
	failures     int
	windowStart  int64
	blockedUntil int64
}

// LoginThrottle mirrors server/auth.ts LoginThrottle (failure-count lockout).
type LoginThrottle struct {
	mu          sync.Mutex
	attempts    map[string]*attempt
	maxFailures int
	windowMs    int64
	maxEntries  int
}

func NewLoginThrottle(maxFailures int, windowMs int64, maxEntries int) *LoginThrottle {
	return &LoginThrottle{attempts: map[string]*attempt{}, maxFailures: maxFailures, windowMs: windowMs, maxEntries: maxEntries}
}

func (t *LoginThrottle) Check(key string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := t.attempts[key]
	if entry == nil {
		return nil
	}
	now := time.Now().UnixMilli()
	if entry.blockedUntil > now {
		retry := int(math.Ceil(float64(entry.blockedUntil-now) / 1000.0))
		return model.NewAppError(429, "LOGIN_THROTTLED", "尝试次数过多，请在 "+itoa(retry)+" 秒后重试。", map[string]any{"retryAfter": retry})
	}
	if now-entry.windowStart > t.windowMs {
		delete(t.attempts, key)
	}
	return nil
}

func (t *LoginThrottle) makeRoom(now int64) bool {
	for key, entry := range t.attempts {
		if entry.blockedUntil <= now && now-entry.windowStart > t.windowMs {
			delete(t.attempts, key)
		}
	}
	for len(t.attempts) >= t.maxEntries {
		var removable string
		found := false
		for key, entry := range t.attempts {
			if entry.blockedUntil <= now {
				removable = key
				found = true
				break
			}
		}
		if !found {
			return false
		}
		delete(t.attempts, removable)
	}
	return true
}

func (t *LoginThrottle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now().UnixMilli()
	entry := t.attempts[key]
	if entry == nil || now-entry.windowStart > t.windowMs {
		if entry != nil {
			delete(t.attempts, key)
		}
		if !t.makeRoom(now) {
			return
		}
		t.attempts[key] = &attempt{failures: 1, windowStart: now}
		return
	}
	entry.failures++
	if entry.failures >= t.maxFailures {
		entry.blockedUntil = now + t.windowMs
	}
}

func (t *LoginThrottle) Succeed(key string) {
	t.mu.Lock()
	delete(t.attempts, key)
	t.mu.Unlock()
}

type rateWindow struct {
	start int64
	count int
}

// LoginRateGate bounds total work per key per window (Node LoginRateGate).
type LoginRateGate struct {
	mu             sync.Mutex
	windows        map[string]*rateWindow
	maxRequests    int
	windowMs       int64
	maxEntries     int
	limitedCode    string
	limitedMessage string
}

func NewLoginRateGate(maxRequests int, windowMs int64, maxEntries int, limitedCode, limitedMessage string) *LoginRateGate {
	return &LoginRateGate{windows: map[string]*rateWindow{}, maxRequests: maxRequests, windowMs: windowMs, maxEntries: maxEntries, limitedCode: limitedCode, limitedMessage: limitedMessage}
}

func (g *LoginRateGate) Consume(key string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now().UnixMilli()
	entry := g.windows[key]
	if entry == nil || now-entry.start >= g.windowMs {
		if entry == nil {
			for existing, window := range g.windows {
				if now-window.start >= g.windowMs {
					delete(g.windows, existing)
				}
			}
			if len(g.windows) >= g.maxEntries {
				retry := int(math.Ceil(float64(g.windowMs) / 1000.0))
				return model.NewAppError(429, g.limitedCode, g.limitedMessage, map[string]any{"retryAfter": retry})
			}
		}
		entry = &rateWindow{start: now}
		g.windows[key] = entry
	}
	if entry.count >= g.maxRequests {
		retry := int(math.Ceil(float64(entry.start+g.windowMs-now) / 1000.0))
		if retry < 1 {
			retry = 1
		}
		return model.NewAppError(429, g.limitedCode, g.limitedMessage, map[string]any{"retryAfter": retry})
	}
	entry.count++
	return nil
}
