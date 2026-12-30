// Package alerts implements Vantage's outbound alerting: persistent webhook
// delivery, host-health threshold monitoring, change/rollback signals and the
// admin alert API.
//
// # Configuration
//
// Thresholds, retry policy and the optional environment channel come from
// root-writable API environment variables (config.AlertsConfig):
// ALERT_WEBHOOK_URL (empty disables the env channel; https:// required,
// loopback http:// only for local tests), ALERT_WEBHOOK_SECRET (optional
// HMAC-SHA256 signing key, never returned by the API or logs),
// ALERT_MIN_SEVERITY, ALERT_MEMORY_PERCENT, ALERT_DISK_PERCENT, ALERT_TEMP_C,
// ALERT_COOLDOWN_SECONDS, ALERT_TIMEOUT_MS, ALERT_INTERVAL_SECONDS,
// ALERT_RETRY_BASE_SECONDS, ALERT_RETRY_MAX_SECONDS, ALERT_MAX_ATTEMPTS,
// ALERT_INSTANCE and ALERT_GUARD_SOCKET. ALERT_GUARD_SOCKET selects the guardd
// API socket used for the read-only `status` operation; empty/unset falls back
// to VANTAGE_GUARD_SOCKET when it names a socket, then to
// /run/vantage/guardd-api.sock. off/disabled/none (or VANTAGE_GUARD_SOCKET
// direct/off) disables direct guardd status sampling.
//
// # Admin-configured webhook channels
//
// Administrators can additionally manage webhook channels through the
// admin-only API: GET/POST /api/alerts/channels, PUT/PATCH/DELETE
// /api/alerts/channels/{id} and POST /api/alerts/channels/{id}/test. Each
// channel has a name, URL, enabled flag and optional HMAC signing secret. URLs
// obey the ALERT_WEBHOOK_URL rules (https:// required, loopback http:// allowed
// for local tests, embedded userinfo rejected). The URL and secret are stored
// encrypted at rest with VANTAGE_DATA_KEY (AES-256-GCM via the auth package);
// without a valid key persistent writes are rejected and startup fails closed
// if undecryptable channel rows exist. API responses only expose the redacted
// URL (scheme://host/…) and secretConfigured; a blank secret on edit keeps the
// stored secret unless clearSecret is true.
//
// Every event (and POST /api/alerts/test) is delivered to all enabled channels
// plus the env channel when configured. Per-channel delivery state lives in
// alerts_delivery_targets; the alerts_deliveries row aggregates it (pending if
// any target is pending, delivered only when all delivered, failed otherwise).
// Retries only touch the failed target, so already-delivered channels are not
// duplicated. Disabling or deleting a channel terminally fails its pending
// targets so it receives nothing further; POST /api/alerts/channels/{id}/test
// sends a one-off test only to that channel (allowed while disabled). The
// worker stays alive for runtime channel changes and reports workerRunning
// only while at least one channel is enabled.
//
// # Webhook signing and replay protection
//
// Every delivery POSTs the stored JSON event body with:
//
//	X-Vantage-Event:     event id (stable across retries, safe to deduplicate)
//	X-Vantage-Timestamp: delivery attempt time, Unix seconds
//	X-Vantage-Signature: "sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + rawBody))
//
// The signature headers are omitted when no secret is configured. Receivers
// should reject timestamps outside a short window (for example ±300 seconds)
// and deduplicate on X-Vantage-Event to prevent replays and duplicate effect.
//
// # Delivery safety
//
// Only the standard library HTTP client is used. Requests use a bounded total
// timeout, a bounded request body, at most two same-origin HTTPS redirects
// (cross-origin redirects, scheme downgrades and redirect loops are rejected),
// and response bodies are drained through a small limit and never logged.
// Error strings stored in the queue never contain the webhook URL, its query
// string or the signing secret.
//
// # Signal sources and guardd transaction status
//
// Host conditions come from hostfacts.Collector Health (memory percentage, root
// and /config disk percentage, hottest sensor, uncorrectable EDAC errors).
// Change signals are read from the existing SQLite tables:
//
//   - audit_log action "change.apply_failed" (critical, change.apply_failed);
//   - audit_log action "change.reverted" with result "failure" (critical,
//     change.rollback_failed);
//   - changes rows with status "reverted" whose note is a normal rollback
//     (warning, change.rolled_back).
//
// guardd's restricted API socket exposes a strictly read-only `status`
// operation returning GuardStatusView (state, txId, origin, active, summary,
// error, reason, retries, deadline and timestamps only — no fingerprints,
// snapshot names, baselines, boot ids or configuration text). Each check
// samples it once with a short timeout and a 64 KiB response cap, and maps
// state entries to alert events: RESCUE_HOLD → critical guard.rescue_hold,
// ROLLED_BACK → warning guard.rolled_back, COMMITTED → info guard.committed
// (subject to ALERT_MIN_SEVERITY). The dedupe key (txId, state) is persisted in
// alerts_state so repeated polls and restarts never re-send the same pair.
// Returning to IDLE only updates observedState; no recovery event is fabricated
// because guard states are events, not host conditions.
//
// Older guardd builds reject `status`, and a stopped/slow/malformed guardd is
// simply unreadable: signals.guarddStatusReadable becomes false,
// signals.guarddSupported/guarddLastError explain why (sanitized categories,
// never paths), observedState keeps the last successful observation, and the
// changes/audit fallback signals keep working. When a direct guardd
// ROLLED_BACK/RESCUE_HOLD alert is fresh, rollback-style DB signals from
// changes/audit are suppressed for a bounded dedupe window (change.apply_failed
// is never suppressed); conversely a fresh DB rollback alert suppresses a
// duplicate guard.rolled_back warning while RESCUE_HOLD still escalates as
// critical. The admin socket is never used by this package.
package alerts
