// Package alerts implements Vantage's outbound alerting: persistent webhook
// delivery, host-health threshold monitoring, change/rollback signals and the
// admin alert API.
//
// # Configuration
//
// Alerts are configured only through root-writable API environment variables
// (config.AlertsConfig): ALERT_WEBHOOK_URL (empty disables the channel; https://
// required, loopback http:// only for local tests), ALERT_WEBHOOK_SECRET
// (optional HMAC-SHA256 signing key, never returned by the API or logs),
// ALERT_MIN_SEVERITY, ALERT_MEMORY_PERCENT, ALERT_DISK_PERCENT, ALERT_TEMP_C,
// ALERT_COOLDOWN_SECONDS, ALERT_TIMEOUT_MS, ALERT_INTERVAL_SECONDS,
// ALERT_RETRY_BASE_SECONDS, ALERT_RETRY_MAX_SECONDS, ALERT_MAX_ATTEMPTS and
// ALERT_INSTANCE. The webhook URL is never influenced by an API request.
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
// # Signal sources and the guardd limitation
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
// guardd's API socket (VANTAGE_GUARD_SOCKET) only accepts apply, confirm and
// rollback; its journal status (including ROLLED_BACK and RESCUE_HOLD) is only
// exposed on the separate admin socket, which vantage-api does not use. This
// package therefore does not modify guardd and does not open the admin socket:
// guardd rollback/hold events are surfaced indirectly through the changes and
// audit trail written by the API's change service (for example a RESCUE_HOLD
// confirm failure later becomes a failure-annotated reverted change and a
// critical rollback_failed alert). A journal state that never produces a
// changes/audit record is not directly observable here; GET /api/alerts/status
// reports this in the `signals` object.
package alerts
