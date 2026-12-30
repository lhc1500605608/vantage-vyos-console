package alerts

import (
	"context"
	"database/sql"
	"fmt"
)

// The alerts module owns only alerts_* tables. It never alters the schema of
// changes, audit_log or any other existing table.
const alertsSchema = `
CREATE TABLE IF NOT EXISTS alerts_deliveries (
  event_id TEXT PRIMARY KEY,
  event TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  http_status INTEGER,
  created_at INTEGER NOT NULL,
  attempted_at INTEGER,
  delivered_at INTEGER,
  next_attempt_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_deliveries_created ON alerts_deliveries(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_deliveries_pending ON alerts_deliveries(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS alerts_conditions (
  condition_key TEXT PRIMARY KEY,
  active INTEGER NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  notified INTEGER NOT NULL DEFAULT 0,
  active_since INTEGER,
  last_notified_at INTEGER,
  last_event_id TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url_enc TEXT NOT NULL,
  secret_enc TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_channels_name ON alerts_channels(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS alerts_delivery_targets (
  event_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  channel_name TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  http_status INTEGER,
  attempted_at INTEGER,
  delivered_at INTEGER,
  next_attempt_at INTEGER,
  PRIMARY KEY (event_id, channel_id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_delivery_targets_pending ON alerts_delivery_targets(status, next_attempt_at);
`

func ensureSchema(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("alerts: nil database")
	}
	if _, err := db.ExecContext(context.Background(), alertsSchema); err != nil {
		return fmt.Errorf("alerts: create schema: %w", err)
	}
	return nil
}

func getState(ctx context.Context, db *sql.DB, key string) (string, bool, error) {
	var value string
	err := db.QueryRowContext(ctx, `SELECT value FROM alerts_state WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func setState(ctx context.Context, db *sql.DB, key, value string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO alerts_state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}
