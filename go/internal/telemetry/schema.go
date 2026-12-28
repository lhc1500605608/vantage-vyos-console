package telemetry

import (
	"context"
	"database/sql"
)

// schemaSQL matches the flows/settings subset of the Node database schema. It is
// idempotent so it is safe to run on both fresh and existing Node databases.
const schemaSQL = `
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  client_id TEXT,
  client_name TEXT NOT NULL,
  src_ip TEXT NOT NULL,
  src_port INTEGER NOT NULL,
  dst_ip TEXT NOT NULL,
  dst_port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  domain TEXT,
  app TEXT NOT NULL,
  category TEXT NOT NULL,
  upload_bytes INTEGER NOT NULL,
  download_bytes INTEGER NOT NULL,
  packets INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  action TEXT NOT NULL,
  risk TEXT NOT NULL,
  risk_reason TEXT,
  rule TEXT,
  country TEXT,
  asn TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_client ON flows(client_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_risk ON flows(risk, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_category ON flows(category, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_action ON flows(action, ts DESC);
`

// EnsureSchema creates the telemetry tables and indexes when missing. The core
// store owns migrations; this helper lets the telemetry package run standalone
// and on databases created by the Node server.
func EnsureSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return &APIError{Status: 500, Code: "INTERNAL_ERROR", Message: "数据库未初始化。"}
	}
	_, err := db.ExecContext(ctx, schemaSQL)
	return err
}
