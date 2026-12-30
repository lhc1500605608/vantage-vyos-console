package store

// apiKeysSchema is idempotent and kept beside EnsureAPIKeySchema so databases created
// before API keys existed gain the table on the next service start without a data migration.
const apiKeysSchema = `
CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  prefix TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  permissions_json TEXT NOT NULL DEFAULT '[]',
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  expires_at INTEGER,
  revoked_at INTEGER,
  revoked_by INTEGER REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_api_keys_created_by ON api_keys(created_by);
CREATE INDEX IF NOT EXISTS idx_api_keys_revoked_at ON api_keys(revoked_at);
`

// EnsureAPIKeySchema creates the api_keys table and its indexes when missing. It is safe
// to call on every start and on an existing database.
func EnsureAPIKeySchema(q TxCapable) error {
	_, err := q.Exec(apiKeysSchema)
	return err
}
