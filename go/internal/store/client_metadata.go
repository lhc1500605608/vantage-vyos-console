package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ClientMetadata is operator-maintained organization data bound to a discovered client id.
// Rows deliberately have no foreign key: labels outlive clients that are temporarily offline.
type ClientMetadata struct {
	ClientID  string
	Group     string
	Note      string
	UpdatedAt int64
}

// ListClientMetadata returns every stored label ordered by client id.
func (s *Store) ListClientMetadata(ctx context.Context) ([]ClientMetadata, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT client_id, group_name, note, updated_at FROM client_metadata ORDER BY client_id ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]ClientMetadata, 0)
	for rows.Next() {
		var item ClientMetadata
		if err := rows.Scan(&item.ClientID, &item.Group, &item.Note, &item.UpdatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// UpsertClientMetadata inserts or replaces the labels for one client id.
func (s *Store) UpsertClientMetadata(ctx context.Context, item ClientMetadata) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO client_metadata (client_id, group_name, note, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(client_id) DO UPDATE SET
		   group_name = excluded.group_name,
		   note = excluded.note,
		   updated_at = excluded.updated_at`,
		item.ClientID, item.Group, item.Note, item.UpdatedAt)
	return err
}

// DeleteClientMetadata removes the labels for one client id. Deleting a missing id succeeds.
func (s *Store) DeleteClientMetadata(ctx context.Context, clientID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM client_metadata WHERE client_id = ?", clientID)
	return err
}

// BulkSetClientGroup assigns one group to unique client ids in a single transaction while
// preserving each existing note. Empty groups clear only group_name; rows left with neither a
// group nor a note are deleted. Unchanged rows retain updated_at and are not counted. Returned
// items are the changed rows that still exist, in input order; deleted rows are counted in
// updated but omitted from items.
func (s *Store) BulkSetClientGroup(ctx context.Context, ids []string, group string, now int64) (updated int, items []ClientMetadata, err error) {
	items = make([]ClientMetadata, 0, len(ids))
	err = s.Tx(func(tx *sql.Tx) error {
		selectStmt, err := tx.PrepareContext(ctx,
			"SELECT group_name, note, updated_at FROM client_metadata WHERE client_id = ?")
		if err != nil {
			return err
		}
		defer selectStmt.Close()
		insertStmt, err := tx.PrepareContext(ctx,
			"INSERT INTO client_metadata (client_id, group_name, note, updated_at) VALUES (?, ?, '', ?)")
		if err != nil {
			return err
		}
		defer insertStmt.Close()
		updateStmt, err := tx.PrepareContext(ctx,
			"UPDATE client_metadata SET group_name = ?, updated_at = ? WHERE client_id = ?")
		if err != nil {
			return err
		}
		defer updateStmt.Close()
		deleteStmt, err := tx.PrepareContext(ctx,
			"DELETE FROM client_metadata WHERE client_id = ?")
		if err != nil {
			return err
		}
		defer deleteStmt.Close()

		seen := make(map[string]struct{}, len(ids))
		for _, rawID := range ids {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			if _, duplicate := seen[id]; duplicate {
				continue
			}
			seen[id] = struct{}{}

			existing := ClientMetadata{ClientID: id}
			err := selectStmt.QueryRowContext(ctx, id).Scan(&existing.Group, &existing.Note, &existing.UpdatedAt)
			if errors.Is(err, sql.ErrNoRows) {
				if group == "" {
					continue
				}
				if _, err := insertStmt.ExecContext(ctx, id, group, now); err != nil {
					return err
				}
				updated++
				items = append(items, ClientMetadata{ClientID: id, Group: group, Note: "", UpdatedAt: now})
				continue
			}
			if err != nil {
				return err
			}
			if group == "" && existing.Note == "" {
				if _, err := deleteStmt.ExecContext(ctx, id); err != nil {
					return err
				}
				updated++
				continue
			}
			if existing.Group == group {
				continue
			}
			if _, err := updateStmt.ExecContext(ctx, group, now, id); err != nil {
				return err
			}
			updated++
			existing.Group = group
			existing.UpdatedAt = now
			items = append(items, existing)
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return updated, items, nil
}
