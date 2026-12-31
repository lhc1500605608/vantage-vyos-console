package store

import "context"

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
