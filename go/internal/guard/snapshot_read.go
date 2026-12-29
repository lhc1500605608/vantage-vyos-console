package guard

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ReadSnapshot returns the retained native VyOS snapshot selected by name
// together with its manifest metadata (including the recorded fingerprint).
//
// An empty name or "lkg.boot" selects the latest last-known-good snapshot.
// Any other value must match a retained lkg-*.boot snapshot name exactly.
// The call is read-only: it never creates, promotes, prunes or modifies state.
func (s *Store) ReadSnapshot(name string) (SnapshotInfo, []byte, error) {
	if name == "" || name == "lkg.boot" {
		info, data, err := s.Latest()
		if err != nil {
			return SnapshotInfo{}, nil, fmt.Errorf("no LKG snapshot is available: %w", err)
		}
		return info, data, nil
	}
	wanted := strings.TrimSpace(name)
	if wanted != name || wanted == "" || wanted != filepath.Base(wanted) || !validLKGName.MatchString(wanted) || strings.Contains(wanted, "..") {
		return SnapshotInfo{}, nil, errors.New("invalid snapshot name")
	}
	infos, err := s.List()
	if err != nil {
		return SnapshotInfo{}, nil, fmt.Errorf("list retained snapshots: %w", err)
	}
	var found *SnapshotInfo
	for i := range infos {
		if infos[i].Name == wanted {
			copyInfo := infos[i]
			found = &copyInfo
			break
		}
	}
	if found == nil {
		return SnapshotInfo{}, nil, fmt.Errorf("snapshot %q is not in the retained snapshot list", wanted)
	}
	data, err := s.ReadLKG(wanted)
	if err != nil {
		return SnapshotInfo{}, nil, fmt.Errorf("read snapshot %q: %w", wanted, err)
	}
	if found.Fingerprint == "" {
		found.Fingerprint = s.FingerprintFor(wanted)
	}
	return *found, data, nil
}
