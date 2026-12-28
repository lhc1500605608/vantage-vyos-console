package guard

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vantage/internal/vyos"
)

type State string

const (
	StateIdle       State = "IDLE"
	StatePrepared   State = "PREPARED"
	StateApplied    State = "APPLIED"
	StateProbation  State = "PROBATION"
	StateCommitted  State = "COMMITTED"
	StateRolledBack State = "ROLLED_BACK"
	StateRescueHold State = "RESCUE_HOLD"
)

const JournalVersion = 1

type Journal struct {
	Version             int            `json:"version"`
	TxID                string         `json:"txId"`
	Origin              string         `json:"origin,omitempty"`
	BootID              string         `json:"bootId"`
	State               State          `json:"state"`
	PreFingerprint      string         `json:"preFingerprint"`
	PostFingerprint     string         `json:"postFingerprint"`
	OperationSummary    string         `json:"operationSummary"`
	CreatedAt           time.Time      `json:"createdAt"`
	AppliedAt           *time.Time     `json:"appliedAt,omitempty"`
	Deadline            time.Time      `json:"deadline"`
	UpdatedAt           time.Time      `json:"updatedAt"`
	ResolvedAt          *time.Time     `json:"resolvedAt,omitempty"`
	Retries             int            `json:"retries"`
	Error               string         `json:"error"`
	Reason              string         `json:"reason,omitempty"`
	PreSnapshot         string         `json:"preSnapshot,omitempty"`
	ConfirmMinutes      int            `json:"confirmMinutes,omitempty"`
	Baseline            *ProbeBaseline `json:"baseline,omitempty"`
	ConsecutiveFailures int            `json:"consecutiveFailures,omitempty"`
	LastProbeAt         *time.Time     `json:"lastProbeAt,omitempty"`
	LastProbeError      string         `json:"lastProbeError,omitempty"`
	RescueRuleID        int            `json:"rescueRuleId,omitempty"`
}

func (j Journal) IsActive() bool {
	return j.State == StatePrepared || j.State == StateApplied || j.State == StateProbation
}

func validState(state State) bool {
	switch state {
	case StateIdle, StatePrepared, StateApplied, StateProbation, StateCommitted, StateRolledBack, StateRescueHold:
		return true
	default:
		return false
	}
}

func validateJournal(j Journal) error {
	if j.Version != JournalVersion {
		return fmt.Errorf("unsupported journal version %d", j.Version)
	}
	if !validState(j.State) {
		return fmt.Errorf("unknown journal state %q", j.State)
	}
	if j.IsActive() {
		if j.TxID == "" || j.PreFingerprint == "" || j.PreSnapshot == "" {
			return errors.New("active journal is missing txId, preFingerprint or preSnapshot")
		}
	}
	if j.TxID != "" && !validTxID.MatchString(j.TxID) {
		return errors.New("journal txId contains invalid characters")
	}
	if j.PreSnapshot != "" && !validPreSnapshotName.MatchString(j.PreSnapshot) {
		return errors.New("journal preSnapshot name is invalid")
	}
	return nil
}

type Store struct {
	StateDir     string
	SnapshotsDir string
	JournalPath  string
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func NewTxID() (string, error) {
	hexPart, err := randomHex(16)
	if err != nil {
		return "", err
	}
	return "tx-" + hexPart, nil
}

func OpenStore(stateDir string) (*Store, error) {
	if stateDir == "" {
		return nil, errors.New("state directory is required")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("secure state directory: %w", err)
	}
	snapshots := filepath.Join(stateDir, "snapshots")
	if err := os.MkdirAll(snapshots, 0o700); err != nil {
		return nil, fmt.Errorf("create snapshots directory: %w", err)
	}
	if err := os.Chmod(snapshots, 0o700); err != nil {
		return nil, fmt.Errorf("secure snapshots directory: %w", err)
	}
	return &Store{StateDir: stateDir, SnapshotsDir: snapshots, JournalPath: filepath.Join(stateDir, "journal.json")}, nil
}

// OpenStoreExisting opens an existing guard state directory without creating
// or chmodding anything. It is used by offline read-only status and by the
// rescue client, which must produce a clear permission error rather than
// altering directories when run as an unprivileged user.
func OpenStoreExisting(stateDir string) (*Store, error) {
	if stateDir == "" {
		return nil, errors.New("state directory is required")
	}
	info, err := os.Stat(stateDir)
	if err != nil {
		return nil, fmt.Errorf("open state directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("state path is not a directory")
	}
	snapshots := filepath.Join(stateDir, "snapshots")
	snapInfo, err := os.Stat(snapshots)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errors.New("snapshots directory is missing from state directory")
		}
		return nil, fmt.Errorf("open snapshots directory: %w", err)
	}
	if !snapInfo.IsDir() {
		return nil, errors.New("snapshots path is not a directory")
	}
	return &Store{StateDir: stateDir, SnapshotsDir: snapshots, JournalPath: filepath.Join(stateDir, "journal.json")}, nil
}

func (s *Store) LoadJournal() (Journal, bool, error) {
	info, err := os.Lstat(s.JournalPath)
	if errors.Is(err, os.ErrNotExist) {
		return Journal{}, false, nil
	}
	if err != nil {
		return Journal{}, false, fmt.Errorf("stat journal: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Journal{}, false, errors.New("journal path is not a regular file")
	}
	if info.Size() > 256<<10 {
		return Journal{}, false, errors.New("journal file exceeds safety limit")
	}
	raw, err := os.ReadFile(s.JournalPath)
	if err != nil {
		return Journal{}, false, fmt.Errorf("read journal: %w", err)
	}
	var journal Journal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return Journal{}, false, fmt.Errorf("journal is corrupt: %w", err)
	}
	if err := validateJournal(journal); err != nil {
		return Journal{}, false, fmt.Errorf("journal is corrupt: %w", err)
	}
	return journal, true, nil
}

func (s *Store) SaveJournal(journal Journal) error {
	if err := validateJournal(journal); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return fmt.Errorf("encode journal: %w", err)
	}
	raw = append(raw, '\n')
	if err := atomicWriteFile(s.JournalPath, raw, 0o600); err != nil {
		return fmt.Errorf("persist journal: %w", err)
	}
	return nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	suffix, err := randomHex(8)
	if err != nil {
		return err
	}
	temp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+suffix)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(temp, perm); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	cleanup = false
	if err := syncDirectory(dir); err != nil {
		return err
	}
	return nil
}

var (
	validTxID            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$`)
	validPreSnapshotName = regexp.MustCompile(`^tx-pre-[A-Za-z0-9][A-Za-z0-9_-]{0,80}\.boot$`)
	validLKGName         = regexp.MustCompile(`^lkg-[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.boot$`)
)

func (s *Store) SavePreSnapshot(txID string, commands []byte) (string, error) {
	if !validTxID.MatchString(txID) {
		return "", errors.New("invalid transaction id for snapshot")
	}
	if len(commands) == 0 {
		return "", errors.New("refusing to persist an empty pre-apply snapshot")
	}
	name := "tx-pre-" + txID + ".boot"
	if len(name) > 100 {
		return "", errors.New("pre snapshot name is too long")
	}
	if err := atomicWriteFile(filepath.Join(s.SnapshotsDir, name), commands, 0o600); err != nil {
		return "", fmt.Errorf("persist pre-apply snapshot: %w", err)
	}
	return name, nil
}

func (s *Store) PreSnapshotPath(name string) (string, error) {
	if !validPreSnapshotName.MatchString(name) {
		return "", errors.New("invalid pre-apply snapshot name")
	}
	path := filepath.Join(s.SnapshotsDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 || info.Size() == 0 {
		return "", errors.New("pre-apply snapshot is empty, oversized or not a regular file")
	}
	return path, nil
}

type SnapshotInfo struct {
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	Size        int64     `json:"size"`
	CreatedAt   time.Time `json:"createdAt"`
	TxID        string    `json:"txId,omitempty"`
}

type snapshotManifest struct {
	Version            int            `json:"version"`
	Current            string         `json:"current"`
	CurrentFingerprint string         `json:"currentFingerprint"`
	Snapshots          []SnapshotInfo `json:"snapshots"`
}

func (s *Store) manifestPath() string { return filepath.Join(s.SnapshotsDir, "manifest.json") }

func (s *Store) loadManifest() (snapshotManifest, error) {
	raw, err := os.ReadFile(s.manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		return snapshotManifest{Version: 1}, nil
	}
	if err != nil {
		return snapshotManifest{}, err
	}
	var manifest snapshotManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return snapshotManifest{}, fmt.Errorf("snapshot manifest is corrupt: %w", err)
	}
	if manifest.Version != 1 {
		return snapshotManifest{}, fmt.Errorf("unsupported snapshot manifest version %d", manifest.Version)
	}
	return manifest, nil
}

func (s *Store) saveManifest(manifest snapshotManifest) error {
	manifest.Version = 1
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.manifestPath(), append(raw, '\n'), 0o600)
}

func shortTx(txID string) string {
	clean := strings.TrimPrefix(txID, "tx-")
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 8 {
			break
		}
	}
	if b.Len() == 0 {
		return "baseline"
	}
	return b.String()
}

func (s *Store) Promote(snapshot vyos.Snapshot, txID string, now time.Time) (SnapshotInfo, error) {
	loadable := snapshot.Loadable()
	if len(loadable) == 0 {
		return SnapshotInfo{}, errors.New("refusing to promote an empty snapshot")
	}
	if snapshot.Fingerprint == "" {
		return SnapshotInfo{}, errors.New("snapshot fingerprint is required")
	}
	now = now.UTC()
	name := "lkg-" + now.Format("20060102T150405.000000000Z") + "-" + shortTx(txID) + ".boot"
	if !validLKGName.MatchString(name) {
		return SnapshotInfo{}, errors.New("generated snapshot name is invalid")
	}
	// The .boot file is native VyOS config for `load`; the sidecar keeps the
	// command-form text for human-readable diff previews only.
	if len(snapshot.Commands) > 0 {
		if err := atomicWriteFile(filepath.Join(s.SnapshotsDir, name+".commands"), snapshot.Commands, 0o600); err != nil {
			return SnapshotInfo{}, fmt.Errorf("write LKG diff sidecar: %w", err)
		}
	}
	if err := atomicWriteFile(filepath.Join(s.SnapshotsDir, name), loadable, 0o600); err != nil {
		return SnapshotInfo{}, fmt.Errorf("write LKG snapshot: %w", err)
	}
	if err := updateLatestLink(s.SnapshotsDir, name); err != nil {
		return SnapshotInfo{}, fmt.Errorf("update lkg.boot link: %w", err)
	}
	manifest, err := s.loadManifest()
	if err != nil {
		manifest = snapshotManifest{Version: 1}
	}
	info := SnapshotInfo{Name: name, Fingerprint: snapshot.Fingerprint, Size: int64(len(loadable)), CreatedAt: now, TxID: txID}
	keptExisting := make([]SnapshotInfo, 0, len(manifest.Snapshots)+1)
	seen := false
	for _, existing := range manifest.Snapshots {
		if existing.Name == name {
			keptExisting = append(keptExisting, info)
			seen = true
			continue
		}
		if _, err := os.Lstat(filepath.Join(s.SnapshotsDir, existing.Name)); err == nil && validLKGName.MatchString(existing.Name) {
			keptExisting = append(keptExisting, existing)
		}
	}
	if !seen {
		keptExisting = append(keptExisting, info)
	}
	sort.Slice(keptExisting, func(i, j int) bool {
		if keptExisting[i].CreatedAt.Equal(keptExisting[j].CreatedAt) {
			return keptExisting[i].Name < keptExisting[j].Name
		}
		return keptExisting[i].CreatedAt.Before(keptExisting[j].CreatedAt)
	})
	removed := []SnapshotInfo{}
	if len(keptExisting) > 10 {
		removed = append(removed, keptExisting[:len(keptExisting)-10]...)
		keptExisting = keptExisting[len(keptExisting)-10:]
	}
	manifest.Current = name
	manifest.CurrentFingerprint = snapshot.Fingerprint
	manifest.Snapshots = keptExisting
	if err := s.saveManifest(manifest); err != nil {
		return SnapshotInfo{}, fmt.Errorf("persist snapshot manifest: %w", err)
	}
	for _, old := range removed {
		if old.Name == "lkg.boot" || !validLKGName.MatchString(old.Name) {
			continue
		}
		_ = os.Remove(filepath.Join(s.SnapshotsDir, old.Name))
		_ = os.Remove(filepath.Join(s.SnapshotsDir, old.Name+".commands"))
	}
	return info, nil
}

func (s *Store) latestName() (string, error) {
	manifest, err := s.loadManifest()
	if err == nil && manifest.Current != "" && validLKGName.MatchString(manifest.Current) {
		return manifest.Current, nil
	}
	if target, err := os.Readlink(filepath.Join(s.SnapshotsDir, "lkg.boot")); err == nil {
		target = filepath.Base(target)
		if validLKGName.MatchString(target) {
			return target, nil
		}
		return "", errors.New("lkg.boot points to an invalid snapshot")
	}
	entries, err := os.ReadDir(s.SnapshotsDir)
	if err != nil {
		return "", err
	}
	names := []string{}
	for _, entry := range entries {
		if validLKGName.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return "", os.ErrNotExist
	}
	sort.Strings(names)
	return names[len(names)-1], nil
}

func (s *Store) Latest() (SnapshotInfo, []byte, error) {
	name, err := s.latestName()
	if err != nil {
		return SnapshotInfo{}, nil, err
	}
	path := filepath.Join(s.SnapshotsDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return SnapshotInfo{}, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return SnapshotInfo{}, nil, errors.New("LKG snapshot is not a regular file or exceeds safety limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SnapshotInfo{}, nil, err
	}
	result := SnapshotInfo{Name: name, Size: info.Size(), CreatedAt: info.ModTime().UTC()}
	manifest, merr := s.loadManifest()
	if merr == nil {
		if manifest.Current == name {
			result.Fingerprint = manifest.CurrentFingerprint
		}
		for _, candidate := range manifest.Snapshots {
			if candidate.Name == name {
				if !candidate.CreatedAt.IsZero() {
					result.CreatedAt = candidate.CreatedAt
				}
				if candidate.Fingerprint != "" {
					result.Fingerprint = candidate.Fingerprint
				}
				result.TxID = candidate.TxID
			}
		}
	}
	return result, data, nil
}

func (s *Store) FingerprintFor(name string) string {
	base := filepath.Base(name)
	if manifest, err := s.loadManifest(); err == nil {
		if manifest.Current == base {
			return manifest.CurrentFingerprint
		}
		for _, info := range manifest.Snapshots {
			if info.Name == base {
				return info.Fingerprint
			}
		}
	}
	return ""
}

func (s *Store) HasLKG() bool {
	_, _, err := s.Latest()
	return err == nil
}

func (s *Store) ReadLKG(name string) ([]byte, error) {
	if name == "" || name == "lkg.boot" {
		_, data, err := s.Latest()
		return data, err
	}
	if !validLKGName.MatchString(name) || strings.Contains(name, "..") {
		return nil, errors.New("invalid snapshot name")
	}
	path := filepath.Join(s.SnapshotsDir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return nil, errors.New("snapshot is not a regular file or exceeds safety limit")
	}
	return os.ReadFile(path)
}

// ReadLKGCommands returns the command-form sidecar used for diff previews.
// The .boot file itself is native VyOS config and is never edited.
func (s *Store) ReadLKGCommands(name string) ([]byte, error) {
	if name == "" || name == "lkg.boot" {
		latest, err := s.latestName()
		if err != nil {
			return nil, err
		}
		name = latest
	}
	if !validLKGName.MatchString(name) || strings.Contains(name, "..") {
		return nil, errors.New("invalid snapshot name")
	}
	path := filepath.Join(s.SnapshotsDir, name+".commands")
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("diff preview text is unavailable for this snapshot")
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return nil, errors.New("snapshot diff sidecar is not a regular file or exceeds safety limit")
	}
	return os.ReadFile(path)
}

func (s *Store) List() ([]SnapshotInfo, error) {
	manifest, err := s.loadManifest()
	infos := []SnapshotInfo{}
	if err == nil {
		for _, info := range manifest.Snapshots {
			if !validLKGName.MatchString(info.Name) {
				continue
			}
			stat, statErr := os.Lstat(filepath.Join(s.SnapshotsDir, info.Name))
			if statErr != nil || !stat.Mode().IsRegular() {
				continue
			}
			if info.Size == 0 {
				info.Size = stat.Size()
			}
			if info.CreatedAt.IsZero() {
				info.CreatedAt = stat.ModTime().UTC()
			}
			infos = append(infos, info)
		}
	}
	if len(infos) == 0 {
		entries, readErr := os.ReadDir(s.SnapshotsDir)
		if readErr != nil {
			return nil, readErr
		}
		for _, entry := range entries {
			if !validLKGName.MatchString(entry.Name()) {
				continue
			}
			stat, statErr := entry.Info()
			if statErr != nil || !stat.Mode().IsRegular() {
				continue
			}
			infos = append(infos, SnapshotInfo{Name: entry.Name(), Size: stat.Size(), CreatedAt: stat.ModTime().UTC()})
		}
	}
	sort.Slice(infos, func(i, j int) bool {
		if infos[i].CreatedAt.Equal(infos[j].CreatedAt) {
			return infos[i].Name > infos[j].Name
		}
		return infos[i].CreatedAt.After(infos[j].CreatedAt)
	})
	return infos, nil
}

func (s *Store) CurrentInfo() (SnapshotInfo, bool) {
	info, _, err := s.Latest()
	return info, err == nil
}

func (s *Store) PrunePreSnapshots(keep int, protect string) {
	if keep < 1 {
		keep = 10
	}
	entries, err := os.ReadDir(s.SnapshotsDir)
	if err != nil {
		return
	}
	type item struct {
		name string
		mod  time.Time
	}
	items := []item{}
	for _, entry := range entries {
		if validPreSnapshotName.MatchString(entry.Name()) {
			info, err := entry.Info()
			if err == nil {
				items = append(items, item{entry.Name(), info.ModTime()})
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].mod.Equal(items[j].mod) {
			return items[i].name < items[j].name
		}
		return items[i].mod.Before(items[j].mod)
	})
	for len(items) > keep {
		removed := false
		for i := 0; i < len(items) && len(items) > keep; i++ {
			if items[i].name == protect {
				continue
			}
			_ = os.Remove(filepath.Join(s.SnapshotsDir, items[i].name))
			items = append(items[:i], items[i+1:]...)
			removed = true
			i--
		}
		if !removed {
			break
		}
	}
}

// latestTargetName returns the symlink target basename for status displays.
func (s *Store) latestTargetName() string {
	target, err := os.Readlink(filepath.Join(s.SnapshotsDir, "lkg.boot"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}
