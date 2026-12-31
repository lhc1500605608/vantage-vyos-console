package backup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vantage/internal/store"
)

const (
	// DefaultServiceKeep is the default retention for the guardd-side backup
	// service.
	DefaultServiceKeep = 14
	// MaxDownloadChunkBytes bounds the ciphertext returned in one IPC chunk so a
	// response stays well below the protocol line limit (base64 expands bytes).
	MaxDownloadChunkBytes = 256 << 10
	// DefaultServiceJobTimeout bounds one run/verify job inside guardd.
	DefaultServiceJobTimeout = 90 * time.Second
	// MaxVerifyBackups bounds how many manifest entries one verify request may
	// check so the summary stays within the IPC line limit.
	MaxVerifyBackups = 1000

	maxStatusEntries = 20
)

// Errors returned by Service. They are safe to map to protocol codes and never
// contain file contents, ciphertext, the passphrase or arbitrary paths.
var (
	ErrServiceDisabled   = errors.New("encrypted backup service is disabled")
	ErrBusy              = errors.New("another backup operation is already running")
	ErrInvalidBackupName = errors.New("invalid backup name")
	ErrUnknownBackup     = errors.New("backup is not tracked by the manifest")
	ErrUnsafeBackupFile  = errors.New("backup file failed safety checks")
	ErrInvalidRange      = errors.New("invalid download range")
	ErrTooManyBackups    = errors.New("too many backups to verify in one request")
)

// DisabledError reports why the guardd backup service is disabled. Code is a
// stable machine-readable reason and Notice is a static, admin-safe sentence.
type DisabledError struct {
	Code   string
	Notice string
}

func (e *DisabledError) Error() string { return e.Notice }
func (e *DisabledError) Unwrap() error { return ErrServiceDisabled }

// ManifestEntryView is the non-secret part of one manifest entry shown by the
// status view. Server paths and fingerprints are deliberately excluded.
type ManifestEntryView struct {
	Name             string     `json:"name"`
	Size             int64      `json:"size"`
	CreatedAt        time.Time  `json:"createdAt"`
	Snapshot         string     `json:"snapshot"`
	Hostname         string     `json:"hostname"`
	FormatVersion    int        `json:"formatVersion"`
	Container        string     `json:"container"`
	DatabaseIncluded bool       `json:"databaseIncluded,omitempty"`
	SchemaVersion    int        `json:"schemaVersion,omitempty"`
	UploadStatus     string     `json:"uploadStatus,omitempty"`
	UploadCode       string     `json:"uploadCode,omitempty"`
	UploadedAt       *time.Time `json:"uploadedAt,omitempty"`
}

// WebDAVStatus is the redacted WebDAV destination state. It never contains the
// URL path, username, password or password file path; Target is only
// scheme://host.
type WebDAVStatus struct {
	Configured bool   `json:"configured"`
	Target     string `json:"target,omitempty"`
	Code       string `json:"code"`
	Notice     string `json:"notice,omitempty"`
}

// UploadView is the most recent recorded WebDAV upload status.
type UploadView struct {
	Name   string    `json:"name"`
	Status string    `json:"status"`
	Code   string    `json:"code,omitempty"`
	At     time.Time `json:"at"`
	Target string    `json:"target,omitempty"`
}

// OperationView summarizes the most recent run or verify performed by this
// guardd process. It contains counters and generated names only.
type OperationView struct {
	Kind         string    `json:"kind"`
	StartedAt    time.Time `json:"startedAt"`
	FinishedAt   time.Time `json:"finishedAt"`
	OK           bool      `json:"ok"`
	Code         string    `json:"code,omitempty"`
	Name         string    `json:"name,omitempty"`
	Size         int64     `json:"size,omitempty"`
	Kept         int       `json:"kept,omitempty"`
	Pruned       int       `json:"pruned,omitempty"`
	Verified     int       `json:"verified,omitempty"`
	Failed       int       `json:"failed,omitempty"`
	UploadStatus string    `json:"uploadStatus,omitempty"`
	UploadCode   string    `json:"uploadCode,omitempty"`
}

// LimitsView publishes the fixed safety bounds the web download path obeys.
type LimitsView struct {
	MaxDownloadBytes   int64 `json:"maxDownloadBytes"`
	DownloadChunkBytes int   `json:"downloadChunkBytes"`
	JobTimeoutSeconds  int   `json:"jobTimeoutSeconds,omitempty"`
}

// Status is the safe status view of the guardd backup service. It never
// includes the passphrase, key material, plaintext configuration, server paths
// or file contents.
type Status struct {
	Configured    bool                `json:"configured"`
	Code          string              `json:"code"`
	Notice        string              `json:"notice,omitempty"`
	Retention     int                 `json:"retention"`
	Entries       []ManifestEntryView `json:"entries"`
	TotalEntries  int                 `json:"totalEntries"`
	UpdatedAt     *time.Time          `json:"updatedAt,omitempty"`
	LastOperation *OperationView      `json:"lastOperation,omitempty"`
	Busy          bool                `json:"busy"`
	RestorePolicy string              `json:"restorePolicy"`
	Limits        LimitsView          `json:"limits"`
	WebDAV        WebDAVStatus        `json:"webdav"`
	LastUpload    *UploadView         `json:"lastUpload,omitempty"`
}

// RunSummary is the safe result of one web-triggered backup run. File paths
// from RunResult are intentionally not exposed.
type RunSummary struct {
	Name         string     `json:"name"`
	Size         int64      `json:"size"`
	CreatedAt    time.Time  `json:"createdAt"`
	Snapshot     string     `json:"snapshot"`
	Kept         int        `json:"kept"`
	Pruned       int        `json:"pruned"`
	Skipped      int        `json:"skipped"`
	Retention    int        `json:"retention"`
	Container    string     `json:"container"`
	UploadStatus string     `json:"uploadStatus,omitempty"`
	UploadCode   string     `json:"uploadCode,omitempty"`
	UploadTarget string     `json:"uploadTarget,omitempty"`
	UploadedAt   *time.Time `json:"uploadedAt,omitempty"`
}

// VerifyEntry is one verification outcome. Reason is a static code.
type VerifyEntry struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Size   int64  `json:"size"`
	Reason string `json:"reason,omitempty"`
}

// VerifySummary aggregates verified manifest-tracked backups.
type VerifySummary struct {
	OK      bool          `json:"ok"`
	Total   int           `json:"total"`
	Passed  int           `json:"passed"`
	Failed  int           `json:"failed"`
	Results []VerifyEntry `json:"results"`
}

// Chunk is one bounded slice of a managed ciphertext. SHA256 is the digest of
// the whole file and is present only when Offset is 0.
type Chunk struct {
	Name      string `json:"name"`
	Offset    int64  `json:"offset"`
	TotalSize int64  `json:"totalSize"`
	SHA256    string `json:"sha256,omitempty"`
	Data      []byte `json:"data"`
}

// ServiceOptions configures the guardd-side restricted backup service.
type ServiceOptions struct {
	// Dir is the single managed backup directory; per-request callers never
	// choose a path.
	Dir        string
	Keep       int
	Passphrase []byte
	Source     SnapshotSource
	// JobTimeout bounds one Run or Verify; zero selects the default.
	JobTimeout time.Duration
	Now        func() time.Time
	// KDF overrides the default scrypt parameters (tests only).
	KDF *KDFParams
	// DisabledCode/DisabledNotice force a disabled service with a static
	// reason (guardd uses them when its environment is ambiguous or a
	// passphrase file is unusable). Status still reports retention and any
	// readable manifest metadata; every operation is refused.
	DisabledCode   string
	DisabledNotice string
	// WebDAV is the parsed root-only WebDAV destination. Zero value disables
	// uploads. A configured but invalid destination never disables local
	// backups; it is reported through Status.WebDAV and recorded as a failed
	// upload on each successful local run.
	WebDAV WebDAVSettings
	// DBPath optionally points to the Vantage SQLite control-plane database.
	// When set and readable, managed backups produce v2 archives containing
	// both router-config.vngbak and a consistent encrypted vantage-db.vngdb.
	DBPath string
}

// Service is the single entry point for encrypted backup operations performed
// on behalf of the Web API. guardd owns the directory, the snapshot source and
// the passphrase; callers can only trigger a run, verify tracked backups or
// download bounded chunks of manifest-tracked ciphertext.
//
// Run/Verify are mutually exclusive and exclusive with downloads; downloads
// may run concurrently with each other. A second conflicting request fails
// immediately with ErrBusy instead of queueing.
type Service struct {
	dir        string
	keep       int
	passphrase []byte
	source     SnapshotSource
	jobTimeout time.Duration
	now        func() time.Time
	kdf        *KDFParams

	disabledCode string
	notice       string
	dirUsable    bool
	webdav       WebDAVSettings
	dbPath       string

	opMu    sync.RWMutex
	stateMu sync.Mutex
	lastOp  *OperationView
}

// NewService validates opts and returns a service. Invalid or missing
// configuration does not fail construction: the returned service is disabled,
// reports a static code/notice through Status and refuses all operations with
// ErrServiceDisabled. No passphrase is ever generated or defaulted.
func NewService(opts ServiceOptions) *Service {
	s := &Service{
		now:        opts.Now,
		kdf:        opts.KDF,
		jobTimeout: opts.JobTimeout,
		dbPath:     strings.TrimSpace(opts.DBPath),
		webdav:     opts.WebDAV,
	}
	if s.webdav.Code == "" {
		s.webdav.Code = WebDAVCodeDisabled
		if s.webdav.Notice == "" {
			s.webdav.Notice = "未配置 WebDAV。"
		}
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.jobTimeout <= 0 {
		s.jobTimeout = DefaultServiceJobTimeout
	}
	disable := func(code, notice string) *Service {
		zeroBytes(s.passphrase)
		s.passphrase = nil
		s.disabledCode = code
		s.notice = notice
		return s
	}
	// The directory and retention are not secrets and are validated first so a
	// disabled service can still report them (and existing manifest metadata)
	// through Status.
	dir, dirErr := validateBackupDirPath(opts.Dir)
	if dirErr == nil && !filepath.IsAbs(dir) {
		dirErr = errors.New("backup directory must be absolute")
	}
	if dirErr == nil {
		dirErr = validateServiceDir(dir)
	}
	if dirErr == nil {
		s.dir = dir
		s.dirUsable = true
	}
	keepErr := validateKeep(opts.Keep)
	if keepErr == nil {
		s.keep = opts.Keep
	}
	if opts.DisabledCode != "" {
		notice := opts.DisabledNotice
		if notice == "" {
			notice = "Encrypted backup management is disabled."
		}
		return disable(opts.DisabledCode, notice)
	}
	if opts.Source == nil {
		return disable("DISABLED_NO_SNAPSHOT_SOURCE", "guardd has no snapshot source; web backup management is disabled.")
	}
	if len(opts.Passphrase) == 0 {
		return disable("DISABLED_NOT_CONFIGURED", "No backup passphrase is configured on guardd. Set VANTAGE_BACKUP_PASSPHRASE_FILE (root-owned 0600) or VANTAGE_BACKUP_PASSPHRASE in the guardd environment and restart guardd; web backup management stays disabled until then.")
	}
	if err := ValidatePassphrase(opts.Passphrase); err != nil {
		return disable("DISABLED_WEAK_PASSPHRASE", "The configured backup passphrase does not meet strength requirements (at least 12 characters, single line, valid UTF-8). Web backup management is disabled; no passphrase was generated and none is returned or logged.")
	}
	if dirErr != nil {
		return disable("DISABLED_INVALID_BACKUP_DIR", "VANTAGE_BACKUP_DIR must be an absolute path naming a real, non-symlink owner-only (0700) directory. Web backup management is disabled.")
	}
	if keepErr != nil {
		return disable("DISABLED_INVALID_RETENTION", "VANTAGE_BACKUP_KEEP must be an integer between 1 and 1000. Web backup management is disabled.")
	}
	s.source = opts.Source
	s.passphrase = append([]byte(nil), opts.Passphrase...)
	s.disabledCode = ""
	s.notice = "加密备份已启用：每次生成单个 .tar.gz，内含加密路由配置，不含 Vantage 数据库。恢复仅限主机 CLI 或离线 TUI（Snapshots → i）。"
	return s
}

// NewDisabledService returns a permanently disabled service with a static
// code and notice. guardd uses it when its backup environment is unusable.
func NewDisabledService(code, notice string) *Service {
	if code == "" {
		code = "DISABLED_NOT_CONFIGURED"
	}
	return &Service{
		now:          time.Now,
		jobTimeout:   DefaultServiceJobTimeout,
		disabledCode: code,
		notice:       notice,
	}
}

// Close waits for in-flight operations and clears the in-memory passphrase.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	zeroBytes(s.passphrase)
	s.passphrase = nil
	s.webdav.Clear()
}

func (s *Service) disabledError() error {
	return &DisabledError{Code: s.disabledCode, Notice: s.notice}
}

// Notice returns the static admin-safe notice for the current state.
func (s *Service) Notice() string {
	if s == nil {
		return "Encrypted backup service is not available."
	}
	return s.notice
}

// Code returns the stable state code (READY or a DISABLED_* reason).
func (s *Service) Code() string {
	if s == nil {
		return "DISABLED_NOT_CONFIGURED"
	}
	if s.disabledCode == "" {
		return "READY"
	}
	return s.disabledCode
}

func (s *Service) isBusy() bool {
	if !s.opMu.TryRLock() {
		return true
	}
	s.opMu.RUnlock()
	return false
}

func (s *Service) recordOperation(op OperationView) {
	s.stateMu.Lock()
	copyValue := op
	s.lastOp = &copyValue
	s.stateMu.Unlock()
}

// validateServiceDir checks the configured directory without creating it: a
// missing directory is allowed (Run creates it 0700); an existing one must be a
// real owner-only directory and never a symlink.
func validateServiceDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("backup directory must be a real directory")
	}
	return checkOwnerOnlyDir(info)
}

func (s *Service) requireSafeDir(requireExists bool) error {
	info, err := os.Lstat(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		if requireExists {
			return ErrUnknownBackup
		}
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return ErrUnsafeBackupFile
	}
	if err := checkOwnerOnlyDir(info); err != nil {
		return ErrUnsafeBackupFile
	}
	return nil
}

// Status returns the safe status view, recent manifest entries and the last
// operation. It works while the service is disabled (so the API can explain
// why) and never requires the passphrase to read the manifest metadata.
func (s *Service) Status() (Status, error) {
	st := Status{
		Configured:    s.disabledCode == "",
		Code:          s.Code(),
		Notice:        s.notice,
		Retention:     s.keep,
		Entries:       []ManifestEntryView{},
		RestorePolicy: "cli-only",
		Busy:          s.isBusy(),
		Limits: LimitsView{
			MaxDownloadBytes:   int64(MaxManagedBackupBytes),
			DownloadChunkBytes: MaxDownloadChunkBytes,
			JobTimeoutSeconds:  int(s.jobTimeout / time.Second),
		},
		WebDAV: WebDAVStatus{
			Configured: s.webdav.Configured,
			Target:     s.webdav.Target,
			Code:       s.webdav.Code,
			Notice:     s.webdav.Notice,
		},
	}
	if st.WebDAV.Code == "" {
		st.WebDAV.Code = WebDAVCodeDisabled
	}
	if s.dirUsable {
		if err := s.requireSafeDir(false); err != nil {
			return st, err
		}
		manifest, exists, err := ReadManifest(s.dir)
		if err != nil {
			return st, err
		}
		if exists {
			st.TotalEntries = len(manifest.Entries)
			updated := manifest.UpdatedAt.UTC()
			st.UpdatedAt = &updated
			entries := append([]ManifestEntry{}, manifest.Entries...)
			sort.SliceStable(entries, func(i, j int) bool {
				if entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
					return entries[i].Name > entries[j].Name
				}
				return entries[i].CreatedAt.After(entries[j].CreatedAt)
			})
			latestUploadAt := time.Time{}
			for i, entry := range entries {
				if entry.UploadStatus != "" && entry.UploadedAt != nil && entry.UploadedAt.After(latestUploadAt) {
					latestUploadAt = *entry.UploadedAt
					st.LastUpload = &UploadView{
						Name:   entry.Name,
						Status: entry.UploadStatus,
						Code:   entry.UploadCode,
						At:     entry.UploadedAt.UTC(),
						Target: s.webdav.Target,
					}
				}
				if i >= maxStatusEntries {
					continue
				}
				view := ManifestEntryView{
					Name:             entry.Name,
					Size:             entry.Size,
					CreatedAt:        entry.CreatedAt.UTC(),
					Snapshot:         entry.Snapshot,
					Hostname:         entry.Hostname,
					FormatVersion:    entry.FormatVersion,
					Container:        containerFromManagedName(entry.Name),
					DatabaseIncluded: entry.DatabaseIncluded,
					SchemaVersion:    entry.SchemaVersion,
					UploadStatus:     entry.UploadStatus,
					UploadCode:       entry.UploadCode,
				}
				if entry.UploadedAt != nil {
					uploaded := entry.UploadedAt.UTC()
					view.UploadedAt = &uploaded
				}
				st.Entries = append(st.Entries, view)
			}
		}
	}
	s.stateMu.Lock()
	if s.lastOp != nil {
		copyValue := *s.lastOp
		st.LastOperation = &copyValue
	}
	s.stateMu.Unlock()
	return st, nil
}

// Run creates one new encrypted backup of the current LKG snapshot in the
// configured directory and applies the configured retention, reusing the
// existing Run (Create + manifest + prune) implementation.
func (s *Service) Run(ctx context.Context) (RunSummary, error) {
	return s.run(ctx, nil)
}

// RunWithWebDAV creates one backup and uses target for this run's optional
// WebDAV upload. A nil target keeps the service's configured destination
// (guardd environment). A non-nil target never mutates the service
// configuration and is discarded when the call returns. Run/Verify/download
// exclusion still applies across all callers.
func (s *Service) RunWithWebDAV(ctx context.Context, target *WebDAVConfig) (RunSummary, error) {
	if target != nil {
		if _, err := target.clone(); err != nil {
			return RunSummary{}, ErrInvalidWebDAV
		}
	}
	return s.run(ctx, target)
}

func (s *Service) run(ctx context.Context, target *WebDAVConfig) (RunSummary, error) {
	if s.disabledCode != "" {
		return RunSummary{}, s.disabledError()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !s.opMu.TryLock() {
		return RunSummary{}, ErrBusy
	}
	defer s.opMu.Unlock()
	started := s.now().UTC()
	jobCtx, cancel := context.WithTimeout(ctx, s.jobTimeout)
	defer cancel()
	result, err := s.runLocked(jobCtx, target)
	if err != nil {
		op := OperationView{Kind: "run", StartedAt: started, FinishedAt: s.now().UTC(), OK: false, Code: "FAILED"}
		if errors.Is(err, ErrBusy) {
			op.Code = "BUSY"
		} else if isTimeout(jobCtx, err) {
			op.Code = "TIMEOUT"
		} else if errors.Is(jobCtx.Err(), context.Canceled) {
			op.Code = "CANCELED"
		}
		s.recordOperation(op)
		return RunSummary{}, err
	}
	op := OperationView{
		Kind: "run", StartedAt: started, FinishedAt: s.now().UTC(), OK: true, Code: "OK",
		Name: result.Name, Size: result.Size, Kept: result.Kept, Pruned: result.Pruned,
		UploadStatus: result.UploadStatus, UploadCode: result.UploadCode,
	}
	if result.UploadStatus == "failed" {
		op.OK = false
		op.Code = "UPLOAD_FAILED"
	}
	s.recordOperation(op)
	return result, nil
}

func (s *Service) runLocked(ctx context.Context, target *WebDAVConfig) (RunSummary, error) {
	if err := s.requireSafeDir(false); err != nil {
		return RunSummary{}, err
	}
	var dbConn *sql.DB
	if s.dbPath != "" {
		if info, statErr := os.Stat(s.dbPath); statErr == nil && info.Mode().IsRegular() {
			opened, openErr := store.Open(s.dbPath)
			if openErr != nil {
				return RunSummary{}, fmt.Errorf("open control-plane database for backup: %w", openErr)
			}
			defer opened.Close()
			dbConn = opened.DB()
		}
	}
	runOpts := RunOptions{
		Store:      s.source,
		OutputDir:  s.dir,
		Keep:       s.keep,
		Passphrase: s.passphrase,
		Prune:      true,
		Now:        s.now,
		KDF:        s.kdf,
		DB:         dbConn,
	}
	if target != nil {
		runOpts.WebDAV = target
	} else if s.webdav.Ready && s.webdav.Config != nil {
		runOpts.WebDAV = s.webdav.Config
	} else if s.webdav.Configured {
		runOpts.WebDAVCode = s.webdav.Code
		if runOpts.WebDAVCode == "" {
			runOpts.WebDAVCode = UploadCodeConfig
		}
	}
	result, err := Run(ctx, runOpts)
	if err != nil {
		switch {
		case errors.Is(err, ErrRunLocked):
			return RunSummary{}, ErrBusy
		case isTimeout(ctx, err):
			return RunSummary{}, context.DeadlineExceeded
		case ctx.Err() != nil:
			return RunSummary{}, ctx.Err()
		default:
			return RunSummary{}, fmt.Errorf("create encrypted backup: %w", err)
		}
	}
	summary := RunSummary{
		Name:      result.Name,
		Size:      int64(result.Backup.FileBytes),
		CreatedAt: result.Backup.CreatedAt.UTC(),
		Snapshot:  result.Backup.Snapshot,
		Kept:      result.Kept,
		Pruned:    len(result.Pruned),
		Skipped:   len(result.Skipped),
		Retention: s.keep,
		Container: result.Container,
	}
	if result.Upload != nil {
		summary.UploadStatus = result.Upload.Status
		summary.UploadCode = result.Upload.Code
		summary.UploadTarget = result.Upload.Target
		at := result.Upload.At.UTC()
		summary.UploadedAt = &at
	}
	return summary, nil
}

func isTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// Verify decrypts and authenticates every manifest-tracked backup in memory
// (no writes, no configuration or guardd state changes) and returns only
// per-entry status codes, never errors, paths, plaintext or passphrases.
func (s *Service) Verify(ctx context.Context) (VerifySummary, error) {
	summary := VerifySummary{OK: true, Results: []VerifyEntry{}}
	if s.disabledCode != "" {
		return summary, s.disabledError()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !s.opMu.TryLock() {
		return summary, ErrBusy
	}
	defer s.opMu.Unlock()
	started := s.now().UTC()
	jobCtx, cancel := context.WithTimeout(ctx, s.jobTimeout)
	defer cancel()
	summary, err := s.verifyLocked(jobCtx)
	op := OperationView{
		Kind: "verify", StartedAt: started, FinishedAt: s.now().UTC(),
		OK: err == nil && summary.Failed == 0, Verified: summary.Passed, Failed: summary.Failed,
		Code: "OK",
	}
	if err != nil {
		op.Code = "FAILED"
		if isTimeout(jobCtx, err) {
			op.Code = "TIMEOUT"
		}
	} else if summary.Failed > 0 {
		op.Code = "FAILED"
	}
	s.recordOperation(op)
	return summary, err
}

func (s *Service) verifyLocked(ctx context.Context) (VerifySummary, error) {
	summary := VerifySummary{OK: true, Results: []VerifyEntry{}}
	if err := s.requireSafeDir(false); err != nil {
		if errors.Is(err, ErrUnknownBackup) {
			return summary, nil
		}
		return summary, err
	}
	manifest, exists, err := ReadManifest(s.dir)
	if err != nil {
		return summary, err
	}
	if !exists || len(manifest.Entries) == 0 {
		return summary, nil
	}
	if len(manifest.Entries) > MaxVerifyBackups {
		return summary, ErrTooManyBackups
	}
	entries := append([]ManifestEntry{}, manifest.Entries...)
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
			return entries[i].Name > entries[j].Name
		}
		return entries[i].CreatedAt.After(entries[j].CreatedAt)
	})
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return summary, err
		}
		view := VerifyEntry{Name: entry.Name, Size: entry.Size}
		path := filepath.Join(s.dir, entry.Name)
		info, statErr := os.Lstat(path)
		switch {
		case errors.Is(statErr, os.ErrNotExist):
			view.Reason = "missing"
		case statErr != nil:
			view.Reason = "unreadable"
		case info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular():
			view.Reason = "not_regular"
		case info.Size() != entry.Size:
			view.Reason = "size_mismatch"
		case info.Size() > int64(MaxManagedBackupBytes):
			view.Reason = "too_large"
		default:
			if _, verifyErr := VerifyFile(path, s.passphrase); verifyErr != nil {
				if errors.Is(verifyErr, ErrDecrypt) {
					view.Reason = "decrypt_failed"
				} else {
					view.Reason = "invalid_file"
				}
			} else {
				view.OK = true
			}
		}
		summary.Total++
		if view.OK {
			summary.Passed++
		} else {
			summary.Failed++
			summary.OK = false
		}
		summary.Results = append(summary.Results, view)
	}
	return summary, nil
}

// DownloadChunk returns ciphertext bytes [offset, offset+length) of one
// manifest-tracked backup, clamped to the file end. Only strict managed names
// present in the validated manifest are readable; the file must be a regular,
// non-symlink, unchanged-size backup beginning with the backup magic. length
// must be within 1..MaxDownloadChunkBytes.
func (s *Service) DownloadChunk(name string, offset int64, length int) (Chunk, error) {
	if s.disabledCode != "" {
		return Chunk{}, s.disabledError()
	}
	if !IsManagedBackupName(name) || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return Chunk{}, ErrInvalidBackupName
	}
	if offset < 0 || length <= 0 || length > MaxDownloadChunkBytes {
		return Chunk{}, ErrInvalidRange
	}
	if !s.opMu.TryRLock() {
		return Chunk{}, ErrBusy
	}
	defer s.opMu.RUnlock()
	if err := s.requireSafeDir(true); err != nil {
		return Chunk{}, err
	}
	manifest, exists, err := ReadManifest(s.dir)
	if err != nil {
		return Chunk{}, err
	}
	if !exists {
		return Chunk{}, ErrUnknownBackup
	}
	var entry *ManifestEntry
	for i := range manifest.Entries {
		if manifest.Entries[i].Name == name {
			entry = &manifest.Entries[i]
			break
		}
	}
	if entry == nil {
		return Chunk{}, ErrUnknownBackup
	}
	if entry.Size <= 0 || entry.Size > int64(MaxManagedBackupBytes) {
		return Chunk{}, ErrUnsafeBackupFile
	}
	path := filepath.Join(s.dir, name)
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Chunk{}, ErrUnknownBackup
	}
	if err != nil {
		return Chunk{}, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return Chunk{}, ErrUnsafeBackupFile
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Chunk{}, ErrUnknownBackup
		}
		return Chunk{}, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return Chunk{}, err
	}
	if !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return Chunk{}, ErrUnsafeBackupFile
	}
	size := after.Size()
	if size <= 0 || size != entry.Size || size > int64(MaxManagedBackupBytes) {
		return Chunk{}, ErrUnsafeBackupFile
	}
	if containerFromManagedName(name) == ContainerArchive {
		head := make([]byte, 2)
		if _, err := io.ReadFull(io.NewSectionReader(f, 0, 2), head); err != nil || head[0] != 0x1f || head[1] != 0x8b {
			return Chunk{}, ErrUnsafeBackupFile
		}
	} else {
		magic := make([]byte, len(FileMagic))
		if _, err := io.ReadFull(io.NewSectionReader(f, 0, int64(len(magic))), magic); err != nil || string(magic) != FileMagic {
			return Chunk{}, ErrUnsafeBackupFile
		}
	}
	if offset >= size {
		return Chunk{}, ErrInvalidRange
	}
	want := int64(length)
	if remaining := size - offset; want > remaining {
		want = remaining
	}
	data := make([]byte, want)
	if _, err := io.ReadFull(io.NewSectionReader(f, offset, want), data); err != nil {
		return Chunk{}, fmt.Errorf("read backup chunk: %w", err)
	}
	chunk := Chunk{Name: name, Offset: offset, TotalSize: size, Data: data}
	if offset == 0 {
		digest := sha256.New()
		if _, err := io.Copy(digest, io.NewSectionReader(f, 0, size)); err != nil {
			return Chunk{}, fmt.Errorf("hash backup ciphertext: %w", err)
		}
		chunk.SHA256 = hex.EncodeToString(digest.Sum(nil))
	}
	return chunk, nil
}
