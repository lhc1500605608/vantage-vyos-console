package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"vantage/internal/backup"
	"vantage/internal/guard"
	"vantage/internal/hostfacts"
	"vantage/internal/vyos"
)

const (
	MaxLineBytes    = 1 << 20
	DefaultReadIdle = 45 * time.Second
	DefaultWrite    = 15 * time.Second
)

type Request struct {
	Op       string        `json:"op"`
	Summary  string        `json:"summary,omitempty"`
	Changes  []vyos.Change `json:"changes,omitempty"`
	TxID     string        `json:"txId,omitempty"`
	Snapshot string        `json:"snapshot,omitempty"`
	Service  string        `json:"service,omitempty"`
	// Name/Offset/Length are used only by the restricted backup download
	// operation: Name must be a strict managed backup name already tracked by
	// guardd's manifest, and Offset/Length select a bounded ciphertext chunk.
	Name   string `json:"name,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Length int    `json:"length,omitempty"`
	// BackupWebDAV is an optional, strictly validated per-run upload target
	// accepted only by backup-run. It travels solely over the peer-credentialed
	// Unix socket, is never persisted by guardd, and is discarded after the run.
	BackupWebDAV *backup.WebDAVConfig `json:"backupWebdav,omitempty"`
	// SelfUpgrade is accepted only by the restricted `self-upgrade` operation.
	SelfUpgrade *SelfUpgradeRequest `json:"selfUpgrade,omitempty"`
	// SystemLogs is accepted only by the read-only `system-logs` operation.
	SystemLogs *hostfacts.SystemLogQuery `json:"systemLogs,omitempty"`
}

// SelfUpgradeRequest carries the staged bundle metadata for a verified
// guardd-executed atomic self-upgrade.
type SelfUpgradeRequest struct {
	BundleName     string `json:"bundleName"`
	ExpectedSHA256 string `json:"expectedSha256"`
	TargetVersion  string `json:"targetVersion,omitempty"`
}

// SelfUpgradeResult summarizes the outcome of a guardd self-upgrade operation.
type SelfUpgradeResult struct {
	AppliedVersion   string `json:"appliedVersion"`
	PreviousVersion  string `json:"previousVersion,omitempty"`
	RollbackSnapshot string `json:"rollbackSnapshot,omitempty"`
	RestartScheduled bool   `json:"restartScheduled"`
	Message          string `json:"message"`
}

type RestartInfo struct {
	Service   string `json:"service"`
	Unit      string `json:"unit"`
	Scheduled bool   `json:"scheduled"`
}

type DaemonInfo struct {
	PID           int       `json:"pid"`
	Version       string    `json:"version"`
	StartedAt     time.Time `json:"startedAt"`
	UptimeSeconds int64     `json:"uptimeSeconds"`
	Mode          string    `json:"mode"`
}

// GuardStatusView is the minimal read-only transaction status that guardd may
// expose on the restricted API socket. It deliberately excludes fingerprints,
// snapshot names/paths, probe baselines, boot ids and all configuration text.
type GuardStatusView struct {
	State            string     `json:"state"`
	TxID             string     `json:"txId"`
	Origin           string     `json:"origin,omitempty"`
	Active           bool       `json:"active"`
	OperationSummary string     `json:"operationSummary,omitempty"`
	Error            string     `json:"error,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	Retries          int        `json:"retries"`
	Deadline         *time.Time `json:"deadline,omitempty"`
	CreatedAt        *time.Time `json:"createdAt,omitempty"`
	AppliedAt        *time.Time `json:"appliedAt,omitempty"`
	RemainingSeconds int64      `json:"remainingSeconds"`
	ConfirmMinutes   int        `json:"confirmMinutes,omitempty"`
}

type Response struct {
	OK       bool          `json:"ok"`
	Code     string        `json:"code,omitempty"`
	Error    string        `json:"error,omitempty"`
	Message  string        `json:"message,omitempty"`
	TxID     string        `json:"txId,omitempty"`
	State    guard.State   `json:"state,omitempty"`
	Deadline *time.Time    `json:"deadline,omitempty"`
	Status   *guard.Status `json:"status,omitempty"`
	// GuardStatus is the safe read-only view returned by the API socket's
	// `status` operation. Older guardd versions omit it (and reject status), so
	// clients must treat a missing field as unsupported rather than as empty.
	GuardStatus *GuardStatusView     `json:"guardStatus,omitempty"`
	Journal     *guard.Journal       `json:"journal,omitempty"`
	Snapshots   []guard.SnapshotInfo `json:"snapshots,omitempty"`
	Diff        *guard.DiffResult    `json:"diff,omitempty"`
	Restore     *guard.RestoreResult `json:"restore,omitempty"`
	Baseline    *guard.SnapshotInfo  `json:"baseline,omitempty"`
	Rescue      *guard.RescueResult  `json:"rescue,omitempty"`
	Restart     *RestartInfo         `json:"restart,omitempty"`
	Daemon      *DaemonInfo          `json:"daemon,omitempty"`
	// Restricted encrypted-backup operations on the API socket. Responses
	// contain only safe summaries or bounded ciphertext chunks, never paths,
	// passphrases or configuration plaintext.
	BackupStatus *backup.Status        `json:"backupStatus,omitempty"`
	BackupRun    *backup.RunSummary    `json:"backupRun,omitempty"`
	BackupVerify *backup.VerifySummary `json:"backupVerify,omitempty"`
	BackupChunk  *backup.Chunk         `json:"backupChunk,omitempty"`
	// Read-only privileged host observations (conntrack, kernel firewall logs,
	// multi-source DHCP leases) returned by `host-obs` on the API socket.
	HostObs *hostfacts.PrivilegedSnapshot `json:"hostObs,omitempty"`
	// Result of a verified `self-upgrade` operation on the API socket.
	SelfUpgrade *SelfUpgradeResult `json:"selfUpgrade,omitempty"`
	// Read-only bounded system journal logs returned by `system-logs`.
	SystemLogs *hostfacts.SystemLogResult `json:"systemLogs,omitempty"`
}

func ErrorResponse(code, message string) Response {
	return Response{OK: false, Code: code, Error: message}
}

func DecodeRequest(line []byte) (Request, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return Request{}, errors.New("empty request")
	}
	var request Request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&request); err != nil {
		return Request{}, fmt.Errorf("invalid request JSON: %w", err)
	}
	if dec.More() {
		return Request{}, errors.New("multiple JSON values on one request line")
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return Request{}, errors.New("multiple JSON values on one request line")
	}
	if request.Op == "" {
		return Request{}, errors.New("request op is required")
	}
	return request, nil
}

func EncodeLine(response Response) ([]byte, error) {
	raw, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	if len(raw)+1 > MaxLineBytes {
		return nil, errors.New("response exceeds protocol line limit")
	}
	return append(raw, '\n'), nil
}

type Peer struct {
	UID uint32
	GID uint32
	PID int32
}

func ListenUnix(path string, mode os.FileMode, uid, gid int) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("socket path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create socket directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to replace non-socket path %s", path)
		}
		probe, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			_ = probe.Close()
			return nil, fmt.Errorf("socket %s is already in use", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(true)
	if err := os.Chmod(path, mode); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	if uid >= 0 || gid >= 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			_ = listener.Close()
			return nil, fmt.Errorf("chown socket to %d:%d: %w", uid, gid, err)
		}
	}
	return listener, nil
}
