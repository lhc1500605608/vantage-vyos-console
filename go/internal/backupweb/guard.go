// Package backupweb connects the admin-only Web backup endpoints to guardd's
// restricted backup operations. guardd stays the only component that holds the
// backup passphrase and reads backup files; the API service reaches it over the
// existing peer-credentialed Unix socket and never receives plaintext or
// arbitrary file access.
package backupweb

import (
	"context"
	"errors"

	"vantage/internal/backup"
	"vantage/internal/ipc"
)

// Restricted backup operations accepted on guardd's API peer socket. There is
// deliberately no restore, prune, delete, list-path or arbitrary read op.
const (
	OpStatus   = "backup-status"
	OpRun      = "backup-run"
	OpVerify   = "backup-verify"
	OpDownload = "backup-download"
)

// IsBackupOp reports whether op is one of the restricted backup operations.
func IsBackupOp(op string) bool {
	switch op {
	case OpStatus, OpRun, OpVerify, OpDownload:
		return true
	}
	return false
}

// HasBackupParams reports whether a request carries any backup-specific field.
// guardd uses it to reject those fields on non-backup operations.
func HasBackupParams(req ipc.Request) bool {
	return req.Name != "" || req.Offset != 0 || req.Length != 0 || req.BackupWebDAV != nil
}

// HandleGuard validates and executes one restricted backup request. It is
// called by guardd's API socket handler (after peer UID authorization) and is
// the only place that dispatches to backup.Service for remote callers.
//
// Responses never include filesystem paths, the passphrase, plaintext
// configuration or raw error text from the backup package.
func HandleGuard(ctx context.Context, svc *backup.Service, req ipc.Request) ipc.Response {
	if svc == nil {
		return ipc.ErrorResponse("BACKUP_DISABLED", "encrypted backup service is not available")
	}
	switch req.Op {
	case OpStatus:
		if hasAnyParam(req) {
			return ipc.ErrorResponse("INVALID_REQUEST", "backup-status accepts no parameters")
		}
		status, err := svc.Status()
		if err != nil {
			return guardError(err)
		}
		return ipc.Response{OK: true, BackupStatus: &status}
	case OpRun:
		if hasNonWebDAVParam(req) {
			return ipc.ErrorResponse("INVALID_REQUEST", "backup-run accepts only an optional WebDAV target")
		}
		var summary backup.RunSummary
		var err error
		if req.BackupWebDAV != nil {
			summary, err = svc.RunWithWebDAV(ctx, req.BackupWebDAV)
		} else {
			summary, err = svc.Run(ctx)
		}
		if err != nil {
			return guardError(err)
		}
		return ipc.Response{OK: true, BackupRun: &summary, Message: "encrypted backup created"}
	case OpVerify:
		if hasAnyParam(req) {
			return ipc.ErrorResponse("INVALID_REQUEST", "backup-verify accepts no parameters")
		}
		summary, err := svc.Verify(ctx)
		if err != nil {
			return guardError(err)
		}
		return ipc.Response{OK: true, BackupVerify: &summary}
	case OpDownload:
		if req.Summary != "" || len(req.Changes) > 0 || req.TxID != "" || req.Snapshot != "" || req.Service != "" || req.BackupWebDAV != nil {
			return ipc.ErrorResponse("INVALID_REQUEST", "backup-download accepts only name, offset and length")
		}
		if req.Name == "" || req.Length <= 0 || req.Offset < 0 || req.Length > backup.MaxDownloadChunkBytes {
			return ipc.ErrorResponse("INVALID_REQUEST", "backup-download requires a name and a bounded offset/length")
		}
		chunk, err := svc.DownloadChunk(req.Name, req.Offset, req.Length)
		if err != nil {
			return guardError(err)
		}
		return ipc.Response{OK: true, BackupChunk: &chunk}
	default:
		return ipc.ErrorResponse("FORBIDDEN", "unsupported backup operation")
	}
}

func hasAnyParam(req ipc.Request) bool {
	return hasNonWebDAVParam(req) || req.BackupWebDAV != nil
}

func hasNonWebDAVParam(req ipc.Request) bool {
	return req.Summary != "" || len(req.Changes) > 0 || req.TxID != "" || req.Snapshot != "" ||
		req.Service != "" || req.Name != "" || req.Offset != 0 || req.Length != 0
}

// guardError maps backup.Service errors to stable protocol codes. Raw error
// strings are intentionally dropped so paths or crypto details never cross the
// socket.
func guardError(err error) ipc.Response {
	var disabled *backup.DisabledError
	switch {
	case errors.As(err, &disabled):
		return ipc.ErrorResponse("BACKUP_DISABLED", disabled.Notice)
	case errors.Is(err, backup.ErrServiceDisabled):
		return ipc.ErrorResponse("BACKUP_DISABLED", "encrypted backup service is disabled")
	case errors.Is(err, backup.ErrBusy):
		return ipc.ErrorResponse("BACKUP_BUSY", "another backup operation is already running")
	case errors.Is(err, backup.ErrInvalidBackupName):
		return ipc.ErrorResponse("INVALID_NAME", "invalid backup name")
	case errors.Is(err, backup.ErrUnknownBackup):
		return ipc.ErrorResponse("NOT_FOUND", "backup is not managed by the manifest")
	case errors.Is(err, backup.ErrUnsafeBackupFile):
		return ipc.ErrorResponse("UNSAFE_FILE", "backup file failed safety checks")
	case errors.Is(err, backup.ErrInvalidRange):
		return ipc.ErrorResponse("INVALID_REQUEST", "invalid download range")
	case errors.Is(err, backup.ErrTooManyBackups):
		return ipc.ErrorResponse("TOO_MANY", "too many backups to verify in one request")
	case errors.Is(err, backup.ErrInvalidWebDAV):
		return ipc.ErrorResponse("INVALID_REQUEST", "WebDAV destination is invalid")
	case errors.Is(err, context.DeadlineExceeded):
		return ipc.ErrorResponse("BACKUP_TIMEOUT", "backup operation timed out")
	case errors.Is(err, context.Canceled):
		return ipc.ErrorResponse("BACKUP_CANCELED", "backup operation was canceled")
	default:
		return ipc.ErrorResponse("BACKUP_FAILED", "backup operation failed")
	}
}
