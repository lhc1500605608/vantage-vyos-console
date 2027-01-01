package main

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"

	"vantage/internal/backup"
	"vantage/internal/backupweb"
	"vantage/internal/guard"
	"vantage/internal/hostfacts"
	"vantage/internal/ipc"
	"vantage/internal/rescue"
	"vantage/internal/upgrade"
)

// guardStatusPathPattern matches absolute Unix or Windows paths in free-form
// status text so the restricted API view can never leak snapshot/config paths.
var guardStatusPathPattern = regexp.MustCompile(`(^|[\s"'(\[=:])((?:/[A-Za-z0-9._-]+){2,}/?|[A-Za-z]:\\[^\s"']+)`)

// sanitizeGuardLabel trims, redacts path-like tokens and bounds free-form text
// returned on the API socket.
func sanitizeGuardLabel(value string, max int) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	value = guardStatusPathPattern.ReplaceAllString(value, "${1}[redacted-path]")
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) > max {
		if max <= 1 {
			return string(runes[:max])
		}
		value = string(runes[:max-1]) + "…"
	}
	return value
}

// apiStatusResponse builds the read-only status view for the restricted API
// socket. It never includes fingerprints, snapshot names/paths, probe
// baselines, boot ids or configuration content.
func (s *service) apiStatusResponse() ipc.Response {
	status := s.engine.Status()
	journal := s.engine.Journal()
	view := &ipc.GuardStatusView{
		State:            string(status.State),
		TxID:             sanitizeGuardLabel(status.TxID, 80),
		Origin:           sanitizeGuardLabel(journal.Origin, 40),
		Active:           status.Active,
		OperationSummary: sanitizeGuardLabel(status.OperationSummary, 160),
		Error:            sanitizeGuardLabel(status.Error, 240),
		Reason:           sanitizeGuardLabel(status.Reason, 240),
		Retries:          status.Retries,
		Deadline:         deadlinePointer(status.Deadline),
		RemainingSeconds: status.RemainingSeconds,
		ConfirmMinutes:   status.ConfirmMinutes,
	}
	if !status.CreatedAt.IsZero() {
		created := status.CreatedAt
		view.CreatedAt = &created
	}
	if status.AppliedAt != nil && !status.AppliedAt.IsZero() {
		applied := *status.AppliedAt
		view.AppliedAt = &applied
	}
	return ipc.Response{OK: true, TxID: view.TxID, State: status.State, GuardStatus: view}
}

type service struct {
	engine  *guard.Engine
	backups *backup.Service
	started time.Time
	version string
	pid     int

	obsMu       sync.Mutex
	facts       *hostfacts.Collector
	obsCache    *hostfacts.PrivilegedSnapshot
	obsCachedAt time.Time
}

func (s *service) hostObsSnapshot(ctx context.Context) *hostfacts.PrivilegedSnapshot {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if s.obsCache != nil && time.Since(s.obsCachedAt) < 3*time.Second {
		cp := *s.obsCache
		return &cp
	}
	if s.facts == nil {
		s.facts = hostfacts.New(hostfacts.Options{})
	}
	snapCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	snap := s.facts.PrivilegedSnapshot(snapCtx)
	s.obsCache = &snap
	s.obsCachedAt = time.Now()
	cp := snap
	return &cp
}

func deadlinePointer(deadline time.Time) *time.Time {
	if deadline.IsZero() {
		return nil
	}
	copyValue := deadline
	return &copyValue
}

func failure(err error) ipc.Response {
	if err == nil {
		return ipc.ErrorResponse("INTERNAL", "unknown failure")
	}
	resp := ipc.ErrorResponse(guard.CodeOf(err), err.Error())
	var guardErr *guard.GuardError
	if errors.As(err, &guardErr) {
		resp.Code = guardErr.Code
		resp.Error = guardErr.Message
		resp.State = guardErr.State
		resp.TxID = guardErr.TxID
	}
	return resp
}

func journalResponse(journal guard.Journal, message string) ipc.Response {
	return ipc.Response{
		OK: true, TxID: journal.TxID, State: journal.State,
		Deadline: deadlinePointer(journal.Deadline), Message: message,
	}
}

func opContext(parent context.Context, op string) (context.Context, context.CancelFunc) {
	timeout := 30 * time.Second
	switch op {
	case "status", "journal", "snapshots", "host-obs", "system-logs":
		timeout = 15 * time.Second
	case "diff", "adopt-baseline":
		timeout = 60 * time.Second
	case "apply", "confirm", "rollback", "restore-lkg", "rescue-allow-mgmt", "rescue-close", "self-upgrade":
		timeout = 180 * time.Second
	case "restart-service", "restart-podman":
		timeout = 30 * time.Second
	}
	return context.WithTimeout(parent, timeout)
}

func (s *service) handleAdmin(ctx context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
	opCtx, cancel := opContext(ctx, req.Op)
	defer cancel()
	ctx = opCtx
	switch req.Op {
	case "status":
		status := s.engine.Status()
		uptime := int64(time.Since(s.started).Seconds())
		return ipc.Response{OK: true, TxID: status.TxID, State: status.State, Status: &status, Daemon: &ipc.DaemonInfo{
			PID: s.pid, Version: s.version, StartedAt: s.started.UTC(), UptimeSeconds: uptime, Mode: "online",
		}}
	case "journal":
		journal := s.engine.Journal()
		return ipc.Response{OK: true, Journal: &journal, TxID: journal.TxID, State: journal.State}
	case "snapshots":
		list, err := s.engine.Snapshots()
		if err != nil {
			return failure(err)
		}
		return ipc.Response{OK: true, Snapshots: list}
	case "diff":
		diff, err := s.engine.Diff(ctx, req.Snapshot)
		if err != nil {
			return failure(err)
		}
		return ipc.Response{OK: true, Diff: &diff}
	case "confirm":
		journal, err := s.engine.Confirm(ctx, strings.TrimSpace(req.TxID))
		if err != nil {
			return failure(err)
		}
		return journalResponse(journal, "configuration confirmed and saved; LKG snapshot promoted")
	case "rollback":
		journal, err := s.engine.RollbackNow(ctx, strings.TrimSpace(req.TxID))
		if err != nil {
			return failure(err)
		}
		return journalResponse(journal, "configuration rolled back and native commit-confirm cancelled")
	case "restore-lkg":
		result, err := s.engine.RestoreLKG(ctx, strings.TrimSpace(req.Snapshot))
		if err != nil {
			return failure(err)
		}
		journal := s.engine.Journal()
		resp := journalResponse(journal, "LKG snapshot restored, verified, confirmed and saved")
		resp.Restore = &result
		return resp
	case "adopt-baseline":
		info, err := s.engine.AdoptBaseline(ctx)
		if err != nil {
			return failure(err)
		}
		journal := s.engine.Journal()
		return ipc.Response{OK: true, Baseline: &info, TxID: journal.TxID, State: journal.State, Message: "current running configuration adopted as LKG baseline"}
	case "rescue-allow-mgmt":
		result, err := s.engine.RescueAllowManagement(ctx)
		if err != nil {
			return failure(err)
		}
		journal := s.engine.Journal()
		return ipc.Response{OK: true, Rescue: &result, TxID: journal.TxID, State: journal.State, Message: "temporary SSH/HTTPS management access rule is active"}
	case "rescue-close":
		result, err := s.engine.RescueCloseManagement(ctx)
		if err != nil {
			return failure(err)
		}
		journal := s.engine.Journal()
		return ipc.Response{OK: true, Rescue: &result, TxID: journal.TxID, State: journal.State, Message: "temporary management access rule removed"}
	case "restart-service":
		unit, err := rescue.ServiceUnit(req.Service)
		if err != nil {
			return ipc.ErrorResponse("INVALID_SERVICE", err.Error())
		}
		clean := strings.TrimSuffix(unit, ".service")
		if clean == "vantage-guardd" {
			if err := rescue.ScheduleRestart(clean, 750*time.Millisecond); err != nil {
				return ipc.ErrorResponse("RESTART_FAILED", err.Error())
			}
			return ipc.Response{OK: true, Message: "vantage-guardd restart scheduled; systemd will reconnect it", Restart: &ipc.RestartInfo{Service: clean, Unit: unit, Scheduled: true}}
		}
		if _, err := rescue.RestartServiceNow(ctx, clean); err != nil {
			return ipc.ErrorResponse("RESTART_FAILED", err.Error())
		}
		return ipc.Response{OK: true, Message: unit + " restart requested", Restart: &ipc.RestartInfo{Service: clean, Unit: unit}}
	default:
		return ipc.ErrorResponse("UNKNOWN_OP", "unsupported admin operation")
	}
}

func (s *service) handleAPI(ctx context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
	// Encrypted backup management is a strictly separate, restricted op set:
	// no arbitrary paths, commands, delete or restore ever reaches the engine.
	if backupweb.IsBackupOp(req.Op) {
		opCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
		defer cancel()
		return backupweb.HandleGuard(opCtx, s.backups, req)
	}
	if backupweb.HasBackupParams(req) {
		return ipc.ErrorResponse("INVALID_REQUEST", "backup parameters are only accepted by restricted backup operations")
	}
	opCtx, cancel := opContext(ctx, req.Op)
	defer cancel()
	ctx = opCtx
	switch req.Op {
	case "status":
		// Strictly read-only: reject any parameter that could look like a
		// mutation request instead of silently ignoring it.
		if len(req.Changes) > 0 || req.Summary != "" || req.TxID != "" || req.Snapshot != "" || req.Service != "" {
			return ipc.ErrorResponse("INVALID_REQUEST", "status is read-only and accepts no parameters")
		}
		return s.apiStatusResponse()
	case "host-obs":
		if len(req.Changes) > 0 || req.Summary != "" || req.TxID != "" || req.Snapshot != "" || req.Service != "" || req.SelfUpgrade != nil || req.SystemLogs != nil {
			return ipc.ErrorResponse("INVALID_REQUEST", "host-obs is read-only and accepts no parameters")
		}
		return ipc.Response{OK: true, HostObs: s.hostObsSnapshot(ctx)}
	case "system-logs":
		if len(req.Changes) > 0 || req.Summary != "" || req.TxID != "" || req.Snapshot != "" || req.Service != "" || req.SelfUpgrade != nil {
			return ipc.ErrorResponse("INVALID_REQUEST", "system-logs only accepts systemLogs query parameters")
		}
		var q hostfacts.SystemLogQuery
		if req.SystemLogs != nil {
			q = *req.SystemLogs
		}
		res := hostfacts.ReadSystemLogs(ctx, q)
		return ipc.Response{OK: true, SystemLogs: &res}
	case "restart-podman":
		if len(req.Changes) > 0 || req.Summary != "" || req.TxID != "" || req.Snapshot != "" || req.Service != "" || req.SelfUpgrade != nil || req.SystemLogs != nil {
			return ipc.ErrorResponse("INVALID_REQUEST", "restart-podman accepts no parameters")
		}
		unit, err := rescue.RestartServiceNow(ctx, "vantage-podman")
		if err != nil {
			return ipc.ErrorResponse("RESTART_FAILED", err.Error())
		}
		return ipc.Response{
			OK:      true,
			Message: unit + " restarted",
			Restart: &ipc.RestartInfo{Service: "vantage-podman", Unit: unit},
		}
	case "self-upgrade":
		if len(req.Changes) > 0 || req.Summary != "" || req.TxID != "" || req.Snapshot != "" || req.Service != "" {
			return ipc.ErrorResponse("INVALID_REQUEST", "self-upgrade only accepts selfUpgrade payload")
		}
		res, err := upgrade.ApplyFromGuardd(ctx, upgrade.DefaultGuardOptions(), req.SelfUpgrade)
		if err != nil {
			return ipc.ErrorResponse("UPGRADE_FAILED", err.Error())
		}
		return ipc.Response{OK: true, SelfUpgrade: res, Message: res.Message}
	case "apply":
		journal, err := s.engine.Apply(ctx, req.Summary, req.Changes)
		if err != nil {
			return failure(err)
		}
		return journalResponse(journal, "change applied under commit-confirm; manual confirmation required before deadline")
	case "confirm", "rollback":
		current := s.engine.Journal()
		if current.Origin != "api" {
			return ipc.ErrorResponse("FORBIDDEN", "API socket may only confirm or roll back a transaction submitted through the API socket")
		}
		if req.Op == "confirm" {
			journal, err := s.engine.Confirm(ctx, strings.TrimSpace(req.TxID))
			if err != nil {
				return failure(err)
			}
			return journalResponse(journal, "configuration confirmed and saved")
		}
		journal, err := s.engine.RollbackNow(ctx, strings.TrimSpace(req.TxID))
		if err != nil {
			return failure(err)
		}
		return journalResponse(journal, "configuration rolled back")
	default:
		return ipc.ErrorResponse("FORBIDDEN", "API socket only accepts status, apply, confirm, rollback and restricted backup operations")
	}
}
