package main

import (
	"context"
	"errors"
	"strings"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
	"vantage/internal/rescue"
)

type service struct {
	engine  *guard.Engine
	started time.Time
	version string
	pid     int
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

func (s *service) handleAdmin(ctx context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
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
	switch req.Op {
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
		return ipc.ErrorResponse("FORBIDDEN", "API socket only accepts apply, confirm and rollback")
	}
}
