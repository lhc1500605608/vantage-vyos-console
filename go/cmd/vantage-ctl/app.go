package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"vantage/internal/backup"
	"vantage/internal/guard"
	"vantage/internal/ipc"
	"vantage/internal/rescue"
	"vantage/internal/vyos"
)

type tuiApp struct {
	cfg           guard.Config
	opts          cliOptions
	client        *rescue.Client
	direct        *rescue.Direct
	online        bool
	ui            rescue.ScreenState
	pendingAction string
	pendingSnap   string
	secretInput   []byte
	// importRestore is the restore pipeline used by the Snapshots > Import
	// action. It defaults to defaultImportRestore and is replaceable in tests.
	importRestore func(ctx context.Context, file string, passphrase []byte) (backup.RestoreResult, error)
	quit          bool
}

func newTUI(ctx context.Context, cfg guard.Config, opts cliOptions) *tuiApp {
	app := &tuiApp{
		cfg: cfg, opts: opts,
		client: &rescue.Client{Socket: cfg.AdminSocket, Timeout: 5 * time.Second},
		ui: rescue.ScreenState{
			Width: 80, Height: 24, View: 0, Online: !opts.direct, Direct: opts.direct,
			Clock: time.Now().UTC().Format("2006-01-02 15:04:05"),
			Host:  rescue.ReadHostInfo(),
		},
	}
	app.importRestore = app.defaultImportRestore
	if !opts.direct {
		resp, err := app.client.Call(ctx, ipc.Request{Op: "status"}, 3*time.Second)
		if err == nil && resp.OK && resp.Status != nil {
			app.online = true
			app.ui.Online = true
			app.ui.Status = resp.Status
			app.ui.Daemon = resp.Daemon
		} else {
			if err != nil {
				app.ui.ErrorMessage = "guardd admin socket unavailable: " + err.Error()
			} else {
				printErr := resp.Error
				if resp.Code != "" {
					printErr = "[" + resp.Code + "] " + printErr
				}
				app.ui.ErrorMessage = "guardd admin request failed: " + printErr
			}
		}
	}
	if !app.online {
		app.ui.Online = false
		app.ui.Direct = true
		app.enterOffline()
		if opts.direct && app.ui.ErrorMessage == "" {
			app.ui.Message = "Offline Rescue mode (--direct): local snapshots, /proc and vbash."
		}
	}
	return app
}

func (a *tuiApp) enterOffline() {
	direct, err := rescue.NewDirect(a.cfg)
	if err != nil {
		a.direct = nil
		a.ui.Status = nil
		a.ui.Snapshots = nil
		if a.ui.ErrorMessage == "" {
			a.ui.ErrorMessage = "offline state unavailable: " + err.Error()
		}
		return
	}
	a.direct = direct
	now := time.Now()
	status, err := rescue.OfflineStatus(direct.Store, now)
	if err != nil {
		if a.ui.ErrorMessage == "" {
			a.ui.ErrorMessage = "offline journal unavailable: " + err.Error()
		}
	} else {
		a.ui.Status = status
	}
	snaps, err := direct.Snapshots()
	if err == nil {
		a.ui.Snapshots = snaps
		a.clampSelection()
	}
}

func (a *tuiApp) clampSelection() {
	if a.ui.Selected < 0 {
		a.ui.Selected = 0
	}
	if a.ui.Selected >= len(a.ui.Snapshots) && len(a.ui.Snapshots) > 0 {
		a.ui.Selected = len(a.ui.Snapshots) - 1
	}
	if len(a.ui.Snapshots) == 0 {
		a.ui.Selected = 0
	}
}

func (a *tuiApp) refresh(ctx context.Context) {
	a.ui.Clock = time.Now().UTC().Format("2006-01-02 15:04:05")
	a.ui.Host = rescue.ReadHostInfo()
	a.ui.Overview = rescue.ManagementOverview(a.cfg)
	if a.online {
		resp, err := a.client.Call(ctx, ipc.Request{Op: "status"}, 4*time.Second)
		if err != nil {
			a.online = false
			a.ui.Online = false
			a.ui.Direct = true
			a.ui.Daemon = nil
			if a.ui.ErrorMessage == "" {
				a.ui.ErrorMessage = "guardd connection lost (" + err.Error() + "); switched to OFFLINE RESCUE"
			}
			a.enterOffline()
			return
		}
		if resp.OK && resp.Status != nil {
			a.ui.Status = resp.Status
			a.ui.Daemon = resp.Daemon
		} else {
			a.ui.ErrorMessage = "status rejected: [" + resp.Code + "] " + resp.Error
		}
		snapResp, snapErr := a.client.Call(ctx, ipc.Request{Op: "snapshots"}, 4*time.Second)
		if snapErr == nil && snapResp.OK {
			a.ui.Snapshots = snapResp.Snapshots
			a.clampSelection()
		}
		return
	}
	if a.direct != nil {
		status, err := rescue.OfflineStatus(a.direct.Store, time.Now())
		if err == nil {
			a.ui.Status = status
		}
		if snaps, snapErr := a.direct.Snapshots(); snapErr == nil {
			a.ui.Snapshots = snaps
			a.clampSelection()
		}
	}
}

func (a *tuiApp) reportError(err error) {
	if err == nil {
		return
	}
	a.ui.ErrorMessage = err.Error()
	a.ui.Message = ""
}

func (a *tuiApp) reportMessage(message string) {
	a.ui.Message = message
	a.ui.ErrorMessage = ""
}

func (a *tuiApp) startInput(label string) {
	a.ui.Prompt = rescue.PromptInput
	a.ui.PromptLabel = label
	a.ui.Input = ""
	a.ui.Message = ""
}

func (a *tuiApp) clearSecret() {
	zeroBytesLocal(a.secretInput)
	a.secretInput = a.secretInput[:0]
	a.ui.SecretMask = 0
}

func (a *tuiApp) cancelPrompt() {
	a.ui.Prompt = rescue.PromptNone
	a.ui.PromptLabel = ""
	a.ui.Input = ""
	a.clearSecret()
	a.pendingAction = ""
	a.pendingSnap = ""
	a.reportMessage("Action cancelled; nothing was changed.")
}

func (a *tuiApp) askConfirm(label, action, snapshot string) {
	a.ui.Prompt = rescue.PromptConfirm
	a.ui.PromptLabel = label
	a.pendingAction = action
	a.pendingSnap = snapshot
	a.ui.Message = ""
}

func (a *tuiApp) setView(view int) {
	if view < 0 || view > 3 {
		return
	}
	a.ui.View = view
	a.ui.Prompt = rescue.PromptNone
	a.ui.PromptLabel = ""
	a.ui.Input = ""
	a.clearSecret()
	a.pendingAction = ""
	a.pendingSnap = ""
	a.ui.Message = ""
	a.ui.ErrorMessage = ""
	if view == 1 {
		a.clampSelection()
	}
}

func (a *tuiApp) moveSelection(delta int) {
	if len(a.ui.Snapshots) == 0 {
		return
	}
	next := a.ui.Selected + delta
	if next < 0 {
		next = 0
	}
	if next >= len(a.ui.Snapshots) {
		next = len(a.ui.Snapshots) - 1
	}
	if next != a.ui.Selected {
		a.ui.Selected = next
		a.ui.DiffFor = ""
		a.ui.DiffLines = nil
		a.ui.Message = "Selected snapshot: " + a.ui.Snapshots[next].Name
		a.ui.ErrorMessage = ""
	}
}

func splitResultLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func (a *tuiApp) loadDiff(ctx context.Context) {
	if len(a.ui.Snapshots) == 0 {
		a.reportError(fmt.Errorf("no LKG snapshot is available to diff"))
		return
	}
	name := a.ui.Snapshots[a.ui.Selected].Name
	if a.online {
		resp, err := a.client.Call(ctx, ipc.Request{Op: "diff", Snapshot: name}, 20*time.Second)
		if err != nil {
			a.reportError(err)
			return
		}
		if !resp.OK || resp.Diff == nil {
			a.reportError(fmt.Errorf("[%s] %s", resp.Code, resp.Error))
			return
		}
		a.ui.DiffFor = resp.Diff.SnapshotName
		a.ui.DiffLines = splitResultLines(resp.Diff.Text)
		a.reportMessage("Diff loaded for " + resp.Diff.SnapshotName + " (target snapshot vs current; secrets redacted).")
		return
	}
	if a.direct == nil {
		a.reportError(fmt.Errorf("offline state is unavailable"))
		return
	}
	diff, err := a.direct.Diff(ctx, name)
	if err != nil {
		a.reportError(err)
		return
	}
	a.ui.DiffFor = diff.SnapshotName
	a.ui.DiffLines = splitResultLines(diff.Text)
	a.reportMessage("Diff loaded for " + diff.SnapshotName + " (target snapshot vs current; secrets redacted).")
}

// defaultImportRestore runs the same offline restore pipeline as
// 'vantage-ctl backup restore' (guardd inactive, root, emergency snapshot,
// LoadCommit -> live fingerprint check -> confirm -> save) for a TUI import.
func (a *tuiApp) defaultImportRestore(ctx context.Context, file string, passphrase []byte) (backup.RestoreResult, error) {
	var store *guard.Store
	var backend vyos.Backend
	if a.direct != nil {
		store = a.direct.Store
		backend = a.direct.Backend
	}
	if backend == nil {
		backend = vyos.NewLinuxBackend("/usr/bin/vbash")
	}
	socket := a.cfg.AdminSocket
	emergencyDir := filepath.Join(filepath.Dir(filepath.Clean(a.cfg.StateDir)), "backup-emergency")
	return backup.Restore(ctx, backup.RestoreOptions{
		File:         file,
		Passphrase:   passphrase,
		Backend:      backend,
		Store:        store,
		RequireRoot:  backupRequireRoot,
		GuardRunning: func(ctx context.Context) (bool, string, error) { return probeGuarddSocket(ctx, socket) },
		EmergencyDir: emergencyDir,
	})
}

// tuiConfiguredPassphrase resolves a passphrase from --passphrase-file or
// VANTAGE_BACKUP_PASSPHRASE without reading stdin. It returns have=false when
// the console must ask for the passphrase with the masked PromptSecret prompt.
func tuiConfiguredPassphrase(opts cliOptions) (passphrase []byte, have bool, err error) {
	deps := backupDeps
	if deps == nil {
		deps = defaultBackupCLIDeps()
	}
	if opts.passphraseFile != "" {
		if opts.passphraseFile == "-" {
			return nil, false, errors.New("--passphrase-file - is not available in the TUI; use a passphrase file or VANTAGE_BACKUP_PASSPHRASE")
		}
		read, readErr := backup.ReadPassphraseFile(opts.passphraseFile)
		if readErr != nil {
			return nil, false, readErr
		}
		return read, true, nil
	}
	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if raw := getenv(backupPassphraseEnv); raw != "" {
		candidate := []byte(raw)
		if validErr := backup.ValidatePassphrase(candidate); validErr != nil {
			zeroBytesLocal(candidate)
			return nil, false, fmt.Errorf("%s: %w", backupPassphraseEnv, validErr)
		}
		return candidate, true, nil
	}
	return nil, false, nil
}

// startImportPath begins the Snapshots > Import flow. It is only available in
// offline rescue mode because backup restore requires guardd to be stopped.
func (a *tuiApp) startImportPath() {
	if a.online {
		a.reportError(fmt.Errorf("backup import needs guardd stopped; stop vantage-guardd and start 'vantage-ctl --direct' as root"))
		return
	}
	a.pendingAction = "import-path"
	a.startInput("Backup file path (.tar.gz or .vngbak)")
}

// beginImport validates the chosen local backup file header without a
// passphrase and asks for an explicit second confirmation before any restore.
func (a *tuiApp) beginImport(rawPath string) {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		a.reportError(fmt.Errorf("backup file path is empty; nothing was changed"))
		return
	}
	if len(path) > 512 || strings.ContainsAny(path, "\x00\r\n") {
		a.reportError(fmt.Errorf("backup file path is invalid; nothing was changed"))
		return
	}
	info, err := backup.InspectFile(path)
	if err != nil {
		a.reportError(fmt.Errorf("backup file rejected: %v; nothing was changed", err))
		return
	}
	// Put the DB boundary first so it stays visible even when the 80-column
	// confirm line truncates the trailing validated header details.
	label := fmt.Sprintf("Restore router config only (DB NOT restored) from %s [%s, snapshot %s, host %s]?",
		filepath.Base(path), info.Container, info.Snapshot, info.Hostname)
	a.askConfirm(label, "import-backup", path)
}

// runImport executes the confirmed restore and reports its outcome.
func (a *tuiApp) runImport(ctx context.Context, file string, passphrase []byte) {
	a.ui.Prompt = rescue.PromptNone
	a.ui.PromptLabel = ""
	if a.importRestore == nil {
		a.reportError(fmt.Errorf("backup import is unavailable in this build; nothing was changed"))
		return
	}
	if _, err := a.importRestore(ctx, file, passphrase); err != nil {
		a.reportError(fmt.Errorf("backup import failed: %v", err))
		a.refresh(ctx)
		return
	}
	a.ui.DiffFor = ""
	a.ui.DiffLines = nil
	a.reportMessage("Backup imported: router config restored and saved (DB not restored).")
	a.refresh(ctx)
}

func (a *tuiApp) executePending(ctx context.Context, action, snapshot string) {
	a.ui.Prompt = rescue.PromptNone
	a.ui.PromptLabel = ""
	a.pendingAction = ""
	a.pendingSnap = ""
	if action == "import-backup" {
		if a.online {
			a.reportError(fmt.Errorf("guardd is running; stop vantage-guardd and use 'vantage-ctl --direct' for backup import; nothing was changed"))
			return
		}
		passphrase, have, err := tuiConfiguredPassphrase(a.opts)
		if err != nil {
			a.reportError(err)
			return
		}
		if !have {
			a.pendingAction = "import-backup"
			a.pendingSnap = snapshot
			a.clearSecret()
			a.ui.Prompt = rescue.PromptSecret
			a.ui.PromptLabel = "Backup passphrase"
			a.ui.Message = ""
			return
		}
		a.runImport(ctx, snapshot, passphrase)
		zeroBytesLocal(passphrase)
		return
	}
	if action == "restart-service:vantage-guardd" && a.online {
		a.reportMessage("Restart requested for vantage-guardd; the console will continue in OFFLINE RESCUE mode while it restarts.")
	} else if action == "restart-service:vyos-http-api" && a.online {
		a.reportMessage("Restart requested for vyos-http-api (HTTPS API service).")
	}
	if a.online {
		request := ipc.Request{Op: action}
		timeout := 90 * time.Second
		switch {
		case action == "restore-lkg":
			request.Snapshot = snapshot
			timeout = 180 * time.Second
		case action == "rollback":
			timeout = 180 * time.Second
		case action == "adopt-baseline":
			timeout = 25 * time.Second
		case action == "rescue-allow-mgmt" || action == "rescue-close":
			timeout = 90 * time.Second
		case strings.HasPrefix(action, "restart-service:"):
			request.Op = "restart-service"
			request.Service = strings.TrimPrefix(action, "restart-service:")
			timeout = 30 * time.Second
		}
		resp, err := a.client.Call(ctx, request, timeout)
		if err != nil {
			a.reportError(err)
			return
		}
		if !resp.OK {
			a.reportError(fmt.Errorf("[%s] %s", resp.Code, resp.Error))
			a.refresh(ctx)
			return
		}
		if resp.Message != "" {
			a.reportMessage(resp.Message)
		} else {
			a.reportMessage("Operation completed.")
		}
		if action == "restore-lkg" || action == "adopt-baseline" || action == "confirm" || action == "rollback" {
			a.ui.DiffFor = ""
			a.ui.DiffLines = nil
		}
		a.refresh(ctx)
		return
	}
	if a.direct == nil {
		a.reportError(fmt.Errorf("offline state is unavailable; no changes were made"))
		return
	}
	var err error
	message := "Operation completed."
	switch action {
	case "adopt-baseline":
		var info guard.SnapshotInfo
		info, err = a.direct.AdoptBaseline(ctx)
		if err == nil {
			message = "Adopted current running configuration as LKG baseline " + info.Name
		}
	case "restore-lkg":
		var result guard.RestoreResult
		result, err = a.direct.RestoreLKG(ctx, snapshot)
		if err == nil {
			message = "Restored and verified LKG snapshot " + result.SnapshotName + "; startup config saved."
		}
	case "rescue-allow-mgmt":
		var result guard.RescueResult
		result, err = a.direct.RescueAllowManagement(ctx)
		if err == nil {
			message = fmt.Sprintf("Emergency management rule #%d active for TCP ports %v via %s", result.RuleID, result.AllowedPorts, result.InboundInterface)
		}
	case "rescue-close":
		var result guard.RescueResult
		result, err = a.direct.RescueCloseManagement(ctx)
		if err == nil {
			if result.RuleID > 0 {
				message = fmt.Sprintf("Emergency management rule #%d removed.", result.RuleID)
			} else {
				message = "No Vantage emergency management rule was active."
			}
		}
	case "restart-service:vantage-guardd", "restart-service:vantage-api", "restart-service:vyos-http-api":
		service := strings.TrimPrefix(action, "restart-service:")
		var unit string
		unit, err = rescue.RestartServiceNow(ctx, service)
		if err == nil {
			message = "Restart requested for " + unit + "."
		}
	default:
		err = fmt.Errorf("offline mode cannot perform %q; use Restore LKG or run guardd", action)
	}
	if err != nil {
		a.reportError(err)
	} else {
		a.reportMessage(message)
	}
	a.refresh(ctx)
}

func (a *tuiApp) runDiagAction(ctx context.Context, action, input string) {
	var result rescue.DiagResult
	var title string
	switch action {
	case "ping":
		title = "Ping " + strings.TrimSpace(input)
		result = rescue.Ping(ctx, input, 4, time.Second)
	case "traceroute":
		title = "Traceroute " + strings.TrimSpace(input)
		result = rescue.Traceroute(ctx, input, 12)
	case "dns":
		title = "DNS " + strings.TrimSpace(input)
		result = rescue.DNSLookup(ctx, input, 4*time.Second)
	case "tcp":
		fields := strings.Fields(input)
		if len(fields) != 2 {
			a.reportError(fmt.Errorf("TCP probe input must be: <host> <port>"))
			return
		}
		title = "TCP " + fields[0] + ":" + fields[1]
		result = rescue.TCPProbe(ctx, fields[0], fields[1], 3*time.Second)
	default:
		a.reportError(fmt.Errorf("unknown diagnostic action"))
		return
	}
	a.ui.DiagTitle = title
	a.ui.DiagLines = result.Lines
	a.ui.DiagScroll = 0
	if result.OK {
		a.reportMessage("Diagnostic completed: " + title)
	} else {
		a.reportMessage("Diagnostic finished without a positive result: " + title)
	}
}

func (a *tuiApp) runDiagLocal(kind string) {
	var result rescue.DiagResult
	title := ""
	switch kind {
	case "routes":
		title = "Route table"
		result = rescue.Routes()
	case "listen":
		title = "Listening ports"
		result = rescue.Listening()
	}
	a.ui.DiagTitle = title
	a.ui.DiagLines = result.Lines
	a.ui.DiagScroll = 0
	a.reportMessage("Diagnostic completed: " + title)
}

func (a *tuiApp) scrollDiag(delta int) {
	if len(a.ui.DiagLines) == 0 {
		return
	}
	a.ui.DiagScroll += delta
	if a.ui.DiagScroll < 0 {
		a.ui.DiagScroll = 0
	}
	maxScroll := len(a.ui.DiagLines) - 1
	if a.ui.DiagScroll > maxScroll {
		a.ui.DiagScroll = maxScroll
	}
}

func (a *tuiApp) handlePromptKey(ctx context.Context, key keyEvent) {
	if a.ui.Prompt == rescue.PromptConfirm {
		switch {
		case key.kind == keyEsc:
			a.cancelPrompt()
		case key.kind == keyCtrlC:
			a.quit = true
		case key.kind == keyChar && (key.ch == 'y' || key.ch == 'Y'):
			a.executePending(ctx, a.pendingAction, a.pendingSnap)
		case key.kind == keyChar && (key.ch == 'n' || key.ch == 'N'):
			a.cancelPrompt()
		}
		return
	}
	if a.ui.Prompt == rescue.PromptSecret {
		switch key.kind {
		case keyEsc:
			a.cancelPrompt()
		case keyCtrlC:
			a.clearSecret()
			a.quit = true
		case keyEnter:
			passphrase := append([]byte(nil), a.secretInput...)
			action := a.pendingAction
			file := a.pendingSnap
			a.clearSecret()
			a.ui.Prompt = rescue.PromptNone
			a.ui.PromptLabel = ""
			a.pendingAction = ""
			a.pendingSnap = ""
			a.ui.ErrorMessage = ""
			if action == "import-backup" {
				a.runImport(ctx, file, passphrase)
			}
			zeroBytesLocal(passphrase)
		case keyBackspace:
			if len(a.secretInput) > 0 {
				a.secretInput = a.secretInput[:len(a.secretInput)-1]
				a.ui.SecretMask = len(a.secretInput)
			}
		case keyChar:
			if len(a.secretInput) < backup.MaxPassphraseBytes && key.ch >= 0x20 && key.ch <= 0x7e {
				a.secretInput = append(a.secretInput, key.ch)
				a.ui.SecretMask = len(a.secretInput)
			}
		}
		return
	}
	switch key.kind {
	case keyEsc, keyCtrlC:
		if key.kind == keyCtrlC {
			a.quit = true
		} else {
			a.cancelPrompt()
		}
	case keyEnter:
		action := a.pendingAction
		input := a.ui.Input
		a.ui.Prompt = rescue.PromptNone
		a.ui.PromptLabel = ""
		a.ui.Input = ""
		a.pendingAction = ""
		a.pendingSnap = ""
		a.ui.ErrorMessage = ""
		if action == "import-path" {
			a.beginImport(input)
		} else if action == "input:routes" {
			a.runDiagLocal("routes")
		} else if action == "input:listen" {
			a.runDiagLocal("listen")
		} else {
			a.runDiagAction(ctx, action, input)
		}
	case keyBackspace:
		if len(a.ui.Input) > 0 {
			a.ui.Input = a.ui.Input[:len(a.ui.Input)-1]
		}
	case keyChar:
		limit := 128
		if a.pendingAction == "import-path" {
			limit = 512
		}
		if key.ch >= 0x20 && key.ch <= 0x7e && len(a.ui.Input) < limit {
			a.ui.Input += string(key.ch)
		}
	}
}

func (a *tuiApp) handleKey(ctx context.Context, key keyEvent) {
	if a.ui.Prompt != rescue.PromptNone {
		a.handlePromptKey(ctx, key)
		return
	}
	if key.kind == keyCtrlC {
		a.quit = true
		return
	}
	if key.kind == keyUp || key.kind == keyDown {
		if a.ui.View == 1 {
			if key.kind == keyUp {
				a.moveSelection(-1)
			} else {
				a.moveSelection(1)
			}
		} else if a.ui.View == 3 && a.ui.DiagTitle != "" {
			if key.kind == keyUp {
				a.scrollDiag(-1)
			} else {
				a.scrollDiag(1)
			}
		}
		return
	}
	if key.kind != keyChar {
		return
	}
	ch := key.ch
	if ch >= 'A' && ch <= 'Z' {
		ch += 'a' - 'A'
	}
	switch ch {
	case 'q':
		a.quit = true
		return
	case '1', '2', '3', '4':
		a.setView(int(ch - '1'))
		return
	}
	switch a.ui.View {
	case 0:
		switch ch {
		case 'c':
			if !a.online {
				a.reportError(fmt.Errorf("guardd is offline; use Snapshots > Restore LKG for offline recovery"))
				return
			}
			if a.ui.Status == nil || !a.ui.Status.Active {
				a.reportError(fmt.Errorf("no active transaction to confirm"))
				return
			}
			a.askConfirm(fmt.Sprintf("Confirm %s and save startup config?", a.ui.Status.TxID), "confirm", "")
		case 'r':
			if !a.online {
				a.reportError(fmt.Errorf("guardd is offline; use Snapshots > Restore LKG for offline recovery"))
				return
			}
			if a.ui.Status == nil || !a.ui.Status.Active {
				a.reportError(fmt.Errorf("no active transaction to roll back"))
				return
			}
			a.askConfirm(fmt.Sprintf("Roll back %s to pre-apply snapshot NOW?", a.ui.Status.TxID), "rollback", "")
		case 'm':
			if a.ui.Status != nil && a.ui.Status.Active {
				a.reportError(fmt.Errorf("cannot adopt baseline while a transaction is active"))
				return
			}
			a.askConfirm("Adopt current running config as the new LKG baseline?", "adopt-baseline", "")
		}
	case 1:
		switch ch {
		case 'd':
			a.loadDiff(ctx)
		case 'i':
			a.startImportPath()
		case 'r':
			if len(a.ui.Snapshots) == 0 {
				a.reportError(fmt.Errorf("no LKG snapshot is available to restore"))
				return
			}
			name := a.ui.Snapshots[a.ui.Selected].Name
			a.askConfirm(fmt.Sprintf("Restore %s to running AND startup config?", name), "restore-lkg", name)
		case 'a':
			a.askConfirm("Adopt current running config as the new LKG baseline?", "adopt-baseline", "")
		}
	case 2:
		switch ch {
		case 'e':
			a.askConfirm("Add temporary SSH/HTTPS management accept rule?", "rescue-allow-mgmt", "")
		case 'x':
			a.askConfirm("Remove Vantage emergency management rule?", "rescue-close", "")
		case 'g':
			a.askConfirm("Restart vantage-guardd now?", "restart-service:vantage-guardd", "")
		case 'a':
			a.askConfirm("Restart vantage-api now?", "restart-service:vantage-api", "")
		case 'h':
			a.askConfirm("Restart vyos-http-api (HTTPS API) now?", "restart-service:vyos-http-api", "")
		}
	case 3:
		switch ch {
		case 'p':
			a.pendingAction = "ping"
			a.startInput("Ping target (host or IP)")
		case 't':
			a.pendingAction = "traceroute"
			a.startInput("Traceroute target (host or IP)")
		case 'c':
			a.pendingAction = "tcp"
			a.startInput("TCP probe: <host> <port>")
		case 'd':
			a.pendingAction = "dns"
			a.startInput("DNS lookup target (host)")
		case 'r':
			a.runDiagLocal("routes")
		case 'l':
			a.runDiagLocal("listen")
		}
	}
}

func (a *tuiApp) draw(out io.Writer) {
	if width, height, err := term.GetSize(int(os.Stdout.Fd())); err == nil && width > 0 && height > 0 {
		a.ui.Width = width
		a.ui.Height = height
	}
	a.ui.PromptHint = ""
	text := rescue.RenderScreen(a.ui)
	_, _ = io.WriteString(out, "\x1b[H"+strings.ReplaceAll(text, "\n", "\r\n"))
}

func runTUI(ctx context.Context, cfg guard.Config, opts cliOptions, stdout, stderr io.Writer) int {
	termName := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if termName == "dumb" || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return runStatus(ctx, cfg, opts, stdout, stderr)
	}
	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot enter raw terminal mode: %s\n", asciiCLI(err.Error()))
		return 1
	}
	defer func() { _ = term.Restore(int(os.Stdin.Fd()), oldState) }()
	if _, err := io.WriteString(stdout, "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H"); err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot initialize terminal screen: %s\n", asciiCLI(err.Error()))
		return 1
	}
	defer func() { _, _ = io.WriteString(stdout, "\x1b[?25h\x1b[?1049l") }()

	app := newTUI(ctx, cfg, opts)
	keys := readKeyEvents(ctx)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	app.draw(stdout)
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			app.refresh(ctx)
			if ctx.Err() != nil {
				return 0
			}
			app.draw(stdout)
		case key, ok := <-keys:
			if !ok {
				return 0
			}
			app.handleKey(ctx, key)
			if app.quit {
				return 0
			}
			app.draw(stdout)
		}
	}
}
