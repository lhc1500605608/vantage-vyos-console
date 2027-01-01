package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
	"vantage/internal/rescue"
	"vantage/internal/version"
)

type cliOptions struct {
	direct         bool
	noColor        bool
	version        bool
	help           bool
	yes            bool
	force          bool
	socket         string
	stateDir       string
	iface          string
	ports          string
	output         string
	outputDir      string
	snapshot       string
	passphraseFile string
	prefix         string
	dbPath         string
	keep           int
	prune          bool
	positional     []string
}

func asciiCLI(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func parseBoolFlag(name, value string) (bool, error) {
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%s expects true or false", name)
	}
	return parsed, nil
}

func parseCLI(args []string) (cliOptions, error) {
	opts := cliOptions{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			opts.positional = append(opts.positional, args[i+1:]...)
			break
		}
		if arg == "-h" || arg == "--help" {
			opts.help = true
			continue
		}
		if arg == "-v" {
			opts.version = true
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			if strings.HasPrefix(arg, "-") {
				return opts, fmt.Errorf("unknown option %q", arg)
			}
			opts.positional = append(opts.positional, arg)
			continue
		}
		name, value, hasValue := strings.Cut(arg, "=")
		nextValue := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s requires a value", name)
			}
			i++
			return args[i], nil
		}
		switch name {
		case "--direct", "--no-color", "--yes", "--force", "--prune", "--version", "--help":
			enabled := true
			if hasValue {
				parsed, err := parseBoolFlag(name, value)
				if err != nil {
					return opts, err
				}
				enabled = parsed
			}
			switch name {
			case "--direct":
				opts.direct = enabled
			case "--no-color":
				opts.noColor = enabled
			case "--yes":
				opts.yes = enabled
			case "--force":
				opts.force = enabled
			case "--prune":
				opts.prune = enabled
			case "--version":
				opts.version = enabled
			case "--help":
				opts.help = enabled
			}
		case "--passphrase", "--password", "--pass", "--backup-passphrase":
			return opts, fmt.Errorf("%s is not accepted: plaintext passphrases on the command line are insecure; use --passphrase-file PATH (root-owned 0600 file) or the VANTAGE_BACKUP_PASSPHRASE environment variable", name)
		case "--output":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.output = v
		case "--output-dir":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.outputDir = v
		case "--prefix":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.prefix = v
		case "--db":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.dbPath = v
		case "--keep":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			n, convErr := strconv.Atoi(strings.TrimSpace(v))
			if convErr != nil || n < 1 || n > 1000 {
				return opts, fmt.Errorf("--keep expects an integer between 1 and 1000")
			}
			opts.keep = n
		case "--snapshot":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.snapshot = v
		case "--passphrase-file":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.passphraseFile = v
		case "--socket":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.socket = v
		case "--state-dir":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.stateDir = v
		case "--interface":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.iface = v
		case "--management-ports":
			v, err := nextValue()
			if err != nil {
				return opts, err
			}
			opts.ports = v
		default:
			return opts, fmt.Errorf("unknown option %q", name)
		}
	}
	return opts, nil
}

func buildConfig(opts cliOptions) (guard.Config, error) {
	cfg := guard.DefaultConfig()
	if err := cfg.ApplyEnv(os.Getenv); err != nil {
		return cfg, err
	}
	if opts.iface != "" {
		cfg.Interface = opts.iface
	}
	if opts.ports != "" {
		ports, err := guard.ParsePortList(opts.ports)
		if err != nil {
			return cfg, err
		}
		cfg.ManagementPorts = ports
	}
	if opts.stateDir != "" {
		cfg.StateDir = opts.stateDir
	}
	if opts.socket != "" {
		cfg.AdminSocket = opts.socket
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func usageText() string {
	return strings.Join([]string{
		"vantage-ctl " + version.Version + " - pure-ASCII emergency console for Vantage guardd",
		"",
		"USAGE",
		"  vantage-ctl [--direct] [--no-color] [--socket PATH] [--state-dir DIR] [TUI]",
		"  vantage-ctl status [--direct] [--socket PATH] [--state-dir DIR]",
		"  vantage-ctl rollback --yes [--socket PATH]",
		"  vantage-ctl restore-lkg --yes [--direct] [--socket PATH] [--state-dir DIR]",
		"  vantage-ctl diag ping <host>",
		"  vantage-ctl diag traceroute <host> | diag tcp <host> <port> | diag dns <host>",
		"  vantage-ctl diag routes | diag listen",
		"  vantage-ctl backup create --output FILE [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR] [--force]",
		"  vantage-ctl backup verify FILE [--passphrase-file PATH]",
		"  vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]",
		"  vantage-ctl backup import FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]",
		"  vantage-ctl backup run --output-dir DIR --keep N [--prune] [--prefix NAME] [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR]",
		"  vantage-ctl backup list --output-dir DIR",
		"  vantage-ctl backup verify-all --output-dir DIR [--passphrase-file PATH]",
		"  vantage-ctl backup prune --output-dir DIR --keep N",
		"  vantage-ctl backup help",
		"",
		"  --version       print version and exit",
		"  --help          show this help",
		"  --yes           non-interactive confirmation for rollback / restore-lkg / backup restore",
		"  --direct        offline rescue using local snapshots, /proc and vbash (root for writes)",
		"  --no-color      disable ANSI color (the console is monochrome ASCII by default)",
		"  --socket PATH   guardd admin socket (default /run/vantage/guardd-admin.sock)",
		"  --state-dir DIR guardd state directory (default /config/vantage/guardd)",
		"  --output FILE   backup create: encrypted backup file to write (mode 0600, atomic);",
		"                  FILE ending in .tar.gz writes a consolidated archive, otherwise .vngbak",
		"  --snapshot NAME backup create: retained LKG snapshot name (default: latest LKG)",
		"  --passphrase-file PATH",
		"                  backup commands: read the passphrase from a regular root-owned 0600 file;",
		"                  '-' reads one line from stdin. The VANTAGE_BACKUP_PASSPHRASE environment",
		"                  variable is used when the flag is absent; on a terminal the CLI prompts",
		"                  without echo. Plaintext passphrase arguments are rejected.",
		"  --force         backup create: overwrite an existing output file",
		"  --output-dir DIR backup run/list/verify-all/prune: managed backup directory",
		"  --keep N        backup run/prune: keep the newest N tracked backups (1..1000)",
		"  --prune         backup run: delete older tracked backups beyond --keep after the new backup succeeds",
		"  --prefix NAME   backup run: file name prefix (default vantage-backup)",
		"",
		"  backup create   encrypts a native VyOS config snapshot; the passphrase is separate from the file.",
		"  backup verify   decrypts/authenticates in memory only; writes nothing, changes nothing.",
		"  backup restore  root + offline guardd only; accepts consolidated .tar.gz archives and legacy",
		"                  .vngbak files; keeps a native emergency snapshot, then LoadCommit -> live",
		"                  fingerprint check -> confirm -> save. Restores router config only.",
		"  backup import   alias of 'backup restore' for importing a backup archive on an emergency console.",
		"  backup run      create one managed .tar.gz archive for cron/systemd timers or manual runs;",
		"                  optional --prune rotates only manifest-tracked backups after success. If",
		"                  VANTAGE_BACKUP_WEBDAV_* is configured, the archive is also uploaded via",
		"                  HTTPS PUT (upload failure exits 1 but keeps the local archive).",
		"  backup list     list managed .tar.gz/.vngbak headers without a passphrase (unauthenticated).",
		"  backup verify-all  decrypt and authenticate every managed backup; exit 0 only if all pass.",
		"  backup prune    delete tracked backups beyond --keep (never foreign files or symlinks).",
		"                  Run 'vantage-ctl backup help' for archive format, WebDAV and import details.",
		"",
		"TUI VIEWS: 1 Status & Fallback, 2 Snapshots (i Import backup), 3 Rescue, 4 Diagnostics, q Quit",
	}, "\n")
}

func transportFailure(err error, offline bool) error {
	if offline {
		return err
	}
	return fmt.Errorf("%w", err)
}

func printResponseError(w io.Writer, resp ipc.Response, err error) {
	if err != nil {
		fmt.Fprintf(w, "ERROR: %s\n", asciiCLI(err.Error()))
		return
	}
	code := resp.Code
	if code == "" {
		code = "ERROR"
	}
	message := resp.Error
	if message == "" {
		message = "request failed"
	}
	fmt.Fprintf(w, "ERROR [%s]: %s\n", asciiCLI(code), asciiCLI(message))
}

func printStatusText(w io.Writer, status *guard.Status, daemon *ipc.DaemonInfo, host rescue.HostInfo, mode string) {
	line := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }
	line("MODE: %s", mode)
	if daemon != nil {
		line("GUARD DAEMON: pid=%d version=%s uptime=%ds", daemon.PID, asciiCLI(daemon.Version), daemon.UptimeSeconds)
	} else {
		line("GUARD DAEMON: offline (WAL + local snapshots)")
	}
	line("HOST: %s uptime=%s memory=%d/%d MiB used", asciiCLI(host.Hostname), host.Uptime.Truncate(time.Second), host.MemUsedKB/1024, host.MemTotalKB/1024)
	if status == nil {
		line("STATE: unavailable")
		return
	}
	line("STATE: %s active=%t", status.State, status.Active)
	if status.TxID != "" {
		line("TX: %s", status.TxID)
		line("SUMMARY: %s", asciiCLI(status.OperationSummary))
		line("PRE_FINGERPRINT: %s", status.PreFingerprint)
		line("POST_FINGERPRINT: %s", status.PostFingerprint)
		if status.Active {
			line("DEADLINE: %s remaining=%ds", status.Deadline.UTC().Format(time.RFC3339), status.RemainingSeconds)
			line("RETRIES: %d", status.Retries)
		}
	}
	if status.Baseline != nil {
		line("LKG: %s size=%d fingerprint=%s", status.Baseline.Name, status.Baseline.Size, status.Baseline.Fingerprint)
	} else {
		line("LKG: none")
	}
	if status.HealthBaseline != nil {
		line("HEALTH_BASELINE: healthy=%t link_up=%t addresses_ok=%t ports_ok=%t gateway_check=%t", status.HealthBaseline.Healthy, status.HealthBaseline.LinkUp, status.HealthBaseline.AddressesOK, status.HealthBaseline.PortsOK, status.HealthBaseline.GatewayCheck)
	}
	line("PROBE_FAILURES: %d/%d", status.ConsecutiveFailures, status.FailThreshold)
	if status.LastProbeError != "" {
		line("LAST_PROBE_ERROR: %s", asciiCLI(status.LastProbeError))
	}
	if status.Error != "" {
		line("ERROR: %s", asciiCLI(status.Error))
	}
	if status.Reason != "" {
		line("NOTE: %s", asciiCLI(status.Reason))
	}
	if status.RescueRuleID > 0 {
		line("RESCUE_RULE: active id=%d", status.RescueRuleID)
	}
}

func offlineState(cfg guard.Config) (*guard.Status, []guard.SnapshotInfo, error) {
	store, err := guard.OpenStoreExisting(cfg.StateDir)
	if err != nil {
		return nil, nil, err
	}
	status, err := rescue.OfflineStatus(store, time.Now())
	if err != nil {
		return nil, nil, err
	}
	snaps, err := store.List()
	if err != nil {
		return nil, nil, err
	}
	return status, snaps, nil
}

func runStatus(ctx context.Context, cfg guard.Config, opts cliOptions, stdout, stderr io.Writer) int {
	host := rescue.ReadHostInfo()
	if !opts.direct {
		client := &rescue.Client{Socket: cfg.AdminSocket}
		resp, err := client.Call(ctx, ipc.Request{Op: "status"}, 5*time.Second)
		if err == nil {
			if !resp.OK || resp.Status == nil {
				printResponseError(stderr, resp, nil)
				return 1
			}
			printStatusText(stdout, resp.Status, resp.Daemon, host, "ONLINE (admin socket)")
			return 0
		}
		status, _, offlineErr := offlineState(cfg)
		if offlineErr != nil {
			fmt.Fprintf(stderr, "ERROR: guardd admin socket unavailable (%s); offline status also failed (%s)\n", asciiCLI(err.Error()), asciiCLI(offlineErr.Error()))
			return 1
		}
		printStatusText(stdout, status, nil, host, "OFFLINE RESCUE (guardd socket unavailable)")
		return 0
	}
	status, _, err := offlineState(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: offline status unavailable: %s\n", asciiCLI(err.Error()))
		return 1
	}
	printStatusText(stdout, status, nil, host, "OFFLINE RESCUE (--direct)")
	return 0
}

func runRollback(ctx context.Context, cfg guard.Config, opts cliOptions, stdout, stderr io.Writer) int {
	if !opts.yes {
		fmt.Fprintln(stderr, "ERROR: rollback requires explicit --yes; nothing was changed")
		return 2
	}
	if opts.direct {
		fmt.Fprintln(stderr, "ERROR: guardd is offline; offline rollback uses 'vantage-ctl restore-lkg --yes' instead")
		return 1
	}
	client := &rescue.Client{Socket: cfg.AdminSocket}
	resp, err := client.Call(ctx, ipc.Request{Op: "rollback"}, 180*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: guardd admin socket unavailable: %s\n", asciiCLI(err.Error()))
		return 1
	}
	if !resp.OK {
		printResponseError(stderr, resp, nil)
		return 1
	}
	fmt.Fprintf(stdout, "Rollback complete: state=%s tx=%s\n", resp.State, resp.TxID)
	return 0
}

func runRestoreLKG(ctx context.Context, cfg guard.Config, opts cliOptions, stdout, stderr io.Writer) int {
	if !opts.yes {
		fmt.Fprintln(stderr, "ERROR: restore-lkg requires explicit --yes; nothing was changed")
		return 2
	}
	if opts.direct {
		direct, err := rescue.NewDirect(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot open local state: %s\n", asciiCLI(err.Error()))
			return 1
		}
		result, err := direct.RestoreLKG(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
			return 1
		}
		fmt.Fprintf(stdout, "Restore complete: snapshot=%s fingerprint=%s saved=%t state=%s mode=OFFLINE_RESCUE\n", result.SnapshotName, result.Fingerprint, result.Saved, result.State)
		return 0
	}
	client := &rescue.Client{Socket: cfg.AdminSocket}
	resp, err := client.Call(ctx, ipc.Request{Op: "restore-lkg"}, 180*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: guardd admin socket unavailable: %s\n", asciiCLI(err.Error()))
		return 1
	}
	if !resp.OK {
		printResponseError(stderr, resp, nil)
		return 1
	}
	if resp.Restore != nil {
		fmt.Fprintf(stdout, "Restore complete: snapshot=%s fingerprint=%s saved=%t state=%s mode=ONLINE\n", resp.Restore.SnapshotName, resp.Restore.Fingerprint, resp.Restore.Saved, resp.State)
	} else {
		fmt.Fprintf(stdout, "Restore complete: state=%s\n", resp.State)
	}
	return 0
}

func runDiagCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "ERROR: diag requires a subcommand: ping, traceroute, tcp, dns, routes, listen")
		return 2
	}
	var result rescue.DiagResult
	switch args[0] {
	case "ping":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl diag ping <host>")
			return 2
		}
		result = rescue.Ping(ctx, args[1], 4, time.Second)
	case "traceroute", "trace":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl diag traceroute <host>")
			return 2
		}
		result = rescue.Traceroute(ctx, args[1], 12)
	case "tcp":
		if len(args) != 3 {
			fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl diag tcp <host> <port>")
			return 2
		}
		result = rescue.TCPProbe(ctx, args[1], args[2], 3*time.Second)
	case "dns":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl diag dns <host>")
			return 2
		}
		result = rescue.DNSLookup(ctx, args[1], 4*time.Second)
	case "routes", "route":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl diag routes")
			return 2
		}
		result = rescue.Routes()
	case "listen", "listening":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl diag listen")
			return 2
		}
		result = rescue.Listening()
	default:
		fmt.Fprintf(stderr, "ERROR: unknown diag subcommand %q\n", asciiCLI(args[0]))
		return 2
	}
	for _, line := range result.Lines {
		fmt.Fprintln(stdout, asciiCLI(line))
	}
	if !result.OK {
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	opts, err := parseCLI(args)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	if opts.version {
		fmt.Fprintln(stdout, version.String("vantage-ctl"))
		return 0
	}
	if opts.help {
		fmt.Fprintln(stdout, usageText())
		return 0
	}
	cfg, err := buildConfig(opts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: configuration: %s\n", asciiCLI(err.Error()))
		return 2
	}
	if len(opts.positional) == 0 {
		return runTUI(ctx, cfg, opts, stdout, stderr)
	}
	command := opts.positional[0]
	rest := opts.positional[1:]
	switch command {
	case "status":
		if len(rest) != 0 {
			fmt.Fprintln(stderr, "ERROR: status takes no positional arguments")
			return 2
		}
		return runStatus(ctx, cfg, opts, stdout, stderr)
	case "rollback":
		if len(rest) != 0 {
			fmt.Fprintln(stderr, "ERROR: rollback takes no positional arguments")
			return 2
		}
		rollbackCtx, cancel := context.WithTimeout(ctx, 190*time.Second)
		defer cancel()
		return runRollback(rollbackCtx, cfg, opts, stdout, stderr)
	case "restore-lkg":
		if len(rest) != 0 {
			fmt.Fprintln(stderr, "ERROR: restore-lkg takes no positional arguments")
			return 2
		}
		restoreCtx, cancel := context.WithTimeout(ctx, 190*time.Second)
		defer cancel()
		return runRestoreLKG(restoreCtx, cfg, opts, stdout, stderr)
	case "diag", "diagnose":
		return runDiagCLI(ctx, rest, stdout, stderr)
	case "backup":
		return runBackupCLI(ctx, cfg, opts, rest, stdout, stderr)
	case "help":
		fmt.Fprintln(stdout, usageText())
		return 0
	default:
		fmt.Fprintf(stderr, "ERROR: unknown command %q\n", asciiCLI(command))
		fmt.Fprintln(stderr, usageText())
		return 2
	}
}

func main() {
	ctx, stop := signalContext()
	defer stop()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	if errors.Is(ctx.Err(), context.Canceled) && code == 0 {
		code = 130
	}
	os.Exit(code)
}
