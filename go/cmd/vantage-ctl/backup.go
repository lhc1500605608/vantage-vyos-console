package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"vantage/internal/backup"
	"vantage/internal/guard"
	"vantage/internal/ipc"
	"vantage/internal/rescue"
	dbstore "vantage/internal/store"
	"vantage/internal/vyos"
)

const backupPassphraseEnv = "VANTAGE_BACKUP_PASSPHRASE"

// backupCLIDeps carries the side-effecting dependencies of the backup
// commands. The defaults use the real guardd store, root check, vbash backend
// and admin socket; tests replace fields to avoid root/vbash/guardd.
type backupCLIDeps struct {
	requireRoot       func() error
	openStore         func(stateDir string) (*guard.Store, error)
	newBackend        func() vyos.Backend
	guardRunning      func(ctx context.Context, socket string) (running bool, detail string, err error)
	now               func() time.Time
	rand              io.Reader
	getenv            func(string) string
	stdin             io.Reader
	stdinIsTerminal   func() bool
	readTTYPassphrase func(prompt string, confirm bool) ([]byte, error)
	tempDir           string
	emergencyDir      string
	verifyAttempts    int
	verifyDelay       time.Duration
}

func defaultBackupCLIDeps() *backupCLIDeps {
	return &backupCLIDeps{
		requireRoot:       backupRequireRoot,
		openStore:         guard.OpenStoreExisting,
		newBackend:        func() vyos.Backend { return vyos.NewLinuxBackend("/usr/bin/vbash") },
		guardRunning:      probeGuarddSocket,
		now:               time.Now,
		rand:              rand.Reader,
		getenv:            os.Getenv,
		stdin:             os.Stdin,
		stdinIsTerminal:   func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		readTTYPassphrase: promptTTYPassphrase,
		verifyAttempts:    backup.DefaultVerifyAttempts,
		verifyDelay:       backup.DefaultVerifyDelay,
	}
}

// backupDeps is a variable so package tests can inject fakes; production code
// never reassigns it.
var backupDeps = defaultBackupCLIDeps()

func backupRequireRoot() error {
	if runtime.GOOS != "linux" {
		return errors.New("backup restore is supported on Linux only and requires root privileges")
	}
	if os.Geteuid() != 0 {
		return errors.New("backup restore requires root privileges (run as root, for example with sudo)")
	}
	return nil
}

// probeGuarddSocket reports whether guardd answers on its admin socket. A
// missing or stale socket means inactive; a live socket that refuses to answer
// (or cannot be inspected) is an error so Restore fails closed.
func probeGuarddSocket(ctx context.Context, socket string) (bool, string, error) {
	if strings.TrimSpace(socket) == "" {
		return false, "", errors.New("guardd admin socket path is empty")
	}
	client := &rescue.Client{Socket: socket}
	_, err := client.Call(ctx, ipc.Request{Op: "status"}, time.Second)
	if err == nil {
		return true, "admin socket " + socket + " answered", nil
	}
	if _, statErr := os.Stat(socket); statErr != nil {
		if errors.Is(statErr, fs.ErrNotExist) {
			return false, "", nil
		}
		return false, "", fmt.Errorf("cannot inspect guardd socket %s: %v", socket, statErr)
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return false, "", nil
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "connection refused") || strings.Contains(lower, "no such file") {
		return false, "", nil
	}
	return false, "", fmt.Errorf("cannot confirm guardd is inactive: %v", err)
}

func zeroBytesLocal(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}

func backupUsageText() string {
	return strings.Join([]string{
		"vantage-ctl backup - verifiable encrypted backup of the native VyOS configuration",
		"",
		"USAGE",
		"  vantage-ctl backup create --output FILE [--snapshot NAME] [--db PATH] [--passphrase-file PATH] [--state-dir DIR] [--force]",
		"  vantage-ctl backup verify FILE [--passphrase-file PATH]",
		"  vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]",
		"  vantage-ctl backup restore-db FILE --output DB_PATH --yes [--passphrase-file PATH] [--force]",
		"  vantage-ctl backup import FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]",
		"  vantage-ctl backup run --output-dir DIR --keep N [--prune] [--prefix NAME] [--snapshot NAME] [--db PATH] [--passphrase-file PATH] [--state-dir DIR]",
		"  vantage-ctl backup list --output-dir DIR",
		"  vantage-ctl backup verify-all --output-dir DIR [--passphrase-file PATH]",
		"  vantage-ctl backup prune --output-dir DIR --keep N",
		"  vantage-ctl backup help",
		"",
		"RUN (for cron / systemd timers and manual backups)",
		"  Creates ONE consolidated encrypted archive in DIR, named",
		"  <prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.tar.gz (UTC, mode 0600, fsync + atomic rename).",
		"  The archive holds a bounded plaintext manifest and the AES-256-GCM/scrypt encrypted",
		"  router-config payload; no plaintext credentials, configuration or Vantage SQLite",
		"  database are included. The successful backup is recorded in",
		"  .vantage-backup-manifest.json (mode 0600, atomic, no secrets/plaintext). With --prune,",
		"  after the new backup has succeeded, only manifest-tracked, strictly named regular files",
		"  with the matching container magic beyond the newest --keep are deleted. Without",
		"  --prune nothing is deleted. A failed creation never prunes and never changes the",
		"  manifest. A directory lock (.vantage-backup.lock) prevents concurrent run/prune.",
		"  If VANTAGE_BACKUP_WEBDAV_URL is configured (root env), each successful archive is also",
		"  uploaded with HTTPS PUT + Basic Auth. An upload failure is recorded and exits 1 but",
		"  never deletes the local archive; remote retention is manual (no WebDAV DELETE).",
		"  'backup create --output FILE' remains an unmanaged export: FILE ending in .tar.gz",
		"  creates the same consolidated archive; any other suffix keeps the legacy .vngbak.",
		"",
		"LIST",
		"  Scans DIR for managed .tar.gz archives and legacy .vngbak envelopes and reads each",
		"  file's own header (filename is not trusted for metadata). Needs no passphrase, writes",
		"  nothing. Metadata is unauthenticated until 'backup verify'/'verify-all' succeeds.",
		"  Foreign files are ignored; symlinks/non-regular entries are skipped, never followed.",
		"  Exit 1 if a candidate is corrupt.",
		"",
		"VERIFY-ALL",
		"  Decrypts and authenticates every managed candidate in memory (no writes, no config or",
		"  state changes). Prints one OK/FAILED line per file plus 'verify-all: ok=N failed=M",
		"  skipped=K'. Exit 0 only when at least one backup verified and failed=0; exit 1 when any",
		"  failed, when no backups were found, or on an operational error; exit 2 on usage or",
		"  missing-passphrase errors. Use it on offsite copies and feed the exit code into alerting.",
		"",
		"PRUNE",
		"  Deletes manifest-tracked managed backups in DIR beyond the newest --keep. Requires the",
		"manifest; never deletes untracked files, foreign files, symlinks or non-regular entries.",
		"",
		"CREATE",
		"  Encrypts the latest guardd LKG snapshot (or a retained lkg-*.boot snapshot named by",
		"  --snapshot) into a self-contained file written with mode 0600 via atomic rename.",
		"  If --output ends in .tar.gz the consolidated archive (manifest.json + encrypted",
		"  router-config.vngbak) is written; otherwise the legacy .vngbak envelope is written.",
		"  The source fingerprint recorded in the guardd manifest is required and embedded.",
		"  No plaintext temporary file is created. Existing output is replaced only with --force.",
		"",
		"VERIFY",
		"  Decrypts and authenticates the backup entirely in memory. Needs no root and writes",
		"  nothing. Accepts both consolidated .tar.gz archives and legacy .vngbak envelopes,",
		"  checks the AES-256-GCM tag, archive manifest/payload checksum and metadata agreement,",
		"  header/payload consistency and the embedded snapshot fingerprint; reports metadata",
		"  only, never the configuration text.",
		"",
		"RESTORE / IMPORT",
		"  'restore' and its alias 'import' accept both consolidated .tar.gz archives and legacy",
		"  .vngbak files. Requires root on Linux, explicit --yes and an inactive guardd (the admin",
		"  socket must not answer and the guardd WAL must not contain an active transaction).",
		"  Stop guardd first. Before loading, the current running configuration is captured as a",
		"  native emergency snapshot: guardd snapshots/tx-pre-restore-*.boot when the Store is",
		"  usable, otherwise a root-only file under /config/vantage/backup-emergency. The decrypted",
		"  backup is staged only for vbash load as a mode 0600 file in a root-only 0700 directory",
		"  and removed immediately afterwards. Order: LoadCommit, live fingerprint check,",
		"  confirm, save. Confirm is never sent unless the live fingerprint matches. On mismatch",
		"  the previous snapshot is reloaded and verified before any confirm. Only the router",
		"  configuration is restored; the Vantage SQLite database, settings, users and audit data",
		"  are NOT part of the archive and are never overwritten by restore/import.",
		"  In the TUI (offline rescue, --direct as root) press i in the Snapshots view to import",
		"  a backup archive: enter the local file path, review the validated header and confirm.",
		"",
		"WEBDAV (optional root-owned upload destination)",
		"  VANTAGE_BACKUP_WEBDAV_URL=https://dav.example.com/path/ (HTTPS required; http is",
		"  accepted only for loopback hosts), VANTAGE_BACKUP_WEBDAV_USERNAME and exactly one of",
		"  VANTAGE_BACKUP_WEBDAV_PASSWORD_FILE (root 0600 regular file) or",
		"  VANTAGE_BACKUP_WEBDAV_PASSWORD. Each successful managed run archive is PUT to the",
		"  directory with Basic Auth; redirects are refused, TLS verification is mandatory and",
		"  credentials, URL paths and raw network errors are never printed or stored. Remote",
		"  retention is manual; Vantage never sends DELETE to WebDAV.",
		"",
		"PASSPHRASE",
		"  Use --passphrase-file PATH: a regular file owned by the invoking user and not",
		"  accessible by group or others (root 0600), not a symlink. '-' reads one line from",
		"  stdin. If the flag is absent, VANTAGE_BACKUP_PASSPHRASE is used; on an interactive",
		"  terminal the CLI prompts without echo (twice for create). Plaintext passphrase",
		"  arguments are rejected. Keep the passphrase separately from the backup: without it",
		"  the file cannot be restored.",
		"",
		"OFFSITE",
		"  Each backup is one self-contained .tar.gz archive (or a legacy .vngbak envelope). Copy",
		"  it with standard tools (scp, rsync, rclone) or configure the optional WebDAV upload and",
		"  keep several generations off the router. Verify a copy periodically with 'backup verify'",
		"  or 'backup verify-all'. No cloud SDK is built in. The manifest is local tracking metadata",
		"  only; offsite copies need only the backup files. Always keep the passphrase separate.",
		"  See docs/ENCRYPTED-BACKUP.md for systemd timer/cron samples, WebDAV setup, import and",
		"  TUI rescue instructions (samples are documentation only and are not installed).",
	}, "\n")
}

func runBackupCLI(ctx context.Context, cfg guard.Config, opts cliOptions, args []string, stdout, stderr io.Writer) int {
	deps := backupDeps
	if deps == nil {
		deps = defaultBackupCLIDeps()
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, backupUsageText())
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, backupUsageText())
		return 0
	case "create":
		return runBackupCreate(ctx, cfg, opts, args[1:], deps, stdout, stderr)
	case "verify":
		return runBackupVerify(ctx, opts, args[1:], deps, stdout, stderr)
	case "restore", "import":
		return runBackupRestore(ctx, cfg, opts, args[1:], deps, stdout, stderr)
	case "restore-db":
		return runBackupRestoreDB(ctx, opts, args[1:], deps, stdout, stderr)
	case "run":
		return runBackupRun(ctx, cfg, opts, args[1:], deps, stdout, stderr)
	case "list":
		return runBackupList(ctx, opts, args[1:], stdout, stderr)
	case "verify-all":
		return runBackupVerifyAll(ctx, opts, args[1:], deps, stdout, stderr)
	case "prune":
		return runBackupPrune(ctx, opts, args[1:], deps, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ERROR: unknown backup subcommand %q\n", asciiCLI(args[0]))
		fmt.Fprintln(stderr, backupUsageText())
		return 2
	}
}

// resolveBackupPassphrase selects the passphrase source in this order:
// --passphrase-file (or "-" for one stdin line), VANTAGE_BACKUP_PASSPHRASE,
// then a no-echo interactive prompt when stdin is a terminal. Plaintext
// passphrase arguments do not exist. Errors never include the passphrase.
func resolveBackupPassphrase(opts cliOptions, confirm bool, deps *backupCLIDeps) ([]byte, error) {
	if opts.passphraseFile != "" {
		if opts.passphraseFile == "-" {
			reader := deps.stdin
			if reader == nil {
				return nil, errors.New("stdin is unavailable for --passphrase-file -")
			}
			return readPassphraseLine(reader)
		}
		return backup.ReadPassphraseFile(opts.passphraseFile)
	}
	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if raw := getenv(backupPassphraseEnv); raw != "" {
		passphrase := []byte(raw)
		if err := backup.ValidatePassphrase(passphrase); err != nil {
			zeroBytesLocal(passphrase)
			return nil, fmt.Errorf("%s: %w", backupPassphraseEnv, err)
		}
		return passphrase, nil
	}
	isTerminal := deps.stdinIsTerminal
	if isTerminal == nil {
		isTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	}
	if isTerminal() {
		prompt := deps.readTTYPassphrase
		if prompt == nil {
			prompt = promptTTYPassphrase
		}
		return prompt("Backup passphrase: ", confirm)
	}
	return nil, errors.New("backup passphrase required: use --passphrase-file PATH (root-owned 0600 regular file) or set VANTAGE_BACKUP_PASSPHRASE; plaintext passphrase arguments are rejected")
}

// readPassphraseLine reads one bounded passphrase line (used by
// --passphrase-file -). It never echoes or logs the content.
func readPassphraseLine(reader io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, 4097))
	if err != nil {
		return nil, fmt.Errorf("read passphrase from stdin: %w", err)
	}
	if len(raw) > 4096 {
		zeroBytesLocal(raw)
		return nil, errors.New("passphrase from stdin exceeds 4096 bytes")
	}
	if idx := bytes.IndexByte(raw, '\n'); idx >= 0 {
		raw = raw[:idx]
	}
	raw = bytes.TrimRight(raw, "\r")
	if err := backup.ValidatePassphrase(raw); err != nil {
		zeroBytesLocal(raw)
		return nil, err
	}
	passphrase := append([]byte(nil), raw...)
	zeroBytesLocal(raw)
	return passphrase, nil
}

// promptTTYPassphrase reads a passphrase from the controlling terminal with
// echo disabled. Creation asks twice; verify/restore ask once.
func promptTTYPassphrase(prompt string, confirm bool) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("stdin is not a terminal; use --passphrase-file PATH or VANTAGE_BACKUP_PASSPHRASE")
	}
	fmt.Fprint(os.Stderr, prompt)
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if err := backup.ValidatePassphrase(first); err != nil {
		zeroBytesLocal(first)
		return nil, err
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Confirm backup passphrase: ")
		second, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			zeroBytesLocal(first)
			return nil, fmt.Errorf("read passphrase confirmation: %w", err)
		}
		same := len(first) == len(second)
		if same {
			var diff byte
			for i := range first {
				diff |= first[i] ^ second[i]
			}
			same = diff == 0
		}
		zeroBytesLocal(second)
		if !same {
			zeroBytesLocal(first)
			return nil, errors.New("backup passphrase entries did not match")
		}
	}
	return first, nil
}

func runBackupCreate(ctx context.Context, cfg guard.Config, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "ERROR: backup create takes no positional arguments")
		return 2
	}
	if strings.TrimSpace(opts.output) == "" {
		fmt.Fprintln(stderr, "ERROR: backup create requires --output FILE")
		return 2
	}
	passphrase, err := resolveBackupPassphrase(opts, true, deps)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	defer zeroBytesLocal(passphrase)
	openStore := deps.openStore
	if openStore == nil {
		openStore = guard.OpenStoreExisting
	}
	store, err := openStore(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot open guardd state directory: %s\n", asciiCLI(err.Error()))
		return 1
	}
	createOpts := backup.CreateOptions{
		Store:      store,
		Snapshot:   opts.snapshot,
		Output:     opts.output,
		Passphrase: passphrase,
		Force:      opts.force,
		Now:        deps.now,
		Rand:       deps.rand,
	}
	if strings.TrimSpace(opts.dbPath) != "" {
		if !strings.HasSuffix(strings.ToLower(opts.output), backup.ArchiveExtension) {
			fmt.Fprintln(stderr, "ERROR: --db requires a .tar.gz archive output")
			return 2
		}
		openedDB, dbErr := dbstore.Open(opts.dbPath)
		if dbErr != nil {
			fmt.Fprintf(stderr, "ERROR: cannot open control-plane database: %s\n", asciiCLI(dbErr.Error()))
			return 1
		}
		defer openedDB.Close()
		createOpts.DB = openedDB.DB()
	}
	var result backup.CreateResult
	if strings.HasSuffix(strings.ToLower(opts.output), backup.ArchiveExtension) {
		result, err = backup.CreateArchive(ctx, createOpts)
	} else {
		result, err = backup.Create(ctx, createOpts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Backup created: %s\n", asciiCLI(result.Output))
	fmt.Fprintf(stdout, "  container: %s\n", asciiCLI(result.Container))
	fmt.Fprintf(stdout, "  snapshot: %s\n", asciiCLI(result.Snapshot))
	fmt.Fprintf(stdout, "  fingerprint: %s\n", result.Fingerprint)
	fmt.Fprintf(stdout, "  hostname: %s\n", asciiCLI(result.Hostname))
	fmt.Fprintf(stdout, "  created: %s\n", result.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  config bytes: %d  file bytes: %d\n", result.ConfigBytes, result.FileBytes)
	fmt.Fprintf(stdout, "  format: version %d, %s, %s N=%d r=%d p=%d\n", result.Version, backup.CipherAES256GCM, backup.KDFScrypt, result.KDF.N, result.KDF.R, result.KDF.P)
	if result.DatabaseIncluded {
		fmt.Fprintf(stdout, "  payloads: router-config,vantage-db (encrypted; schema version %d)\n", result.SchemaVersion)
	} else {
		fmt.Fprintln(stdout, "  payloads: router-config (encrypted; Vantage database is NOT included)")
	}
	fmt.Fprintln(stdout, "Keep the passphrase separate from this encrypted file; both are required to restore.")
	return 0
}

func runBackupVerify(ctx context.Context, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl backup verify FILE [--passphrase-file PATH]")
		return 2
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "ERROR: backup verify cancelled: %s\n", asciiCLI(err.Error()))
		return 1
	}
	passphrase, err := resolveBackupPassphrase(opts, false, deps)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	defer zeroBytesLocal(passphrase)
	result, err := backup.VerifyFile(args[0], passphrase)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Backup verified: %s\n", asciiCLI(result.File))
	if result.DatabaseIncluded {
		fmt.Fprintf(stdout, "  container: %s  payloads: %s (Vantage database included, schema v%d)\n", asciiCLI(result.Container), strings.Join(result.Payloads, ","), result.SchemaVersion)
	} else {
		fmt.Fprintf(stdout, "  container: %s  payloads: %s (Vantage database NOT included)\n", asciiCLI(result.Container), strings.Join(result.Payloads, ","))
	}
	fmt.Fprintf(stdout, "  snapshot: %s\n", asciiCLI(result.Snapshot))
	fmt.Fprintf(stdout, "  fingerprint: %s\n", result.Fingerprint)
	fmt.Fprintf(stdout, "  hostname: %s\n", asciiCLI(result.Hostname))
	fmt.Fprintf(stdout, "  created: %s\n", result.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  config bytes: %d  file bytes: %d\n", result.ConfigBytes, result.FileBytes)
	fmt.Fprintf(stdout, "  format: version %d, %s, %s N=%d r=%d p=%d\n", result.Version, result.Cipher, backup.KDFScrypt, result.KDF.N, result.KDF.R, result.KDF.P)
	fmt.Fprintln(stdout, "Decryption, authentication and embedded fingerprint checks passed; nothing was written or changed.")
	return 0
}

func runBackupRestore(ctx context.Context, cfg guard.Config, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if !opts.yes {
		fmt.Fprintln(stderr, "ERROR: backup restore requires explicit --yes; nothing was changed")
		return 2
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR]")
		return 2
	}
	passphrase, err := resolveBackupPassphrase(opts, false, deps)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	defer zeroBytesLocal(passphrase)

	openStore := deps.openStore
	if openStore == nil {
		openStore = guard.OpenStoreExisting
	}
	store, storeErr := openStore(cfg.StateDir)
	if storeErr != nil {
		// A state directory that contains a journal but cannot be opened safely
		// might hide an active transaction: refuse instead of guessing.
		if _, statErr := os.Stat(filepath.Join(cfg.StateDir, "journal.json")); statErr == nil {
			fmt.Fprintf(stderr, "ERROR: guardd state exists but cannot be opened safely (%s); refusing to restore; nothing was changed\n", asciiCLI(storeErr.Error()))
			return 1
		}
		store = nil
		fmt.Fprintf(stdout, "NOTE: guardd snapshot store unavailable (%s); the pre-restore emergency snapshot will be saved as a root-only file.\n", asciiCLI(storeErr.Error()))
	}

	newBackend := deps.newBackend
	if newBackend == nil {
		newBackend = func() vyos.Backend { return vyos.NewLinuxBackend("/usr/bin/vbash") }
	}
	backend := newBackend()
	if backend == nil {
		fmt.Fprintln(stderr, "ERROR: no VyOS backend is available; nothing was changed")
		return 1
	}
	probe := deps.guardRunning
	if probe == nil {
		probe = probeGuarddSocket
	}
	socket := cfg.AdminSocket
	emergencyDir := deps.emergencyDir
	if emergencyDir == "" {
		emergencyDir = filepath.Join(filepath.Dir(filepath.Clean(cfg.StateDir)), "backup-emergency")
	}
	restoreOpts := backup.RestoreOptions{
		File:           args[0],
		Passphrase:     passphrase,
		Backend:        backend,
		Store:          store,
		RequireRoot:    deps.requireRoot,
		GuardRunning:   func(ctx context.Context) (bool, string, error) { return probe(ctx, socket) },
		Now:            deps.now,
		TempDir:        deps.tempDir,
		EmergencyDir:   emergencyDir,
		VerifyAttempts: deps.verifyAttempts,
		VerifyDelay:    deps.verifyDelay,
	}
	result, err := backup.Restore(ctx, restoreOpts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Backup restore complete: %s\n", asciiCLI(args[0]))
	fmt.Fprintf(stdout, "  container: %s  payloads: %s (Vantage database NOT included or restored)\n", asciiCLI(result.Container), strings.Join(result.Payloads, ","))
	fmt.Fprintf(stdout, "  snapshot: %s\n", asciiCLI(result.Snapshot))
	fmt.Fprintf(stdout, "  fingerprint: %s\n", result.Fingerprint)
	fmt.Fprintf(stdout, "  hostname: %s  created: %s\n", asciiCLI(result.Hostname), result.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintln(stdout, "  loaded and verified: yes (live capture matched the backup fingerprint)")
	fmt.Fprintf(stdout, "  confirmed: %t  saved: %t\n", result.Confirmed, result.Saved)
	fmt.Fprintf(stdout, "  previous config emergency snapshot: %s (%s)\n", asciiCLI(result.Emergency.Path), asciiCLI(result.Emergency.Location))
	fmt.Fprintf(stdout, "  previous fingerprint: %s\n", result.Emergency.Fingerprint)
	fmt.Fprintln(stdout, "  outcome: RESTORED (router config only; the guardd LKG store, WAL and Vantage database were not modified; start guardd when ready)")
	return 0
}

func runBackupRun(ctx context.Context, cfg guard.Config, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "ERROR: backup run takes no positional arguments")
		return 2
	}
	if strings.TrimSpace(opts.outputDir) == "" {
		fmt.Fprintln(stderr, "ERROR: backup run requires --output-dir DIR")
		return 2
	}
	if opts.keep < 1 || opts.keep > backup.MaxRetention {
		fmt.Fprintf(stderr, "ERROR: backup run requires --keep N between 1 and %d\n", backup.MaxRetention)
		return 2
	}
	if opts.prefix != "" && !backup.ValidBackupPrefix(opts.prefix) {
		fmt.Fprintln(stderr, "ERROR: invalid --prefix: use 1..48 letters, digits, '.', '_' or '-' and start with a letter or digit")
		return 2
	}
	passphrase, err := resolveBackupPassphrase(opts, true, deps)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	defer zeroBytesLocal(passphrase)
	openStore := deps.openStore
	if openStore == nil {
		openStore = guard.OpenStoreExisting
	}
	store, err := openStore(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot open guardd state directory: %s\n", asciiCLI(err.Error()))
		return 1
	}
	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	webdav := backup.LoadWebDAVSettings(getenv)
	runOpts := backup.RunOptions{
		Store:      store,
		Snapshot:   opts.snapshot,
		OutputDir:  opts.outputDir,
		Keep:       opts.keep,
		Prefix:     opts.prefix,
		Passphrase: passphrase,
		Prune:      opts.prune,
		Now:        deps.now,
		Rand:       deps.rand,
	}
	if strings.TrimSpace(opts.dbPath) != "" {
		openedDB, dbErr := dbstore.Open(opts.dbPath)
		if dbErr != nil {
			fmt.Fprintf(stderr, "ERROR: cannot open control-plane database: %s\n", asciiCLI(dbErr.Error()))
			return 1
		}
		defer openedDB.Close()
		runOpts.DB = openedDB.DB()
	}
	if webdav.Ready && webdav.Config != nil {
		runOpts.WebDAV = webdav.Config
	} else if webdav.Configured {
		// Misconfigured WebDAV never blocks the local backup: record the failed
		// upload with the static code and exit non-zero below.
		runOpts.WebDAVCode = webdav.Code
		if runOpts.WebDAVCode == "" {
			runOpts.WebDAVCode = backup.UploadCodeConfig
		}
	}
	result, err := backup.Run(ctx, runOpts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Backup run complete: %s\n", asciiCLI(result.File))
	if result.Backup.DatabaseIncluded {
		fmt.Fprintf(stdout, "  container: %s  payloads: router-config,vantage-db (schema v%d)\n", asciiCLI(result.Container), result.Backup.SchemaVersion)
	} else {
		fmt.Fprintf(stdout, "  container: %s  payloads: router-config (Vantage database NOT included)\n", asciiCLI(result.Container))
	}
	fmt.Fprintf(stdout, "  snapshot: %s\n", asciiCLI(result.Backup.Snapshot))
	fmt.Fprintf(stdout, "  fingerprint: %s\n", result.Backup.Fingerprint)
	fmt.Fprintf(stdout, "  hostname: %s\n", asciiCLI(result.Backup.Hostname))
	fmt.Fprintf(stdout, "  created: %s\n", result.Backup.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  bytes: %d\n", result.Backup.FileBytes)
	fmt.Fprintf(stdout, "  manifest: %s\n", asciiCLI(result.ManifestPath))
	if result.PruneRequested {
		fmt.Fprintf(stdout, "  retention: keep=%d tracked=%d pruned=%d skipped=%d\n", opts.keep, result.Kept, len(result.Pruned), len(result.Skipped))
	} else {
		fmt.Fprintf(stdout, "  retention: keep=%d tracked=%d pruned=0 (prune not requested; old backups were not deleted)\n", opts.keep, result.Kept)
	}
	for _, name := range result.Pruned {
		fmt.Fprintf(stdout, "  pruned: %s\n", asciiCLI(name))
	}
	for _, name := range result.Skipped {
		fmt.Fprintf(stdout, "  skipped (not deleted): %s\n", asciiCLI(name))
	}
	uploadFailed := false
	switch {
	case result.Upload == nil:
		if webdav.Configured {
			// Should not happen: a configured destination always produces an
			// upload result. Treat it as failure rather than silent success.
			uploadFailed = true
			fmt.Fprintln(stdout, "  webdav upload: FAILED (code=WEBDAV_CONFIG); local backup kept")
		} else {
			fmt.Fprintln(stdout, "  webdav upload: not configured (local backup only)")
		}
	case result.Upload.Status == "ok":
		fmt.Fprintf(stdout, "  webdav upload: OK target=%s\n", asciiCLI(result.Upload.Target))
	default:
		uploadFailed = true
		fmt.Fprintf(stdout, "  webdav upload: FAILED (code=%s); local backup kept\n", asciiCLI(result.Upload.Code))
	}
	if uploadFailed {
		fmt.Fprintln(stderr, "ERROR: WebDAV upload failed; the local backup was created and kept. Remote retention was not changed.")
		return 1
	}
	return 0
}

func runBackupList(ctx context.Context, opts cliOptions, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "ERROR: backup list takes no positional arguments")
		return 2
	}
	if strings.TrimSpace(opts.outputDir) == "" {
		fmt.Fprintln(stderr, "ERROR: backup list requires --output-dir DIR")
		return 2
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "ERROR: backup list cancelled: %s\n", asciiCLI(err.Error()))
		return 1
	}
	result, err := backup.ListBackups(opts.outputDir)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	valid, invalid := 0, 0
	for _, entry := range result.Entries {
		if entry.Err != "" || entry.Info == nil {
			invalid++
			fmt.Fprintf(stdout, "INVALID %s: %s\n", asciiCLI(entry.Name), asciiCLI(entry.Err))
			continue
		}
		valid++
		info := entry.Info
		fmt.Fprintf(stdout, "OK %s size=%d created=%s fingerprint=%s snapshot=%s hostname=%s format=%d container=%s\n",
			asciiCLI(entry.Name), info.Size, info.CreatedAt.UTC().Format(time.RFC3339), info.Fingerprint,
			asciiCLI(info.Snapshot), asciiCLI(info.Hostname), info.Version, asciiCLI(info.Container))
	}
	fmt.Fprintf(stdout, "backup list: valid=%d invalid=%d skipped=%d dir=%s\n", valid, invalid, result.Skipped, asciiCLI(result.Dir))
	if valid+invalid == 0 {
		fmt.Fprintln(stdout, "No managed backups found.")
		return 0
	}
	fmt.Fprintln(stdout, "NOTE: metadata is read from unauthenticated file headers; run backup verify/verify-all to authenticate.")
	if invalid > 0 {
		return 1
	}
	return 0
}

func runBackupVerifyAll(ctx context.Context, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "ERROR: backup verify-all takes no positional arguments")
		return 2
	}
	if strings.TrimSpace(opts.outputDir) == "" {
		fmt.Fprintln(stderr, "ERROR: backup verify-all requires --output-dir DIR")
		return 2
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "ERROR: backup verify-all cancelled: %s\n", asciiCLI(err.Error()))
		return 1
	}
	passphrase, err := resolveBackupPassphrase(opts, false, deps)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	defer zeroBytesLocal(passphrase)
	result, err := backup.VerifyAll(opts.outputDir, passphrase)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	for _, entry := range result.Entries {
		if entry.OK {
			fmt.Fprintf(stdout, "OK %s\n", asciiCLI(entry.Name))
		} else {
			fmt.Fprintf(stdout, "FAILED %s: %s\n", asciiCLI(entry.Name), asciiCLI(entry.Err))
		}
	}
	fmt.Fprintf(stdout, "verify-all: ok=%d failed=%d skipped=%d dir=%s\n", result.OK, result.Failed, result.Skipped, asciiCLI(result.Dir))
	if result.Failed > 0 || result.OK == 0 {
		if result.OK == 0 && result.Failed == 0 {
			fmt.Fprintln(stderr, "ERROR: no managed backups were found to verify")
		}
		return 1
	}
	return 0
}

func runBackupPrune(ctx context.Context, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "ERROR: backup prune takes no positional arguments")
		return 2
	}
	if strings.TrimSpace(opts.outputDir) == "" {
		fmt.Fprintln(stderr, "ERROR: backup prune requires --output-dir DIR")
		return 2
	}
	if opts.keep < 1 || opts.keep > backup.MaxRetention {
		fmt.Fprintf(stderr, "ERROR: backup prune requires --keep N between 1 and %d\n", backup.MaxRetention)
		return 2
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "ERROR: backup prune cancelled: %s\n", asciiCLI(err.Error()))
		return 1
	}
	result, err := backup.Prune(backup.PruneOptions{OutputDir: opts.outputDir, Keep: opts.keep, Now: deps.now})
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Prune complete: removed=%d kept=%d skipped=%d\n", len(result.Removed), result.Kept, len(result.Skipped))
	fmt.Fprintf(stdout, "  manifest: %s\n", asciiCLI(result.ManifestPath))
	for _, name := range result.Removed {
		fmt.Fprintf(stdout, "  removed: %s\n", asciiCLI(name))
	}
	for _, name := range result.Skipped {
		fmt.Fprintf(stdout, "  skipped (not deleted): %s\n", asciiCLI(name))
	}
	return 0
}

func runBackupRestoreDB(ctx context.Context, opts cliOptions, args []string, deps *backupCLIDeps, stdout, stderr io.Writer) int {
	if !opts.yes {
		fmt.Fprintln(stderr, "ERROR: backup restore-db requires explicit --yes; nothing was changed")
		return 2
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "ERROR: usage: vantage-ctl backup restore-db FILE --output DB_PATH --yes [--passphrase-file PATH] [--force]")
		return 2
	}
	if strings.TrimSpace(opts.output) == "" {
		fmt.Fprintln(stderr, "ERROR: backup restore-db requires --output DB_PATH")
		return 2
	}
	if !opts.force {
		if _, statErr := os.Stat(opts.output); statErr == nil {
			fmt.Fprintf(stderr, "ERROR: target database %s already exists (stop vantage-api and pass --force to replace)\n", asciiCLI(opts.output))
			return 1
		}
	}
	passphrase, err := resolveBackupPassphrase(opts, false, deps)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 2
	}
	defer zeroBytesLocal(passphrase)
	info, err := backup.ExtractVerifiedDatabase(ctx, args[0], passphrase, opts.output)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Control-plane database restored: %s\n", asciiCLI(opts.output))
	fmt.Fprintf(stdout, "  source archive: %s\n", asciiCLI(args[0]))
	fmt.Fprintf(stdout, "  schema version: %d  size bytes: %d\n", info.SchemaVersion, info.SizeBytes)
	fmt.Fprintln(stdout, "  integrity_check + foreign_key_check passed; ephemeral sessions were excluded during backup.")
	return 0
}
