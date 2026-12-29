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
		"  vantage-ctl backup create --output FILE [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR] [--force]",
		"  vantage-ctl backup verify FILE [--passphrase-file PATH]",
		"  vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]",
		"  vantage-ctl backup help",
		"",
		"CREATE",
		"  Encrypts the latest guardd LKG snapshot (or a retained lkg-*.boot snapshot named by",
		"  --snapshot) into a self-contained file written with mode 0600 via atomic rename.",
		"  The source fingerprint recorded in the guardd manifest is required and embedded.",
		"  No plaintext temporary file is created. Existing output is replaced only with --force.",
		"",
		"VERIFY",
		"  Decrypts and authenticates the backup entirely in memory. Needs no root and writes",
		"  nothing. Checks the AES-256-GCM tag, header/payload consistency and the embedded",
		"  snapshot fingerprint; reports metadata only, never the configuration text.",
		"",
		"RESTORE",
		"  Requires root on Linux, explicit --yes and an inactive guardd (the admin socket must",
		"  not answer and the guardd WAL must not contain an active transaction). Stop guardd",
		"  first. Before loading, the current running configuration is captured as a native",
		"  emergency snapshot: guardd snapshots/tx-pre-restore-*.boot when the Store is usable,",
		"  otherwise a root-only file under /config/vantage/backup-emergency. The decrypted",
		"  backup is staged only for vbash load as a mode 0600 file in a root-only 0700 directory",
		"  and removed immediately afterwards. Order: LoadCommit, live fingerprint check,",
		"  confirm, save. Confirm is never sent unless the live fingerprint matches. On mismatch",
		"  the previous snapshot is reloaded and verified before any confirm.",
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
		"  The backup file is self-contained ciphertext. Copy it with standard tools (scp, rsync,",
		"  rclone or an object-store client) and keep several generations off the router. Verify",
		"  a copy periodically with 'backup verify'. No cloud SDK is built in.",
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
	case "restore":
		return runBackupRestore(ctx, cfg, opts, args[1:], deps, stdout, stderr)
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
	result, err := backup.Create(ctx, createOpts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", asciiCLI(err.Error()))
		return 1
	}
	fmt.Fprintf(stdout, "Backup created: %s\n", asciiCLI(result.Output))
	fmt.Fprintf(stdout, "  snapshot: %s\n", asciiCLI(result.Snapshot))
	fmt.Fprintf(stdout, "  fingerprint: %s\n", result.Fingerprint)
	fmt.Fprintf(stdout, "  hostname: %s\n", asciiCLI(result.Hostname))
	fmt.Fprintf(stdout, "  created: %s\n", result.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  config bytes: %d  file bytes: %d\n", result.ConfigBytes, result.FileBytes)
	fmt.Fprintf(stdout, "  format: version %d, %s, %s N=%d r=%d p=%d\n", result.Version, backup.CipherAES256GCM, backup.KDFScrypt, result.KDF.N, result.KDF.R, result.KDF.P)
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
	fmt.Fprintf(stdout, "  snapshot: %s\n", asciiCLI(result.Snapshot))
	fmt.Fprintf(stdout, "  fingerprint: %s\n", result.Fingerprint)
	fmt.Fprintf(stdout, "  hostname: %s  created: %s\n", asciiCLI(result.Hostname), result.CreatedAt.UTC().Format(time.RFC3339))
	fmt.Fprintln(stdout, "  loaded and verified: yes (live capture matched the backup fingerprint)")
	fmt.Fprintf(stdout, "  confirmed: %t  saved: %t\n", result.Confirmed, result.Saved)
	fmt.Fprintf(stdout, "  previous config emergency snapshot: %s (%s)\n", asciiCLI(result.Emergency.Path), asciiCLI(result.Emergency.Location))
	fmt.Fprintf(stdout, "  previous fingerprint: %s\n", result.Emergency.Fingerprint)
	fmt.Fprintln(stdout, "  outcome: RESTORED (the guardd LKG store and WAL were not modified; start guardd when ready)")
	return 0
}
