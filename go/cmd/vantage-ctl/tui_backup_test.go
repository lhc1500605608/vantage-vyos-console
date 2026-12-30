package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vantage/internal/backup"
	"vantage/internal/rescue"
)

type tuiImportCall struct {
	file       string
	passphrase string
}

func newTUITestApp(restore func(context.Context, string, []byte) (backup.RestoreResult, error)) *tuiApp {
	return &tuiApp{
		opts: cliOptions{},
		ui: rescue.ScreenState{
			Width: 80, Height: 24, View: 1, Direct: true, Clock: "2026-12-30 00:00:00",
			Prompt: rescue.PromptNone,
		},
		importRestore: restore,
	}
}

func tuiType(app *tuiApp, ctx context.Context, text string) {
	for i := 0; i < len(text); i++ {
		app.handleKey(ctx, keyEvent{kind: keyChar, ch: text[i]})
	}
}

func tuiPress(app *tuiApp, ctx context.Context, kind keyKind) {
	app.handleKey(ctx, keyEvent{kind: kind})
}

// tuiArchiveFixture creates an ASCII-only relative archive path because the
// TUI input prompt intentionally accepts printable ASCII only.
func tuiArchiveFixture(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".tui-backup-test-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	store, _ := newCLIStore(t, cliNative())
	path := filepath.Join(dir, "rescue.tar.gz")
	if _, err := backup.CreateArchive(context.Background(), backup.CreateOptions{
		Store: store, Output: path, Passphrase: []byte(cliPassphrase),
		Hostname: "cli-vyos", KDF: cliFastKDF(),
	}); err != nil {
		t.Fatalf("CreateArchive fixture: %v", err)
	}
	return path
}

func emptyBackupEnv(t *testing.T) {
	t.Helper()
	deps := &backupCLIDeps{
		getenv:          func(string) string { return "" },
		stdinIsTerminal: func() bool { return false },
	}
	withBackupDeps(t, deps)
}

func assertTUIASCII(t *testing.T, label string, app *tuiApp) {
	t.Helper()
	screen := rescue.RenderScreen(app.ui)
	assertPureASCII(t, label, screen)
	lines := strings.Split(screen, "\n")
	for i, line := range lines {
		if len(line) != 80 {
			t.Fatalf("%s line %d width=%d, want 80: %q", label, i+1, len(line), line)
		}
	}
}

func TestTUIImportBackupFlowWithMaskedPassphrase(t *testing.T) {
	emptyBackupEnv(t)
	archive := tuiArchiveFixture(t)
	ctx := context.Background()
	calls := []tuiImportCall{}
	app := newTUITestApp(func(_ context.Context, file string, passphrase []byte) (backup.RestoreResult, error) {
		calls = append(calls, tuiImportCall{file: file, passphrase: string(passphrase)})
		return backup.RestoreResult{Container: backup.ContainerArchive, Confirmed: true, Saved: true}, nil
	})

	// The Snapshots view advertises the import key in the hint and body.
	initial := rescue.RenderScreen(app.ui)
	if !strings.Contains(initial, "i Import") || !strings.Contains(initial, "Press i to import a backup") {
		t.Fatalf("Snapshots view does not advertise the import action:\n%s", initial)
	}
	assertTUIASCII(t, "initial screen", app)

	// i -> bounded path prompt.
	tuiType(app, ctx, "i")
	if app.ui.Prompt != rescue.PromptInput || app.pendingAction != "import-path" {
		t.Fatalf("i key did not open the path prompt: prompt=%q action=%q", app.ui.Prompt, app.pendingAction)
	}
	if !strings.Contains(rescue.RenderScreen(app.ui), "INPUT Backup file path") {
		t.Fatalf("path prompt not rendered:\n%s", rescue.RenderScreen(app.ui))
	}

	// Enter the local archive path and validate its header.
	tuiType(app, ctx, archive)
	if app.ui.Input != archive {
		t.Fatalf("path input = %q, want %q", app.ui.Input, archive)
	}
	tuiPress(app, ctx, keyEnter)
	if app.ui.Prompt != rescue.PromptConfirm || app.pendingAction != "import-backup" || app.pendingSnap != archive {
		t.Fatalf("path submit did not open the confirmation: prompt=%q action=%q snap=%q err=%q", app.ui.Prompt, app.pendingAction, app.pendingSnap, app.ui.ErrorMessage)
	}
	confirmScreen := rescue.RenderScreen(app.ui)
	for _, want := range []string{"CONFIRM: Restore router config only (DB NOT restored) from rescue.tar.gz", "tar.gz", "press y to proceed"} {
		if !strings.Contains(confirmScreen, want) {
			t.Fatalf("confirmation screen missing %q:\n%s", want, confirmScreen)
		}
	}
	assertTUIASCII(t, "confirm screen", app)
	if len(calls) != 0 {
		t.Fatal("restore ran before confirmation")
	}

	// Explicit second confirmation y: no configured passphrase, so the TUI asks
	// with a masked secret prompt instead of running the restore yet.
	tuiType(app, ctx, "y")
	if app.ui.Prompt != rescue.PromptSecret || app.pendingAction != "import-backup" || app.pendingSnap != archive {
		t.Fatalf("y did not open the masked passphrase prompt: prompt=%q action=%q snap=%q err=%q", app.ui.Prompt, app.pendingAction, app.pendingSnap, app.ui.ErrorMessage)
	}
	if len(calls) != 0 {
		t.Fatal("restore ran before the passphrase was provided")
	}

	const secret = "tui-secret-passphrase-123"
	tuiType(app, ctx, secret)
	if app.ui.SecretMask != len(secret) || len(app.secretInput) != len(secret) {
		t.Fatalf("masked input length = %d/%d, want %d", app.ui.SecretMask, len(app.secretInput), len(secret))
	}
	secretScreen := rescue.RenderScreen(app.ui)
	if strings.Contains(secretScreen, secret) || strings.Contains(secretScreen, "tui-secret") {
		t.Fatalf("masked passphrase prompt leaked the passphrase:\n%s", secretScreen)
	}
	if !strings.Contains(secretScreen, "PASSPHRASE (hidden): "+strings.Repeat("*", len(secret))+"_") {
		t.Fatalf("masked passphrase prompt not rendered:\n%s", secretScreen)
	}
	if strings.Contains(app.ui.Input, secret) {
		t.Fatal("passphrase must not be stored in ScreenState.Input")
	}
	assertTUIASCII(t, "secret prompt screen", app)

	// Enter submits the passphrase to the existing offline restore pipeline.
	tuiPress(app, ctx, keyEnter)
	if len(calls) != 1 {
		t.Fatalf("import restore calls = %d, want 1", len(calls))
	}
	if calls[0].file != archive || calls[0].passphrase != secret {
		t.Fatalf("restore received file=%q passLen=%d, want archive and typed passphrase", calls[0].file, len(calls[0].passphrase))
	}
	if app.ui.Prompt != rescue.PromptNone || app.ui.SecretMask != 0 || len(app.secretInput) != 0 {
		t.Fatalf("secret state not cleared after submit: prompt=%q mask=%d buf=%d", app.ui.Prompt, app.ui.SecretMask, len(app.secretInput))
	}
	if !strings.Contains(app.ui.Message, "Backup imported") || !strings.Contains(app.ui.Message, "DB not restored") {
		t.Fatalf("success message unexpected: %q", app.ui.Message)
	}
	for _, forbidden := range []string{secret, cliPassphrase, cliNativeCanary} {
		if strings.Contains(app.ui.Message, forbidden) || strings.Contains(app.ui.ErrorMessage, forbidden) {
			t.Fatalf("TUI state leaked %q", forbidden)
		}
	}
	assertTUIASCII(t, "post-import screen", app)
}

func TestTUIImportUsesConfiguredPassphraseWithoutPrompt(t *testing.T) {
	archive := tuiArchiveFixture(t)
	ctx := context.Background()

	t.Run("environment passphrase", func(t *testing.T) {
		withBackupDeps(t, &backupCLIDeps{
			getenv: func(key string) string {
				if key == backupPassphraseEnv {
					return cliPassphrase
				}
				return ""
			},
			stdinIsTerminal: func() bool { return false },
		})
		calls := []tuiImportCall{}
		app := newTUITestApp(func(_ context.Context, file string, passphrase []byte) (backup.RestoreResult, error) {
			calls = append(calls, tuiImportCall{file: file, passphrase: string(passphrase)})
			return backup.RestoreResult{Container: backup.ContainerArchive, Confirmed: true, Saved: true}, nil
		})
		tuiType(app, ctx, "i")
		tuiType(app, ctx, archive)
		tuiPress(app, ctx, keyEnter)
		tuiType(app, ctx, "y")
		if app.ui.Prompt != rescue.PromptNone {
			t.Fatalf("configured env passphrase should skip the secret prompt, prompt=%q", app.ui.Prompt)
		}
		if len(calls) != 1 || calls[0].file != archive || calls[0].passphrase != cliPassphrase {
			t.Fatalf("configured env passphrase import calls = %+v", calls)
		}
		if !strings.Contains(app.ui.Message, "Backup imported") {
			t.Fatalf("success message unexpected: %q", app.ui.Message)
		}
	})

	t.Run("passphrase file", func(t *testing.T) {
		passFile := writeCLIPassFile(t, cliPassphrase)
		withBackupDeps(t, &backupCLIDeps{
			getenv:          func(string) string { return "" },
			stdinIsTerminal: func() bool { return false },
		})
		calls := []tuiImportCall{}
		app := newTUITestApp(func(_ context.Context, file string, passphrase []byte) (backup.RestoreResult, error) {
			calls = append(calls, tuiImportCall{file: file, passphrase: string(passphrase)})
			return backup.RestoreResult{Container: backup.ContainerLegacy, Confirmed: true, Saved: true}, nil
		})
		app.opts.passphraseFile = passFile
		tuiType(app, ctx, "i")
		tuiType(app, ctx, archive)
		tuiPress(app, ctx, keyEnter)
		tuiType(app, ctx, "y")
		if len(calls) != 1 || calls[0].passphrase != cliPassphrase {
			t.Fatalf("passphrase-file import calls = %+v", calls)
		}
		if app.ui.Prompt != rescue.PromptNone {
			t.Fatalf("passphrase file should skip the secret prompt, prompt=%q", app.ui.Prompt)
		}
	})
}

func TestTUIImportGuardsAndFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("online mode refuses import", func(t *testing.T) {
		emptyBackupEnv(t)
		app := newTUITestApp(nil)
		app.online = true
		app.ui.Online = true
		tuiType(app, ctx, "i")
		if app.ui.Prompt != rescue.PromptNone || !strings.Contains(app.ui.ErrorMessage, "guardd stopped") {
			t.Fatalf("online import should be refused: prompt=%q err=%q", app.ui.Prompt, app.ui.ErrorMessage)
		}
		assertTUIASCII(t, "online refusal screen", app)
	})

	t.Run("cancel at confirmation never runs restore", func(t *testing.T) {
		emptyBackupEnv(t)
		archive := tuiArchiveFixture(t)
		calls := 0
		app := newTUITestApp(func(context.Context, string, []byte) (backup.RestoreResult, error) {
			calls++
			return backup.RestoreResult{}, nil
		})
		tuiType(app, ctx, "i")
		tuiType(app, ctx, archive)
		tuiPress(app, ctx, keyEnter)
		tuiType(app, ctx, "n")
		if app.ui.Prompt != rescue.PromptNone || calls != 0 || !strings.Contains(app.ui.Message, "cancelled") {
			t.Fatalf("n at confirmation: prompt=%q calls=%d msg=%q", app.ui.Prompt, calls, app.ui.Message)
		}
	})

	t.Run("cancel secret prompt clears passphrase", func(t *testing.T) {
		emptyBackupEnv(t)
		archive := tuiArchiveFixture(t)
		calls := 0
		app := newTUITestApp(func(context.Context, string, []byte) (backup.RestoreResult, error) {
			calls++
			return backup.RestoreResult{}, nil
		})
		tuiType(app, ctx, "i")
		tuiType(app, ctx, archive)
		tuiPress(app, ctx, keyEnter)
		tuiType(app, ctx, "y")
		tuiType(app, ctx, "partial-secret")
		tuiPress(app, ctx, keyEsc)
		if app.ui.Prompt != rescue.PromptNone || app.ui.SecretMask != 0 || len(app.secretInput) != 0 || calls != 0 {
			t.Fatalf("Esc at secret prompt: prompt=%q mask=%d buf=%d calls=%d", app.ui.Prompt, app.ui.SecretMask, len(app.secretInput), calls)
		}
		if !strings.Contains(app.ui.Message, "cancelled") {
			t.Fatalf("cancel message unexpected: %q", app.ui.Message)
		}
	})

	t.Run("invalid archive is rejected before confirmation", func(t *testing.T) {
		emptyBackupEnv(t)
		dir, err := os.MkdirTemp(".", ".tui-bad-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		badPath := filepath.Join(dir, "bad.tar.gz")
		if err := os.WriteFile(badPath, []byte("not a backup archive"), 0o600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		app := newTUITestApp(func(context.Context, string, []byte) (backup.RestoreResult, error) {
			calls++
			return backup.RestoreResult{}, nil
		})
		tuiType(app, ctx, "i")
		tuiType(app, ctx, badPath)
		tuiPress(app, ctx, keyEnter)
		if app.ui.Prompt != rescue.PromptNone || app.pendingAction != "" || calls != 0 {
			t.Fatalf("invalid archive opened a prompt: prompt=%q action=%q calls=%d", app.ui.Prompt, app.pendingAction, calls)
		}
		if !strings.Contains(app.ui.ErrorMessage, "backup file rejected") || !strings.Contains(app.ui.ErrorMessage, "nothing was changed") {
			t.Fatalf("invalid archive error = %q", app.ui.ErrorMessage)
		}
		assertTUIASCII(t, "invalid archive screen", app)
	})

	t.Run("restore failure is reported without claiming success", func(t *testing.T) {
		archive := tuiArchiveFixture(t)
		withBackupDeps(t, &backupCLIDeps{
			getenv: func(key string) string {
				if key == backupPassphraseEnv {
					return cliPassphrase
				}
				return ""
			},
			stdinIsTerminal: func() bool { return false },
		})
		app := newTUITestApp(func(context.Context, string, []byte) (backup.RestoreResult, error) {
			return backup.RestoreResult{}, errors.New("native confirm failed; emergency snapshot preserved")
		})
		tuiType(app, ctx, "i")
		tuiType(app, ctx, archive)
		tuiPress(app, ctx, keyEnter)
		tuiType(app, ctx, "y")
		if app.ui.Message != "" || !strings.Contains(app.ui.ErrorMessage, "backup import failed") || !strings.Contains(app.ui.ErrorMessage, "native confirm failed") {
			t.Fatalf("restore failure state: message=%q error=%q", app.ui.Message, app.ui.ErrorMessage)
		}
		assertTUIASCII(t, "restore failure screen", app)
	})

	t.Run("stdin passphrase file is refused in TUI", func(t *testing.T) {
		archive := tuiArchiveFixture(t)
		withBackupDeps(t, &backupCLIDeps{
			getenv:          func(string) string { return "" },
			stdinIsTerminal: func() bool { return false },
		})
		calls := 0
		app := newTUITestApp(func(context.Context, string, []byte) (backup.RestoreResult, error) {
			calls++
			return backup.RestoreResult{}, nil
		})
		app.opts.passphraseFile = "-"
		tuiType(app, ctx, "i")
		tuiType(app, ctx, archive)
		tuiPress(app, ctx, keyEnter)
		tuiType(app, ctx, "y")
		if app.ui.Prompt != rescue.PromptNone || calls != 0 || !strings.Contains(app.ui.ErrorMessage, "--passphrase-file -") {
			t.Fatalf("stdin passphrase file in TUI: prompt=%q calls=%d err=%q", app.ui.Prompt, calls, app.ui.ErrorMessage)
		}
	})
}

func TestTUIOnlineImportKeyRefusedWithoutSendingIPC(t *testing.T) {
	emptyBackupEnv(t)
	app := newTUITestApp(nil)
	app.online = true
	app.ui.Online = true
	app.ui.View = 1
	tuiType(app, context.Background(), "i")
	if app.ui.Prompt != rescue.PromptNone || app.ui.ErrorMessage == "" {
		t.Fatalf("online i key unexpected: prompt=%q err=%q", app.ui.Prompt, app.ui.ErrorMessage)
	}
	if !strings.Contains(rescue.RenderScreen(app.ui), "ERROR: backup import needs guardd stopped") {
		t.Fatalf("online refusal not rendered:\n%s", rescue.RenderScreen(app.ui))
	}
}
