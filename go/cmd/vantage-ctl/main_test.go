package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"vantage/internal/version"
)

func TestParseCLIAllowsFlagsBeforeAfterAndEquals(t *testing.T) {
	opts, err := parseCLI([]string{"--direct", "restore-lkg", "--yes", "--socket=/tmp/admin.sock", "--state-dir", "/tmp/state", "--no-color"})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.direct || !opts.yes || !opts.noColor || opts.socket != "/tmp/admin.sock" || opts.stateDir != "/tmp/state" {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if len(opts.positional) != 1 || opts.positional[0] != "restore-lkg" {
		t.Fatalf("unexpected positionals: %v", opts.positional)
	}
	if _, err := parseCLI([]string{"--unknown"}); err == nil {
		t.Fatal("unknown option must fail")
	}
	if _, err := parseCLI([]string{"--socket"}); err == nil {
		t.Fatal("missing option value must fail")
	}
}

func TestCLIVersionHelpAndConfirmationGuards(t *testing.T) {
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"--version"}, &out, &errOut); code != 0 {
		t.Fatalf("--version code=%d stderr=%s", code, errOut.String())
	}
	if strings.TrimSpace(out.String()) != version.String("vantage-ctl") {
		t.Fatalf("unexpected version text: %q", out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"--help"}, &out, &errOut); code != 0 {
		t.Fatalf("--help code=%d", code)
	}
	help := out.String()
	for _, want := range []string{"vantage-ctl status", "vantage-ctl rollback --yes", "vantage-ctl restore-lkg --yes", "vantage-ctl diag ping <host>"} {
		if !strings.Contains(help, want) {
			t.Errorf("help missing %q", want)
		}
	}
	for i := 0; i < len(help); i++ {
		if help[i] < 0x20 && help[i] != '\n' || help[i] > 0x7e {
			t.Fatalf("help text must be pure ASCII/English")
		}
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"rollback"}, &out, &errOut); code != 2 {
		t.Fatalf("rollback without --yes exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "--yes") || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Fatalf("unexpected guard message: %q", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"rollback", "--yes", "--direct", "--state-dir", t.TempDir()}, &out, &errOut); code != 1 {
		t.Fatalf("offline rollback exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "restore-lkg --yes") {
		t.Fatalf("offline rollback should direct operator to restore-lkg: %q", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"restore-lkg"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--yes") {
		t.Fatalf("restore-lkg without --yes not guarded: code=%d stderr=%q", code, errOut.String())
	}
}

func TestCLIASCIIErrorHelpers(t *testing.T) {
	got := asciiCLI("ok\r\nline\t\xff\u4e2d")
	if got != "ok  line ??" {
		t.Fatalf("asciiCLI = %q", got)
	}
	for i := 0; i < len(usageText()); i++ {
		if usageText()[i] < 0x20 && usageText()[i] != '\n' || usageText()[i] > 0x7e {
			t.Fatal("usage contains non-ASCII")
		}
	}
}
