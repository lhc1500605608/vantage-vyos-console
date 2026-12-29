package hostfacts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CommandOutcome is the captured result of one fixed-argv executable call.
// It mirrors the shape used by internal/ops so callers can adapt runners
// easily, while keeping this package dependency-free.
type CommandOutcome struct {
	Stdout           string
	Stderr           string
	ExitCode         int
	Missing          bool
	TimedOut         bool
	PermissionDenied bool
}

// Runner runs an absolute executable with a fixed argument list. It is
// injectable so every collector path can be tested without host binaries.
// Implementations must never invoke a shell.
type Runner interface {
	Run(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error)

// Run implements Runner.
func (f RunnerFunc) Run(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
	return f(ctx, executable, args, timeout)
}

// ExecRunner executes an absolute executable directly (exec.CommandContext,
// never through a shell) and captures bounded stdout/stderr.
type ExecRunner struct {
	// MaxOutputBytes overrides MaxCommandOutputBytes when > 0.
	MaxOutputBytes int
}

// Run implements Runner. Stdout beyond the cap cancels the command and returns
// an error; stderr is capped separately at 16 KiB for diagnostics only.
func (r ExecRunner) Run(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
	limit := r.MaxOutputBytes
	if limit <= 0 {
		limit = MaxCommandOutputBytes
	}
	runCtx, cancel := ctx, context.CancelFunc(func() {})
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	cmd := exec.CommandContext(runCtx, executable, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	stdout := &limitedBuffer{limit: limit}
	stderr := &limitedBuffer{limit: 16 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	outcome := CommandOutcome{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: -1,
	}
	if cmd.ProcessState != nil {
		outcome.ExitCode = cmd.ProcessState.ExitCode()
	}
	if stdout.overflow {
		cancel()
		return outcome, fmt.Errorf("%s: output exceeded %d bytes", filepath.Base(executable), limit)
	}
	if err == nil {
		outcome.ExitCode = 0
		return outcome, nil
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		outcome.Missing = true
	}
	if errors.Is(err, fs.ErrPermission) {
		outcome.PermissionDenied = true
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		outcome.TimedOut = true
	}
	return outcome, err
}

// limitedBuffer keeps at most limit bytes and records whether more arrived.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			b.overflow = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		b.buf.Write(p[:remaining])
		b.overflow = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// runFixed tries fixed absolute candidate executables in order until one is
// present. Missing binaries are skipped; the first executable that actually
// runs (even with a non-zero exit) determines the outcome. No user input is
// ever placed into the executable path or argv by this function.
func (c *Collector) runFixed(ctx context.Context, name string, candidates []string, args []string) (CommandOutcome, error) {
	var lastErr error
	for _, exe := range candidates {
		outcome, err := c.runner.Run(ctx, exe, args, c.timeout)
		if outcome.Missing {
			lastErr = err
			continue
		}
		return outcome, err
	}
	if lastErr == nil {
		lastErr = errors.New("no candidate executables configured")
	}
	_ = lastErr
	return CommandOutcome{ExitCode: -1, Missing: true}, fmt.Errorf("%s: %w", name, errExecutableNotFound)
}

var errExecutableNotFound = errors.New("executable not found")

// commandFailure describes why a command did not produce usable output, using
// only sanitized, bounded text. It returns "" when the call succeeded.
func commandFailure(name string, outcome CommandOutcome, err error) string {
	switch {
	case outcome.TimedOut:
		return name + ": timed out"
	case outcome.PermissionDenied:
		return name + ": permission denied"
	case outcome.Missing:
		return name + ": executable not found"
	case err != nil:
		if detail := sanitizeLine(outcome.Stderr, 200); detail != "" {
			return name + ": " + detail
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return name + ": timed out"
		}
		return name + ": " + sanitizeLine(err.Error(), 200)
	case outcome.ExitCode != 0:
		if detail := sanitizeLine(outcome.Stderr, 200); detail != "" {
			return fmt.Sprintf("%s: exit status %d: %s", name, outcome.ExitCode, detail)
		}
		return fmt.Sprintf("%s: exit status %d", name, outcome.ExitCode)
	}
	return ""
}

// sanitizeLine reduces arbitrary command output to one bounded printable line.
func sanitizeLine(text string, max int) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		text = text[:idx]
	}
	text = strings.TrimSpace(text)
	var b strings.Builder
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		if b.Len() >= max*4 {
			break
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > max {
		cut := max
		for cut > 0 && !utf8Start(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return strings.TrimSpace(out)
}

func utf8Start(b byte) bool { return b&0xc0 != 0x80 }

func appendError(errs []string, msg string) []string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return errs
	}
	if len(errs) >= 16 {
		return errs
	}
	return append(errs, msg)
}

// readFileLimited reads at most limit bytes from an fs.FS path. When the file
// is larger, the first limit bytes are returned with truncated=true.
func readFileLimited(fsys fs.FS, name string, limit int64) (data []byte, truncated bool, err error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.IsDir() {
		return nil, false, fmt.Errorf("%s is a directory", name)
	}
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 32<<10)
	for {
		n, rerr := f.Read(tmp)
		if n > 0 {
			remaining := limit - int64(len(buf))
			if int64(n) > remaining {
				buf = append(buf, tmp[:remaining]...)
				return buf, true, nil
			}
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return buf, false, nil
			}
			return buf, false, rerr
		}
	}
}

func fsErrorText(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "not found"
	}
	if errors.Is(err, fs.ErrPermission) {
		return "permission denied"
	}
	return sanitizeLine(err.Error(), 160)
}
