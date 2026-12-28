package ops

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"time"
)

// CommandOutcome is the captured result of one fixed-argv executable invocation.
type CommandOutcome struct {
	Stdout           string
	Stderr           string
	ExitCode         int
	Missing          bool
	TimedOut         bool
	PermissionDenied bool
}

// CommandRunner is injectable so live probes can be tested without host binaries.
type CommandRunner interface {
	Run(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error)
}

type CommandRunnerFunc func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error)

func (f CommandRunnerFunc) Run(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
	return f(ctx, executable, args, timeout)
}

// ExecRunner executes an absolute executable directly, never through a shell.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
	runCtx, cancel := ctx, context.CancelFunc(func() {})
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	cmd := exec.CommandContext(runCtx, executable, args...)
	configureCommand(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	outcome := CommandOutcome{
		Stdout:   decodeNativeOutput(stdout.Bytes()),
		Stderr:   decodeNativeOutput(stderr.Bytes()),
		ExitCode: -1,
	}
	if cmd.ProcessState != nil {
		outcome.ExitCode = cmd.ProcessState.ExitCode()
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
