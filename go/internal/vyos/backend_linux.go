//go:build linux

package vyos

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultCommandTimeout = 30 * time.Second
	maxCaptureOutput      = 16 << 20
	maxDiagnosticOutput   = 64 << 10
)

type LinuxBackend struct {
	VbashPath string
	Timeout   time.Duration
}

type boundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	if b.buf.Len() >= b.limit {
		if original > 0 {
			b.truncated = true
		}
		return original, nil
	}
	remaining := b.limit - b.buf.Len()
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.buf.Write(p)
	return original, nil
}

func (b *boundedBuffer) Bytes() []byte { return b.buf.Bytes() }

// NewLinuxBackend returns a backend that only invokes the fixed VyOS vbash
// binary with scripts supplied on stdin. User values never become argv of a
// host shell and never appear in the process list.
func NewLinuxBackend(vbashPath string) Backend {
	if vbashPath == "" {
		vbashPath = "/usr/bin/vbash"
	}
	return &LinuxBackend{VbashPath: vbashPath, Timeout: defaultCommandTimeout}
}

func safeExecDetail(stderr []byte) string {
	detail := strings.Join(strings.Fields(string(stderr)), " ")
	if len(detail) > 320 {
		detail = detail[:320] + "..."
	}
	return detail
}

func (b *LinuxBackend) runVbash(parent context.Context, script string, stdoutLimit int) ([]byte, error) {
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.VbashPath, "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.WaitDelay = 2 * time.Second
	env := append([]string{}, os.Environ()...)
	hasPath := false
	for _, item := range env {
		if strings.HasPrefix(item, "PATH=") {
			hasPath = true
			break
		}
	}
	if !hasPath {
		env = append(env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/vyatta/sbin:/opt/vyatta/bin")
	}
	env = append(env, "LC_ALL=C", "TERM=dumb")
	cmd.Env = env
	stdout := &boundedBuffer{limit: stdoutLimit}
	stderr := &boundedBuffer{limit: maxDiagnosticOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("vyos command timed out after %s", timeout)
		}
		return nil, fmt.Errorf("vyos command cancelled: %w", ctx.Err())
	}
	if stdout.truncated {
		return nil, errors.New("vyos command output exceeded safety limit")
	}
	if err != nil {
		detail := safeExecDetail(stderr.Bytes())
		if detail == "" {
			return nil, fmt.Errorf("vyos command failed: %v", err)
		}
		return nil, fmt.Errorf("vyos command failed: %v: %s", err, detail)
	}
	return stdout.Bytes(), nil
}

func randomMarker() (string, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("random marker: %w", err)
	}
	return "__VANTAGE_CAPTURE_" + strings.ToUpper(hex.EncodeToString(nonce[:])) + "_", nil
}

func (b *LinuxBackend) Capture(ctx context.Context) (Snapshot, error) {
	marker, err := randomMarker()
	if err != nil {
		return Snapshot{}, err
	}
	output, err := b.runVbash(ctx, BuildCaptureAllScript(marker), maxCaptureOutput)
	if err != nil {
		return Snapshot{}, fmt.Errorf("capture running configuration: %w", err)
	}
	rawJSON, err := ExtractMarker(output, marker+"JSON_BEGIN", marker+"JSON_END")
	if err != nil {
		return Snapshot{}, fmt.Errorf("capture running configuration JSON: %w", err)
	}
	rawJSON = bytes.TrimSpace(rawJSON)
	fingerprint, err := FingerprintJSON(rawJSON)
	if err != nil {
		return Snapshot{}, err
	}
	commands, err := ExtractMarker(output, marker+"CMDS_BEGIN", marker+"CMDS_END")
	if err != nil {
		return Snapshot{}, fmt.Errorf("capture running configuration commands: %w", err)
	}
	commands = bytes.Trim(commands, "\r\n")
	if len(commands) > 0 {
		commands = append(commands, '\n')
	}
	native, err := ExtractMarker(output, marker+"NATIVE_BEGIN", marker+"NATIVE_END")
	if err != nil {
		return Snapshot{}, fmt.Errorf("capture native configuration for rollback: %w", err)
	}
	native = bytes.Trim(native, "\r\n")
	if len(native) == 0 {
		return Snapshot{}, errors.New("native configuration snapshot is empty")
	}
	native = append(native, '\n')
	return Snapshot{
		Fingerprint:  fingerprint,
		Commands:     append([]byte(nil), commands...),
		ConfigNative: append([]byte(nil), native...),
		ConfigJSON:   append([]byte(nil), rawJSON...),
		CapturedAt:   time.Now().UTC(),
	}, nil
}

// CaptureFingerprint implements FingerprintCapturer by reading only the running
// configuration JSON without invoking `show configuration commands` or
// `save /dev/stdout`.
func (b *LinuxBackend) CaptureFingerprint(ctx context.Context) (string, error) {
	marker, err := randomMarker()
	if err != nil {
		return "", err
	}
	output, err := b.runVbash(ctx, BuildCaptureFingerprintScript(marker), maxCaptureOutput)
	if err != nil {
		return "", fmt.Errorf("capture running configuration fingerprint: %w", err)
	}
	rawJSON, err := ExtractMarker(output, marker+"JSON_BEGIN", marker+"JSON_END")
	if err != nil {
		return "", fmt.Errorf("capture running configuration JSON: %w", err)
	}
	return FingerprintJSON(bytes.TrimSpace(rawJSON))
}

func (b *LinuxBackend) Apply(ctx context.Context, changes []Change, confirmMinutes int) error {
	script, err := BuildApplyScript(changes, confirmMinutes)
	if err != nil {
		return err
	}
	if _, err := b.runVbash(ctx, script, maxDiagnosticOutput); err != nil {
		return fmt.Errorf("apply configuration with commit-confirm: %w", err)
	}
	return nil
}

func (b *LinuxBackend) Confirm(ctx context.Context) error {
	if _, err := b.runVbash(ctx, BuildConfirmScript(), maxDiagnosticOutput); err != nil {
		return fmt.Errorf("confirm pending commit: %w", err)
	}
	return nil
}

func (b *LinuxBackend) Save(ctx context.Context) error {
	if _, err := b.runVbash(ctx, BuildSaveScript(), maxDiagnosticOutput); err != nil {
		return fmt.Errorf("save configuration: %w", err)
	}
	return nil
}

func (b *LinuxBackend) LoadCommit(ctx context.Context, snapshotPath string) error {
	if snapshotPath == "" || strings.ContainsAny(snapshotPath, "\r\n\x00") {
		return errors.New("invalid snapshot path")
	}
	if _, err := b.runVbash(ctx, BuildLoadCommitScript(snapshotPath), maxDiagnosticOutput); err != nil {
		return fmt.Errorf("load and commit snapshot: %w", err)
	}
	return nil
}
