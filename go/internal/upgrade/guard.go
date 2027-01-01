package upgrade

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"vantage/internal/rescue"
	"vantage/internal/version"
)

// GuardOptions configures the privileged guardd self-upgrade applier.
type GuardOptions struct {
	BaseDir          string
	StagingDir       string
	SkipBinaryVerify bool
	ScheduleRestart  func() error
}

// DefaultGuardOptions returns the production VyOS paths under /config/vantage.
func DefaultGuardOptions() GuardOptions {
	base := strings.TrimSpace(os.Getenv("VANTAGE_UPGRADE_BASE_DIR"))
	if base == "" {
		base = "/config/vantage"
	}
	staging := strings.TrimSpace(os.Getenv("VANTAGE_UPGRADE_STAGING_DIR"))
	if staging == "" {
		staging = filepath.Join(base, "data", "upgrade-staging")
	}
	return GuardOptions{
		BaseDir:    base,
		StagingDir: staging,
		ScheduleRestart: func() error {
			// Restart vantage-api first, then vantage-guardd, delayed slightly so
			// the IPC and HTTP 200 responses flush cleanly to the browser.
			if err := rescue.ScheduleRestart("vantage-api", 1500*time.Millisecond); err != nil {
				return err
			}
			return rescue.ScheduleRestart("vantage-guardd", 2500*time.Millisecond)
		},
	}
}

// ApplyFromGuardd validates a pre-staged upgrade bundle, snapshots the current
// binaries/web UI for rollback, atomically swaps in the new release, and
// schedules service restarts.
func ApplyFromGuardd(ctx context.Context, opts GuardOptions, req *GuardApplyRequest) (*GuardApplyResult, error) {
	if req == nil {
		return nil, errors.New("upgrade request payload is required")
	}
	if err := ValidateBundleName(req.BundleName); err != nil {
		return nil, err
	}
	if err := ValidateSHA256(req.ExpectedSHA256); err != nil {
		return nil, err
	}

	bundlePath := filepath.Join(opts.StagingDir, req.BundleName)
	actualSHA, _, err := FileSHA256(bundlePath, MaxBundleBytes)
	if err != nil {
		return nil, fmt.Errorf("staged bundle unreadable: %w", err)
	}
	wantSHA := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(wantSHA)) != 1 {
		return nil, errors.New("staged bundle SHA-256 verification failed")
	}

	ts := time.Now().UTC().Format("20060102T150405Z")
	stageDir := filepath.Join(opts.BaseDir, ".upgrade-next-"+ts)
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, fmt.Errorf("create upgrade extract dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(stageDir)
		_ = os.Remove(bundlePath)
	}()

	if err := ExtractAndValidateBundle(bundlePath, stageDir); err != nil {
		return nil, fmt.Errorf("bundle validation failed: %w", err)
	}

	if !opts.SkipBinaryVerify {
		for _, bin := range []string{"vantage-api", "vantage-guardd"} {
			vCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			cmd := exec.CommandContext(vCtx, filepath.Join(stageDir, "bin", bin), "--version")
			out, runErr := cmd.CombinedOutput()
			cancel()
			if runErr != nil {
				return nil, fmt.Errorf("new %s failed --version smoke test: %v (%s)", bin, runErr, strings.TrimSpace(string(out)))
			}
		}
	}

	appliedVersion := strings.TrimSpace(req.TargetVersion)
	if rawVer, err := os.ReadFile(filepath.Join(stageDir, "VERSION")); err == nil {
		if trimmed := strings.TrimSpace(string(rawVer)); trimmed != "" {
			appliedVersion = trimmed
		}
	}

	// Capture rollback snapshot before modifying /config/vantage/bin or /config/vantage/web.
	rollbackDir := filepath.Join(opts.BaseDir, "rollback", "pre-"+ts)
	if err := snapshotCurrentInstall(opts.BaseDir, rollbackDir); err != nil {
		return nil, fmt.Errorf("create rollback snapshot: %w", err)
	}
	_ = os.Remove(filepath.Join(opts.BaseDir, "rollback", "latest"))
	_ = os.Symlink(rollbackDir, filepath.Join(opts.BaseDir, "rollback", "latest"))

	// Atomically swap binaries on the same filesystem.
	binDir := filepath.Join(opts.BaseDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, err
	}
	for _, bin := range []string{"vantage-api", "vantage-guardd", "vantage-ctl"} {
		src := filepath.Join(stageDir, "bin", bin)
		tmpDst := filepath.Join(binDir, bin+".next")
		finalDst := filepath.Join(binDir, bin)
		if err := copyFileAtomic(src, tmpDst, 0o755); err != nil {
			return nil, fmt.Errorf("stage binary %s: %w", bin, err)
		}
		if err := os.Rename(tmpDst, finalDst); err != nil {
			return nil, fmt.Errorf("swap binary %s: %w", bin, err)
		}
	}

	// Atomically swap static web assets.
	webNext := filepath.Join(opts.BaseDir, "web.next")
	webCur := filepath.Join(opts.BaseDir, "web")
	webPrev := filepath.Join(opts.BaseDir, "web.prev")
	_ = os.RemoveAll(webNext)
	_ = os.RemoveAll(webPrev)
	if err := copyDirTree(filepath.Join(stageDir, "web"), webNext); err != nil {
		return nil, fmt.Errorf("stage web assets: %w", err)
	}
	if _, err := os.Stat(webCur); err == nil {
		if err := os.Rename(webCur, webPrev); err != nil {
			return nil, fmt.Errorf("rotate old web assets: %w", err)
		}
	}
	if err := os.Rename(webNext, webCur); err != nil {
		_ = os.Rename(webPrev, webCur)
		return nil, fmt.Errorf("activate new web assets: %w", err)
	}
	_ = os.RemoveAll(webPrev)

	restarted := false
	if opts.ScheduleRestart != nil {
		if err := opts.ScheduleRestart(); err != nil {
			return nil, fmt.Errorf("binaries swapped but failed to schedule service restart: %w", err)
		}
		restarted = true
	}

	return &GuardApplyResult{
		AppliedVersion:   appliedVersion,
		PreviousVersion:  version.Version,
		RollbackSnapshot: filepath.Base(rollbackDir),
		RestartScheduled: restarted,
		Message:          "新版本已校验并原子替换，服务将在 2 秒内自动重启。",
	}, nil
}

func snapshotCurrentInstall(baseDir, snapDir string) error {
	if err := os.MkdirAll(filepath.Join(snapDir, "bin"), 0o700); err != nil {
		return err
	}
	for _, bin := range []string{"vantage-api", "vantage-guardd", "vantage-ctl"} {
		src := filepath.Join(baseDir, "bin", bin)
		if info, err := os.Stat(src); err == nil && info.Mode().IsRegular() {
			if err := copyFileAtomic(src, filepath.Join(snapDir, "bin", bin), 0o755); err != nil {
				return err
			}
		}
	}
	webCur := filepath.Join(baseDir, "web")
	if info, err := os.Stat(webCur); err == nil && info.IsDir() {
		if err := copyDirTree(webCur, filepath.Join(snapDir, "web")); err != nil {
			return err
		}
	}
	return nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func copyDirTree(srcRoot, dstRoot string) error {
	return filepath.Walk(srcRoot, func(srcPath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, srcPath)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dstRoot, rel)
		if info.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		return copyFileAtomic(srcPath, dstPath, 0o644)
	})
}
