package upgrade

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestTarGz(t *testing.T, dest string, files map[string]string, symlinkName string) {
	t.Helper()
	f, err := os.Create(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(body)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if symlinkName != "" {
		hdr := &tar.Header{
			Name:     symlinkName,
			Typeflag: tar.TypeSymlink,
			Linkname: "/etc/passwd",
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCompareSemverAndURLAllowlist(t *testing.T) {
	if CompareSemver("v0.3.0-dev", "v0.3.0") >= 0 {
		t.Fatalf("expected v0.3.0-dev < v0.3.0")
	}
	if CompareSemver("v0.3.0", "v0.3.1") >= 0 {
		t.Fatalf("expected v0.3.0 < v0.3.1")
	}
	if CompareSemver("v0.3.1", "v0.3.1") != 0 {
		t.Fatalf("expected v0.3.1 == v0.3.1")
	}
	if CompareSemver("v1.0.0", "v0.9.9") <= 0 {
		t.Fatalf("expected v1.0.0 > v0.9.9")
	}

	repo := "lhc1500605608/vantage-vyos-console"
	good := []string{
		"https://github.com/lhc1500605608/vantage-vyos-console/releases/download/v0.3.0/vantage-vyos-console-v0.3.0-linux-amd64.tar.gz",
		"https://objects.githubusercontent.com/github-production-release-asset-123/test.tar.gz",
	}
	for _, u := range good {
		if err := ValidateAllowedReleaseURL(u, repo); err != nil {
			t.Fatalf("valid URL %q rejected: %v", u, err)
		}
	}
	bad := []string{
		"http://github.com/lhc1500605608/vantage-vyos-console/releases/download/v0.3.0/a.tar.gz",
		"https://github.com/other/repo/releases/download/v0.3.0/a.tar.gz",
		"https://169.254.169.254/latest/meta-data",
		"https://evil.example/vantage.tar.gz",
	}
	for _, u := range bad {
		if err := ValidateAllowedReleaseURL(u, repo); err == nil {
			t.Fatalf("malicious URL %q unexpectedly allowed", u)
		}
	}
}

func TestExtractRejectsTraversalAndSymlinks(t *testing.T) {
	tmp := t.TempDir()

	trav := filepath.Join(tmp, "traversal.tar.gz")
	buildTestTarGz(t, trav, map[string]string{"../evil.txt": "pwn"}, "")
	if err := ExtractAndValidateBundle(trav, filepath.Join(tmp, "out1")); err == nil {
		t.Fatalf("path traversal archive should be rejected")
	}

	sym := filepath.Join(tmp, "symlink.tar.gz")
	buildTestTarGz(t, sym, map[string]string{"web/index.html": "<html/>"}, "web/link")
	if err := ExtractAndValidateBundle(sym, filepath.Join(tmp, "out2")); err == nil {
		t.Fatalf("symlink archive should be rejected")
	}

	extra := filepath.Join(tmp, "unexpected.tar.gz")
	buildTestTarGz(t, extra, map[string]string{"etc/cron.d/evil": "* * * * * root id"}, "")
	if err := ExtractAndValidateBundle(extra, filepath.Join(tmp, "out3")); err == nil {
		t.Fatalf("unexpected file archive should be rejected")
	}
}

func TestApplyFromGuarddAtomicSwapAndRollbackSnapshot(t *testing.T) {
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "vantage")
	stagingDir := filepath.Join(baseDir, "data", "upgrade-staging")
	if err := os.MkdirAll(filepath.Join(baseDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Seed existing installation
	_ = os.WriteFile(filepath.Join(baseDir, "bin", "vantage-api"), []byte("old-api"), 0o755)
	_ = os.WriteFile(filepath.Join(baseDir, "web", "index.html"), []byte("old-web"), 0o644)

	bundleName := "vantage-vyos-console-v0.4.0-linux-amd64.tar.gz"
	bundlePath := filepath.Join(stagingDir, bundleName)
	buildTestTarGz(t, bundlePath, map[string]string{
		"bin/vantage-api":    "new-api-v0.4.0",
		"bin/vantage-guardd": "new-guardd-v0.4.0",
		"bin/vantage-ctl":    "new-ctl-v0.4.0",
		"web/index.html":     "<html>v0.4.0</html>",
		"VERSION":            "v0.4.0\n",
	}, "")

	digest, _, err := FileSHA256(bundlePath, MaxBundleBytes)
	if err != nil {
		t.Fatal(err)
	}

	restarted := false
	opts := GuardOptions{
		BaseDir:          baseDir,
		StagingDir:       stagingDir,
		SkipBinaryVerify: true,
		ScheduleRestart: func() error {
			restarted = true
			return nil
		},
	}

	// Wrong SHA256 must fail without modifying existing install.
	if _, err := ApplyFromGuardd(context.Background(), opts, &GuardApplyRequest{
		BundleName:     bundleName,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); err == nil {
		t.Fatalf("expected SHA256 mismatch error")
	}

	res, err := ApplyFromGuardd(context.Background(), opts, &GuardApplyRequest{
		BundleName:     bundleName,
		ExpectedSHA256: digest,
		TargetVersion:  "v0.4.0",
	})
	if err != nil {
		t.Fatalf("ApplyFromGuardd failed: %v", err)
	}
	if !restarted || !res.RestartScheduled {
		t.Fatalf("expected restart to be scheduled")
	}
	if res.AppliedVersion != "v0.4.0" {
		t.Fatalf("expected appliedVersion v0.4.0, got %q", res.AppliedVersion)
	}
	gotAPI, _ := os.ReadFile(filepath.Join(baseDir, "bin", "vantage-api"))
	if string(gotAPI) != "new-api-v0.4.0" {
		t.Fatalf("vantage-api was not swapped: %q", string(gotAPI))
	}
	gotWeb, _ := os.ReadFile(filepath.Join(baseDir, "web", "index.html"))
	if string(gotWeb) != "<html>v0.4.0</html>" {
		t.Fatalf("web/index.html was not swapped: %q", string(gotWeb))
	}
	// Rollback snapshot should preserve old files.
	snapAPI, err := os.ReadFile(filepath.Join(baseDir, "rollback", res.RollbackSnapshot, "bin", "vantage-api"))
	if err != nil || string(snapAPI) != "old-api" {
		t.Fatalf("rollback snapshot missing old binary: err=%v content=%q", err, string(snapAPI))
	}
}
