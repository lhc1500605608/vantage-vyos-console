// Package upgrade implements safe version checking, verified release bundle
// validation, and guardd-delegated atomic self-upgrades for Vantage.
package upgrade

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"vantage/internal/ipc"
)

const (
	MaxBundleBytes       = 80 << 20  // 80 MiB compressed tarball limit
	MaxUncompressedBytes = 160 << 20 // 160 MiB total extracted limit
	MaxBundleFiles       = 2000
)

var (
	bundleNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,120}\.tar\.gz$`)
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	repoNamePattern   = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

// GuardApplyRequest aliases the IPC self-upgrade request payload.
type GuardApplyRequest = ipc.SelfUpgradeRequest

// GuardApplyResult aliases the IPC self-upgrade result payload.
type GuardApplyResult = ipc.SelfUpgradeResult

// ReleaseInfo describes the latest available release on GitHub.
type ReleaseInfo struct {
	Tag             string `json:"tag"`
	Name            string `json:"name"`
	PublishedAt     string `json:"publishedAt,omitempty"`
	HTMLURL         string `json:"htmlUrl"`
	Notes           string `json:"notes,omitempty"`
	AssetName       string `json:"assetName,omitempty"`
	AssetURL        string `json:"assetUrl,omitempty"`
	AssetSize       int64  `json:"assetSize,omitempty"`
	SHA256URL       string `json:"sha256Url,omitempty"`
	SHA256Available bool   `json:"sha256Available"`
}

// ValidateBundleName ensures a staged bundle filename is a safe single-segment .tar.gz name.
func ValidateBundleName(name string) error {
	if !bundleNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return errors.New("invalid upgrade bundle filename")
	}
	return nil
}

// ValidateSHA256 ensures a hex-encoded SHA-256 digest is strictly 64 hex chars.
func ValidateSHA256(digest string) error {
	if !sha256HexPattern.MatchString(strings.TrimSpace(digest)) {
		return errors.New("invalid SHA-256 checksum format")
	}
	return nil
}

// ValidateAllowedReleaseURL restricts online upgrade downloads strictly to
// GitHub Release download endpoints for the configured repository.
func ValidateAllowedReleaseURL(rawURL, repo string) error {
	if !repoNamePattern.MatchString(repo) {
		return errors.New("invalid release repository identifier")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid release URL: %w", err)
	}
	if u.Scheme != "https" || u.User != nil {
		return errors.New("release URL must use HTTPS without embedded credentials")
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "github.com":
		wantPrefix := "/" + strings.ToLower(repo) + "/releases/download/"
		if !strings.HasPrefix(strings.ToLower(u.Path), wantPrefix) {
			return errors.New("github.com release URL does not belong to configured repository")
		}
		return nil
	case "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return nil
	default:
		return fmt.Errorf("release download host %q is not in the GitHub allowlist", host)
	}
}

// CompareSemver compares two semantic versions (e.g. "v0.3.0-dev" vs "v0.3.0").
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
func CompareSemver(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa.nums[i] < pb.nums[i] {
			return -1
		}
		if pa.nums[i] > pb.nums[i] {
			return 1
		}
	}
	// Release > prerelease (e.g. 0.3.0 > 0.3.0-dev)
	if pa.pre != "" && pb.pre == "" {
		return -1
	}
	if pa.pre == "" && pb.pre != "" {
		return 1
	}
	if pa.pre < pb.pre {
		return -1
	}
	if pa.pre > pb.pre {
		return 1
	}
	return 0
}

type semver struct {
	nums [3]int
	pre  string
}

func parseSemver(raw string) semver {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var out semver
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		out.pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil && n >= 0 {
			out.nums[i] = n
		}
	}
	return out
}

// FileSHA256 computes the lowercase hex SHA-256 of a regular file within maxBytes.
func FileSHA256(filePath string, maxBytes int64) (string, int64, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, errors.New("bundle must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > maxBytes {
		return "", 0, fmt.Errorf("bundle size %d out of bounds (1..%d)", info.Size(), maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxBytes {
		return "", 0, errors.New("bundle exceeds maximum size limit")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ParseSHA256Sums extracts the expected SHA-256 hex digest for targetName from a SHA256SUMS file.
func ParseSHA256Sums(content, targetName string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if name == targetName && sha256HexPattern.MatchString(sum) {
			return sum, true
		}
	}
	return "", false
}

// isAllowedBundleEntry checks whether a cleaned tar path is permitted for extraction.
// Returns (extract, allowed). Non-extracted metadata files (like install scripts) are
// harmlessly skipped; anything outside known paths is rejected.
func isAllowedBundleEntry(clean string) (extract bool, allowed bool) {
	switch clean {
	case "bin/vantage-api", "bin/vantage-guardd", "bin/vantage-ctl", "VERSION":
		return true, true
	case "systemd/vantage-api.service", "systemd/vantage-guardd.service":
		return true, true
	case "install-on-vyos.sh", "vantage-deploy.sh", "env/api.env.example", "env/guardd.env.example":
		return false, true
	}
	if strings.HasPrefix(clean, "web/") && len(clean) > len("web/") {
		return true, true
	}
	return false, false
}

// ExtractAndValidateBundle safely extracts only allowlisted Vantage upgrade files
// (bin/*, web/*, systemd/*, VERSION) from a .tar.gz archive into destDir.
func ExtractAndValidateBundle(bundlePath, destDir string) error {
	f, err := os.Open(bundlePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(io.LimitReader(f, MaxBundleBytes+1))
	if err != nil {
		return fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalWritten int64
	fileCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar stream: %w", err)
		}
		fileCount++
		if fileCount > MaxBundleFiles {
			return errors.New("archive exceeds maximum entry count")
		}
		rawName := strings.TrimPrefix(hdr.Name, "./")
		if rawName == "" || rawName == "." {
			continue
		}
		if strings.HasPrefix(rawName, "/") || strings.Contains(rawName, "\\") {
			return fmt.Errorf("illegal archive path %q", hdr.Name)
		}
		clean := path.Clean(rawName)
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return fmt.Errorf("path traversal detected in archive entry %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsupported archive entry type for %q (symlinks/devices are forbidden)", clean)
		}
		if hdr.Size < 0 || hdr.Size > MaxUncompressedBytes {
			return fmt.Errorf("archive entry %q has invalid size %d", clean, hdr.Size)
		}
		extract, allowed := isAllowedBundleEntry(clean)
		if !allowed {
			return fmt.Errorf("unexpected file in upgrade archive: %q", clean)
		}
		if !extract {
			continue
		}
		totalWritten += hdr.Size
		if totalWritten > MaxUncompressedBytes {
			return errors.New("archive exceeds maximum uncompressed size limit")
		}

		target := filepath.Join(destDir, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(clean, "bin/") {
			mode = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		written, copyErr := io.Copy(out, io.LimitReader(tr, hdr.Size+1))
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if written != hdr.Size {
			return fmt.Errorf("truncated archive entry %q", clean)
		}
	}

	// Verify all required release artifacts are present.
	for _, req := range []string{"bin/vantage-api", "bin/vantage-guardd", "bin/vantage-ctl", "web/index.html"} {
		st, err := os.Stat(filepath.Join(destDir, filepath.FromSlash(req)))
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return fmt.Errorf("upgrade bundle missing required file %s", req)
		}
	}
	return nil
}
