// Package version exposes build-time version metadata injected via -ldflags.
package version

import (
	"fmt"
	"runtime"
	"strings"
)

var (
	// Version is the semantic release version (e.g. "v0.3.0"), overridden via -ldflags.
	Version = "v0.3.0-dev"
	// Commit is the short git commit SHA, overridden via -ldflags.
	Commit = "unknown"
	// BuildTime is the UTC RFC3339 build timestamp, overridden via -ldflags.
	BuildTime = "unknown"
	// Repo is the GitHub repository used for release checks and CLI/WebUI upgrades.
	Repo = "lhc1500605608/vantage-vyos-console"
)

// BuildInfo describes the running binary build.
type BuildInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"buildTime"`
	GoVersion string `json:"goVersion"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Repo      string `json:"repo"`
}

// Info returns a snapshot of the current build metadata.
func Info() BuildInfo {
	return BuildInfo{
		Version:   strings.TrimSpace(Version),
		Commit:    strings.TrimSpace(Commit),
		BuildTime: strings.TrimSpace(BuildTime),
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Repo:      strings.TrimSpace(Repo),
	}
}

// String formats a concise human-readable version banner.
func String(binary string) string {
	info := Info()
	if info.Commit != "" && info.Commit != "unknown" {
		return fmt.Sprintf("%s %s (%s, %s)", binary, info.Version, info.Commit, info.BuildTime)
	}
	return fmt.Sprintf("%s %s", binary, info.Version)
}
