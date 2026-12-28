package ops

import (
	"os"
	"runtime"
	"strings"
)

type SystemExecutable string

const (
	SystemPing       SystemExecutable = "ping"
	SystemTraceroute SystemExecutable = "traceroute"
)

// ExecutableResolveOptions overrides host detection for fixed-path resolution tests.
type ExecutableResolveOptions struct {
	Platform   string
	Env        map[string]string
	FileExists func(string) bool
}

var (
	unixPingCandidates       = []string{"/usr/bin/ping", "/bin/ping", "/usr/sbin/ping", "/sbin/ping"}
	darwinPingCandidates     = []string{"/sbin/ping", "/usr/sbin/ping", "/usr/bin/ping", "/bin/ping"}
	unixTracerouteCandidates = []string{"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/sbin/traceroute"}
	darwinTraceCandidates    = []string{"/usr/sbin/traceroute", "/sbin/traceroute", "/usr/bin/traceroute", "/bin/traceroute"}
)

func platformName(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "":
		return runtime.GOOS
	case "win32", "windows":
		return "windows"
	default:
		return strings.ToLower(strings.TrimSpace(platform))
	}
}

func envValue(env map[string]string, names ...string) string {
	if env == nil {
		return ""
	}
	for _, name := range names {
		if value, ok := env[name]; ok {
			return value
		}
	}
	for _, name := range names {
		for key, value := range env {
			if strings.EqualFold(key, name) {
				return value
			}
		}
	}
	return ""
}

func isPOSIXAbsolute(value string) bool { return strings.HasPrefix(value, "/") }

func isWindowsAbsolute(value string) bool {
	if len(value) >= 3 && ((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')) && value[1] == ':' {
		return value[2] == '\\' || value[2] == '/'
	}
	if strings.HasPrefix(value, `\\`) || strings.HasPrefix(value, "//") {
		return len(value) > 2
	}
	return strings.HasPrefix(value, `\`) || strings.HasPrefix(value, "/")
}

func validDirectoryValue(value, fallback string) string {
	dir := strings.TrimSpace(value)
	if dir == "" || len(dir) > 260 || strings.ContainsAny(dir, "\x00\r\n") || !isWindowsAbsolute(dir) {
		return fallback
	}
	return dir
}

func windowsJoin(base string, parts ...string) string {
	result := strings.TrimRight(base, `\/`)
	for _, part := range parts {
		result += `\` + strings.Trim(part, `\/`)
	}
	if result == "" {
		return `\`
	}
	return result
}

// SystemExecutableCandidates returns ordered, fixed absolute locations; request input and PATH never contribute.
func SystemExecutableCandidates(name SystemExecutable, platform string, env map[string]string) []string {
	if platformName(platform) == "windows" {
		root := validDirectoryValue(envValue(env, "SystemRoot", "windir"), `C:\Windows`)
		fileName := "tracert.exe"
		if name == SystemPing {
			fileName = "ping.exe"
		}
		return []string{windowsJoin(root, "System32", fileName)}
	}
	darwin := platformName(platform) == "darwin"
	var candidates []string
	switch name {
	case SystemPing:
		if darwin {
			candidates = darwinPingCandidates
		} else {
			candidates = unixPingCandidates
		}
	case SystemTraceroute:
		if darwin {
			candidates = darwinTraceCandidates
		} else {
			candidates = unixTracerouteCandidates
		}
	}
	return append([]string(nil), candidates...)
}

func isAbsoluteFor(platform, value string) bool {
	if platformName(platform) == "windows" {
		return isWindowsAbsolute(value)
	}
	return isPOSIXAbsolute(value)
}

func resolveExecutable(candidates []string, platform string, fileExists func(string) bool) string {
	if fileExists == nil {
		fileExists = func(candidate string) bool {
			_, err := os.Stat(candidate)
			return err == nil
		}
	}
	for _, candidate := range candidates {
		if isAbsoluteFor(platform, candidate) && fileExists(candidate) {
			return candidate
		}
	}
	return ""
}

// ResolveSystemExecutable returns an existing fixed-path diagnostic binary, or "" when none exists.
func ResolveSystemExecutable(name SystemExecutable, options ExecutableResolveOptions) string {
	platform := platformName(options.Platform)
	return resolveExecutable(SystemExecutableCandidates(name, platform, options.Env), platform, options.FileExists)
}

var bareExecutablePattern = func(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	for _, r := range value {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

// ResolveTailscaleExecutable resolves the configured CLI without PATH lookup. An explicit
// absolute TAILSCALE_BIN is returned as-is; bare names only probe fixed system directories.
func ResolveTailscaleExecutable(configuredBin string, options ExecutableResolveOptions) string {
	if configuredBin == "" || len(configuredBin) > 260 || strings.ContainsAny(configuredBin, "\x00\r\n") {
		return ""
	}
	bin := strings.TrimSpace(configuredBin)
	if bin == "" {
		return ""
	}
	platform := platformName(options.Platform)
	if isAbsoluteFor(platform, bin) {
		return bin
	}
	if !bareExecutablePattern(bin) {
		return ""
	}
	var candidates []string
	switch platform {
	case "windows":
		fileName := bin
		if !strings.HasSuffix(strings.ToLower(fileName), ".exe") {
			fileName += ".exe"
		}
		root := validDirectoryValue(envValue(options.Env, "SystemRoot", "windir"), `C:\Windows`)
		programRoot := validDirectoryValue(envValue(options.Env, "ProgramFiles", "ProgramW6432"), `C:\Program Files`)
		candidates = []string{
			windowsJoin(root, "System32", fileName),
			windowsJoin(programRoot, "Tailscale", fileName),
		}
	case "darwin":
		for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
			candidates = append(candidates, dir+"/"+bin)
		}
	default:
		for _, dir := range []string{"/usr/bin", "/usr/local/bin", "/bin", "/usr/sbin", "/sbin", "/snap/bin"} {
			candidates = append(candidates, dir+"/"+bin)
		}
	}
	return resolveExecutable(candidates, platform, options.FileExists)
}
