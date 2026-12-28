package ops

import (
	"reflect"
	"strings"
	"testing"
)

func TestSystemExecutableCandidatesFixedAbsolute(t *testing.T) {
	seenPing := []string{}
	ping := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{
		Platform: "win32",
		Env:      map[string]string{"SystemRoot": `D:\WinRoot`, "windir": `E:\Ignored`},
		FileExists: func(candidate string) bool {
			seenPing = append(seenPing, candidate)
			return candidate == `D:\WinRoot\System32\ping.exe`
		},
	})
	if ping != `D:\WinRoot\System32\ping.exe` {
		t.Fatalf("ping = %q", ping)
	}
	if !reflect.DeepEqual(seenPing, []string{`D:\WinRoot\System32\ping.exe`}) {
		t.Fatalf("seenPing = %q", seenPing)
	}

	seenTracert := []string{}
	tracert := ResolveSystemExecutable(SystemTraceroute, ExecutableResolveOptions{
		Platform: "win32",
		Env:      map[string]string{"windir": `E:\WindowsNT`},
		FileExists: func(candidate string) bool {
			seenTracert = append(seenTracert, candidate)
			return true
		},
	})
	if tracert != `E:\WindowsNT\System32\tracert.exe` || len(seenTracert) != 1 {
		t.Fatalf("tracert=%q seen=%q", tracert, seenTracert)
	}

	if got := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{Platform: "win32", Env: map[string]string{}, FileExists: func(string) bool { return true }}); got != `C:\Windows\System32\ping.exe` {
		t.Fatalf("windows fallback = %q", got)
	}
	if got := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{Platform: "win32", Env: map[string]string{"systemroot": `F:\Lower`}, FileExists: func(string) bool { return true }}); got != `F:\Lower\System32\ping.exe` {
		t.Fatalf("lowercase environment lookup = %q", got)
	}
	if got := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{Platform: "win32", Env: map[string]string{"SystemRoot": "relative", "windir": "also-relative"}, FileExists: func(string) bool { return true }}); got != `C:\Windows\System32\ping.exe` {
		t.Fatalf("relative root must fall back: %q", got)
	}
	if got := ResolveSystemExecutable(SystemTraceroute, ExecutableResolveOptions{Platform: "win32", Env: map[string]string{}, FileExists: func(string) bool { return false }}); got != "" {
		t.Fatalf("missing windows traceroute = %q", got)
	}
}

func TestSystemExecutableCandidatesUnixOrder(t *testing.T) {
	if got := SystemExecutableCandidates(SystemPing, "linux", nil); !reflect.DeepEqual(got, []string{"/usr/bin/ping", "/bin/ping", "/usr/sbin/ping", "/sbin/ping"}) {
		t.Fatalf("linux ping candidates = %q", got)
	}
	if got := SystemExecutableCandidates(SystemTraceroute, "linux", nil); !reflect.DeepEqual(got, []string{"/usr/bin/traceroute", "/usr/sbin/traceroute", "/bin/traceroute", "/sbin/traceroute"}) {
		t.Fatalf("linux traceroute candidates = %q", got)
	}
	if got := SystemExecutableCandidates(SystemPing, "darwin", nil); got[0] != "/sbin/ping" {
		t.Fatalf("darwin ping candidates = %q", got)
	}
	if got := SystemExecutableCandidates(SystemTraceroute, "darwin", nil); got[0] != "/usr/sbin/traceroute" {
		t.Fatalf("darwin traceroute candidates = %q", got)
	}
	seen := []string{}
	path := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{
		Platform: "linux", Env: map[string]string{},
		FileExists: func(candidate string) bool {
			seen = append(seen, candidate)
			return candidate == "/usr/bin/ping" || candidate == "/bin/ping"
		},
	})
	if path != "/usr/bin/ping" || !reflect.DeepEqual(seen, []string{"/usr/bin/ping"}) {
		t.Fatalf("linux ping path=%q seen=%q", path, seen)
	}
	seen = nil
	path = ResolveSystemExecutable(SystemTraceroute, ExecutableResolveOptions{
		Platform: "linux", Env: map[string]string{},
		FileExists: func(candidate string) bool {
			seen = append(seen, candidate)
			return candidate == "/usr/sbin/traceroute"
		},
	})
	if path != "/usr/sbin/traceroute" || !reflect.DeepEqual(seen, []string{"/usr/bin/traceroute", "/usr/sbin/traceroute"}) {
		t.Fatalf("linux traceroute path=%q seen=%q", path, seen)
	}
	if got := ResolveSystemExecutable(SystemPing, ExecutableResolveOptions{Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return false }}); got != "" {
		t.Fatalf("missing linux ping = %q", got)
	}
}

func TestTailscaleExecutableFixedDirectories(t *testing.T) {
	seenLinux := []string{}
	bin := ResolveTailscaleExecutable("tailscale", ExecutableResolveOptions{
		Platform: "linux", Env: map[string]string{},
		FileExists: func(candidate string) bool {
			seenLinux = append(seenLinux, candidate)
			return candidate == "/bin/tailscale"
		},
	})
	if bin != "/bin/tailscale" || !reflect.DeepEqual(seenLinux, []string{"/usr/bin/tailscale", "/usr/local/bin/tailscale", "/bin/tailscale"}) {
		t.Fatalf("bin=%q seen=%q", bin, seenLinux)
	}

	localBin := ""
	preferred := ResolveTailscaleExecutable("tailscale", ExecutableResolveOptions{
		Platform: "linux", Env: map[string]string{"PATH": "/tmp/evil:/usr/local/bin"},
		FileExists: func(candidate string) bool {
			localBin += candidate
			return candidate == "/usr/local/bin/tailscale"
		},
	})
	if preferred != "/usr/local/bin/tailscale" || localBin != "/usr/bin/tailscale/usr/local/bin/tailscale" {
		t.Fatalf("preferred=%q probes=%q", preferred, localBin)
	}
	if got := ResolveTailscaleExecutable("tailscale", ExecutableResolveOptions{Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return false }}); got != "" {
		t.Fatalf("missing tailscale = %q", got)
	}

	seenCustom := []string{}
	custom := ResolveTailscaleExecutable("tailscale-custom", ExecutableResolveOptions{
		Platform: "linux", Env: map[string]string{},
		FileExists: func(candidate string) bool {
			seenCustom = append(seenCustom, candidate)
			return candidate == "/usr/local/bin/tailscale-custom"
		},
	})
	if custom != "/usr/local/bin/tailscale-custom" || !reflect.DeepEqual(seenCustom, []string{"/usr/bin/tailscale-custom", "/usr/local/bin/tailscale-custom"}) {
		t.Fatalf("custom=%q seen=%q", custom, seenCustom)
	}

	seenWindows := []string{}
	fromProgramFiles := ResolveTailscaleExecutable("tailscale", ExecutableResolveOptions{
		Platform: "win32", Env: map[string]string{"SystemRoot": `D:\Windows`, "ProgramFiles": `D:\Apps`},
		FileExists: func(candidate string) bool {
			seenWindows = append(seenWindows, candidate)
			return candidate == `D:\Apps\Tailscale\tailscale.exe`
		},
	})
	if fromProgramFiles != `D:\Apps\Tailscale\tailscale.exe` || !reflect.DeepEqual(seenWindows, []string{`D:\Windows\System32\tailscale.exe`, `D:\Apps\Tailscale\tailscale.exe`}) {
		t.Fatalf("windows path=%q seen=%q", fromProgramFiles, seenWindows)
	}
	renamed := ResolveTailscaleExecutable("my-tailscale", ExecutableResolveOptions{
		Platform: "win32", Env: map[string]string{"windir": `E:\WinNT`},
		FileExists: func(candidate string) bool { return candidate == `E:\WinNT\System32\my-tailscale.exe` },
	})
	if renamed != `E:\WinNT\System32\my-tailscale.exe` {
		t.Fatalf("renamed = %q", renamed)
	}
	alreadyExe := ResolveTailscaleExecutable("tailscale.exe", ExecutableResolveOptions{
		Platform: "windows", Env: map[string]string{},
		FileExists: func(candidate string) bool { return candidate == `C:\Program Files\Tailscale\tailscale.exe` },
	})
	if alreadyExe != `C:\Program Files\Tailscale\tailscale.exe` {
		t.Fatalf("tailscale.exe resolution = %q", alreadyExe)
	}
}

func TestTailscaleExecutableAbsoluteOverridesAndRejections(t *testing.T) {
	overrides := []struct {
		platform string
		expected string
	}{
		{"linux", "/opt/tailscale/bin/tailscale"},
		{"darwin", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"},
		{"win32", `C:\Program Files\Tailscale\tailscale.exe`},
		{"win32", `\\server\share\tailscale.exe`},
	}
	for _, tc := range overrides {
		probed := 0
		got := ResolveTailscaleExecutable(tc.expected, ExecutableResolveOptions{
			Platform: tc.platform, Env: map[string]string{},
			FileExists: func(string) bool { probed++; return false },
		})
		if got != tc.expected || probed != 0 {
			t.Errorf("absolute override %q (%s) = %q with %d probes", tc.expected, tc.platform, got, probed)
		}
	}
	if trimmed := ResolveTailscaleExecutable(" /opt/tailscale/bin/tailscale ", ExecutableResolveOptions{Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { t.Fatal("absolute must not probe"); return false }}); trimmed != "/opt/tailscale/bin/tailscale" {
		t.Fatalf("trimmed absolute = %q", trimmed)
	}
	invalid := []string{
		"", "   ", ".", "..", "./tailscale", "../bin/tailscale", "bin/tailscale", `bin\tailscale`,
		`.\tailscale`, `..\tailscale`, "C:tailscale", "tailscale\x00", "tailscale\n", "tailscale\r",
		strings.Repeat("a", 261), "/usr/bin/tailscale\x00",
	}
	for _, platform := range []string{"linux", "win32"} {
		probed := 0
		for _, value := range invalid {
			got := ResolveTailscaleExecutable(value, ExecutableResolveOptions{
				Platform: platform, Env: map[string]string{},
				FileExists: func(string) bool { probed++; return true },
			})
			if got != "" {
				t.Errorf("ResolveTailscaleExecutable(%q, %s) = %q, want empty", value, platform, got)
			}
		}
		if probed != 0 {
			t.Errorf("platform %s probed filesystem %d times for invalid names", platform, probed)
		}
	}
	for _, value := range []string{"./tailscale", `..\tailscale`, `sub\tailscale.exe`, "C:tailscale.exe", ".", ".."} {
		if got := ResolveTailscaleExecutable(value, ExecutableResolveOptions{Platform: "win32", Env: map[string]string{}, FileExists: func(string) bool { return true }}); got != "" {
			t.Errorf("win32 relative %q accepted as %q", value, got)
		}
	}
}
