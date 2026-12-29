package hostfacts

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// testNow is the fixed collector clock used by lease tests. Fixture expiry
// values are expressed relative to it.
var testNow = time.Unix(1760000000, 0)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(data)
}

// fixtureFS returns the fixture "root" as an fs.FS rooted like "/", so paths
// such as "proc/loadavg" or "sys/class/net/eth0/carrier" resolve to
// testdata/root/... on every platform.
func fixtureFS(t *testing.T) fs.FS {
	t.Helper()
	return os.DirFS(filepath.Join("testdata", "root"))
}

func okOutcome(stdout string) (CommandOutcome, error) {
	return CommandOutcome{Stdout: stdout, ExitCode: 0}, nil
}

func missingOutcome() (CommandOutcome, error) {
	return CommandOutcome{ExitCode: -1, Missing: true}, errors.New("exec: file not found")
}

func missingRunner() Runner {
	return RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return missingOutcome()
	})
}

// isDefaultIP reports whether executable is one of the fixed ip candidates.
func isDefaultIP(executable string) bool {
	return slices.Contains(DefaultIPPaths, executable)
}

func isDefaultSystemctl(executable string) bool {
	return slices.Contains(DefaultSystemctlPaths, executable)
}

// fakeSystemctl is the fixture output of `systemctl show` for the default units.
func fakeSystemctl(t *testing.T) string {
	t.Helper()
	return readFixture(t, "systemctl-show.txt")
}

// systemctlArgsFor returns the exact argv the collector uses for the default
// unit list.
func systemctlArgsFor(units []string) []string {
	args := []string{"show", "--no-pager", "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState"}
	return append(args, units...)
}

// fullFixtureRunner serves every fixture the Collector can request and records
// the invocations so tests can assert the fixed executable/argv contract.
func fullFixtureRunner(t *testing.T) (Runner, *[]recordedCall) {
	t.Helper()
	addr := readFixture(t, "ip-addr-show.json")
	routeV4 := readFixture(t, "ip-route-v4.json")
	routeV6 := readFixture(t, "ip-route-v6.json")
	neigh := readFixture(t, "ip-neigh.json")
	systemctl := fakeSystemctl(t)
	calls := []recordedCall{}
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		calls = append(calls, recordedCall{Executable: executable, Args: append([]string(nil), args...), Timeout: timeout})
		if err := ctx.Err(); err != nil {
			return CommandOutcome{ExitCode: -1}, err
		}
		switch {
		case isDefaultIP(executable) && slices.Equal(args, interfaceArgs):
			return okOutcome(addr)
		case isDefaultIP(executable) && slices.Equal(args, routeArgs("ipv4")):
			return okOutcome(routeV4)
		case isDefaultIP(executable) && slices.Equal(args, routeArgs("ipv6")):
			return okOutcome(routeV6)
		case isDefaultIP(executable) && slices.Equal(args, neighborArgs):
			return okOutcome(neigh)
		case isDefaultSystemctl(executable) && slices.Equal(args, systemctlArgsFor(DefaultServiceUnits)):
			return okOutcome(systemctl)
		}
		t.Errorf("unexpected command invoked: %s %q", executable, args)
		return CommandOutcome{ExitCode: -1, Missing: true}, errors.New("unexpected command")
	})
	return runner, &calls
}

type recordedCall struct {
	Executable string
	Args       []string
	Timeout    time.Duration
}

func TestFixturesAreValidJSON(t *testing.T) {
	// Guards against accidentally broken fixture files: every JSON fixture
	// must at least parse with the package's own parsers.
	if _, err := parseInterfacesJSON([]byte(readFixture(t, "ip-addr-show.json"))); err != nil {
		t.Fatalf("ip-addr-show.json: %v", err)
	}
	if _, err := parseRoutesJSON([]byte(readFixture(t, "ip-route-v4.json")), "ipv4"); err != nil {
		t.Fatalf("ip-route-v4.json: %v", err)
	}
	if _, err := parseRoutesJSON([]byte(readFixture(t, "ip-route-v6.json")), "ipv6"); err != nil {
		t.Fatalf("ip-route-v6.json: %v", err)
	}
	if _, err := parseNeighborsJSON([]byte(readFixture(t, "ip-neigh.json"))); err != nil {
		t.Fatalf("ip-neigh.json: %v", err)
	}
}

func TestCPUCoresIsRuntimeNumCPU(t *testing.T) {
	c := New(Options{FS: fixtureFS(t), Runner: missingRunner()})
	health := c.Health(context.Background())
	if health.CPUCores != runtime.NumCPU() || health.CPUCores < 1 {
		t.Fatalf("CPUCores = %d, want runtime.NumCPU() = %d", health.CPUCores, runtime.NumCPU())
	}
}

func TestSanitizeLine(t *testing.T) {
	got := sanitizeLine("first line\nsecond line", 100)
	if got != "first line" {
		t.Fatalf("sanitizeLine kept multiple lines: %q", got)
	}
	got = sanitizeLine("bad\x00ctl\x1b[31m text\r", 100)
	if strings.ContainsAny(got, "\x00\x1b\r\n") {
		t.Fatalf("sanitizeLine left control characters: %q", got)
	}
	long := sanitizeLine(strings.Repeat("x", 500), 200)
	if len(long) != 200 {
		t.Fatalf("sanitizeLine length = %d, want 200", len(long))
	}
}

func TestCommandFailureText(t *testing.T) {
	cases := []struct {
		name    string
		outcome CommandOutcome
		err     error
		want    string
	}{
		{"success", CommandOutcome{ExitCode: 0}, nil, ""},
		{"timeout", CommandOutcome{ExitCode: -1, TimedOut: true}, errors.New("signal: killed"), "ip addr: timed out"},
		{"missing", CommandOutcome{ExitCode: -1, Missing: true}, errors.New("not found"), "ip addr: executable not found"},
		{"permission", CommandOutcome{ExitCode: -1, PermissionDenied: true}, errors.New("permission"), "ip addr: permission denied"},
		{"stderr detail", CommandOutcome{ExitCode: 2, Stderr: "RTNETLINK answers: Permission denied\nsecond"}, errors.New("exit status 2"), "ip addr: RTNETLINK answers: Permission denied"},
		{"exit code only", CommandOutcome{ExitCode: 2}, nil, "ip addr: exit status 2"},
		{"bare error", CommandOutcome{ExitCode: -1}, errors.New("runner exploded"), "ip addr: runner exploded"},
	}
	for _, tc := range cases {
		if got := commandFailure("ip addr", tc.outcome, tc.err); got != tc.want {
			t.Errorf("%s: commandFailure = %q, want %q", tc.name, got, tc.want)
		}
	}
}
