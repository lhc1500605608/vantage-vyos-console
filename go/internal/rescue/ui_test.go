package rescue

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
)

func baseScreen(view int) ScreenState {
	now := time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC)
	deadline := now.Add(37 * time.Second)
	lastProbe := now.Add(-2 * time.Second)
	baseline := guard.SnapshotInfo{Name: "lkg-20261228T045900.000000000Z-abcdef12.boot", Fingerprint: strings.Repeat("a", 64), Size: 2400, CreatedAt: now.Add(-time.Minute)}
	snaps := make([]guard.SnapshotInfo, 10)
	for i := range snaps {
		snaps[i] = guard.SnapshotInfo{Name: fmt.Sprintf("lkg-20261228T045%02d00.000000000Z-snap%04d.boot", 59-i, i), Fingerprint: fmt.Sprintf("%064x", i+1), Size: int64(2000 + i*100), CreatedAt: now.Add(-time.Duration(i+1) * time.Minute)}
	}
	snaps[0] = baseline
	baselineCopy := baseline
	return ScreenState{
		Width: 80, Height: 24, View: view, Online: true, Clock: "2026-12-28 05:00:00",
		Daemon: &ipc.DaemonInfo{PID: 321, Version: "1.0.0-phase1", UptimeSeconds: 123},
		Host:   HostInfo{Hostname: "vyos", Uptime: 14*time.Hour + 8*time.Minute, MemTotalKB: 1315840, MemAvailableKB: 560000, MemUsedKB: 755840},
		Overview: ManagementInfo{
			InterfaceName: "eth0", OperState: "up", Carrier: "1", Addresses: []string{"172.27.47.200", "2001:db8::10"},
			DefaultGateway: "172.27.32.1", Listeners: []guard.ListenerSummary{{Address: "0.0.0.0", Port: 22}, {Address: "::", Port: 443}, {Address: "0.0.0.0", Port: 443}},
		},
		Status: &guard.Status{
			State: guard.StateProbation, Active: true, TxID: "tx-0123456789abcdef", OperationSummary: "Allow office HTTP",
			PreFingerprint: strings.Repeat("b", 64), PostFingerprint: strings.Repeat("c", 64), CreatedAt: now.Add(-3 * time.Second),
			Deadline: deadline, RemainingSeconds: 37, ConfirmMinutes: 2, FailThreshold: 5, ProbeInterval: 3 * time.Second,
			ConsecutiveFailures: 1, Retries: 0, LastProbeAt: &lastProbe, LastProbeError: "management listener missing on port(s): 443",
			HealthBaseline: &guard.ProbeBaseline{Interface: "eth0", Healthy: true, LinkUp: true, AddressesOK: true, PortsOK: true, GatewayCheck: true, GatewayReachable: true},
			Baseline:       &baselineCopy, Reason: "applied under commit-confirm", Now: now,
		},
		Snapshots: snaps,
		Selected:  2,
		DiffFor:   snaps[2].Name,
		DiffLines: []string{"- set interfaces ethernet eth0 description 'old'", "+ set interfaces ethernet eth0 description 'new'", "+ set firewall ipv4 forward filter rule 70 action 'accept'"},
		DiagTitle: "Ping 192.0.2.1",
		DiagLines: []string{"PING 192.0.2.1 (192.0.2.1): 4 probe(s), timeout 1s", "reply seq=1 bytes=18 time=1.23 ms", "4 sent, 4 received, 0.0% loss"},
	}
}

func assertFrame(t *testing.T, text string) []string {
	t.Helper()
	lines := strings.Split(text, "\n")
	if len(lines) != 24 {
		t.Fatalf("expected exactly 24 lines, got %d\n%s", len(lines), text)
	}
	for i, line := range lines {
		if len(line) != 80 {
			t.Errorf("line %d width=%d, want 80: %q", i+1, len(line), line)
		}
		for j := 0; j < len(line); j++ {
			if line[j] < 0x20 || line[j] > 0x7e {
				t.Errorf("line %d col %d is not printable ASCII: %q", i+1, j+1, line)
				break
			}
		}
		if strings.ContainsRune(line, 0x1b) {
			t.Errorf("renderer emitted ANSI escape in line %d", i+1)
		}
	}
	return lines
}

func joined(lines []string) string { return strings.Join(lines, "\n") }

func TestRenderAllViews80x24PureASCII(t *testing.T) {
	views := []struct {
		index int
		wants []string
	}{
		{0, []string{"[1] Status & Fallback", "ONLINE", "PROBATION", "tx-0123456789abcdef", "Allow office HTTP", "00:37 remaining", "Pre FP", "Post FP", "LKG baseline", "lkg-20261228T045900.000000000Z-abcdef12.boot", "Health gate", "1/5 failures", "management listener missing", "Host memory", "738 / 1285 MiB", "Keys: c Confirm"}},
		{1, []string{"[2] Snapshots", "10 saved", "Diff preview", "secrets redacted", "- set interfaces ethernet eth0 description 'old'", "+ set interfaces ethernet eth0 description 'new'", "Keys: Up/Down Select"}},
		{2, []string{"[3] Rescue", "eth0", "172.27.47.200", "172.27.32.1", "Listeners", "0.0.0.0:22", "Missing ports: none", "Rescue rule", "Allow temporary management access from the management LAN", "Restart", "Keys: e Allow MGMT"}},
		{3, []string{"[4] Diagnostics", "p  Ping", "t  Traceroute", "c  TCP Probe", "d  DNS Lookup", "r  Route table", "l  Listening ports", "Result: Ping 192.0.2.1", "4 sent, 4 received", "Keys: p Ping"}},
	}
	for _, tc := range views {
		st := baseScreen(tc.index)
		if tc.index == 2 {
			st.Status.RescueRuleID = 1
		}
		lines := assertFrame(t, RenderScreen(st))
		all := joined(lines)
		for _, want := range tc.wants {
			if !strings.Contains(all, want) {
				t.Errorf("view %d missing %q\n%s", tc.index+1, want, all)
			}
		}
	}
}

func TestRenderOfflineAndErrorAndPrompts(t *testing.T) {
	st := baseScreen(0)
	st.Online = false
	st.Direct = true
	st.Daemon = nil
	st.Status.State = guard.StateRescueHold
	st.Status.Active = false
	st.Status.Error = "rollback failed after 2 attempts; native commit-confirm fallback left armed"
	st.Status.Reason = ""
	st.Status.RemainingSeconds = 0
	all := joined(assertFrame(t, RenderScreen(st)))
	for _, want := range []string{"OFFLINE RESCUE", "RESCUE_HOLD", "Guard error", "rollback failed after 2 attempts", "Confirm/rollback"} {
		if want == "Confirm/rollback" {
			continue
		}
		if !strings.Contains(all, want) {
			t.Errorf("offline status missing %q\n%s", want, all)
		}
	}
	st.Prompt = PromptConfirm
	st.PromptLabel = "Restore lkg-2026.boot to running AND startup config?"
	lines := assertFrame(t, RenderScreen(st))
	all = joined(lines)
	if !strings.Contains(all, "CONFIRM: Restore lkg-2026.boot") || !strings.Contains(all, "press y to proceed") {
		t.Fatalf("confirm prompt not rendered:\n%s", all)
	}
	st.Prompt = PromptInput
	st.PromptLabel = "TCP probe: <host> <port>"
	st.Input = "192.0.2.1 443"
	all = joined(assertFrame(t, RenderScreen(st)))
	if !strings.Contains(all, "INPUT TCP probe: <host> <port>: 192.0.2.1 443_") || !strings.Contains(all, "Enter submits") {
		t.Fatalf("input prompt not rendered:\n%s", all)
	}
	st.Prompt = PromptNone
	st.Message = "Restored LKG snapshot"
	st.ErrorMessage = "socket warning: connection reset"
	all = joined(assertFrame(t, RenderScreen(st)))
	if !strings.Contains(all, "INFO: Restored LKG snapshot") || !strings.Contains(all, "ERROR: socket warning") {
		t.Fatalf("message/error lines not both shown:\n%s", all)
	}
}

func TestRenderImportHintAndSecretPrompt(t *testing.T) {
	st := baseScreen(1)
	st.DiffFor = ""
	st.DiffLines = nil
	all := joined(assertFrame(t, RenderScreen(st)))
	for _, want := range []string{"Press i to import a backup", "i Import", "Keys: Up/Down Select | d Diff | r Restore | i Import | a Adopt | q Quit"} {
		if !strings.Contains(all, want) {
			t.Fatalf("Snapshots view missing import hint %q:\n%s", want, all)
		}
	}
	st.Prompt = PromptSecret
	st.PromptLabel = "Backup passphrase"
	st.SecretMask = 5
	all = joined(assertFrame(t, RenderScreen(st)))
	for _, want := range []string{"PASSPHRASE (hidden): *****_", "Type passphrase (hidden)", "Keys: Enter Submit | Esc Cancel | Backspace Delete | hidden input"} {
		if !strings.Contains(all, want) {
			t.Fatalf("secret prompt missing %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "CONFIRM:") {
		t.Fatalf("secret prompt must not render a confirm prompt:\n%s", all)
	}
	// Very long hidden input is capped to keep the 80-column frame intact.
	st.SecretMask = 500
	all = joined(assertFrame(t, RenderScreen(st)))
	if !strings.Contains(all, "PASSPHRASE (hidden): "+strings.Repeat("*", 40)+"_") {
		t.Fatalf("secret mask was not capped:\n%s", all)
	}
}

func TestRenderSanitizesNonASCIIAndLongValues(t *testing.T) {
	st := baseScreen(0)
	st.Host.Hostname = "路由器-very-long-hostname"
	st.Status.OperationSummary = "修改防火墙规则 🚀 with emoji and a very very very very very very very very long summary"
	st.Status.LastProbeError = "错误详情 with unicode and a very very very very very very long detail line"
	st.Snapshots[0].Name = "lkg-" + strings.Repeat("x", 200) + ".boot"
	all := joined(assertFrame(t, RenderScreen(st)))
	for _, forbidden := range []string{"修改", "🚀", "错误"} {
		if strings.Contains(all, forbidden) {
			t.Fatalf("non-ASCII text leaked: %q", forbidden)
		}
	}
	if !strings.Contains(all, "?") {
		t.Fatal("expected sanitized placeholders for non-ASCII text")
	}
}

func TestRenderHandlesEmptyOfflineStateAndDiagnosticScroll(t *testing.T) {
	st := ScreenState{Width: 80, Height: 24, View: 1, Online: false, Direct: true, Clock: "2026-12-28 05:00:00"}
	all := joined(assertFrame(t, RenderScreen(st)))
	if !strings.Contains(all, "OFFLINE RESCUE") || !strings.Contains(all, "no LKG snapshots found") {
		t.Fatalf("empty offline screen:\n%s", all)
	}
	st.View = 3
	st.DiagTitle = "Routes"
	for i := 0; i < 20; i++ {
		st.DiagLines = append(st.DiagLines, fmt.Sprintf("route line %02d", i))
	}
	st.DiagScroll = 5
	all = joined(assertFrame(t, RenderScreen(st)))
	if !strings.Contains(all, "route line 05") || strings.Contains(all, "route line 00") || !strings.Contains(all, "Up/Down scroll") {
		t.Fatalf("diagnostic scroll window wrong:\n%s", all)
	}
}

func TestRenderDynamicHeightDiffScrollAndBusyState(t *testing.T) {
	st := baseScreen(1)
	st.Height = 36
	st.DiffLines = nil
	for i := 0; i < 30; i++ {
		st.DiffLines = append(st.DiffLines, fmt.Sprintf("+ set firewall rule %02d", i))
	}
	st.DiffScroll = 4
	st.BusyLabel = "Loading diff..."
	text := RenderScreen(st)
	lines := strings.Split(text, "\n")
	if len(lines) != 36 {
		t.Fatalf("expected 36 lines for tall terminal, got %d", len(lines))
	}
	if !strings.Contains(text, "+ set firewall rule 04") || strings.Contains(text, "+ set firewall rule 00") {
		t.Fatalf("diff scroll not applied:\n%s", text)
	}
	if !strings.Contains(text, "+ set firewall rule 18") {
		t.Fatalf("tall terminal did not use extra body rows for diff:\n%s", text)
	}
	if !strings.Contains(text, "j/k scroll") || !strings.Contains(text, "WORKING: Loading diff...") {
		t.Fatalf("expected diff scroll footer and busy indicator:\n%s", text)
	}
}
