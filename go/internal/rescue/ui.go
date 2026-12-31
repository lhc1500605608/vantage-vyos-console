package rescue

import (
	"fmt"
	"strings"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
)

type PromptKind string

const (
	PromptNone    PromptKind = ""
	PromptInput   PromptKind = "input"
	PromptConfirm PromptKind = "confirm"
	// PromptSecret is a masked input for a backup passphrase entered on the
	// local console. Only the mask length is rendered, never the characters.
	PromptSecret PromptKind = "secret"
)

type ScreenState struct {
	Width       int
	Height      int
	View        int
	Online      bool
	Direct      bool
	Clock       string
	Status      *guard.Status
	Daemon      *ipc.DaemonInfo
	Host        HostInfo
	Overview    ManagementInfo
	Snapshots   []guard.SnapshotInfo
	Selected    int
	DiffFor     string
	DiffLines   []string
	DiffScroll  int
	DiagTitle   string
	DiagLines   []string
	DiagScroll  int
	BusyLabel   string
	Prompt      PromptKind
	PromptLabel string
	PromptHint  string
	Input       string
	// SecretMask is the number of hidden characters entered for PromptSecret.
	SecretMask   int
	Message      string
	ErrorMessage string
}

func asciiText(raw string, max int) string {
	var b strings.Builder
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
		if max > 0 && b.Len() >= max {
			break
		}
	}
	return b.String()
}

func truncateASCII(raw string, width int) string {
	text := asciiText(raw, 0)
	if width <= 0 {
		return ""
	}
	if len(text) > width {
		if width == 1 {
			return "~"
		}
		return text[:width-1] + "~"
	}
	return text
}

func padASCII(raw string, width int) string {
	text := truncateASCII(raw, width)
	if len(text) < width {
		text += strings.Repeat(" ", width-len(text))
	}
	return text
}

func frameLine(content string, width int) string {
	inner := width - 4
	if inner < 1 {
		inner = 1
	}
	return "| " + padASCII(content, inner) + " |"
}

func borderLine(width int, title string) string {
	if width < 4 {
		width = 4
	}
	if title == "" {
		return "+" + strings.Repeat("-", width-2) + "+"
	}
	head := "+-- " + asciiText(title, width-6) + " "
	if len(head) >= width-1 {
		return "+" + padASCII(asciiText(title, width-2), width-2) + "+"
	}
	return head + strings.Repeat("-", width-1-len(head)) + "+"
}

func shortFP(fp string) string {
	if fp == "" {
		return "(none)"
	}
	if len(fp) > 24 {
		return fp[:24] + "..."
	}
	return fp
}

func fmtBytes(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%d B", size)
	}
	if size < 1024*1024 {
		return fmt.Sprintf("%.1f KiB", float64(size)/1024)
	}
	return fmt.Sprintf("%.2f MiB", float64(size)/(1024*1024))
}

func fmtCountdown(seconds int64) string {
	if seconds < 0 {
		seconds = 0
	}
	hours := seconds / 3600
	minutes := (seconds % 3600) / 60
	secs := seconds % 60
	if hours > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", hours, minutes, secs)
	}
	return fmt.Sprintf("%02d:%02d", minutes, secs)
}

func fmtDurationShort(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	seconds := int64(d.Seconds())
	days := seconds / 86400
	rem := seconds % 86400
	return fmt.Sprintf("%dd %02d:%02d:%02d", days, rem/3600, (rem%3600)/60, rem%60)
}

func fmtUTC(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func statusViewLines(st ScreenState) []string {
	lines := []string{}
	mode := "OFFLINE RESCUE"
	if st.Online {
		mode = "ONLINE"
	}
	daemonDesc := "guardd socket unavailable - local snapshots + vbash"
	if st.Online {
		if st.Daemon != nil {
			daemonDesc = fmt.Sprintf("pid %d, up %ds, %s", st.Daemon.PID, st.Daemon.UptimeSeconds, asciiText(st.Daemon.Version, 30))
		} else {
			daemonDesc = "connected"
		}
	}
	lines = append(lines, "[1] Status & Fallback", " Guard mode   : "+mode+" ("+daemonDesc+")")
	status := st.Status
	if status == nil {
		lines = append(lines, " Transaction  : status unavailable", " Hint         : verify --state-dir / --socket or use --direct.")
		return lines
	}
	if status.Active {
		lines = append(lines, fmt.Sprintf(" Transaction  : %s  tx=%s", status.State, status.TxID))
		lines = append(lines, " Summary      : "+status.OperationSummary)
		remaining := status.RemainingSeconds
		if remaining < 0 {
			remaining = 0
		}
		lines = append(lines, fmt.Sprintf(" Local timer  : %s remaining (native commit-confirm %d min)", fmtCountdown(remaining), status.ConfirmMinutes))
		lines = append(lines, " Deadline UTC : "+fmtUTC(status.Deadline))
	} else {
		lines = append(lines, fmt.Sprintf(" Transaction  : %s (no active transaction)", status.State))
		lines = append(lines, " Summary      : "+status.OperationSummary)
		lines = append(lines, " Local timer  : inactive | confirm/rollback need an active transaction")
		lines = append(lines, " Deadline UTC : -")
	}
	lines = append(lines, fmt.Sprintf(" Pre FP       : %s", shortFP(status.PreFingerprint)))
	lines = append(lines, fmt.Sprintf(" Post FP      : %s", shortFP(status.PostFingerprint)))
	if status.Baseline != nil {
		lines = append(lines, fmt.Sprintf(" LKG baseline : %s (%s)", status.Baseline.Name, fmtBytes(status.Baseline.Size)))
		lines = append(lines, fmt.Sprintf(" Baseline FP  : %s", shortFP(status.Baseline.Fingerprint)))
	} else {
		lines = append(lines, " LKG baseline : (none recorded)", " Baseline FP  : (none)")
	}
	health := "disabled (pre-apply baseline unhealthy)"
	if status.HealthBaseline == nil {
		health = "disabled (no baseline recorded)"
	} else if status.HealthBaseline.Healthy {
		health = "armed (link + IPs + ports"
		if status.HealthBaseline.GatewayCheck {
			health += " + gateway"
		}
		health += ")"
	}
	lines = append(lines, " Health gate  : "+health)
	probe := "not yet probed"
	if status.LastProbeAt != nil {
		probe = "last " + fmtUTC(*status.LastProbeAt) + " UTC"
	}
	lines = append(lines, fmt.Sprintf(" Probes       : %d/%d failures | retries %d | %s", status.ConsecutiveFailures, status.FailThreshold, status.Retries, probe))
	probeDetail := "-"
	if status.LastProbeError != "" {
		probeDetail = status.LastProbeError
	}
	lines = append(lines, " Probe detail : "+probeDetail)
	guardLabel := " Guard note   : "
	guardNote := "-"
	if status.Error != "" {
		guardLabel = " Guard error  : "
		guardNote = status.Error
	} else if status.Reason != "" {
		guardNote = status.Reason
	}
	lines = append(lines, guardLabel+guardNote)
	memUsed := st.Host.MemUsedKB / 1024
	memTotal := st.Host.MemTotalKB / 1024
	lines = append(lines, fmt.Sprintf(" Host memory  : %d / %d MiB used | host uptime %s", memUsed, memTotal, fmtDurationShort(st.Host.Uptime)))
	return lines
}

func snapshotsViewLines(st ScreenState, bodyRows int) []string {
	lines := []string{}
	selected := st.Selected
	if selected < 0 {
		selected = 0
	}
	if selected >= len(st.Snapshots) && len(st.Snapshots) > 0 {
		selected = len(st.Snapshots) - 1
	}
	if len(st.Snapshots) == 0 {
		lines = append(lines, "[2] Snapshots - no LKG snapshots found", " Snapshots are created from the running config at startup, on commit, or by Adopt Baseline.")
	} else {
		lines = append(lines, fmt.Sprintf("[2] Snapshots - %d saved, selected %d  (* = current LKG)", len(st.Snapshots), selected+1))
		window := 5
		start := selected - window/2
		if start < 0 {
			start = 0
		}
		if start+window > len(st.Snapshots) {
			start = len(st.Snapshots) - window
		}
		if start < 0 {
			start = 0
		}
		end := start + window
		if end > len(st.Snapshots) {
			end = len(st.Snapshots)
		}
		for i := start; i < end; i++ {
			info := st.Snapshots[i]
			marker := " "
			if i == selected {
				marker = ">"
			}
			star := " "
			if st.Status != nil && st.Status.Baseline != nil && st.Status.Baseline.Name == info.Name {
				star = "*"
			}
			lines = append(lines, fmt.Sprintf("%s %s %s %10s  %s", marker, star, fmtUTC(info.CreatedAt), fmtBytes(info.Size), info.Name))
		}
		for len(lines) < 6 {
			lines = append(lines, "")
		}
	}
	title := "Diff preview (target snapshot vs current, secrets redacted)"
	if st.DiffFor != "" {
		title = "Diff preview: " + truncateASCII(st.DiffFor, 24) + " (secrets redacted)"
	}
	lines = append(lines, title)
	remaining := bodyRows - len(lines)
	if remaining < 1 {
		remaining = 1
	}
	if len(st.DiffLines) == 0 {
		lines = append(lines, " Press d to load the diff for the selected snapshot.",
			" Press i to import a backup (.tar.gz or .vngbak) and restore router config.")
	} else {
		contentRows := remaining
		needFooter := len(st.DiffLines) > remaining
		if needFooter && remaining > 1 {
			contentRows = remaining - 1
		}
		scroll := st.DiffScroll
		if scroll < 0 {
			scroll = 0
		}
		if scroll > len(st.DiffLines)-1 {
			scroll = len(st.DiffLines) - 1
		}
		for i := 0; i < contentRows && scroll+i < len(st.DiffLines); i++ {
			lines = append(lines, " "+st.DiffLines[scroll+i])
		}
		if needFooter && remaining > 1 {
			lines = append(lines, fmt.Sprintf(" [diff lines %d-%d of %d; j/k scroll]", scroll+1, minInt(scroll+contentRows, len(st.DiffLines)), len(st.DiffLines)))
		}
	}
	return lines
}

func rescueViewLines(st ScreenState) []string {
	lines := []string{"[3] Rescue - management access and service recovery"}
	ov := st.Overview
	link := fmt.Sprintf(" Interface    : %s | operstate %s | carrier %s", ov.InterfaceName, ov.OperState, ov.Carrier)
	lines = append(lines, link)
	addresses := "(none)"
	if len(ov.Addresses) > 0 {
		addresses = strings.Join(ov.Addresses, ", ")
	}
	lines = append(lines, " Addresses    : "+addresses)
	gateway := ov.DefaultGateway
	if gateway == "" {
		gateway = "(none detected)"
	}
	lines = append(lines, " Default GW   : "+gateway)
	listeners := []string{}
	for _, l := range ov.Listeners {
		listeners = append(listeners, fmt.Sprintf("%s:%d", l.Address, l.Port))
	}
	if len(listeners) == 0 {
		listeners = []string{"(none on management ports)"}
	}
	lines = append(lines, " Listeners    : "+strings.Join(listeners, " "))
	if len(ov.MissingPorts) > 0 {
		lines = append(lines, fmt.Sprintf(" Missing ports: %v  <-- inspect immediately", ov.MissingPorts))
	} else {
		lines = append(lines, " Missing ports: none")
	}
	rule := "none"
	if st.Status != nil && st.Status.RescueRuleID > 0 {
		rule = fmt.Sprintf("ACTIVE (input rule #%d)", st.Status.RescueRuleID)
	}
	lines = append(lines, " Rescue rule  : "+rule)
	if st.Online {
		lines = append(lines, " Apply path   : ONLINE via guardd admin socket")
	} else {
		lines = append(lines, " Apply path   : OFFLINE direct vbash/systemctl (root required)")
	}
	lines = append(lines, strings.Repeat("-", 72))
	lines = append(lines, " [e] Allow temporary management access from the management LAN")
	lines = append(lines, fmt.Sprintf("     Tagged TCP accept: in %s -> management IPs, configured ports.", ov.InterfaceName))
	lines = append(lines, " [x] Remove the VANTAGE emergency management access rule")
	lines = append(lines, " [g] Restart vantage-guardd       [a] Restart vantage-api")
	lines = append(lines, " [h] Restart vyos-http-api (HTTPS API service)")
	lines = append(lines, " All actions require a y/n second confirmation before execution.")
	return lines
}

func diagnosticsViewLines(st ScreenState, bodyRows int) []string {
	lines := []string{
		"[4] Diagnostics - local router probes (validated input, no shell)",
		" p  Ping <host>          ICMP echo, 4 probes",
		" t  Traceroute <host>    system traceroute, max 12 hops",
		" c  TCP Probe <host> <port>",
		" d  DNS Lookup <host>    A / AAAA addresses",
		" r  Route table          kernel IPv4 / IPv6 routes",
		" l  Listening ports      local TCP / UDP sockets",
		"",
	}
	avail := bodyRows - len(lines)
	if st.DiagTitle == "" {
		lines = append(lines, " No diagnostic result yet. Press a key above to run one.")
		return lines
	}
	lines = append(lines, " Result: "+st.DiagTitle)
	contentRows := avail - 2
	if contentRows < 1 {
		contentRows = 1
	}
	scroll := st.DiagScroll
	if scroll < 0 {
		scroll = 0
	}
	if scroll > len(st.DiagLines)-1 {
		scroll = len(st.DiagLines) - 1
	}
	if scroll < 0 {
		scroll = 0
	}
	for i := 0; i < contentRows && scroll+i < len(st.DiagLines); i++ {
		lines = append(lines, " "+st.DiagLines[scroll+i])
	}
	if len(st.DiagLines) > contentRows {
		lines = append(lines, fmt.Sprintf(" [lines %d-%d of %d; Up/Down scroll]", scroll+1, minInt(scroll+contentRows, len(st.DiagLines)), len(st.DiagLines)))
	}
	return lines
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func viewHelp(view int) string {
	switch view {
	case 0:
		return "Keys: c Confirm | r Rollback | m Adopt | 1-4 Views | q Quit"
	case 1:
		return "Keys: Up/Down Select | d Diff | r Restore | i Import | a Adopt | q Quit"
	case 2:
		return "Keys: e Allow MGMT | x Close | g Guardd | a API | h HTTP | q Quit"
	default:
		return "Keys: p Ping | t Trace | c TCP | d DNS | r Routes | l Listen | 1-4 | q"
	}
}

// RenderScreen renders a complete fixed-width ASCII screen for serial, SSH
// and vt100/linux terminals. It never emits non-ASCII bytes.
func RenderScreen(st ScreenState) string {
	width := st.Width
	height := st.Height
	if width < 80 {
		width = 80
	}
	if height < 24 {
		height = 24
	}
	bodyRows := height - 9
	if bodyRows < 1 {
		bodyRows = 1
	}
	clock := st.Clock
	if clock == "" && st.Status != nil {
		clock = st.Status.Now.UTC().Format("2006-01-02 15:04:05")
	}
	if clock == "" {
		clock = "----------- --:--:--"
	}
	mode := "OFFLINE RESCUE"
	if st.Online {
		mode = "ONLINE"
	}
	host := st.Host.Hostname
	if host == "" {
		host = "unknown"
	}
	lines := []string{
		borderLine(width, "VANTAGE GUARD / EMERGENCY CONSOLE"),
		frameLine(fmt.Sprintf("MODE %s | %s | up %s | UTC %s", mode, asciiText(host, 12), fmtDurationShort(st.Host.Uptime), clock), width),
	}
	tabs := []string{"Status & Fallback", "Snapshots", "Rescue", "Diagnostics"}
	parts := []string{}
	for i, label := range tabs {
		item := fmt.Sprintf("%d %s", i+1, label)
		if i == st.View {
			item = ">" + item + "<"
		}
		parts = append(parts, item)
	}
	lines = append(lines, frameLine("Views: "+strings.Join(parts, " | "), width))
	lines = append(lines, borderLine(width, ""))

	view := st.View
	var body []string
	switch view {
	case 0:
		body = statusViewLines(st)
	case 1:
		body = snapshotsViewLines(st, bodyRows)
	case 2:
		body = rescueViewLines(st)
	case 3:
		body = diagnosticsViewLines(st, bodyRows)
	default:
		body = []string{"Unknown view"}
	}
	for i := 0; i < bodyRows; i++ {
		content := ""
		if i < len(body) {
			content = body[i]
		}
		lines = append(lines, frameLine(content, width))
	}
	lines = append(lines, borderLine(width, ""))

	promptLine := ""
	promptHint := ""
	if st.Prompt == PromptConfirm {
		promptLine = "CONFIRM: " + st.PromptLabel
		promptHint = "Second confirmation: press y to proceed, or n / Esc to cancel."
	} else if st.Prompt == PromptInput {
		promptLine = fmt.Sprintf("INPUT %s: %s_", st.PromptLabel, st.Input)
		promptHint = "Type value; Enter submits, Backspace edits, Esc cancels."
	} else if st.Prompt == PromptSecret {
		mask := st.SecretMask
		if mask < 0 {
			mask = 0
		}
		if mask > 40 {
			mask = 40
		}
		promptLine = "PASSPHRASE (hidden): " + strings.Repeat("*", mask) + "_"
		promptHint = "Type passphrase (hidden); Enter submits, Backspace edits, Esc cancels."
	}
	if st.Prompt != PromptNone {
		lines = append(lines, frameLine(promptLine, width), frameLine(promptHint, width))
	} else if st.BusyLabel != "" {
		lines = append(lines, frameLine("WORKING: "+st.BusyLabel, width), frameLine("Operation in progress; press Esc to cancel.", width))
	} else {
		primary := ""
		secondary := ""
		if st.Message != "" {
			primary = "INFO: " + st.Message
		}
		if st.ErrorMessage != "" {
			if st.Message == "" {
				primary = "ERROR: " + st.ErrorMessage
			} else {
				secondary = "ERROR: " + st.ErrorMessage
			}
		}
		lines = append(lines, frameLine(primary, width), frameLine(secondary, width))
	}
	help := viewHelp(view)
	if st.Prompt == PromptConfirm {
		help = "Keys: y Confirm action | n or Esc Cancel action"
	} else if st.Prompt == PromptInput {
		help = "Keys: Enter Run | Esc Cancel | Backspace Delete | printable ASCII only"
	} else if st.Prompt == PromptSecret {
		help = "Keys: Enter Submit | Esc Cancel | Backspace Delete | hidden input"
	}
	lines = append(lines, frameLine(help, width), borderLine(width, ""))
	if len(lines) > height {
		lines = lines[:height]
	}
	return strings.Join(lines, "\n")
}
