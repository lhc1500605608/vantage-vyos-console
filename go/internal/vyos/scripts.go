package vyos

import (
	"errors"
	"fmt"
	"strings"
)

const scriptPrelude = "source /opt/vyatta/etc/functions/script-template\n"

// shellQuote is only used to build fixed vbash scripts after validation. Single
// quotes make every other shell metacharacter a literal character.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func commandLine(change Change) (string, error) {
	if err := validatePath(change.Path); err != nil {
		return "", err
	}
	var b strings.Builder
	switch change.Action {
	case ActionSet:
		b.WriteString("set")
		for _, token := range change.Path {
			b.WriteByte(' ')
			b.WriteString(shellQuote(token))
		}
		if change.Value != "" {
			b.WriteByte(' ')
			b.WriteString(shellQuote(change.Value))
		}
	case ActionDelete:
		b.WriteString("delete")
		for _, token := range change.Path {
			b.WriteByte(' ')
			b.WriteString(shellQuote(token))
		}
	default:
		return "", errors.New("unsupported change action")
	}
	return b.String(), nil
}

// BuildApplyScript renders a multiline vbash stdin script. It fails closed on
// each set/delete; the engine additionally checks the resulting fingerprint because
// the stock CLI helper can mask a failed commit behind a successful cleanup.
func BuildApplyScript(changes []Change, confirmMinutes int) (string, error) {
	if err := ValidateChanges(changes); err != nil {
		return "", err
	}
	if confirmMinutes < 1 || confirmMinutes > 1440 {
		return "", errors.New("confirm minutes must be between 1 and 1440")
	}
	var b strings.Builder
	b.WriteString(scriptPrelude)
	b.WriteString("configure || exit 10\n")
	for i, change := range changes {
		line, err := commandLine(change)
		if err != nil {
			return "", fmt.Errorf("change %d: %w", i+1, err)
		}
		fmt.Fprintf(&b, "%s || { printf 'vantage-guardd: change %%d failed\\n' %d >&2; exit 20; }\n", line, i+1)
	}
	// In VyOS 2026.11 the first numeric argument is the timer; "no-prompt" only
	// suppresses the confirmation prompt and must follow the number.
	fmt.Fprintf(&b, "commit-confirm %d no-prompt || { printf 'vantage-guardd: commit-confirm failed\\n' >&2; exit 30; }\n", confirmMinutes)
	b.WriteString("exit\n")
	return b.String(), nil
}

func BuildConfirmScript() string {
	return scriptPrelude + "configure || exit 10\n" +
		"confirm || { printf 'vantage-guardd: confirm failed\\n' >&2; exit 50; }\n" +
		"exit\n"
}

// BuildNativeSnapshotScript prints the complete unmasked running config in
// native config.boot syntax via VyOS's own save routine to stdout. `show
// configuration` masks secrets, and `load` rejects `show configuration commands`
// text; saving the effective config tree avoids both problems without writing
// to the router's startup configuration.
func BuildNativeSnapshotScript() string {
	return scriptPrelude + "configure || exit 10\n" +
		"save /dev/stdout || { printf 'vantage-guardd: native snapshot save failed\\n' >&2; exit 70; }\n" +
		"exit\n"
}

func BuildSaveScript() string {
	return scriptPrelude + "configure || exit 10\n" +
		"save || { printf 'vantage-guardd: save failed\\n' >&2; exit 60; }\n" +
		"exit\n"
}

func BuildLoadCommitScript(snapshotPath string) string {
	return scriptPrelude + "configure || exit 10\n" +
		"load " + shellQuote(snapshotPath) + " || { printf 'vantage-guardd: load failed\\n' >&2; exit 40; }\n" +
		"commit || { printf 'vantage-guardd: commit failed\\n' >&2; exit 41; }\n" +
		"exit\n"
}

func BuildCaptureScript(marker string) string {
	j0, j1 := marker+"JSON_BEGIN", marker+"JSON_END"
	c0, c1 := marker+"CMDS_BEGIN", marker+"CMDS_END"
	var b strings.Builder
	b.WriteString(scriptPrelude)
	b.WriteString("configure || exit 10\n")
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote(j0))
	b.WriteString("run show configuration json\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote(j1))
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote(c0))
	b.WriteString("run show configuration commands\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote(c1))
	b.WriteString("exit\n")
	return b.String()
}

// BuildCaptureAllScript captures JSON, commands and native config.boot text in
// a single vbash configure session, halving process spawn overhead and peak
// cgroup memory pressure compared to running two sequential vbash invocations.
func BuildCaptureAllScript(marker string) string {
	j0, j1 := marker+"JSON_BEGIN", marker+"JSON_END"
	c0, c1 := marker+"CMDS_BEGIN", marker+"CMDS_END"
	n0, n1 := marker+"NATIVE_BEGIN", marker+"NATIVE_END"
	var b strings.Builder
	b.WriteString(scriptPrelude)
	b.WriteString("configure || exit 10\n")
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote(j0))
	b.WriteString("run show configuration json\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote(j1))
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote(c0))
	b.WriteString("run show configuration commands\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote(c1))
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote(n0))
	b.WriteString("save /dev/stdout || { printf 'vantage-guardd: native snapshot save failed\\n' >&2; exit 70; }\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote(n1))
	b.WriteString("exit\n")
	return b.String()
}

// BuildCaptureFingerprintScript captures only the running configuration JSON
// needed to compute the canonical fingerprint.
func BuildCaptureFingerprintScript(marker string) string {
	j0, j1 := marker+"JSON_BEGIN", marker+"JSON_END"
	var b strings.Builder
	b.WriteString(scriptPrelude)
	b.WriteString("configure || exit 10\n")
	fmt.Fprintf(&b, "printf '%%s\\n' %s\n", shellQuote(j0))
	b.WriteString("run show configuration json\n")
	fmt.Fprintf(&b, "printf '\\n%%s\\n' %s\n", shellQuote(j1))
	b.WriteString("exit\n")
	return b.String()
}

func ExtractMarker(data []byte, begin, end string) ([]byte, error) {
	startMarker := []byte(begin + "\n")
	endMarker := []byte("\n" + end)
	start := strings.Index(string(data), string(startMarker))
	if start < 0 {
		return nil, errors.New("capture marker missing")
	}
	start += len(startMarker)
	rest := data[start:]
	stop := strings.Index(string(rest), string(endMarker))
	if stop < 0 {
		return nil, errors.New("capture end marker missing")
	}
	return rest[:stop], nil
}
