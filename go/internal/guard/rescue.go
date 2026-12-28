package guard

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"vantage/internal/vyos"
)

const RescueRuleDescription = "[VANTAGE:rescue] Temporary SSH/HTTPS management access"

type RescueResult struct {
	Active           bool     `json:"active"`
	RuleID           int      `json:"ruleId,omitempty"`
	Description      string   `json:"description,omitempty"`
	AllowedPorts     []int    `json:"allowedPorts,omitempty"`
	AllowedIPs       []string `json:"allowedIps,omitempty"`
	InboundInterface string   `json:"inboundInterface,omitempty"`
	Saved            bool     `json:"saved,omitempty"`
}

func rescueRuleFromCommands(commands []byte) (rescueID int, used map[int]bool) {
	used = map[int]bool{}
	for _, raw := range strings.Split(string(commands), "\n") {
		line := strings.TrimSpace(raw)
		const prefix = "set firewall ipv4 input filter rule "
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		rest := strings.TrimPrefix(line, prefix)
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		id, err := strconv.Atoi(strings.Trim(fields[0], "'\""))
		if err != nil || id <= 0 {
			continue
		}
		used[id] = true
		if strings.Contains(line, "[VANTAGE:rescue]") {
			rescueID = id
		}
	}
	return rescueID, used
}

func firstFreeRuleID(used map[int]bool) (int, error) {
	for id := 1; id <= 9999; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, errors.New("no free low-numbered input firewall rule is available")
}

func (e *Engine) rescueIPv4Addresses() []string {
	values := append([]string(nil), e.cfg.ManagementIPs...)
	if len(values) == 0 {
		if actual, err := InterfaceIPs(e.cfg.Interface); err == nil {
			values = actual
		}
	}
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range values {
		ip := net.ParseIP(raw)
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			text := v4.String()
			if !seen[text] {
				seen[text] = true
				out = append(out, text)
			}
		}
	}
	return out
}

func buildRescueAllowChanges(ruleID int, inboundInterface string, addresses []string, ports []int) []vyos.Change {
	base := []string{"firewall", "ipv4", "input", "filter", "rule", strconv.Itoa(ruleID)}
	clone := func(extra ...string) []string {
		result := append([]string(nil), base...)
		return append(result, extra...)
	}
	// A tagged accept without an inbound-interface would also override WAN input policy.
	// The emergency grant is deliberately confined to the router's management LAN.
	changes := []vyos.Change{
		{Action: vyos.ActionSet, Path: clone("description"), Value: RescueRuleDescription},
		{Action: vyos.ActionSet, Path: clone("inbound-interface", "name"), Value: inboundInterface},
		{Action: vyos.ActionSet, Path: clone("action"), Value: "accept"},
		{Action: vyos.ActionSet, Path: clone("protocol"), Value: "tcp"},
	}
	for _, address := range addresses {
		changes = append(changes, vyos.Change{Action: vyos.ActionSet, Path: clone("destination", "address"), Value: address})
	}
	for _, port := range ports {
		changes = append(changes, vyos.Change{Action: vyos.ActionSet, Path: clone("destination", "port"), Value: strconv.Itoa(port)})
	}
	return changes
}

func (e *Engine) rescueBackup(ctx context.Context, current vyos.Snapshot) (string, string, error) {
	hexPart, err := randomHex(6)
	if err != nil {
		return "", "", err
	}
	name, err := e.store.SavePreSnapshot("rescue-"+hexPart, current.Loadable())
	if err != nil {
		return "", "", err
	}
	return name, filepath.Join(e.store.SnapshotsDir, name), nil
}

// abortRescueApply restores the pre-rescue snapshot if a failed apply left a
// partial configuration behind. It only confirms after fingerprint match.
func (e *Engine) abortRescueApply(ctx context.Context, pre vyos.Snapshot, backupPath string, applyErr error) error {
	after, captureErr := e.backend.Capture(ctx)
	if captureErr == nil && after.Fingerprint == pre.Fingerprint {
		_ = e.backend.Confirm(ctx)
		return &GuardError{Code: "RESCUE_APPLY_FAILED", Message: "emergency access rule was not applied: " + sanitizeText(applyErr.Error(), 220)}
	}
	if captureErr == nil {
		_ = e.backend.LoadCommit(ctx, backupPath)
		if verified, _ := e.verifyFingerprintLocked(ctx, pre.Fingerprint); verified {
			if confirmErr := e.backend.Confirm(ctx); confirmErr == nil {
				return &GuardError{Code: "RESCUE_APPLY_FAILED", Message: "emergency access rule failed and the pre-rescue configuration was restored: " + sanitizeText(applyErr.Error(), 180)}
			}
		}
	}
	j := e.journalSnapshot()
	held, _ := e.holdLocked(j, "emergency access rule failed and automatic restoration could not be verified; native fallback left armed", "rescue apply failed and restoration was not verified")
	return &GuardError{Code: "ROLLBACK_FAILED", Message: "emergency access rule failed and recovery was not verified; inspect the router: " + held.Error, State: held.State, TxID: held.TxID}
}

func (e *Engine) finishRescueApply(ctx context.Context, j Journal, changes []vyos.Change, pre vyos.Snapshot, backupPath string) error {
	if err := e.backend.Apply(ctx, changes, e.cfg.ConfirmMinutes); err != nil {
		return e.abortRescueApply(ctx, pre, backupPath, err)
	}
	var confirmErr error
	confirmed := false
	for attempt := 0; attempt < 2; attempt++ {
		confirmErr = e.backend.Confirm(ctx)
		if confirmErr == nil {
			confirmed = true
			break
		}
		if attempt == 0 {
			if err := sleepContext(ctx, e.cfg.RetryDelay); err != nil {
				break
			}
		}
	}
	if !confirmed {
		return &GuardError{Code: "RESCUE_CONFIRM_FAILED", Message: "emergency access rule was applied but commit-confirm could not be cancelled; native timer remains armed: " + sanitizeText(confirmErr.Error(), 180)}
	}
	if err := e.backend.Save(ctx); err != nil {
		return &GuardError{Code: "RESCUE_SAVE_FAILED", Message: "emergency access rule is active in running config but saving startup config failed: " + sanitizeText(err.Error(), 180)}
	}
	return nil
}

// RescueAllowManagement installs a guard-tagged, low-numbered input rule that
// accepts TCP traffic arriving on the management interface to the router's
// IPv4 management addresses on the configured management ports.
func (e *Engine) RescueAllowManagement(ctx context.Context) (RescueResult, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	if j.IsActive() {
		return RescueResult{}, &GuardError{Code: "ACTIVE_TRANSACTION", Message: "confirm or roll back the active transaction before changing emergency access", State: j.State, TxID: j.TxID}
	}
	current, err := e.backend.Capture(ctx)
	if err != nil {
		return RescueResult{}, &GuardError{Code: "CAPTURE_FAILED", Message: "cannot inspect current firewall: " + sanitizeText(err.Error(), 200), State: j.State, TxID: j.TxID}
	}
	if existingID, _ := rescueRuleFromCommands(current.Commands); existingID > 0 {
		return RescueResult{Active: true, RuleID: existingID, Description: RescueRuleDescription, AllowedPorts: append([]int(nil), e.cfg.ManagementPorts...), AllowedIPs: e.rescueIPv4Addresses(), InboundInterface: e.cfg.Interface}, nil
	}
	addresses := e.rescueIPv4Addresses()
	if len(addresses) == 0 {
		return RescueResult{}, &GuardError{Code: "RESCUE_NO_IPV4", Message: "no IPv4 management address is available for the rescue rule", State: j.State, TxID: j.TxID}
	}
	_, used := rescueRuleFromCommands(current.Commands)
	ruleID, err := firstFreeRuleID(used)
	if err != nil {
		return RescueResult{}, &GuardError{Code: "RESCUE_NO_RULE_SLOT", Message: err.Error(), State: j.State, TxID: j.TxID}
	}
	changes := buildRescueAllowChanges(ruleID, e.cfg.Interface, addresses, e.cfg.ManagementPorts)
	_, backupPath, err := e.rescueBackup(ctx, current)
	if err != nil {
		return RescueResult{}, &GuardError{Code: "SNAPSHOT_FAILED", Message: "cannot save pre-rescue backup: " + sanitizeText(err.Error(), 180), State: j.State, TxID: j.TxID}
	}
	if err := e.finishRescueApply(ctx, j, changes, current, backupPath); err != nil {
		if CodeOf(err) == "RESCUE_SAVE_FAILED" {
			j.RescueRuleID = ruleID
			j.UpdatedAt = e.now().UTC()
			_ = e.persistLocked(j)
		}
		return RescueResult{}, err
	}
	j.RescueRuleID = ruleID
	j.UpdatedAt = e.now().UTC()
	if err := e.persistLocked(j); err != nil {
		return RescueResult{}, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "emergency access rule is active but the journal could not record its id", State: j.State, TxID: j.TxID}
	}
	e.logf("event=rescue_allow rule=%d ports=%v ipv4=%v", ruleID, e.cfg.ManagementPorts, addresses)
	return RescueResult{Active: true, RuleID: ruleID, Description: RescueRuleDescription, AllowedPorts: append([]int(nil), e.cfg.ManagementPorts...), AllowedIPs: addresses, InboundInterface: e.cfg.Interface, Saved: true}, nil
}

// RescueCloseManagement removes the guard-tagged emergency rule.
func (e *Engine) RescueCloseManagement(ctx context.Context) (RescueResult, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	if j.IsActive() {
		return RescueResult{}, &GuardError{Code: "ACTIVE_TRANSACTION", Message: "confirm or roll back the active transaction before closing emergency access", State: j.State, TxID: j.TxID}
	}
	current, err := e.backend.Capture(ctx)
	if err != nil {
		return RescueResult{}, &GuardError{Code: "CAPTURE_FAILED", Message: "cannot inspect current firewall: " + sanitizeText(err.Error(), 200), State: j.State, TxID: j.TxID}
	}
	ruleID, _ := rescueRuleFromCommands(current.Commands)
	if ruleID == 0 {
		if j.RescueRuleID != 0 {
			j.RescueRuleID = 0
			j.UpdatedAt = e.now().UTC()
			_ = e.persistLocked(j)
		}
		return RescueResult{Active: false}, nil
	}
	changes := []vyos.Change{{Action: vyos.ActionDelete, Path: []string{"firewall", "ipv4", "input", "filter", "rule", strconv.Itoa(ruleID)}}}
	_, backupPath, err := e.rescueBackup(ctx, current)
	if err != nil {
		return RescueResult{}, &GuardError{Code: "SNAPSHOT_FAILED", Message: "cannot save pre-close backup: " + sanitizeText(err.Error(), 180), State: j.State, TxID: j.TxID}
	}
	if err := e.finishRescueApply(ctx, j, changes, current, backupPath); err != nil {
		return RescueResult{}, err
	}
	j.RescueRuleID = 0
	j.UpdatedAt = e.now().UTC()
	if err := e.persistLocked(j); err != nil {
		return RescueResult{}, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "emergency access rule was removed but journal update failed", State: j.State, TxID: j.TxID}
	}
	e.logf("event=rescue_close rule=%d", ruleID)
	return RescueResult{Active: false, RuleID: ruleID, Saved: true}, nil
}
