package changes

import (
	"strconv"
	"strings"
)

func validSecretName(name string) bool {
	if len(name) < 2 || len(name) > 64 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, ch := range name {
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' {
			return false
		}
	}
	return true
}

func validPPPoeName(name string) bool {
	if !strings.HasPrefix(name, "pppoe") {
		return false
	}
	suffix := strings.TrimPrefix(name, "pppoe")
	if len(suffix) < 1 || len(suffix) > 4 {
		return false
	}
	for _, ch := range suffix {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// pppoeSessionOps emits only the three scalar leaves in the writable slice.
// It never touches authentication, source-interface, addresses, IPv6 or
// load-balancing nodes, so credentials cannot be copied or disclosed here.
func pppoeSessionOps(next, previous PPPoeSessionSettings) ([]VyosOp, error) {
	if !validPPPoeName(next.Name) || next.Name != previous.Name {
		return nil, validationError("输入参数无效：name。")
	}
	base := []string{"interfaces", "pppoe", next.Name}
	ops := make([]VyosOp, 0, 3)
	if next.Description != previous.Description {
		if next.Description == "" {
			ops = append(ops, deleteOp(appendCopy(base, "description")))
		} else {
			ops = append(ops, setOp(appendCopy(base, "description"), next.Description))
		}
	}
	if !intPtrEqual(next.MTU, previous.MTU) {
		if next.MTU == nil {
			ops = append(ops, deleteOp(appendCopy(base, "mtu")))
		} else {
			ops = append(ops, setOp(appendCopy(base, "mtu"), strconv.Itoa(*next.MTU)))
		}
	}
	if next.Enabled != previous.Enabled {
		if next.Enabled {
			ops = append(ops, deleteOp(appendCopy(base, "disable")))
		} else {
			ops = append(ops, setOp(appendCopy(base, "disable")))
		}
	}
	if len(ops) == 0 {
		return nil, Errorf(409, "NO_CHANGE", "PPPoE 会话 %s 的说明、MTU 与启用状态均未变化。", next.Name)
	}
	return ops, nil
}

// pppoeCreateOps resolves credentials only in memory at apply time. Callers
// must never persist, log or return the resulting secret values.
func pppoeCreateOps(p PPPoeSessionCreatePayload, username, password string) ([]VyosOp, error) {
	if !validPPPoeName(p.Name) || username == "" || password == "" {
		return nil, validationError("PPPoE 新建参数无效。")
	}
	base := []string{"interfaces", "pppoe", p.Name}
	ops := []VyosOp{
		setOp(appendCopy(base, "source-interface"), p.SourceInterface),
		setOp(appendCopy(base, "authentication", "username"), username),
		setOp(appendCopy(base, "authentication", "password"), password),
		setOp(appendCopy(base, "disable")),
	}
	if p.Description != "" {
		ops = append(ops, setOp(appendCopy(base, "description"), p.Description))
	}
	if p.MTU != nil {
		ops = append(ops, setOp(appendCopy(base, "mtu"), strconv.Itoa(*p.MTU)))
	}
	if p.MRU != nil {
		ops = append(ops, setOp(appendCopy(base, "mru"), strconv.Itoa(*p.MRU)))
	}
	return ops, nil
}

func pppoeAuthSetOps(p PPPoeAuthSetPayload, username, password string) ([]VyosOp, error) {
	if !validPPPoeName(p.Name) || !validSecretName(p.UsernameSecret) || !validSecretName(p.PasswordSecret) || p.UsernameSecret == p.PasswordSecret || username == "" || password == "" {
		return nil, validationError("PPPoE 认证替换参数无效。")
	}
	base := []string{"interfaces", "pppoe", p.Name, "authentication"}
	return []VyosOp{setOp(appendCopy(base, "username"), username), setOp(appendCopy(base, "password"), password)}, nil
}

func pppoeAuthSetDiff(p PPPoeAuthSetPayload) []string {
	base := "interfaces pppoe " + p.Name + " authentication "
	return []string{
		"+ set " + base + "username '${SECRET:" + p.UsernameSecret + "}'",
		"+ set " + base + "password '${SECRET:" + p.PasswordSecret + "}'",
	}
}

func pppoeCreateDiff(p PPPoeSessionCreatePayload) []string {
	base := "interfaces pppoe " + p.Name
	lines := []string{
		"+ set " + base + " source-interface " + quoteValue(p.SourceInterface),
		"+ set " + base + " authentication username '${SECRET:" + p.UsernameSecret + "}'",
		"+ set " + base + " authentication password '${SECRET:" + p.PasswordSecret + "}'",
		"+ set " + base + " disable",
	}
	if p.Description != "" {
		lines = append(lines, "+ set "+base+" description "+quoteValue(p.Description))
	}
	if p.MTU != nil {
		lines = append(lines, "+ set "+base+" mtu "+strconv.Itoa(*p.MTU))
	}
	if p.MRU != nil {
		lines = append(lines, "+ set "+base+" mru "+strconv.Itoa(*p.MRU))
	}
	return lines
}

func pppoeSessionDiff(next, previous PPPoeSessionSettings) []string {
	base := "interfaces pppoe " + next.Name
	lines := make([]string, 0, 3)
	if next.Description != previous.Description {
		if next.Description != "" {
			lines = append(lines, "~ set "+base+" description "+quoteValue(next.Description))
		} else {
			lines = append(lines, "- delete "+base+" description")
		}
	}
	if !intPtrEqual(next.MTU, previous.MTU) {
		if next.MTU != nil {
			lines = append(lines, "~ set "+base+" mtu "+strconv.Itoa(*next.MTU))
		} else {
			lines = append(lines, "- delete "+base+" mtu")
		}
	}
	if next.Enabled != previous.Enabled {
		if next.Enabled {
			lines = append(lines, "- delete "+base+" disable")
		} else {
			lines = append(lines, "+ set "+base+" disable")
		}
	}
	return lines
}
