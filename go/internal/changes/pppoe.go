package changes

import (
	"strconv"
	"strings"
)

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
