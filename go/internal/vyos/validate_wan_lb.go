package vyos

import (
	"errors"
	"net/netip"
	"strconv"
)

func allowedWanLoadBalancingPath(path []string) bool {
	if len(path) < 2 || path[0] != "load-balancing" || path[1] != "wan" {
		return false
	}
	// Delete whole `load-balancing wan`
	if len(path) == 2 {
		return true
	}
	switch path[2] {
	case "disable-source-nat":
		return len(path) == 3
	case "sticky-connections":
		return len(path) == 4 && path[3] == "inbound"
	case "interface-health":
		if len(path) < 5 || !ifaceWriteName.MatchString(path[3]) {
			return false
		}
		switch len(path) {
		case 5:
			return path[4] == "nexthop" || path[4] == "failure-count" || path[4] == "success-count"
		case 7:
			// Only ping tests are allowed; user-defined scripts remain strictly blocked.
			return path[4] == "test" && positiveRuleID(path[5]) && (path[6] == "type" || path[6] == "target")
		}
		return false
	case "rule":
		if len(path) < 5 || !positiveRuleID(path[3]) {
			return false
		}
		switch len(path) {
		case 5:
			return path[4] == "description" || path[4] == "inbound-interface" || path[4] == "protocol" || path[4] == "failover"
		case 7:
			return path[4] == "interface" && ifaceWriteName.MatchString(path[5]) && path[6] == "weight"
		}
		return false
	}
	return false
}

func validateWanLoadBalancingWrite(change Change) error {
	path := change.Path
	if len(path) == 2 {
		if change.Action != ActionDelete || change.Value != "" {
			return errors.New("load-balancing wan root only permits valueless delete")
		}
		return nil
	}
	if change.Action != ActionSet {
		return errors.New("load-balancing wan leaves only permit set")
	}
	switch path[2] {
	case "disable-source-nat", "sticky-connections":
		if change.Value != "" {
			return errors.New("load-balancing wan flag must be valueless")
		}
		return nil
	case "interface-health":
		if len(path) == 5 {
			switch path[4] {
			case "nexthop":
				if change.Value == "dhcp" {
					return nil
				}
				addr, err := netip.ParseAddr(change.Value)
				if err != nil || !addr.Is4() {
					return errors.New("interface-health nexthop must be dhcp or a valid IPv4 address")
				}
				return nil
			case "failure-count", "success-count":
				n, err := strconv.Atoi(change.Value)
				if err != nil || n < 1 || n > 20 {
					return errors.New("interface-health count must be between 1 and 20")
				}
				return nil
			}
		}
		if len(path) == 7 && path[4] == "test" {
			switch path[6] {
			case "type":
				if change.Value != "ping" {
					return errors.New("interface-health test type is restricted to ping")
				}
				return nil
			case "target":
				addr, err := netip.ParseAddr(change.Value)
				if err != nil || !addr.Is4() {
					return errors.New("interface-health ping target must be a valid IPv4 address")
				}
				return nil
			}
		}
	case "rule":
		if len(path) == 5 {
			switch path[4] {
			case "description":
				if len(change.Value) == 0 || len(change.Value) > 120 {
					return errors.New("load-balancing rule description must be 1..120 bytes")
				}
				return nil
			case "inbound-interface":
				if !ifaceWriteName.MatchString(change.Value) {
					return errors.New("load-balancing inbound-interface is invalid")
				}
				return nil
			case "protocol":
				if change.Value != "all" && change.Value != "tcp" && change.Value != "udp" && change.Value != "tcp_udp" {
					return errors.New("load-balancing rule protocol is invalid")
				}
				return nil
			case "failover":
				if change.Value != "" {
					return errors.New("load-balancing failover must be a valueless flag")
				}
				return nil
			}
		}
		if len(path) == 7 && path[4] == "interface" && path[6] == "weight" {
			n, err := strconv.Atoi(change.Value)
			if err != nil || n < 1 || n > 255 {
				return errors.New("load-balancing interface weight must be between 1 and 255")
			}
			return nil
		}
	}
	return errors.New("unsupported load-balancing wan leaf")
}
