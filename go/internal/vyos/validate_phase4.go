package vyos

import (
	"errors"
	"net/netip"
	"strconv"
)

func allowedStaticHostMappingPath(path []string) bool {
	if len(path) < 4 || len(path) > 5 || path[0] != "system" || path[1] != "static-host-mapping" || path[2] != "host-name" {
		return false
	}
	if !staticHostPattern.MatchString(path[3]) || len(path[3]) > 128 {
		return false
	}
	if len(path) == 4 {
		return true
	}
	return path[4] == "inet" || path[4] == "alias"
}

func validateStaticHostMappingWrite(change Change) error {
	path := change.Path
	if len(path) == 4 {
		if change.Action != ActionDelete {
			return errors.New("static-host-mapping host-name node only permits delete")
		}
		return nil
	}
	if change.Action == ActionDelete {
		return nil
	}
	if change.Action != ActionSet {
		return errors.New("unsupported static-host-mapping action")
	}
	switch path[4] {
	case "inet":
		addr, err := netip.ParseAddr(change.Value)
		if err != nil || addr.Zone() != "" {
			return errors.New("static-host-mapping inet must be a valid IPv4 or IPv6 address")
		}
	case "alias":
		if !staticHostPattern.MatchString(change.Value) || len(change.Value) > 128 {
			return errors.New("static-host-mapping alias must be a valid hostname")
		}
	default:
		return errors.New("unsupported static-host-mapping leaf")
	}
	return nil
}

func allowedDHCPServerPath(path []string) bool {
	if len(path) == 2 && path[0] == "service" && path[1] == "dhcp-server" {
		return true
	}
	if len(path) < 4 || path[0] != "service" || path[1] != "dhcp-server" || path[2] != "shared-network-name" {
		return false
	}
	if !dhcpNetNamePattern.MatchString(path[3]) {
		return false
	}
	// Delete whole shared-network-name
	if len(path) == 4 {
		return true
	}
	if len(path) < 6 || path[4] != "subnet" {
		return false
	}
	if _, err := netip.ParsePrefix(path[5]); err != nil {
		return false
	}
	// Delete whole subnet
	if len(path) == 6 {
		return true
	}
	// Existing static-mapping writes
	if path[6] == "static-mapping" && len(path) >= 8 {
		return true
	}
	switch len(path) {
	case 7:
		return path[6] == "subnet-id" || path[6] == "lease"
	case 8:
		return path[6] == "option" && (path[7] == "default-router" || path[7] == "name-server")
	case 9:
		if path[6] == "range" && dhcpRangeNamePattern.MatchString(path[7]) && (path[8] == "start" || path[8] == "stop") {
			return true
		}
		if path[6] == "option" && path[7] == "name-server" {
			return true
		}
	}
	return false
}

func validateDHCPServerWrite(change Change) error {
	path := change.Path
	if len(path) == 2 && path[0] == "service" && path[1] == "dhcp-server" {
		if change.Action != ActionDelete || change.Value != "" {
			return errors.New("service dhcp-server root only permits valueless delete")
		}
		return nil
	}
	// Legacy static-mapping writes keep their existing path contract.
	if len(path) >= 7 && path[6] == "static-mapping" {
		return nil
	}
	if len(path) == 4 || len(path) == 6 {
		if change.Action != ActionDelete {
			return errors.New("dhcp shared-network/subnet root only permits delete")
		}
		return nil
	}
	if len(path) == 9 && path[6] == "option" && path[7] == "name-server" {
		if change.Action != ActionDelete {
			return errors.New("dhcp option name-server <ip> only permits delete")
		}
		addr, err := netip.ParseAddr(path[8])
		if err != nil || !addr.Is4() {
			return errors.New("dhcp option name-server target must be a valid IPv4 address")
		}
		return nil
	}
	if change.Action != ActionSet {
		return errors.New("unsupported dhcp pool action")
	}
	switch {
	case len(path) == 7 && path[6] == "subnet-id":
		n, err := strconv.Atoi(change.Value)
		if err != nil || n < 1 || n > 4096 {
			return errors.New("dhcp subnet-id must be an integer between 1 and 4096")
		}
	case len(path) == 7 && path[6] == "lease":
		n, err := strconv.Atoi(change.Value)
		if err != nil || n < 60 || n > 2_592_000 {
			return errors.New("dhcp lease must be between 60 and 2592000 seconds")
		}
	case len(path) == 9 && path[6] == "range":
		addr, err := netip.ParseAddr(change.Value)
		if err != nil || !addr.Is4() {
			return errors.New("dhcp range start/stop must be a valid IPv4 address")
		}
	case len(path) == 8 && path[6] == "option":
		addr, err := netip.ParseAddr(change.Value)
		if err != nil || !addr.Is4() {
			return errors.New("dhcp option default-router/name-server must be a valid IPv4 address")
		}
	default:
		return errors.New("unsupported dhcp pool leaf")
	}
	return nil
}

func allowedHairpinSourceNatPath(path []string) bool {
	if len(path) < 4 || path[0] != "nat" || path[1] != "source" || path[2] != "rule" || !positiveRuleID(path[3]) {
		return false
	}
	switch len(path) {
	case 4:
		return true
	case 5:
		return path[4] == "description" || path[4] == "protocol" || path[4] == "disable"
	case 6:
		switch path[4] {
		case "outbound-interface":
			return path[5] == "name"
		case "source":
			return path[5] == "address"
		case "destination":
			return path[5] == "address" || path[5] == "port"
		case "translation":
			return path[5] == "address"
		}
	}
	return false
}

func validateHairpinSourceNatWrite(change Change) error {
	path := change.Path
	if len(path) == 4 {
		if change.Action != ActionDelete {
			return errors.New("nat source rule root only permits delete")
		}
		return nil
	}
	if len(path) == 5 && path[4] == "disable" {
		if change.Value != "" {
			return errors.New("nat source rule disable must be a valueless flag")
		}
		return nil
	}
	if change.Action != ActionSet {
		return errors.New("nat source rule leaves only permit set")
	}
	switch {
	case len(path) == 5 && path[4] == "description":
		if !hairpinDescPrefix.MatchString(change.Value) {
			return errors.New("nat source rule description must carry a Vantage [VP:dnat:<id>] ownership tag")
		}
	case len(path) == 5 && path[4] == "protocol":
		if change.Value != "tcp" && change.Value != "udp" && change.Value != "tcp_udp" {
			return errors.New("nat source rule protocol must be tcp, udp or tcp_udp")
		}
	case len(path) == 6 && path[4] == "outbound-interface" && path[5] == "name":
		if !ifaceWriteName.MatchString(change.Value) {
			return errors.New("nat source outbound-interface name is invalid")
		}
	case len(path) == 6 && path[4] == "source" && path[5] == "address":
		p, err := netip.ParsePrefix(change.Value)
		if err != nil || !p.Addr().Is4() {
			return errors.New("nat source address must be a valid IPv4 CIDR")
		}
	case len(path) == 6 && path[4] == "destination" && path[5] == "address":
		a, err := netip.ParseAddr(change.Value)
		if err != nil || !a.Is4() {
			return errors.New("nat source destination address must be a valid IPv4 address")
		}
	case len(path) == 6 && path[4] == "destination" && path[5] == "port":
		n, err := strconv.Atoi(change.Value)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("nat source destination port must be between 1 and 65535")
		}
	case len(path) == 6 && path[4] == "translation" && path[5] == "address":
		if change.Value != "masquerade" {
			return errors.New("nat source translation address is restricted to masquerade for Hairpin NAT")
		}
	default:
		return errors.New("unsupported nat source rule leaf")
	}
	return nil
}
