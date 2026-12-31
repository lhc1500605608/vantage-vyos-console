package router

import (
	"sort"
	"strconv"
	"strings"

	"vantage/internal/changes"
)

const (
	policyQoSDefaultReserveKbit = 1000000
	// Root HTB rate is a software ceiling, not a physical link cap. Keeping a
	// generous floor lets unclassified/other clients borrow above 1 Gbps on
	// faster links while each limited client's own ceiling remains exact.
	policyQoSRootFloorKbit = 10000000
)

// buildQoS computes the complete owned HTB configuration per interface. Only
// policies named with policyQoSPrefix are ever replaced or removed; an
// interface already bound to an administrator's own QoS policy is left alone.
func (p *policyPlan) buildQoS(policies []ClientPolicy, clients map[string]*ClientDevice, raw, qosRaw configMap, clientData *ClientData, wan *WanData, storedSignature string) {
	byInterface := map[string][]policyQoSClass{}
	wanInterfaces := []string{}
	seenWAN := map[string]bool{}
	if wan != nil {
		for _, name := range wan.Summary.DefaultEgressInterfaces {
			name = strings.TrimSpace(name)
			if name == "" || seenWAN[name] || !changes.IsValidFirewallInterfaceName(name) {
				continue
			}
			seenWAN[name] = true
			wanInterfaces = append(wanInterfaces, name)
		}
	}
	sort.Strings(wanInterfaces)
	for i := range policies {
		policy := &policies[i]
		o := p.outcomes[policy.ClientID]
		if o == nil || !o.wantedRate || !policy.desired {
			continue
		}
		dev := clients[policy.ClientID]
		ipv4, hasV4, _ := policyTargets(dev)
		if !hasV4 {
			continue
		}
		if policy.UploadKbps > 0 {
			if len(wanInterfaces) == 0 {
				o.errors = append(o.errors, "未找到默认出口接口，未应用上传限速")
			} else {
				for _, iface := range wanInterfaces {
					byInterface[iface] = append(byInterface[iface], policyQoSClass{
						ClientID: policy.ClientID, Direction: "upload", RateKbps: policy.UploadKbps,
						Target: ipv4.String(), AddressNode: "source",
					})
				}
			}
		}
		if policy.DownloadKbps > 0 {
			iface := ""
			if dev != nil && dev.Interface != nil {
				iface = strings.TrimSpace(*dev.Interface)
			}
			if iface == "" || !changes.IsValidFirewallInterfaceName(iface) {
				o.errors = append(o.errors, "无法确定终端接入接口，未应用下载限速")
			} else {
				byInterface[iface] = append(byInterface[iface], policyQoSClass{
					ClientID: policy.ClientID, Direction: "download", RateKbps: policy.DownloadKbps,
					Target: ipv4.String(), AddressNode: "destination",
				})
			}
		}
	}

	// Duplicate targets would make tc classification ambiguous. Deterministic
	// client-id ordering keeps one owner and reports the conflict on the other.
	ownerByTarget := map[string]string{}
	for _, iface := range policySortedInterfaceKeys(byInterface) {
		kept := byInterface[iface][:0]
		for _, class := range byInterface[iface] {
			key := iface + "|" + class.AddressNode + "|" + class.Target
			if owner, exists := ownerByTarget[key]; exists && owner != class.ClientID {
				p.outcomes[class.ClientID].errors = append(p.outcomes[class.ClientID].errors, "与其他终端策略命中同一地址")
				continue
			}
			ownerByTarget[key] = class.ClientID
			kept = append(kept, class)
		}
		byInterface[iface] = kept
	}

	desired := map[string]policyQoSDesired{}
	hadConflict := map[string]bool{}
	for _, iface := range policySortedInterfaceKeys(byInterface) {
		classes := byInterface[iface]
		if len(classes) == 0 {
			continue
		}
		policyName := qosPolicyName(iface)
		if binding := rawEgressBinding(qosRaw, iface); binding != "" && binding != policyName {
			for _, class := range classes {
				o := p.outcomes[class.ClientID]
				o.errors = append(o.errors, "接口 "+iface+" 已有其他 QoS 策略，未覆盖")
				hadConflict[class.ClientID] = true
			}
			continue
		}
		sort.SliceStable(classes, func(i, j int) bool {
			if classes[i].ClientID != classes[j].ClientID {
				return classes[i].ClientID < classes[j].ClientID
			}
			if classes[i].Direction != classes[j].Direction {
				return classes[i].Direction < classes[j].Direction
			}
			return classes[i].Target < classes[j].Target
		})
		for idx := range classes {
			classes[idx].ClassID = 10 + idx
			if classes[idx].ClassID > 4095 {
				o := p.outcomes[classes[idx].ClientID]
				o.errors = append(o.errors, "单接口限速策略数量超出上限")
				hadConflict[classes[idx].ClientID] = true
				classes = classes[:idx]
				break
			}
		}
		if len(classes) == 0 {
			continue
		}
		desired[iface] = policyQoSDesired{Interface: iface, Policy: policyName, Classes: classes}
	}
	// A client is considered shaped only when every requested direction was
	// actually represented in the plan. A partial application stays visible as
	// an error instead of claiming the full limit is active.
	for id, o := range p.outcomes {
		if !o.wantedRate {
			continue
		}
		if hadConflict[id] {
			continue
		}
		dev := clients[id]
		_, hasV4, _ := policyTargets(dev)
		if !hasV4 {
			continue
		}
		applied := 0
		policy := p.desiredByID[id]
		for _, iface := range policySortedDesiredInterfaces(desired) {
			for _, c := range desired[iface].Classes {
				if c.ClientID == id {
					applied++
				}
			}
		}
		expected := 0
		if policy.UploadKbps > 0 && len(wanInterfaces) > 0 {
			expected += len(wanInterfaces)
		}
		if policy.DownloadKbps > 0 {
			iface := ""
			if dev != nil && dev.Interface != nil {
				iface = strings.TrimSpace(*dev.Interface)
			}
			if iface != "" && changes.IsValidFirewallInterfaceName(iface) {
				expected++
			}
		}
		if expected > 0 && applied == expected {
			o.rateApplied = true
		}
	}

	list := make([]policyQoSDesired, 0, len(desired))
	for _, iface := range policySortedDesiredInterfaces(desired) {
		list = append(list, desired[iface])
	}
	p.qosSignature = policyJSONHash(list)
	ownedBindings := rawOwnedQoSBindings(qosRaw)
	ownedPolicies := rawOwnedQoSPolicies(qosRaw)
	if len(list) == 0 && len(ownedBindings) == 0 && len(ownedPolicies) == 0 {
		return
	}
	upToDate := p.qosSignature == storedSignature && storedSignature != ""
	for _, d := range list {
		if !ownedPolicies[d.Policy] || ownedBindings[d.Interface] != d.Policy {
			upToDate = false
		}
	}
	desiredNames := map[string]bool{}
	for _, d := range list {
		desiredNames[d.Policy] = true
	}
	for iface, name := range ownedBindings {
		d, wanted := desired[iface]
		if !wanted || d.Policy != name {
			upToDate = false
		}
	}
	for name := range ownedPolicies {
		if !desiredNames[name] {
			upToDate = false
		}
	}
	if upToDate {
		return
	}

	// Rebuild our complete owned slice in one guarded commit. Binding deletions
	// precede policy deletions; all policy leaves are created before bindings.
	bindInterfaces := make([]string, 0, len(ownedBindings))
	for iface := range ownedBindings {
		bindInterfaces = append(bindInterfaces, iface)
	}
	sort.Strings(bindInterfaces)
	for _, iface := range bindInterfaces {
		p.ops = append(p.ops, changes.VyosOp{Op: "delete", Path: []string{"qos", "interface", iface, policyQoSEgressKey}})
	}
	policyNames := make([]string, 0, len(ownedPolicies))
	for name := range ownedPolicies {
		policyNames = append(policyNames, name)
	}
	sort.Strings(policyNames)
	for _, name := range policyNames {
		p.ops = append(p.ops, changes.VyosOp{Op: "delete", Path: []string{"qos", "policy", "shaper", name}})
	}
	for _, d := range list {
		sumRates := 0
		for _, c := range d.Classes {
			sumRates += c.RateKbps
		}
		rootKbit := sumRates + policyQoSDefaultReserveKbit
		if rootKbit < policyQoSRootFloorKbit {
			rootKbit = policyQoSRootFloorKbit
		}
		rootRate := strconv.Itoa(rootKbit) + "kbit"
		base := []string{"qos", "policy", "shaper", d.Policy}
		p.ops = append(p.ops,
			policySetOp(appendCopyPath(base, "description"), "Vantage managed per-client traffic shaping"),
			policySetOp(appendCopyPath(base, "bandwidth"), rootRate),
			policySetOp(appendCopyPath(base, "default", "bandwidth"), strconv.Itoa(policyQoSDefaultReserveKbit)+"kbit"),
			policySetOp(appendCopyPath(base, "default", "ceiling"), rootRate),
		)
		for _, c := range d.Classes {
			rate := strconv.Itoa(c.RateKbps) + "kbit"
			classBase := appendCopyPath(base, "class", strconv.Itoa(c.ClassID))
			p.ops = append(p.ops,
				policySetOp(appendCopyPath(classBase, "bandwidth"), rate),
				policySetOp(appendCopyPath(classBase, "ceiling"), rate),
				policySetOp(appendCopyPath(classBase, "match", "client", "ip", c.AddressNode, "address"), c.Target),
			)
		}
	}
	for _, d := range list {
		p.ops = append(p.ops, policySetOp([]string{"qos", "interface", d.Interface, policyQoSEgressKey}, d.Policy))
	}
	p.qosChanged = true
}

func policySortedDesiredInterfaces(m map[string]policyQoSDesired) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func policySortedInterfaceKeys(m map[string][]policyQoSClass) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
