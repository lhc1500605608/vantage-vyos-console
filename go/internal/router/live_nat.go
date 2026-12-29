package router

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"vantage/internal/changes"
)

// This file parses VyOS `nat source rule <N>` entries for read-only
// observation. Source NAT is never written by this console: every parsed rule
// carries ReadOnly=true and no write operation is generated here. The legacy
// destination-NAT parseNat/PrepareChange paths are untouched.

// sourceNatRuleKnownKeys are the rule attributes the read-only model renders.
// Anything else is reported by field name in Unsupported (never by value) and
// the rule is still returned.
var sourceNatRuleKnownKeys = map[string]bool{
	"description": true, "disable": true, "log": true,
	"outbound-interface": true, "inbound-interface": true,
	"source": true, "destination": true, "translation": true, "protocol": true,
}

// parseSourceNatRules returns every numeric `nat source rule` entry in numeric
// order, including disabled rules and rules with attributes the model cannot
// represent. Non-numeric keys and empty nodes are ignored like the destination
// parser does.
func parseSourceNatRules(config configMap) []changes.SourceNatRule {
	rules := []changes.SourceNatRule{}
	nodes := asObj(asObj(asObj(config["nat"])["source"])["rule"])
	for _, key := range sortedNumericKeys(nodes) {
		id, err := strconv.Atoi(key)
		node := asObj(nodes[key])
		if err != nil || id <= 0 || len(node) == 0 {
			continue
		}
		rules = append(rules, parseSourceNatRuleNode(id, node))
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules
}

func parseSourceNatRuleNode(id int, node configMap) changes.SourceNatRule {
	unsupported := []string{}
	add := func(code string) {
		if code != "" && !sliceHasString(unsupported, code) {
			unsupported = append(unsupported, code)
		}
	}
	rule := changes.SourceNatRule{
		ID:                   id,
		Enabled:              !has(node, "disable"),
		Log:                  has(node, "log"),
		SourceAddresses:      []string{},
		SourcePorts:          []string{},
		SourceGroups:         []changes.SourceNatGroupRef{},
		DestinationAddresses: []string{},
		DestinationPorts:     []string{},
		DestinationGroups:    []changes.SourceNatGroupRef{},
		ReadOnly:             true,
		ReadOnlyReason:       changes.Ptr(changes.SourceNatReadOnlyReason),
		Unsupported:          []string{},
	}
	if description := asString(node["description"]); description != nil {
		rule.Description = *description
	} else {
		rule.Description = fmt.Sprintf("源 NAT 规则 #%d", id)
	}
	for _, key := range sortedKeys(node) {
		if !sourceNatRuleKnownKeys[key] {
			add(key)
		}
	}
	rule.OutboundInterface, rule.OutboundInterfaceKind = parseSourceNatInterface(node, "outbound-interface", add)
	rule.InboundInterface, rule.InboundInterfaceKind = parseSourceNatInterface(node, "inbound-interface", add)

	if raw, ok := node["protocol"]; ok && raw != nil {
		values, complex := natLeafValues(raw)
		if complex {
			add("protocol:complex")
		}
		values = uniqueNonEmpty(values)
		if len(values) > 0 {
			text := strings.Join(values, ",")
			rule.Protocol = &text
		}
	}
	parseSourceNatMatch(node, "source", &rule.SourceAddresses, &rule.SourcePorts, &rule.SourceGroups, add)
	parseSourceNatMatch(node, "destination", &rule.DestinationAddresses, &rule.DestinationPorts, &rule.DestinationGroups, add)

	if raw, ok := node["translation"]; ok && raw != nil {
		translation, isMap := raw.(map[string]any)
		if !isMap {
			add("translation:unexpected-shape")
		} else {
			for _, key := range sortedKeys(translation) {
				switch key {
				case "address":
					text, present, complex := natLeafText(translation[key])
					if complex {
						add("translation.address:complex")
					}
					if present {
						rule.TranslationAddress = &text
					}
				case "port":
					text, present, complex := natLeafText(translation[key])
					if complex {
						add("translation.port:complex")
					}
					if present {
						rule.TranslationPort = &text
					}
				default:
					add("translation." + key)
				}
			}
		}
	}
	rule.Unsupported = unsupported
	return rule
}

// parseSourceNatInterface renders an outbound-interface / inbound-interface
// node: {name: X} => (X,"name"), {group: G} => (G,"group"), a scalar legacy
// value => (X,"name"). Anything else is reported via add with dotted field
// names only.
func parseSourceNatInterface(node configMap, key string, add func(string)) (*string, string) {
	raw, ok := node[key]
	if !ok || raw == nil {
		return nil, ""
	}
	switch value := raw.(type) {
	case []any:
		if len(value) == 1 {
			return parseSourceNatInterface(configMap{key: value[0]}, key, add)
		}
		add(key + ":multiple")
		return nil, ""
	case map[string]any:
		var name, group *string
		for _, child := range sortedKeys(value) {
			switch child {
			case "name":
				text, present, complex := natLeafText(value[child])
				if complex {
					add(key + ".name:complex")
				}
				if present {
					name = &text
				}
			case "group":
				text, present, complex := natLeafText(value[child])
				if complex {
					add(key + ".group:complex")
				}
				if present {
					group = &text
				}
			default:
				add(key + "." + child)
			}
		}
		switch {
		case name != nil && group != nil:
			add(key + ":name-and-group")
			return name, "name"
		case name != nil:
			return name, "name"
		case group != nil:
			return group, "group"
		}
		return nil, ""
	default:
		text, present, complex := natLeafText(raw)
		if complex {
			add(key + ":complex")
			return nil, ""
		}
		if present {
			return &text, "name"
		}
		return nil, ""
	}
}

// parseSourceNatMatch renders a source/destination match node: address/port
// values and any group kind (network-group, address-group, port-group,
// mac-group, ...). Unknown child attributes are reported by dotted field path.
func parseSourceNatMatch(node configMap, key string, addresses, ports *[]string, groups *[]changes.SourceNatGroupRef, add func(string)) {
	raw, exists := node[key]
	if !exists || raw == nil {
		return
	}
	match, isMap := raw.(map[string]any)
	if !isMap {
		// Tolerate a scalar value as a single address, never silently drop it.
		values, complex := natLeafValues(raw)
		if complex {
			add(key + ":complex")
		}
		for _, value := range uniqueNonEmpty(values) {
			*addresses = appendUniqueString(*addresses, value)
		}
		return
	}
	for _, child := range sortedKeys(match) {
		switch child {
		case "address":
			values, complex := natLeafValues(match[child])
			if complex {
				add(key + ".address:complex")
			}
			for _, value := range uniqueNonEmpty(values) {
				*addresses = appendUniqueString(*addresses, value)
			}
		case "port":
			values, complex := natLeafValues(match[child])
			if complex {
				add(key + ".port:complex")
			}
			for _, value := range uniqueNonEmpty(values) {
				*ports = appendUniqueString(*ports, value)
			}
		case "group":
			groupNode, isGroupMap := match[child].(map[string]any)
			if !isGroupMap {
				add(key + ".group:unexpected-shape")
				continue
			}
			for _, kind := range sortedKeys(groupNode) {
				if kind == "" {
					continue
				}
				names, complex := natLeafValues(groupNode[kind])
				if complex {
					add(key + ".group." + kind + ":complex")
				}
				for _, name := range uniqueNonEmpty(names) {
					ref := changes.SourceNatGroupRef{Kind: kind, Name: name}
					found := false
					for _, existing := range *groups {
						if existing == ref {
							found = true
							break
						}
					}
					if !found {
						*groups = append(*groups, ref)
					}
				}
			}
		default:
			add(key + "." + child)
		}
	}
}

// natLeafValues flattens a VyOS leaf node into text values. Scalars and arrays
// of scalars are values; a map whose children are valueless flag nodes
// ({"10.0.0.0/8": {}}) carries the key as its value. Any other nested map is
// "complex": the caller records an unsupported field code instead of guessing.
func natLeafValues(value any) ([]string, bool) {
	out := []string{}
	complex := false
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case nil:
		case []any:
			for _, item := range x {
				walk(item)
			}
		case map[string]any:
			for _, key := range sortedKeys(x) {
				switch child := x[key].(type) {
				case map[string]any:
					if len(child) == 0 {
						if key != "" {
							out = append(out, key)
						}
						continue
					}
					complex = true
				case []any:
					if len(child) == 0 {
						if key != "" {
							out = append(out, key)
						}
						continue
					}
					complex = true
				default:
					complex = true
				}
			}
		default:
			if text, ok := numberText(x); ok && text != "" {
				out = append(out, text)
			}
		}
	}
	walk(value)
	return out, complex
}

// natLeafText converts a mandatory single-valued leaf. present=false with
// complex=false means the node was absent/empty; complex=true means it held
// multiple or nested values the model cannot claim as one value.
func natLeafText(value any) (text string, present bool, complex bool) {
	values, isComplex := natLeafValues(value)
	if isComplex {
		return "", false, true
	}
	values = uniqueNonEmpty(values)
	switch len(values) {
	case 0:
		return "", false, false
	case 1:
		return values[0], true, false
	default:
		return "", false, true
	}
}

func uniqueNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

func appendUniqueString(list []string, value string) []string {
	if sliceHasString(list, value) {
		return list
	}
	return append(list, value)
}

// summarizeSourceNat builds the compact multi-WAN overview from the read-only
// source rules. A rule contributes its outbound interface (kind "name") or
// outbound group (kind "group") to the enabled lists only when it is enabled.
// All slices are non-nil; Masquerade counts rules (enabled or disabled) whose
// translation address is exactly "masquerade".
func summarizeSourceNat(rules []changes.SourceNatRule) SourceNatSummary {
	summary := SourceNatSummary{
		EnabledOutboundInterfaces: []string{},
		EnabledOutboundGroups:     []string{},
		Rules:                     []SourceNatRuleBrief{},
	}
	for _, rule := range rules {
		summary.Total++
		if rule.Enabled {
			summary.Enabled++
		} else {
			summary.Disabled++
		}
		masquerade := rule.TranslationAddress != nil && *rule.TranslationAddress == "masquerade"
		if masquerade {
			summary.Masquerade++
		}
		if len(rule.Unsupported) > 0 {
			summary.WithUnsupported++
		}
		if rule.Enabled && rule.OutboundInterface != nil && *rule.OutboundInterface != "" {
			switch rule.OutboundInterfaceKind {
			case "name":
				summary.EnabledOutboundInterfaces = appendUniqueString(summary.EnabledOutboundInterfaces, *rule.OutboundInterface)
			case "group":
				summary.EnabledOutboundGroups = appendUniqueString(summary.EnabledOutboundGroups, *rule.OutboundInterface)
			}
		}
		summary.Rules = append(summary.Rules, SourceNatRuleBrief{
			ID:                    rule.ID,
			Description:           rule.Description,
			Enabled:               rule.Enabled,
			OutboundInterface:     copyStringPtr(rule.OutboundInterface),
			OutboundInterfaceKind: rule.OutboundInterfaceKind,
			TranslationAddress:    copyStringPtr(rule.TranslationAddress),
			Masquerade:            masquerade,
			ReadOnly:              rule.ReadOnly,
			UnsupportedCount:      len(rule.Unsupported),
		})
	}
	return summary
}
