package router

import (
	"vantage/internal/changes"
)

// applyDemoInterfaceAction mirrors the guarded interface writes against the
// synthetic demo state. Safety checks already happened in PrepareChange; these
// checks only guard against state drift between staging and applying.
func applyDemoInterfaceAction(state *DemoState, action changes.Action) error {
	switch action.Type {
	case changes.ActInterfaceAdminSet:
		var p changes.InterfaceAdminSetPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for i := range state.Interfaces {
			if state.Interfaces[i].Name == p.Name && state.Interfaces[i].Type == p.Type {
				state.Interfaces[i].AdminUp = p.Enabled
				if p.Enabled {
					state.Interfaces[i].OperStatus = "up"
				} else {
					state.Interfaces[i].OperStatus = "down"
				}
				return nil
			}
		}
		return changes.NewAppError(409, "INTERFACE_MISSING", "目标接口已不存在。")

	case changes.ActInterfaceVirtualCreate:
		var p changes.InterfaceVirtualCreatePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		for _, iface := range state.Interfaces {
			if iface.Name == p.Name {
				return changes.Errorf(409, "INTERFACE_EXISTS", "接口 %s 已存在。", p.Name)
			}
		}
		enabled := true
		if p.Enabled != nil {
			enabled = *p.Enabled
		}
		addresses := []string{}
		if p.Address != "" {
			addresses = append(addresses, p.Address)
		}
		oper := "down"
		if enabled {
			oper = "up"
		}
		state.Interfaces = append(state.Interfaces, changes.InterfaceInfo{
			Name: p.Name, Type: p.Type, Description: p.Description, Addresses: addresses,
			MTU: 1500, AdminUp: enabled, OperStatus: oper,
		})
		if p.Type == "bridge" && len(p.Members) > 0 {
			if state.InterfaceMembers == nil {
				state.InterfaceMembers = map[string][]string{}
			}
			state.InterfaceMembers[p.Name] = append([]string(nil), p.Members...)
		}
		return nil

	case changes.ActInterfaceVirtualDelete:
		var p changes.InterfaceVirtualDeletePayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		found := false
		filtered := make([]changes.InterfaceInfo, 0, len(state.Interfaces))
		for _, iface := range state.Interfaces {
			if iface.Name == p.Name && iface.Type == p.Type {
				found = true
				continue
			}
			filtered = append(filtered, iface)
		}
		if !found {
			return changes.NewAppError(409, "INTERFACE_MISSING", "目标接口已不存在。")
		}
		state.Interfaces = filtered
		delete(state.InterfaceMembers, p.Name)
		return nil

	case changes.ActInterfaceBridgeMemberSet:
		var p changes.InterfaceBridgeMemberSetPayload
		if err := action.Decode(&p); err != nil {
			return err
		}
		if state.InterfaceMembers == nil {
			state.InterfaceMembers = map[string][]string{}
		}
		current := state.InterfaceMembers[p.Bridge]
		if p.Attached {
			for _, member := range current {
				if member == p.Member {
					return changes.Errorf(409, "NO_CHANGE", "接口 %s 已在网桥 %s 中。", p.Member, p.Bridge)
				}
			}
			state.InterfaceMembers[p.Bridge] = append(current, p.Member)
			return nil
		}
		found := false
		next := make([]string, 0, len(current))
		for _, member := range current {
			if member == p.Member {
				found = true
				continue
			}
			next = append(next, member)
		}
		if !found {
			return changes.Errorf(409, "NO_CHANGE", "接口 %s 不在网桥 %s 中。", p.Member, p.Bridge)
		}
		state.InterfaceMembers[p.Bridge] = next
		return nil
	}
	return changes.Errorf(400, "UNSUPPORTED_CHANGE", "不支持的变更类型：%s", action.Type)
}
