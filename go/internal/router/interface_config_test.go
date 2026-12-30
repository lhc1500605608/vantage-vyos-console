package router

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"vantage/internal/changes"
)

func guardInfo(name, typ string, adminUp bool, addresses ...string) InterfaceInfo {
	if addresses == nil {
		addresses = []string{}
	}
	return InterfaceInfo{
		InterfaceInfo:       changes.InterfaceInfo{Name: name, Type: typ, AdminUp: adminUp, Addresses: addresses},
		Configured:          true,
		ConfiguredAddresses: append([]string{}, addresses...),
		RuntimeAddresses:    []InterfaceAddress{},
	}
}

func TestLiveInterfaceGuardProtectsManagementBridgeAndMembers(t *testing.T) {
	t.Setenv("VANTAGE_MANAGEMENT_INTERFACES", "")
	t.Setenv("VANTAGE_GUARD_INTERFACE", "")
	t.Setenv("VANTAGE_MANAGEMENT_IPS", "")
	t.Setenv("VANTAGE_GUARD_MANAGEMENT_IPS", "")

	config := decodeTestConfig(t, `{"interfaces":{
		"ethernet":{
			"eth0":{"description":"mgmt member"},
			"eth1":{"disable":{}},
			"eth2":{"address":"10.10.10.2/24"},
			"eth3":{"disable":{},"vif":{"10":{"address":"10.30.10.1/24"}}}
		},
		"bridge":{"br0":{"address":"10.233.0.190/16","member":{"interface":["eth0"]}}},
		"dummy":{"dum0":{"address":"172.16.50.1/24","disable":{}}},
		"pppoe":{"pppoe0":{"source-interface":"eth1"}}
	}}`)

	br0 := guardInfo("br0", "bridge", true, "10.233.0.190/16")
	br0.RuntimeAddresses = []InterfaceAddress{{Family: "ipv4", Local: "10.233.0.190", CIDR: "10.233.0.190/16"}}
	eth0 := guardInfo("eth0", "ethernet", true)
	eth0.ConfiguredAddresses = []string{"dhcp"}
	merged := []InterfaceInfo{
		br0,
		eth0,
		guardInfo("eth1", "ethernet", false),
		guardInfo("eth2", "ethernet", true, "10.10.10.2/24"),
		guardInfo("eth3", "ethernet", false, "10.30.10.1/24"),
		guardInfo("dum0", "dummy", false, "172.16.50.1/24"),
		guardInfo("pppoe0", "pppoe", true, "100.64.0.2/32"),
	}
	runtimeOnly := InterfaceInfo{
		InterfaceInfo: changes.InterfaceInfo{Name: "pod-lan", Type: "bridge", AdminUp: true},
		Configured:    false,
	}
	merged = append(merged, runtimeOnly)

	guard := liveInterfaceGuard(config, merged, "https://10.233.0.190")
	if len(guard.ManagementIPs) != 1 || guard.ManagementIPs[0] != "10.233.0.190" {
		t.Fatalf("management IPs = %v", guard.ManagementIPs)
	}
	if !guard.ManagementKnown {
		t.Fatal("management must be resolved from the API endpoint address")
	}
	for _, want := range []string{"br0", "eth0"} {
		found := false
		for _, name := range guard.ManagementInterfaces {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("management interfaces %v missing %s", guard.ManagementInterfaces, want)
		}
	}
	if members := guard.Members["br0"]; len(members) != 1 || members[0] != "eth0" {
		t.Fatalf("br0 members = %v", guard.Members)
	}
	if len(guard.UsedAsSource) != 1 || guard.UsedAsSource[0] != "eth1" {
		t.Fatalf("used-as-source = %v", guard.UsedAsSource)
	}
	if guard.MemberBlocked["eth3"] == "" {
		t.Fatalf("vif interface must be blocked from bridge membership: %v", guard.MemberBlocked)
	}
	if guard.MemberBlocked["eth0"] == "" {
		t.Fatalf("existing bridge member must be blocked from another bridge: %v", guard.MemberBlocked)
	}

	interfaces := decorateInterfaceConfig(merged, guard)
	byName := map[string]InterfaceInfo{}
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	br := byName["br0"]
	if !br.Config.Management || br.Config.Admin || br.Config.AdminReason == "" {
		t.Fatalf("management bridge must not be eligible for disable: %+v", br.Config)
	}
	if br.Config.Delete || br.Config.DeleteReason == "" {
		t.Fatalf("management bridge must not be deletable: %+v", br.Config)
	}
	if len(br.Members) != 1 || br.Members[0] != "eth0" {
		t.Fatalf("bridge members must be decorated: %v", br.Members)
	}
	if !byName["eth0"].Config.Management || byName["eth0"].Config.Admin {
		t.Fatalf("member of management bridge must be protected: %+v", byName["eth0"].Config)
	}
	if byName["eth0"].Config.BridgeMember || byName["eth0"].Config.BridgeMemberReason == "" {
		t.Fatalf("management member must not be bridge-member eligible: %+v", byName["eth0"].Config)
	}
	if !byName["eth1"].Config.Admin || byName["eth1"].Config.BridgeMember || !strings.Contains(byName["eth1"].Config.BridgeMemberReason, "源接口") {
		t.Fatalf("disabled source-interface ethernet: %+v", byName["eth1"].Config)
	}
	if !byName["eth2"].Config.Admin || byName["eth2"].Config.Delete {
		t.Fatalf("active non-management ethernet should allow admin but not delete: %+v", byName["eth2"].Config)
	}
	if !byName["dum0"].Config.Admin || !byName["dum0"].Config.Delete || byName["dum0"].Config.BridgeMember {
		t.Fatalf("non-management dummy capabilities: %+v", byName["dum0"].Config)
	}
	if byName["eth3"].Config.BridgeMember || byName["eth3"].Config.BridgeMemberReason == "" {
		t.Fatalf("vif ethernet must not be bridge-member eligible: %+v", byName["eth3"].Config)
	}
	if byName["pppoe0"].Config.Admin || !strings.Contains(byName["pppoe0"].Config.AdminReason, "仅支持") {
		t.Fatalf("pppoe must not be admin-writable: %+v", byName["pppoe0"].Config)
	}
	if byName["pod-lan"].Config.Admin || byName["pod-lan"].Config.Delete || !strings.Contains(byName["pod-lan"].Config.AdminReason, "仅运行态") {
		t.Fatalf("runtime-only interface must not be writable: %+v", byName["pod-lan"].Config)
	}
}

func TestLiveInterfaceGuardFailsClosedWhenManagementUnknown(t *testing.T) {
	t.Setenv("VANTAGE_MANAGEMENT_INTERFACES", "")
	t.Setenv("VANTAGE_GUARD_INTERFACE", "")
	t.Setenv("VANTAGE_MANAGEMENT_IPS", "")
	t.Setenv("VANTAGE_GUARD_MANAGEMENT_IPS", "")

	config := decodeTestConfig(t, `{"interfaces":{
		"ethernet":{"eth0":{"address":"dhcp"},"eth1":{"address":"10.10.10.1/24"},"eth2":{"disable":{}}},
		"bridge":{"br0":{"address":"dhcp","member":{"interface":["eth1"]}}}
	}}`)
	merged := []InterfaceInfo{
		guardInfo("eth0", "ethernet", true, "dhcp"),
		guardInfo("eth1", "ethernet", true, "10.10.10.1/24"),
		guardInfo("eth2", "ethernet", false),
		guardInfo("br0", "bridge", true, "dhcp"),
	}
	guard := liveInterfaceGuard(config, merged, "https://vyos.example.test")
	if guard.ManagementKnown {
		t.Fatalf("hostname endpoint without runtime match must leave management unknown: %+v", guard)
	}
	for _, want := range []string{"eth0", "eth1", "br0"} {
		found := false
		for _, name := range guard.ConservativeProtected {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("conservative protections %v missing %s", guard.ConservativeProtected, want)
		}
	}
	interfaces := decorateInterfaceConfig(merged, guard)
	byName := map[string]InterfaceInfo{}
	for _, iface := range interfaces {
		byName[iface.Name] = iface
	}
	for _, name := range []string{"eth0", "eth1", "br0"} {
		if byName[name].Config.Admin {
			t.Fatalf("%s must fail closed for disable when management is unknown: %+v", name, byName[name].Config)
		}
		if byName[name].Config.Delete {
			t.Fatalf("%s virtual delete must fail closed when management is unknown: %+v", name, byName[name].Config)
		}
	}
	if !byName["eth2"].Config.Admin {
		t.Fatalf("disabled address-less port must still allow enabling: %+v", byName["eth2"].Config)
	}
	if byName["br0"].Config.BridgeMember {
		t.Fatalf("bridge is never a bridge-member candidate: %+v", byName["br0"].Config)
	}

	// Explicit deployment overrides restore a positive management identification.
	t.Setenv("VANTAGE_MANAGEMENT_INTERFACES", "eth1")
	guard = liveInterfaceGuard(config, merged, "https://vyos.example.test")
	if !guard.ManagementKnown {
		t.Fatal("explicit management interface override must make management known")
	}
	restored := decorateInterfaceConfig(merged, guard)
	for _, iface := range restored {
		if iface.Name == "eth1" && (iface.Config.Admin || !iface.Config.Management) {
			t.Fatalf("explicitly configured management interface must stay protected: %+v", iface.Config)
		}
	}
}

func TestDemoInterfaceConfigurationFlow(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()

	ifaces, err := env.demo.Interfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]InterfaceInfo{}
	for _, iface := range ifaces {
		byName[iface.Name] = iface
	}
	if !byName["eth0"].Config.Management || byName["eth0"].Config.Admin {
		t.Fatalf("demo eth0 must be management-protected: %+v", byName["eth0"].Config)
	}
	if !byName["eth1"].Config.Admin || byName["eth1"].Config.Delete {
		t.Fatalf("demo eth1 should allow admin only: %+v", byName["eth1"].Config)
	}
	if byName["eth4"].Config.BridgeMember {
		t.Fatalf("active eth4 must not be a bridge member yet: %+v", byName["eth4"].Config)
	}

	// Management interface cannot be disabled even through the change engine.
	wantAppErr(t, env.stageErr(t, `{"type":"interface.admin.set","payload":{"name":"eth0","enabled":false}}`), 409, "MANAGEMENT_INTERFACE")

	disable := env.stage(t, `{"type":"interface.admin.set","payload":{"name":"eth4","enabled":false}}`)
	if disable.Risk != "high" {
		t.Fatalf("disable risk = %s", disable.Risk)
	}
	env.applyAndConfirm(t, disable.ID)

	ifaces, err = env.demo.Interfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Name == "eth4" {
			if iface.AdminUp || !iface.Config.BridgeMember {
				t.Fatalf("disabled address-less eth4 must become bridge-member eligible: %+v", iface)
			}
			if iface.OperStatus != "down" || iface.RxBps == nil || *iface.RxBps != 0 {
				t.Fatalf("disabled eth4 must be down with zero rates: %+v", iface)
			}
		}
	}

	createBridge := env.stage(t, `{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br0","address":"192.168.77.1/24","description":"LAN 绑定测试","members":["eth4"]}}`)
	if createBridge.Risk != "high" {
		t.Fatalf("bridge create risk = %s", createBridge.Risk)
	}
	env.applyAndConfirm(t, createBridge.ID)

	ifaces, err = env.demo.Interfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundBridge := false
	for _, iface := range ifaces {
		if iface.Name == "br0" {
			foundBridge = true
			if iface.Type != "bridge" || !iface.AdminUp || iface.OperStatus != "up" || len(iface.Addresses) != 1 || iface.Addresses[0] != "192.168.77.1/24" {
				t.Fatalf("unexpected created bridge: %+v", iface)
			}
			if strings.Join(iface.Members, ",") != "eth4" || !iface.Config.Delete || !iface.Config.Admin {
				t.Fatalf("created bridge members/capabilities: %+v", iface)
			}
		}
	}
	if !foundBridge {
		t.Fatal("created bridge br0 missing from demo interfaces")
	}

	detach := env.stage(t, `{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth4","attached":false}}`)
	env.applyAndConfirm(t, detach.ID)
	ifaces, _ = env.demo.Interfaces(ctx)
	for _, iface := range ifaces {
		if iface.Name == "br0" && len(iface.Members) != 0 {
			t.Fatalf("br0 members after detach = %v", iface.Members)
		}
	}
	attach := env.stage(t, `{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth4","attached":true}}`)
	env.applyAndConfirm(t, attach.ID)

	createDummy := env.stage(t, `{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum1","address":"172.16.77.1/24"}}`)
	if createDummy.Risk != "medium" {
		t.Fatalf("dummy create risk = %s", createDummy.Risk)
	}
	env.applyAndConfirm(t, createDummy.ID)

	deleteDummy := env.stage(t, `{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum1"}}`)
	env.applyAndConfirm(t, deleteDummy.ID)
	ifaces, _ = env.demo.Interfaces(ctx)
	for _, iface := range ifaces {
		if iface.Name == "dum1" {
			t.Fatal("deleted dummy dum1 is still visible")
		}
	}

	deleteBridge := env.stage(t, `{"type":"interface.virtual.delete","payload":{"type":"bridge","name":"br0"}}`)
	env.applyAndConfirm(t, deleteBridge.ID)
	ifaces, _ = env.demo.Interfaces(ctx)
	for _, iface := range ifaces {
		if iface.Name == "br0" {
			t.Fatal("deleted bridge br0 is still visible")
		}
	}

	// Demo rejects physical deletion and management virtual deletion.
	wantAppErr(t, env.stageErr(t, `{"type":"interface.virtual.delete","payload":{"type":"ethernet","name":"eth4"}}`), 400, "VALIDATION_ERROR")
}

func TestLivePrepareChangeInterfaceGuardFromAPIAddress(t *testing.T) {
	t.Setenv("VANTAGE_MANAGEMENT_INTERFACES", "")
	t.Setenv("VANTAGE_GUARD_INTERFACE", "")
	t.Setenv("VANTAGE_MANAGEMENT_IPS", "")
	t.Setenv("VANTAGE_GUARD_MANAGEMENT_IPS", "")
	fake := newFakeVyos(t)
	client := newFakeClient(t, fake)
	live, err := NewLiveService(LiveOptions{Client: client, APIURL: "https://203.0.113.42", ConfirmSeconds: 60})
	if err != nil {
		t.Fatalf("NewLiveService: %v", err)
	}
	ctx := context.Background()

	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.admin.set","payload":{"name":"eth0","enabled":false}}`))
	wantLiveAppErr(t, err, 409, "MANAGEMENT_INTERFACE")

	// eth1 is configured disabled in the fixture and holds an address, so it can
	// be enabled but not yet bound as a bridge member.
	enabled, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.admin.set","payload":{"name":"eth1","enabled":true}}`))
	if err != nil {
		t.Fatalf("enable eth1: %v", err)
	}
	if enabled.Risk != "medium" || len(enabled.Operations) != 1 || enabled.Operations[0].Op != "delete" {
		t.Fatalf("unexpected enable eth1: %+v", enabled)
	}
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`))
	wantLiveAppErr(t, err, 404, "NOT_FOUND")

	dummy, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum0","address":"192.0.2.10/24","description":"guarded dummy"}}`))
	if err != nil {
		t.Fatalf("create dummy: %v", err)
	}
	if dummy.Risk != "medium" || len(dummy.Operations) != 2 {
		t.Fatalf("unexpected dummy create: %+v", dummy)
	}
	byIP, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"203.0.113.42/24"}}`))
	if err == nil || byIP != nil {
		t.Fatal("creating a virtual interface with the management IP must be rejected")
	}
	wantLiveAppErr(t, err, 409, "ADDRESS_CONFLICT")

	// Bridge creation with eth0 as a member is rejected, and the runtime-only
	// interface decoration is present on the read endpoint.
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br0","members":["eth0"]}}`))
	if err == nil {
		t.Fatal("binding the management interface as a bridge member must be rejected")
	}

	interfaces, err := live.Interfaces(ctx)
	if err != nil {
		t.Fatalf("interfaces: %v", err)
	}
	for _, iface := range interfaces {
		switch iface.Name {
		case "eth0":
			if !iface.Config.Management || iface.Config.Admin {
				t.Fatalf("live eth0 must be management-protected: %+v", iface.Config)
			}
		case "eth1":
			if !iface.Config.Admin || iface.Config.BridgeMember {
				t.Fatalf("live eth1 capabilities: %+v", iface.Config)
			}
		case "wg0":
			if iface.Config.Admin || iface.Config.Delete {
				t.Fatalf("live wireguard must not be interface-writable: %+v", iface.Config)
			}
		}
	}
}

func TestLiveInterfaceGuardUsesBindHostWithLoopbackVyosAPI(t *testing.T) {
	t.Setenv("VANTAGE_MANAGEMENT_INTERFACES", "")
	t.Setenv("VANTAGE_GUARD_INTERFACE", "")
	t.Setenv("VANTAGE_MANAGEMENT_IPS", "")
	t.Setenv("VANTAGE_GUARD_MANAGEMENT_IPS", "")
	t.Setenv("DASHBOARD_HOST", "")
	t.Setenv("HOST", "10.233.0.190")
	config := decodeTestConfig(t, `{"interfaces":{"ethernet":{"eth0":{"address":"dhcp"}}}}`)
	eth0 := guardInfo("eth0", "ethernet", true, "10.233.0.190/16")
	lo := guardInfo("lo", "loopback", true, "127.0.0.1/8")
	guard := liveInterfaceGuard(config, []InterfaceInfo{eth0, lo}, "https://127.0.0.1")
	if !guard.ManagementKnown || len(guard.ManagementInterfaces) != 1 || guard.ManagementInterfaces[0] != "eth0" {
		t.Fatalf("local VyOS API must not misidentify loopback as the management data interface: %+v", guard)
	}
	if len(guard.ManagementIPs) != 1 || guard.ManagementIPs[0] != "10.233.0.190" {
		t.Fatalf("management IPs must come from browser-facing bind HOST: %v", guard.ManagementIPs)
	}
	interfaces := decorateInterfaceConfig([]InterfaceInfo{eth0, lo}, guard)
	if !interfaces[0].Config.Management || interfaces[0].Config.Admin {
		t.Fatalf("eth0 must remain protected: %+v", interfaces[0].Config)
	}
}
