package changes

import (
	"strings"
	"testing"

	"vantage/internal/vyos"
)

func interfaceWriteContext() *PrepareContext {
	return &PrepareContext{
		Mode: ModeLive,
		Interfaces: []InterfaceInfo{
			{Name: "eth0", Type: "ethernet", Description: "MGMT", Addresses: []string{"10.233.0.190/16"}, AdminUp: true, OperStatus: "up"},
			{Name: "eth1", Type: "ethernet", Description: "spare", Addresses: []string{}, AdminUp: false, OperStatus: "down"},
			{Name: "eth2", Type: "ethernet", Addresses: []string{"10.10.10.1/24"}, AdminUp: true, OperStatus: "up"},
			{Name: "eth3", Type: "ethernet", Addresses: []string{"10.10.20.1/24"}, AdminUp: true, OperStatus: "up"},
			{Name: "dum0", Type: "dummy", Addresses: []string{"172.16.50.1/24"}, AdminUp: true, OperStatus: "up"},
			{Name: "br0", Type: "bridge", Addresses: []string{"192.168.50.1/24"}, AdminUp: true, OperStatus: "up"},
			{Name: "wg0", Type: "wireguard", Addresses: []string{"10.88.0.1/24"}, AdminUp: true, OperStatus: "up"},
		},
		InterfaceGuard: InterfaceGuard{
			ManagementIPs:        []string{"10.233.0.190"},
			ManagementInterfaces: []string{"eth0"},
			ManagementKnown:      true,
			Members:              map[string][]string{"br0": {}},
			MemberBlocked:        map[string]string{},
		},
	}
}

func validatePreparedInterfaceOps(t *testing.T, prepared *PreparedChange) {
	t.Helper()
	converted := make([]vyos.Change, 0, len(prepared.Operations))
	for _, op := range prepared.Operations {
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		converted = append(converted, change)
	}
	if err := vyos.ValidateChanges(converted); err != nil {
		t.Fatalf("guard allowlist rejected operations for %s: %v\n%#v", prepared.Title, err, prepared.Operations)
	}
}

func TestInterfaceAdminSetPrepare(t *testing.T) {
	ctx := interfaceWriteContext()
	disable := mustPrepare(t, ctx, `{"type":"interface.admin.set","payload":{"name":"eth2","enabled":false}}`, 1000)
	if disable.Title != "禁用接口 eth2" || disable.Risk != "high" {
		t.Fatalf("unexpected disable title/risk: %s/%s", disable.Title, disable.Risk)
	}
	if !strings.Contains(disable.Summary, "流量") || !strings.Contains(disable.Summary, "回滚") {
		t.Fatalf("disable summary lacks interruption/rollback warning: %s", disable.Summary)
	}
	if len(disable.Operations) != 1 || disable.Operations[0].Op != "set" || disable.Operations[0].Value != nil {
		t.Fatalf("unexpected disable ops: %#v", disable.Operations)
	}
	if got := strings.Join(disable.Operations[0].Path, " "); got != "interfaces ethernet eth2 disable" {
		t.Fatalf("disable path = %q", got)
	}
	if disable.Diff != "~ 禁用接口 eth2（将中断该接口流量；未确认时 guard 自动回滚）\n+ set interfaces ethernet eth2 disable" {
		t.Fatalf("unexpected disable diff:\n%s", disable.Diff)
	}
	validatePreparedInterfaceOps(t, disable)

	enable := mustPrepare(t, ctx, `{"type":"interface.admin.set","payload":{"name":"eth1","enabled":true}}`, 1000)
	if enable.Title != "启用接口 eth1" || enable.Risk != "medium" {
		t.Fatalf("unexpected enable title/risk: %s/%s", enable.Title, enable.Risk)
	}
	if len(enable.Operations) != 1 || enable.Operations[0].Op != "delete" {
		t.Fatalf("unexpected enable ops: %#v", enable.Operations)
	}
	if !strings.Contains(enable.Diff, "- delete interfaces ethernet eth1 disable") {
		t.Fatalf("unexpected enable diff: %s", enable.Diff)
	}
	validatePreparedInterfaceOps(t, enable)

	for _, input := range []string{
		`{"type":"interface.admin.set","payload":{"name":"eth1","enabled":false}}`,
		`{"type":"interface.admin.set","payload":{"name":"eth2","enabled":true}}`,
	} {
		_, err := PrepareChange(*ctx, []byte(input), 1000)
		wantAppError(t, err, 409, "NO_CHANGE")
	}

	_, err := PrepareChange(*ctx, []byte(`{"type":"interface.admin.set","payload":{"name":"eth0","enabled":false}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")

	byIP := interfaceWriteContext()
	byIP.InterfaceGuard.ManagementInterfaces = nil
	_, err = PrepareChange(*byIP, []byte(`{"type":"interface.admin.set","payload":{"name":"eth0","enabled":false}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")

	// Enabling a disabled management interface is allowed; disabling is not.
	byIP.Interfaces[0].AdminUp = false
	prepared := mustPrepare(t, byIP, `{"type":"interface.admin.set","payload":{"name":"eth0","enabled":true}}`, 1000)
	if prepared.Risk != "medium" || prepared.Operations[0].Op != "delete" {
		t.Fatalf("enabling management interface should be allowed with a warning: %+v", prepared)
	}

	// Enabling an old management interface while another enabled interface
	// already carries the same address would create an address conflict.
	conflict := interfaceWriteContext()
	conflict.Interfaces[0].AdminUp = false
	conflict.Interfaces = append(conflict.Interfaces, InterfaceInfo{Name: "br9", Type: "bridge", Addresses: []string{"10.233.0.190/16"}, AdminUp: true})
	_, err = PrepareChange(*conflict, []byte(`{"type":"interface.admin.set","payload":{"name":"eth0","enabled":true}}`), 1000)
	wantAppError(t, err, 409, "ADDRESS_CONFLICT")

	unresolved := interfaceWriteContext()
	unresolved.InterfaceGuard = InterfaceGuard{}
	_, err = PrepareChange(*unresolved, []byte(`{"type":"interface.admin.set","payload":{"name":"eth2","enabled":false}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_PROTECTED")
	_, err = PrepareChange(*unresolved, []byte(`{"type":"interface.admin.set","payload":{"name":"eth0","enabled":false}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_PROTECTED")
	// A disabled address-less port can still be enabled when management is unknown.
	mustPrepare(t, unresolved, `{"type":"interface.admin.set","payload":{"name":"eth1","enabled":true}}`, 1000)

	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.admin.set","payload":{"name":"wg0","enabled":false}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.admin.set","payload":{"name":"eth9","enabled":false}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	for _, input := range []string{
		`{"type":"interface.admin.set","payload":{"name":"eth2"}}`,
		`{"type":"interface.admin.set","payload":{"name":"eth2","enabled":false,"extra":1}}`,
		`{"type":"interface.admin.set","payload":{"name":"bad name","enabled":false}}`,
	} {
		_, err = PrepareChange(*ctx, []byte(input), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
}

func TestInterfaceVirtualCreatePrepare(t *testing.T) {
	ctx := interfaceWriteContext()
	dummy := mustPrepare(t, ctx, `{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum1","address":"10.30.0.1/24","description":"测试虚拟接口"}}`, 1000)
	if dummy.Title != "新建 dummy 接口 dum1" || dummy.Risk != "medium" {
		t.Fatalf("unexpected dummy title/risk: %s/%s", dummy.Title, dummy.Risk)
	}
	if len(dummy.Operations) != 2 {
		t.Fatalf("dummy ops = %#v", dummy.Operations)
	}
	if dummy.Operations[0].Op != "set" || strings.Join(dummy.Operations[0].Path, " ") != "interfaces dummy dum1 address" ||
		dummy.Operations[0].Value == nil || *dummy.Operations[0].Value != "10.30.0.1/24" {
		t.Fatalf("unexpected dummy address op: %#v", dummy.Operations[0])
	}
	if dummy.Operations[1].Value == nil || *dummy.Operations[1].Value != "测试虚拟接口" {
		t.Fatalf("unexpected dummy description op: %#v", dummy.Operations[1])
	}
	for _, want := range []string{"+ set interfaces dummy dum1 address '10.30.0.1/24'", "+ set interfaces dummy dum1 description '测试虚拟接口'"} {
		if !strings.Contains(dummy.Diff, want) {
			t.Errorf("dummy diff missing %q:\n%s", want, dummy.Diff)
		}
	}
	validatePreparedInterfaceOps(t, dummy)

	disabled := mustPrepare(t, ctx, `{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum1","description":"稍后配置","enabled":false}}`, 1000)
	if len(disabled.Operations) != 2 || disabled.Operations[0].Op != "set" || strings.Join(disabled.Operations[0].Path, " ") != "interfaces dummy dum1 description" ||
		disabled.Operations[1].Op != "set" || strings.Join(disabled.Operations[1].Path, " ") != "interfaces dummy dum1 disable" {
		t.Fatalf("disabled create should emit description plus disable flag: %#v", disabled.Operations)
	}
	validatePreparedInterfaceOps(t, disabled)

	bridge := mustPrepare(t, ctx, `{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","address":"192.168.60.1/24","description":"LAN 测试桥","members":["eth1"]}}`, 1000)
	if bridge.Title != "新建网桥 br1" || bridge.Risk != "high" {
		t.Fatalf("unexpected bridge title/risk: %s/%s", bridge.Title, bridge.Risk)
	}
	if !strings.Contains(bridge.Summary, "绑定成员") || !strings.Contains(bridge.Summary, "中断") {
		t.Fatalf("bridge summary lacks member warning: %s", bridge.Summary)
	}
	if len(bridge.Operations) != 3 {
		t.Fatalf("bridge ops = %#v", bridge.Operations)
	}
	memberOp := bridge.Operations[2]
	if memberOp.Op != "set" || strings.Join(memberOp.Path, " ") != "interfaces bridge br1 member interface" || memberOp.Value == nil || *memberOp.Value != "eth1" {
		t.Fatalf("unexpected bridge member op: %#v", memberOp)
	}
	if !strings.Contains(bridge.Diff, "+ set interfaces bridge br1 member interface 'eth1'") {
		t.Fatalf("bridge diff missing member line:\n%s", bridge.Diff)
	}
	validatePreparedInterfaceOps(t, bridge)

	membersOnly := mustPrepare(t, ctx, `{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br2","members":["eth1"]}}`, 1000)
	if len(membersOnly.Operations) != 1 {
		t.Fatalf("bridge with only a member should emit one op: %#v", membersOnly.Operations)
	}
	validatePreparedInterfaceOps(t, membersOnly)

	for _, input := range []string{
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum0","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br0","members":["eth1"]}}`,
	} {
		_, err := PrepareChange(*ctx, []byte(input), 1000)
		wantAppError(t, err, 409, "INTERFACE_EXISTS")
	}
	for _, input := range []string{
		`{"type":"interface.virtual.create","payload":{"type":"ethernet","name":"eth9","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum01","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"br9","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br01","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"dum9","address":"10.30.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","members":["eth1"]}}`,
		`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br9","members":["eth1","eth1"]}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.10.30.0/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.10.30.255/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.10.30.1/0"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.10.30.1/33"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"fd00::1/64"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.10.30.1"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"127.0.0.1/8"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"224.0.0.1/24"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","description":"` + strings.Repeat("x", 81) + `"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","description":"bad\nline"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9"}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","enabled":false}}`,
		`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","extra":true}}`,
	} {
		_, err := PrepareChange(*ctx, []byte(input), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
	_, err := PrepareChange(*ctx, []byte(`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.233.0.190/16"}}`), 1000)
	wantAppError(t, err, 409, "ADDRESS_CONFLICT")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum9","address":"10.10.10.1/24"}}`), 1000)
	wantAppError(t, err, 409, "ADDRESS_CONFLICT")

	// Member safety: active, addressed, dummy or already enslaved ports are refused.
	for _, member := range []string{"eth2", "dum0", "eth0"} {
		input := `{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","members":["` + member + `"]}}`
		_, err := PrepareChange(*ctx, []byte(input), 1000)
		if err == nil {
			t.Fatalf("member %s must be rejected", member)
		}
	}
	disabledAddressed := interfaceWriteContext()
	disabledAddressed.Interfaces[3].AdminUp = false
	_, err = PrepareChange(*disabledAddressed, []byte(`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","members":["eth3"]}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")

	enslaved := interfaceWriteContext()
	enslaved.InterfaceGuard.Members["br9"] = []string{"eth1"}
	_, err = PrepareChange(*enslaved, []byte(`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","members":["eth1"]}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")

	source := interfaceWriteContext()
	source.InterfaceGuard.UsedAsSource = []string{"eth1"}
	_, err = PrepareChange(*source, []byte(`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","members":["eth1"]}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")

	blocked := interfaceWriteContext()
	blocked.InterfaceGuard.MemberBlocked["eth1"] = "该接口配置了 VLAN 子接口，不能直接作为网桥成员。"
	_, err = PrepareChange(*blocked, []byte(`{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","members":["eth1"]}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")
}

func TestInterfaceVirtualDeletePrepare(t *testing.T) {
	ctx := interfaceWriteContext()
	dummy := mustPrepare(t, ctx, `{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum0"}}`, 1000)
	if dummy.Title != "删除 dummy 接口 dum0" || dummy.Risk != "high" {
		t.Fatalf("unexpected dummy delete: %s/%s", dummy.Title, dummy.Risk)
	}
	if len(dummy.Operations) != 1 || dummy.Operations[0].Op != "delete" || strings.Join(dummy.Operations[0].Path, " ") != "interfaces dummy dum0" {
		t.Fatalf("unexpected dummy delete ops: %#v", dummy.Operations)
	}
	if dummy.Operations[0].Value != nil || dummy.Diff != "- delete interfaces dummy dum0" {
		t.Fatalf("unexpected dummy delete value/diff: %#v / %s", dummy.Operations[0], dummy.Diff)
	}
	validatePreparedInterfaceOps(t, dummy)

	ctx.InterfaceGuard.Members["br0"] = []string{"eth1"}
	bridge := mustPrepare(t, ctx, `{"type":"interface.virtual.delete","payload":{"type":"bridge","name":"br0"}}`, 1000)
	if bridge.Title != "删除网桥 br0" || bridge.Risk != "high" || !strings.Contains(bridge.Summary, "1 个成员") || !strings.Contains(bridge.Summary, "回滚") {
		t.Fatalf("unexpected bridge delete: %+v", bridge)
	}
	validatePreparedInterfaceOps(t, bridge)

	_, err := PrepareChange(*ctx, []byte(`{"type":"interface.virtual.delete","payload":{"type":"ethernet","name":"eth1"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum9"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum0","extra":true}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")

	management := interfaceWriteContext()
	management.Interfaces = append(management.Interfaces, InterfaceInfo{Name: "dum5", Type: "dummy", Addresses: []string{"10.233.0.190/16"}, AdminUp: true})
	_, err = PrepareChange(*management, []byte(`{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum5"}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")

	mgmtMember := interfaceWriteContext()
	mgmtMember.InterfaceGuard.Members["br0"] = []string{"eth0"}
	_, err = PrepareChange(*mgmtMember, []byte(`{"type":"interface.virtual.delete","payload":{"type":"bridge","name":"br0"}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")

	inUse := interfaceWriteContext()
	inUse.InterfaceGuard.UsedAsSource = []string{"dum0"}
	_, err = PrepareChange(*inUse, []byte(`{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum0"}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_IN_USE")

	unresolved := interfaceWriteContext()
	unresolved.InterfaceGuard = InterfaceGuard{}
	_, err = PrepareChange(*unresolved, []byte(`{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum0"}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_PROTECTED")
	// An address-less, disabled virtual interface is still deletable when management is unresolved.
	unresolved.Interfaces = append(unresolved.Interfaces, InterfaceInfo{Name: "dum9", Type: "dummy", AdminUp: false})
	prepared := mustPrepare(t, unresolved, `{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum9"}}`, 1000)
	if prepared.Risk != "high" {
		t.Fatalf("unexpected risk: %s", prepared.Risk)
	}
}

func TestInterfaceBridgeMemberSetPrepare(t *testing.T) {
	ctx := interfaceWriteContext()
	attach := mustPrepare(t, ctx, `{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`, 1000)
	if attach.Title != "将接口 eth1 加入网桥 br0" || attach.Risk != "high" {
		t.Fatalf("unexpected attach title/risk: %s/%s", attach.Title, attach.Risk)
	}
	if len(attach.Operations) != 1 || attach.Operations[0].Op != "set" || strings.Join(attach.Operations[0].Path, " ") != "interfaces bridge br0 member interface" ||
		attach.Operations[0].Value == nil || *attach.Operations[0].Value != "eth1" {
		t.Fatalf("unexpected attach ops: %#v", attach.Operations)
	}
	if attach.Diff != "+ set interfaces bridge br0 member interface 'eth1'" {
		t.Fatalf("unexpected attach diff: %s", attach.Diff)
	}
	validatePreparedInterfaceOps(t, attach)

	ctx.InterfaceGuard.Members["br0"] = []string{"eth1"}
	_, err := PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth2","attached":false}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")

	detach := mustPrepare(t, ctx, `{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":false}}`, 1000)
	if detach.Title != "从网桥 br0 移除接口 eth1" || detach.Risk != "high" {
		t.Fatalf("unexpected detach title/risk: %s/%s", detach.Title, detach.Risk)
	}
	if len(detach.Operations) != 1 || detach.Operations[0].Op != "delete" || detach.Operations[0].Value != nil ||
		strings.Join(detach.Operations[0].Path, " ") != "interfaces bridge br0 member interface eth1" {
		t.Fatalf("unexpected detach ops: %#v", detach.Operations)
	}
	if detach.Diff != "- delete interfaces bridge br0 member interface eth1" {
		t.Fatalf("unexpected detach diff: %s", detach.Diff)
	}
	validatePreparedInterfaceOps(t, detach)

	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth2","attached":true}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")
	disabledAddressed := interfaceWriteContext()
	disabledAddressed.Interfaces[3].AdminUp = false
	_, err = PrepareChange(*disabledAddressed, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth3","attached":true}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"dum0","attached":true}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")

	management := interfaceWriteContext()
	management.Interfaces[0].AdminUp = false
	management.Interfaces[0].Addresses = nil
	_, err = PrepareChange(*management, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth0","attached":true}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")
	managementBridge := interfaceWriteContext()
	managementBridge.InterfaceGuard.ManagementInterfaces = append(managementBridge.InterfaceGuard.ManagementInterfaces, "br0")
	_, err = PrepareChange(*managementBridge, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")
	managementMember := interfaceWriteContext()
	managementMember.InterfaceGuard.Members["br0"] = []string{"eth1"}
	managementMember.InterfaceGuard.ManagementInterfaces = append(managementMember.InterfaceGuard.ManagementInterfaces, "eth1")
	_, err = PrepareChange(*managementMember, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":false}}`), 1000)
	wantAppError(t, err, 409, "MANAGEMENT_INTERFACE")

	enslaved := interfaceWriteContext()
	enslaved.InterfaceGuard.Members["br9"] = []string{"eth1"}
	_, err = PrepareChange(*enslaved, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")
	source := interfaceWriteContext()
	source.InterfaceGuard.UsedAsSource = []string{"eth1"}
	_, err = PrepareChange(*source, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`), 1000)
	wantAppError(t, err, 409, "INTERFACE_NOT_ELIGIBLE")

	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br9","member":"eth1","attached":true}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"dum0","member":"eth1","attached":true}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth9","attached":true}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	for _, input := range []string{
		`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1"}}`,
		`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true,"extra":1}}`,
		`{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"bad name","attached":true}}`,
	} {
		_, err = PrepareChange(*ctx, []byte(input), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
}

func TestInterfaceEligibilityHelpers(t *testing.T) {
	guard := InterfaceGuard{
		ManagementIPs:        []string{"10.233.0.190/16"},
		ManagementInterfaces: []string{"br0", "eth0"},
		ManagementKnown:      true,
		Members: map[string][]string{
			"br0": {"eth0"},
			"br2": {"eth1"},
		},
	}
	mgmt := InterfaceInfo{Name: "eth0", Type: "ethernet", AdminUp: true, Addresses: []string{"10.233.0.190/16"}}
	if ok, _ := InterfaceAdminEligibility(mgmt, true, guard); ok {
		t.Fatal("management ethernet must not be eligible for the disable transition")
	}
	if ok, _ := InterfaceAdminEligibility(InterfaceInfo{Name: "eth0", Type: "ethernet", AdminUp: false}, true, guard); !ok {
		t.Fatal("enabling a disabled interface must stay eligible")
	}
	if ok, _ := InterfaceAdminEligibility(InterfaceInfo{Name: "eth9", Type: "ethernet", AdminUp: true}, false, guard); ok {
		t.Fatal("runtime-only interfaces must not be writable")
	}
	if ok, _ := InterfaceAdminEligibility(InterfaceInfo{Name: "lan0", Type: "bridge", AdminUp: true}, true, guard); ok {
		t.Fatal("bridge names outside brN must not be writable")
	}
	if ok, _ := InterfaceDeleteEligibility(InterfaceInfo{Name: "lan0", Type: "bridge", AdminUp: true}, true, guard); ok {
		t.Fatal("bridge names outside brN must not be deletable")
	}
	if ok, _ := InterfaceDeleteEligibility(InterfaceInfo{Name: "eth9", Type: "ethernet", AdminUp: true}, true, guard); ok {
		t.Fatal("physical interfaces must never be deletable")
	}
	if ok, _ := InterfaceDeleteEligibility(InterfaceInfo{Name: "br0", Type: "bridge", AdminUp: true, Addresses: []string{"10.233.0.190/16"}}, true, guard); ok {
		t.Fatal("management bridge must never be deletable")
	}
	// Membership requires a disabled, address-less Ethernet port not already in use.
	if ok, reason := InterfaceBridgeMemberEligibility(InterfaceInfo{Name: "eth4", Type: "ethernet", AdminUp: true}, true, guard); ok || !strings.Contains(reason, "先禁用") {
		t.Fatalf("active ethernet must not be bridge-member eligible: %v %s", ok, reason)
	}
	if ok, reason := InterfaceBridgeMemberEligibility(InterfaceInfo{Name: "eth4", Type: "ethernet", AdminUp: false, Addresses: []string{"dhcp"}}, true, guard); ok || !strings.Contains(reason, "地址") {
		t.Fatalf("addressed ethernet must not be bridge-member eligible: %v %s", ok, reason)
	}
	if ok, reason := InterfaceBridgeMemberEligibility(InterfaceInfo{Name: "eth1", Type: "ethernet", AdminUp: false}, true, guard); ok || !strings.Contains(reason, "br2") {
		t.Fatalf("interface already in another bridge must not be eligible: %v %s", ok, reason)
	}
	if ok, reason := InterfaceBridgeMemberEligibility(InterfaceInfo{Name: "eth1", Type: "ethernet", AdminUp: true}, true, guard); ok || !strings.Contains(reason, "br2") {
		t.Fatalf("active bridge member must report its parent bridge: %v %s", ok, reason)
	}
	if ok, _ := InterfaceBridgeMemberEligibility(InterfaceInfo{Name: "dum0", Type: "dummy", AdminUp: false}, true, guard); ok {
		t.Fatal("dummy interfaces must not be bridge-member eligible")
	}
	if ok, _ := InterfaceBridgeMemberEligibility(InterfaceInfo{Name: "eth3", Type: "ethernet", AdminUp: false}, true, guard); !ok {
		t.Fatal("idle disabled ethernet must be bridge-member eligible")
	}
}

func TestInterfacePreparedOpsAreAcceptedByGuardAllowlist(t *testing.T) {
	// Compile-time guard: every interface action must also be covered by the
	// allowlist used inside guardd's engine.
	ctx := interfaceWriteContext()
	prepared := []*PreparedChange{
		mustPrepare(t, ctx, `{"type":"interface.admin.set","payload":{"name":"eth2","enabled":false}}`, 1000),
		mustPrepare(t, ctx, `{"type":"interface.virtual.create","payload":{"type":"dummy","name":"dum1","address":"10.30.0.1/24","description":"dummy"}}`, 1000),
		mustPrepare(t, ctx, `{"type":"interface.virtual.create","payload":{"type":"bridge","name":"br1","address":"192.168.60.1/24","members":["eth1"]}}`, 1000),
		mustPrepare(t, ctx, `{"type":"interface.virtual.delete","payload":{"type":"dummy","name":"dum0"}}`, 1000),
		mustPrepare(t, ctx, `{"type":"interface.bridge.member.set","payload":{"bridge":"br0","member":"eth1","attached":true}}`, 1000),
	}
	for _, item := range prepared {
		validatePreparedInterfaceOps(t, item)
		ops, err := OperationsForAction(item.Action, OperationDialect{})
		if err != nil || len(ops) != len(item.Operations) {
			t.Fatalf("OperationsForAction mismatch for %s: %v", item.Kind, err)
		}
		diff, err := DiffForAction(item.Action, OperationDialect{})
		if err != nil || diff != item.Diff {
			t.Fatalf("DiffForAction mismatch for %s: %v", item.Kind, err)
		}
	}
}
