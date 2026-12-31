package changes

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func reservationImportChange(networkName, subnet, csv string) []byte {
	body, err := json.Marshal(map[string]any{
		"type": ActDhcpReservationImport,
		"payload": map[string]any{
			"networkName": networkName,
			"subnet":      subnet,
			"csv":         csv,
		},
	})
	if err != nil {
		panic(err)
	}
	return body
}

func importTestAppError(t *testing.T, err error) *AppError {
	t.Helper()
	if err == nil {
		t.Fatal("expected *AppError, got nil")
	}
	var appErr *AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *AppError, got %T: %v", err, err)
	}
	return appErr
}

func importTestDHCP(ctx *PrepareContext) DhcpData {
	return DhcpData{Pools: ctx.DHCP.Pools, Leases: ctx.DHCP.Leases, Reservations: ctx.DHCP.Reservations}
}

func importTestFindError(rowErrors []ReservationImportRowError, row int, field string) (ReservationImportRowError, bool) {
	for _, item := range rowErrors {
		if item.Row == row && item.Field == field {
			return item, true
		}
	}
	return ReservationImportRowError{}, false
}

func TestDhcpReservationImportHappyPaths(t *testing.T) {
	t.Run("comma without header", func(t *testing.T) {
		ctx := baseContext()
		csv := "nas-a,10.10.10.51,A8-60-B6-1C-4E-51\nnas-b,10.10.10.52,a8:60:b6:1c:4e:52\n"
		prepared := mustPrepare(t, ctx, string(reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv)), 1000)
		if prepared.Kind != ActDhcpReservationImport || prepared.Risk != "low" {
			t.Fatalf("unexpected kind/risk: %s/%s", prepared.Kind, prepared.Risk)
		}
		if prepared.Title != "批量导入 2 条静态地址分配" {
			t.Fatalf("title = %q", prepared.Title)
		}
		if prepared.Summary != "LAN_OFFICE · 10.10.10.0/24 · 新增 2 条" {
			t.Fatalf("summary = %q", prepared.Summary)
		}
		var payload DhcpReservationImportPayload
		if err := prepared.Action.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload.NetworkName != "LAN_OFFICE" || payload.Subnet != "10.10.10.0/24" {
			t.Fatalf("unexpected pool in payload: %+v", payload)
		}
		if len(payload.Reservations) != 2 {
			t.Fatalf("reservations = %d, want 2", len(payload.Reservations))
		}
		want := []struct{ hostname, ip, mac string }{
			{"nas-a", "10.10.10.51", "A8:60:B6:1C:4E:51"},
			{"nas-b", "10.10.10.52", "A8:60:B6:1C:4E:52"},
		}
		ids := map[string]bool{}
		prefix := "service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping "
		for i, w := range want {
			r := payload.Reservations[i]
			if r.Hostname != w.hostname || r.IP != w.ip || r.Mac != w.mac {
				t.Fatalf("reservation[%d] = %+v, want %+v", i, r, w)
			}
			if !strings.HasPrefix(r.ID, "res-") || len(r.ID) != 12 {
				t.Fatalf("demo id = %q", r.ID)
			}
			if ids[r.ID] {
				t.Fatalf("duplicate id %q", r.ID)
			}
			ids[r.ID] = true
			if r.CreatedAt == nil || *r.CreatedAt != 1000 {
				t.Fatalf("createdAt = %v, want 1000", r.CreatedAt)
			}
			if r.NetworkName != "LAN_OFFICE" || r.Subnet != "10.10.10.0/24" {
				t.Fatalf("reservation pool = %+v", r)
			}
			ipOp, macOp := prepared.Operations[i*2], prepared.Operations[i*2+1]
			if ipOp.Op != "set" || strings.Join(ipOp.Path, " ") != prefix+r.ID+" ip-address" || ipOp.Value == nil || *ipOp.Value != r.IP {
				t.Fatalf("unexpected ip op: %#v", ipOp)
			}
			if macOp.Op != "set" || strings.Join(macOp.Path, " ") != prefix+r.ID+" mac" || macOp.Value == nil || *macOp.Value != r.Mac {
				t.Fatalf("unexpected mac op: %#v", macOp)
			}
			for _, line := range []string{
				"+ set " + prefix + r.ID + " ip-address '" + r.IP + "'",
				"+ set " + prefix + r.ID + " mac '" + r.Mac + "'",
			} {
				if !strings.Contains(prepared.Diff, line) {
					t.Fatalf("diff missing %q:\n%s", line, prepared.Diff)
				}
			}
		}
		if len(prepared.Operations) != 4 || len(strings.Split(prepared.Diff, "\n")) != 4 {
			t.Fatalf("unexpected operation/diff size: %d ops, diff:\n%s", len(prepared.Operations), prepared.Diff)
		}
		if len(ctx.DHCP.Reservations) != 1 {
			t.Fatalf("prepare mutated context reservations: %+v", ctx.DHCP.Reservations)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(prepared.Action.Payload, &raw); err != nil {
			t.Fatal(err)
		}
		if len(raw) != 3 || raw["networkName"] == nil || raw["subnet"] == nil || raw["reservations"] == nil {
			t.Fatalf("unexpected action payload keys: %v", raw)
		}
		for _, forbidden := range []string{"csv", "secret", "password", "privatekey", "token"} {
			if strings.Contains(strings.ToLower(string(prepared.Action.Payload)), forbidden) || strings.Contains(strings.ToLower(prepared.Diff), forbidden) {
				t.Fatalf("prepared change leaked forbidden content %q", forbidden)
			}
		}
	})

	t.Run("header aliases with tab, BOM and CRLF", func(t *testing.T) {
		ctx := baseContext()
		csv := "\ufeffMAC地址\t主机名\tIP地址\r\nA8-60-B6-1C-4E-61\tHost-61\t10.10.10.61\r\n\r\n# 注释\t带\t制表符\r\nA8-60-B6-1C-4E-62\tHost-62\t10.10.10.62\r\n"
		prepared := mustPrepare(t, ctx, string(reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv)), 1000)
		var payload DhcpReservationImportPayload
		if err := prepared.Action.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if prepared.Title != "批量导入 2 条静态地址分配" || len(payload.Reservations) != 2 {
			t.Fatalf("unexpected header/tab import: %s %+v", prepared.Title, payload.Reservations)
		}
		if payload.Reservations[0].Hostname != "Host-61" || payload.Reservations[0].IP != "10.10.10.61" || payload.Reservations[0].Mac != "A8:60:B6:1C:4E:61" {
			t.Fatalf("first reservation = %+v", payload.Reservations[0])
		}
		if payload.Reservations[1].Hostname != "Host-62" || payload.Reservations[1].IP != "10.10.10.62" || payload.Reservations[1].Mac != "A8:60:B6:1C:4E:62" {
			t.Fatalf("second reservation = %+v", payload.Reservations[1])
		}
	})

	t.Run("english header aliases in any order", func(t *testing.T) {
		ctx := baseContext()
		csv := "IP-Address,Mac-Address,NAME\n10.10.10.63,aa:bb:cc:dd:ee:63,printer-63\n"
		prepared := mustPrepare(t, ctx, string(reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv)), 1000)
		var payload DhcpReservationImportPayload
		if err := prepared.Action.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if len(payload.Reservations) != 1 {
			t.Fatalf("reservations = %+v", payload.Reservations)
		}
		r := payload.Reservations[0]
		if r.Hostname != "printer-63" || r.IP != "10.10.10.63" || r.Mac != "AA:BB:CC:DD:EE:63" {
			t.Fatalf("unexpected reservation: %+v", r)
		}
	})

	t.Run("quoted fields, trailing empty column and no final newline", func(t *testing.T) {
		ctx := baseContext()
		csv := "\"host-70\",\"10.10.10.70\",\"A8:60:B6:1C:4E:70\",\n\"host-71\",\"10.10.10.71\",\"A8:60:B6:1C:4E:71\""
		prepared := mustPrepare(t, ctx, string(reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv)), 1000)
		var payload DhcpReservationImportPayload
		if err := prepared.Action.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if len(payload.Reservations) != 2 || payload.Reservations[0].Hostname != "host-70" || payload.Reservations[1].Hostname != "host-71" {
			t.Fatalf("unexpected quoted import: %+v", payload.Reservations)
		}
		if len(prepared.Operations) != 4 || len(strings.Split(prepared.Diff, "\n")) != 4 {
			t.Fatalf("unexpected ops/diff: %d\n%s", len(prepared.Operations), prepared.Diff)
		}
	})

	t.Run("live mode uses hostname as mapping id", func(t *testing.T) {
		ctx := baseContext()
		ctx.Mode = ModeLive
		csv := "live-a,10.10.10.71,A8:60:B6:1C:4E:71\nLive-B,10.10.10.72,A8-60-B6-1C-4E-72"
		prepared := mustPrepare(t, ctx, string(reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv)), 2000)
		var payload DhcpReservationImportPayload
		if err := prepared.Action.Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if len(payload.Reservations) != 2 {
			t.Fatalf("reservations = %d", len(payload.Reservations))
		}
		if payload.Reservations[0].ID != "live-a" || payload.Reservations[1].ID != "Live-B" {
			t.Fatalf("live ids = %q / %q", payload.Reservations[0].ID, payload.Reservations[1].ID)
		}
		if payload.Reservations[0].CreatedAt == nil || *payload.Reservations[0].CreatedAt != 2000 {
			t.Fatalf("live createdAt = %v", payload.Reservations[0].CreatedAt)
		}
		if payload.Reservations[1].Mac != "A8:60:B6:1C:4E:72" {
			t.Fatalf("live mac not normalized: %q", payload.Reservations[1].Mac)
		}
		for _, want := range []string{
			"+ set service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping live-a ip-address '10.10.10.71'",
			"+ set service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping Live-B mac 'A8:60:B6:1C:4E:72'",
		} {
			if !strings.Contains(prepared.Diff, want) {
				t.Fatalf("live diff missing %q:\n%s", want, prepared.Diff)
			}
		}
	})
}

func TestDhcpReservationImportRowErrors(t *testing.T) {
	ctx := baseContext()
	dhcp := importTestDHCP(ctx)

	t.Run("duplicates within batch do not block later rows", func(t *testing.T) {
		csv := strings.Join([]string{
			"dup-ip-1,10.10.10.81,A8:60:B6:1C:4E:81",
			"dup-ip-2,10.10.10.81,A8:60:B6:1C:4E:82",
			"dup-mac-1,10.10.10.82,A8-60-B6-1C-4E-81",
			"DUP-IP-1,10.10.10.83,A8:60:B6:1C:4E:83",
			"after-errors,10.10.10.84,a8:60:b6:1c:4e:84",
		}, "\n") + "\n"
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 2 || reservations[0].Hostname != "dup-ip-1" || reservations[1].Hostname != "after-errors" {
			t.Fatalf("unexpected accepted rows: %+v", reservations)
		}
		if reservations[1].Mac != "A8:60:B6:1C:4E:84" {
			t.Fatalf("accepted mac not normalized: %q", reservations[1].Mac)
		}
		want := []struct {
			row   int
			field string
			code  string
		}{
			{2, "ip", "IP_RESERVED"},
			{3, "mac", "MAC_RESERVED"},
			{4, "hostname", "HOSTNAME_RESERVED"},
		}
		if len(rowErrors) != len(want) {
			t.Fatalf("row errors = %+v", rowErrors)
		}
		for i, w := range want {
			got := rowErrors[i]
			if got.Row != w.row || got.Field != w.field || got.Code != w.code || got.Message == "" {
				t.Fatalf("row error[%d] = %+v, want %+v", i, got, w)
			}
		}
		if len(dhcp.Reservations) != 1 {
			t.Fatalf("pure validator mutated input reservations: %+v", dhcp.Reservations)
		}
		preview, err := PreviewReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if preview.ValidCount != 2 || preview.ErrorCount != 3 || len(preview.Rows) != 5 {
			t.Fatalf("unexpected preview counts: %+v", preview)
		}
		if !preview.Rows[0].OK || preview.Rows[0].Error != "" || preview.Rows[0].Mac != "A8:60:B6:1C:4E:81" {
			t.Fatalf("preview valid row = %+v", preview.Rows[0])
		}
		if preview.Rows[1].OK || preview.Rows[1].Error == "" || preview.Rows[1].Hostname != "dup-ip-2" || preview.Rows[1].IP != "10.10.10.81" {
			t.Fatalf("preview duplicate row = %+v", preview.Rows[1])
		}
		for _, index := range []int{2, 3} {
			if preview.Rows[index].OK || preview.Rows[index].Error == "" {
				t.Fatalf("preview error row[%d] = %+v", index, preview.Rows[index])
			}
		}
	})

	t.Run("existing reservations and active leases", func(t *testing.T) {
		csv := strings.Join([]string{
			"new-a,10.10.10.20,A8:60:B6:1C:4E:91",
			"new-b,10.10.10.85,24-5e-be-0a-11-8c",
			"Finance-NAS,10.10.10.86,A8:60:B6:1C:4E:93",
			"new-d,10.10.10.36,A8:60:B6:1C:4E:94",
			"new-e,10.10.10.36,A8-60-B6-1C-4E-21",
		}, "\n")
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "new-e" || reservations[0].Mac != "A8:60:B6:1C:4E:21" {
			t.Fatalf("active lease with same mac should be allowed: %+v", reservations)
		}
		want := []struct {
			row   int
			field string
			code  string
		}{
			{1, "ip", "IP_RESERVED"},
			{2, "mac", "MAC_RESERVED"},
			{3, "hostname", "HOSTNAME_RESERVED"},
			{4, "ip", "LEASE_CONFLICT"},
		}
		if len(rowErrors) != len(want) {
			t.Fatalf("row errors = %+v", rowErrors)
		}
		for i, w := range want {
			got := rowErrors[i]
			if got.Row != w.row || got.Field != w.field || got.Code != w.code {
				t.Fatalf("row error[%d] = %+v, want %+v", i, got, w)
			}
		}
	})

	t.Run("syntax errors are all reported per row", func(t *testing.T) {
		csv := strings.Join([]string{
			"bad_name,not-an-ip,ZZ:ZZ",
			"ok-host,10.10.10.90,A8:60:B6:1C:4E:90",
			",10.10.10.91,A8:60:B6:1C:4E:91",
			"ok-host-4,10.10.10.92,",
			"host-5,,A8:60:B6:1C:4E:95",
		}, "\n")
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "ok-host" {
			t.Fatalf("unexpected accepted rows: %+v", reservations)
		}
		if len(rowErrors) != 6 {
			t.Fatalf("row errors = %d, want 6: %+v", len(rowErrors), rowErrors)
		}
		checks := []struct {
			row     int
			field   string
			message string
		}{
			{1, "hostname", "主机名只能包含字母、数字和连字符"},
			{1, "ip", "IP 地址格式无效。"},
			{1, "mac", "MAC 地址格式无效（示例：A8:60:B6:1C:4E:21）。"},
			{3, "hostname", "请输入主机名"},
			{4, "mac", "请输入 MAC 地址"},
			{5, "ip", "请输入 IP 地址"},
		}
		for _, check := range checks {
			got, ok := importTestFindError(rowErrors, check.row, check.field)
			if !ok || got.Code != "VALIDATION_ERROR" || got.Message != check.message {
				t.Fatalf("missing/wrong error for row %d field %s: %+v (found=%v)", check.row, check.field, got, ok)
			}
		}
		preview, err := PreviewReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if preview.ValidCount != 1 || preview.ErrorCount != 4 || len(preview.Rows) != 5 {
			t.Fatalf("unexpected preview counts: %+v", preview)
		}
		if preview.Rows[0].OK || !strings.Contains(preview.Rows[0].Error, "主机名") || !strings.Contains(preview.Rows[0].Error, "IP 地址") || !strings.Contains(preview.Rows[0].Error, "MAC 地址") {
			t.Fatalf("preview combined error = %+v", preview.Rows[0])
		}
	})

	t.Run("address must be an assignable host in the selected pool", func(t *testing.T) {
		csv := strings.Join([]string{
			"gw,10.10.10.1,A8:60:B6:1C:4E:A1",
			"net,10.10.10.0,A8:60:B6:1C:4E:A2",
			"bcast,10.10.10.255,A8:60:B6:1C:4E:A3",
			"out,10.20.30.50,A8:60:B6:1C:4E:A4",
			"fine,10.10.10.100,A8:60:B6:1C:4E:A5",
		}, "\n")
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "fine" {
			t.Fatalf("unexpected accepted rows: %+v", reservations)
		}
		if len(rowErrors) != 4 {
			t.Fatalf("row errors = %+v", rowErrors)
		}
		for i, row := range []int{1, 2, 3, 4} {
			got := rowErrors[i]
			if got.Row != row || got.Field != "ip" || got.Code != "VALIDATION_ERROR" || !strings.Contains(got.Message, "10.10.10.0/24") {
				t.Fatalf("row error[%d] = %+v", i, got)
			}
		}
	})

	t.Run("extra columns, trailing empty column and missing columns", func(t *testing.T) {
		csv := strings.Join([]string{
			"hostname,ip,mac",
			"extra-1,10.10.10.101,A8:60:B6:1C:4E:B1,note",
			"cols-ok,10.10.10.102,A8:60:B6:1C:4E:B2,",
			"only-host",
		}, "\n") + "\n"
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "cols-ok" {
			t.Fatalf("unexpected accepted rows: %+v", reservations)
		}
		if len(rowErrors) != 3 {
			t.Fatalf("row errors = %+v", rowErrors)
		}
		extraErr, ok := importTestFindError(rowErrors, 2, "columns")
		if !ok || extraErr.Code != "INVALID_COLUMNS" || !strings.Contains(extraErr.Message, "三列") {
			t.Fatalf("extra columns error = %+v (found=%v)", extraErr, ok)
		}
		ipErr, ok := importTestFindError(rowErrors, 4, "ip")
		if !ok || ipErr.Message != "请输入 IP 地址" {
			t.Fatalf("missing ip error = %+v (found=%v)", ipErr, ok)
		}
		macErr, ok := importTestFindError(rowErrors, 4, "mac")
		if !ok || macErr.Message != "请输入 MAC 地址" {
			t.Fatalf("missing mac error = %+v (found=%v)", macErr, ok)
		}
		preview, err := PreviewReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if preview.ValidCount != 1 || preview.ErrorCount != 2 || len(preview.Rows) != 3 {
			t.Fatalf("unexpected preview counts: %+v", preview)
		}
	})

	t.Run("quoted fields and malformed quotes", func(t *testing.T) {
		csv := "\"bad,host\",10.10.10.104,A8:60:B6:1C:4E:B4\n"
		_, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(rowErrors) != 1 || rowErrors[0].Row != 1 || rowErrors[0].Field != "hostname" || rowErrors[0].Message != "主机名只能包含字母、数字和连字符" {
			t.Fatalf("quoted comma hostname errors = %+v", rowErrors)
		}
		csv = "good,10.10.10.106,A8:60:B6:1C:4E:B6\nbad,10.10.10.107,A8:60:B6:1C:4E:\"B7\n"
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "good" {
			t.Fatalf("unexpected accepted rows before malformed quote: %+v", reservations)
		}
		if len(rowErrors) != 1 || rowErrors[0].Row != 2 || rowErrors[0].Field != "columns" || rowErrors[0].Code != "CSV_PARSE_ERROR" {
			t.Fatalf("malformed quote errors = %+v", rowErrors)
		}
	})

	t.Run("comments and blank lines keep source row numbers", func(t *testing.T) {
		csv := "# comment\nhostname,ip,mac\n\nbad_name,10.10.10.108,ZZ:ZZ\ngood,10.10.10.109,A8:60:B6:1C:4E:09\n"
		reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "good" {
			t.Fatalf("unexpected accepted rows: %+v", reservations)
		}
		if len(rowErrors) != 2 || rowErrors[0].Row != 4 || rowErrors[1].Row != 4 {
			t.Fatalf("row numbers after header/comment = %+v", rowErrors)
		}
		csv = "# comment\nbad_name,10.10.10.110,ZZ:ZZ\n\ngood-2,10.10.10.111,A8:60:B6:1C:4E:11\n"
		reservations, rowErrors, err = ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		if err != nil {
			t.Fatal(err)
		}
		if len(reservations) != 1 || reservations[0].Hostname != "good-2" {
			t.Fatalf("unexpected accepted rows: %+v", reservations)
		}
		if len(rowErrors) != 2 || rowErrors[0].Row != 2 || rowErrors[1].Row != 2 {
			t.Fatalf("row numbers without header = %+v", rowErrors)
		}
	})
}

func TestDhcpReservationImportFatalErrors(t *testing.T) {
	ctx := baseContext()
	dhcp := importTestDHCP(ctx)

	for _, csv := range []string{"", "   \n\t", "\ufeff"} {
		_, _, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		appErr := importTestAppError(t, err)
		if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || appErr.Message != "请提供 CSV 内容" {
			t.Fatalf("empty CSV %q error = %d/%s %q", csv, appErr.Status, appErr.Code, appErr.Message)
		}
	}
	_, err := PrepareChange(*ctx, reservationImportChange("LAN_OFFICE", "10.10.10.0/24", ""), 1000)
	appErr := importTestAppError(t, err)
	if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || appErr.Message != "请提供 CSV 内容" {
		t.Fatalf("empty CSV prepare error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}

	for _, pool := range []struct{ network, subnet string }{
		{"LAN_MISSING", "10.0.0.0/24"},
		{"LAN_OFFICE", "10.10.20.0/24"},
	} {
		_, _, err := ValidateReservationImport(dhcp, pool.network, pool.subnet, "bad_name,not-ip,ZZ:ZZ", ModeDemo)
		appErr := importTestAppError(t, err)
		if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || appErr.Message != "所选 DHCP 地址池不存在。" {
			t.Fatalf("invalid pool %v error = %d/%s %q", pool, appErr.Status, appErr.Code, appErr.Message)
		}
	}
	_, err = PrepareChange(*ctx, reservationImportChange("LAN_MISSING", "10.0.0.0/24", "bad_name,not-ip,ZZ:ZZ"), 1000)
	appErr = importTestAppError(t, err)
	if appErr.Status != 400 || appErr.Message != "所选 DHCP 地址池不存在。" {
		t.Fatalf("missing pool must win over row errors: %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}

	for _, csv := range []string{"# only comments\n\n", "hostname,ip,mac\n"} {
		_, _, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		appErr := importTestAppError(t, err)
		if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || appErr.Message != "CSV 中没有可导入的数据行。" {
			t.Fatalf("no data rows error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
		}
	}

	for _, csv := range []string{
		"host-1,10.10.10.51,A8:60:B6:1C:4E:51\x00",
		"host-1,10.10.10.51,A8:60:B6:1C:4E:51\n# bad\x07comment\n",
	} {
		_, _, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
		appErr := importTestAppError(t, err)
		if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || appErr.Message != "CSV 内容包含不允许的控制字符。" {
			t.Fatalf("control char error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
		}
	}

	base := "host-1,10.10.10.51,A8:60:B6:1C:4E:51\n#"
	exact := base + strings.Repeat("x", MaxReservationImportBytes-len(base))
	if len(exact) != MaxReservationImportBytes {
		t.Fatalf("exact size helper = %d", len(exact))
	}
	reservations, rowErrors, err := ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", exact, ModeDemo)
	if err != nil || len(reservations) != 1 || len(rowErrors) != 0 {
		t.Fatalf("exactly 256 KiB should be accepted: reservations=%d errors=%+v err=%v", len(reservations), rowErrors, err)
	}
	_, _, err = ValidateReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", exact+"x", ModeDemo)
	appErr = importTestAppError(t, err)
	if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || appErr.Message != "CSV 内容不能超过 256 KiB。" {
		t.Fatalf("oversized CSV error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}
}

func TestDhcpReservationImportRowLimit(t *testing.T) {
	ctx := baseContext()
	ctx.DHCP.Pools = append(ctx.DHCP.Pools, DhcpPool{
		ID: "lan-big", NetworkName: "LAN_BIG", Subnet: "10.50.0.0/16",
		RangeStart: "10.50.1.1", RangeEnd: "10.50.3.254", Gateway: "10.50.0.1",
	})
	var builder strings.Builder
	builder.WriteString("hostname,ip,mac\n")
	for i := 1; i <= MaxReservationImportRows; i++ {
		fmt.Fprintf(&builder, "host-%d,10.50.%d.%d,02:00:00:00:%02X:%02X\n", i, (i-1)/200+1, (i-1)%200+10, i/256, i%256)
	}
	prepared := mustPrepare(t, ctx, string(reservationImportChange("LAN_BIG", "10.50.0.0/16", builder.String())), 1000)
	if prepared.Title != fmt.Sprintf("批量导入 %d 条静态地址分配", MaxReservationImportRows) {
		t.Fatalf("title = %q", prepared.Title)
	}
	var payload DhcpReservationImportPayload
	if err := prepared.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Reservations) != MaxReservationImportRows || len(prepared.Operations) != MaxReservationImportRows*2 {
		t.Fatalf("500-row import produced %d reservations and %d ops", len(payload.Reservations), len(prepared.Operations))
	}
	ids := map[string]bool{}
	for _, r := range payload.Reservations {
		if !strings.HasPrefix(r.ID, "res-") || len(r.ID) != 12 || ids[r.ID] {
			t.Fatalf("invalid or duplicate generated id %q", r.ID)
		}
		ids[r.ID] = true
	}

	builder.WriteString("host-501,10.50.9.9,02:00:00:00:01:F5\n")
	_, err := PrepareChange(*ctx, reservationImportChange("LAN_BIG", "10.50.0.0/16", builder.String()), 1000)
	appErr := importTestAppError(t, err)
	if appErr.Status != 400 || appErr.Code != "VALIDATION_ERROR" || !strings.Contains(appErr.Message, "500") {
		t.Fatalf("501 rows error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}
}

func TestDhcpReservationImportRejectsBatchAtomically(t *testing.T) {
	ctx := baseContext()
	csv := strings.Join([]string{
		"bad_name,not-an-ip,ZZ:ZZ",
		"other,10.10.10.20,A8-60-B6-1C-4E-91",
		"fine,10.10.10.111,A8-60-B6-1C-4E-11",
	}, "\n")
	prepared, err := PrepareChange(*ctx, reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv), 1000)
	if prepared != nil {
		t.Fatalf("expected no partial prepared change, got %+v", prepared)
	}
	appErr := importTestAppError(t, err)
	if appErr.Status != 422 || appErr.Code != "IMPORT_VALIDATION_FAILED" {
		t.Fatalf("error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}
	for _, want := range []string{"（2 行 4 项错误）", "第 1 行：", "第 2 行：10.10.10.20 已被其他静态分配占用。"} {
		if !strings.Contains(appErr.Message, want) {
			t.Fatalf("message missing %q: %s", want, appErr.Message)
		}
	}
	if strings.Contains(appErr.Message, "第 3 行") {
		t.Fatalf("valid row should not appear in message: %s", appErr.Message)
	}
	details, ok := appErr.Details.(ReservationImportFailureDetails)
	if !ok {
		t.Fatalf("details type = %T", appErr.Details)
	}
	if len(details.Errors) != 4 || details.Errors[0].Row != 1 || details.Errors[3].Row != 2 || details.Errors[3].Code != "IP_RESERVED" {
		t.Fatalf("unexpected details: %+v", details.Errors)
	}
	if len(ctx.DHCP.Reservations) != 1 {
		t.Fatalf("rejected batch must not apply rows: %+v", ctx.DHCP.Reservations)
	}

	csv = strings.Join([]string{
		"bad_name,not-an-ip,ZZ:ZZ",
		"other,10.10.10.20,A8-60-B6-1C-4E-91",
		"fine,10.10.10.111,A8-60-B6-1C-4E-11",
		"bad_name_4,10.10.10.112,ZZ:ZZ",
		"bad_name_5,10.10.10.113,ZZ:ZZ",
	}, "\n")
	_, err = PrepareChange(*ctx, reservationImportChange("LAN_OFFICE", "10.10.10.0/24", csv), 1000)
	appErr = importTestAppError(t, err)
	if appErr.Status != 422 || appErr.Code != "IMPORT_VALIDATION_FAILED" {
		t.Fatalf("error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}
	if !strings.Contains(appErr.Message, "（4 行 8 项错误）") || !strings.HasSuffix(appErr.Message, " 等。") || strings.Contains(appErr.Message, "第 5 行") {
		t.Fatalf("expected truncated first-row summaries: %s", appErr.Message)
	}
	details, ok = appErr.Details.(ReservationImportFailureDetails)
	if !ok || len(details.Errors) != 8 {
		t.Fatalf("unexpected details for 8 errors: %#v", appErr.Details)
	}
}

func TestDhcpReservationImportOperationsAndDialects(t *testing.T) {
	reservations := []DhcpReservation{
		{ID: "res-1", Hostname: "a", IP: "10.10.10.51", Mac: "A8:60:B6:1C:4E:51", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24"},
		{ID: "res-2", Hostname: "b", IP: "10.10.10.52", Mac: "A8:60:B6:1C:4E:52", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24"},
	}
	action := NewAction(ActDhcpReservationImport, DhcpReservationImportPayload{
		NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24", Reservations: reservations,
	})
	for _, dialect := range []OperationDialect{{}, {DHCPMacLeaf: "mac-address"}} {
		leaf := dialect.dhcpMacLeaf()
		ops, err := OperationsForAction(action, dialect)
		if err != nil {
			t.Fatal(err)
		}
		if len(ops) != 4 {
			t.Fatalf("ops = %d, want 4: %#v", len(ops), ops)
		}
		prefix := "service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping "
		if strings.Join(ops[0].Path, " ") != prefix+"res-1 ip-address" || ops[0].Op != "set" || ops[0].Value == nil || *ops[0].Value != "10.10.10.51" {
			t.Fatalf("unexpected first op: %#v", ops[0])
		}
		if strings.Join(ops[1].Path, " ") != prefix+"res-1 "+leaf || ops[1].Value == nil || *ops[1].Value != "A8:60:B6:1C:4E:51" {
			t.Fatalf("unexpected dialect op: %#v", ops[1])
		}
		if strings.Join(ops[2].Path, " ") != prefix+"res-2 ip-address" || strings.Join(ops[3].Path, " ") != prefix+"res-2 "+leaf {
			t.Fatalf("unexpected second row ops: %#v", ops[2:])
		}
		mustValidateClientOps(t, ops)
		diff, err := DiffForAction(action, dialect)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(diff, "\n")
		if len(lines) != 4 {
			t.Fatalf("diff lines = %d:\n%s", len(lines), diff)
		}
		for _, want := range []string{
			"+ set " + prefix + "res-1 ip-address '10.10.10.51'",
			"+ set " + prefix + "res-1 " + leaf + " 'A8:60:B6:1C:4E:51'",
			"+ set " + prefix + "res-2 ip-address '10.10.10.52'",
			"+ set " + prefix + "res-2 " + leaf + " 'A8:60:B6:1C:4E:52'",
		} {
			if !strings.Contains(diff, want) {
				t.Fatalf("diff missing %q:\n%s", want, diff)
			}
		}
	}

	empty := NewAction(ActDhcpReservationImport, DhcpReservationImportPayload{NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24"})
	if _, err := OperationsForAction(empty, OperationDialect{}); err == nil {
		t.Fatal("empty import action must not produce operations")
	}
	if _, err := DiffForAction(empty, OperationDialect{}); err == nil {
		t.Fatal("empty import action must not produce a diff")
	}
}

func TestDhcpReservationImportPreviewContract(t *testing.T) {
	ctx := baseContext()
	dhcp := importTestDHCP(ctx)
	csv := "valid-1,10.10.10.121,a8-60-b6-1c-4e-c1\nbad_name,10.10.10.122,ZZ\nexisting,10.10.10.20,A8:60:B6:1C:4E:C3\n"
	preview, err := PreviewReservationImport(dhcp, "LAN_OFFICE", "10.10.10.0/24", csv, ModeDemo)
	if err != nil {
		t.Fatal(err)
	}
	if preview.ValidCount != 1 || preview.ErrorCount != 2 || len(preview.Rows) != 3 {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	if !preview.Rows[0].OK || preview.Rows[0].Error != "" || preview.Rows[0].Mac != "A8:60:B6:1C:4E:C1" || preview.Rows[0].Row != 1 {
		t.Fatalf("valid preview row = %+v", preview.Rows[0])
	}
	if preview.Rows[1].OK || preview.Rows[1].Hostname != "bad_name" || preview.Rows[1].IP != "10.10.10.122" || !strings.Contains(preview.Rows[1].Error, "主机名") || !strings.Contains(preview.Rows[1].Error, "MAC 地址") {
		t.Fatalf("syntax preview row = %+v", preview.Rows[1])
	}
	if preview.Rows[2].OK || !strings.Contains(preview.Rows[2].Error, "10.10.10.20 已被其他静态分配占用") {
		t.Fatalf("conflict preview row = %+v", preview.Rows[2])
	}
	raw, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 3 || body["rows"] == nil || body["validCount"] == nil || body["errorCount"] == nil {
		t.Fatalf("preview JSON keys = %v", body)
	}
	var rows []map[string]any
	if err := json.Unmarshal(body["rows"], &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0]["ok"] != true || rows[0]["mac"] != "A8:60:B6:1C:4E:C1" || rows[0]["row"] != float64(1) {
		t.Fatalf("unexpected preview JSON row: %v", rows[0])
	}
	if _, present := rows[0]["error"]; present {
		t.Fatalf("valid row must omit error: %v", rows[0])
	}
	if rows[1]["ok"] != false || rows[1]["error"] == "" || rows[1]["error"] == nil {
		t.Fatalf("invalid row must include error: %v", rows[1])
	}

	_, err = PreviewReservationImport(dhcp, "LAN_MISSING", "10.0.0.0/24", "x", ModeDemo)
	appErr := importTestAppError(t, err)
	if appErr.Status != 400 || appErr.Message != "所选 DHCP 地址池不存在。" {
		t.Fatalf("preview fatal error = %d/%s %q", appErr.Status, appErr.Code, appErr.Message)
	}
}

func TestDhcpReservationImportPayloadValidation(t *testing.T) {
	ctx := baseContext()
	cases := []string{
		`{"type":"dhcp.reservation.import","payload":{"networkName":"LAN_OFFICE","subnet":"10.10.10.0/24","csv":"host-1,10.10.10.51,A8:60:B6:1C:4E:51","extra":true}}`,
		`{"type":"dhcp.reservation.import","payload":{"networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`,
		`{"type":"dhcp.reservation.import","payload":{"networkName":"LAN_OFFICE","subnet":"10.10.10.0/24","csv":123}}`,
		`{"type":"dhcp.reservation.import","payload":{"subnet":"10.10.10.0/24","csv":"host-1,10.10.10.51,A8:60:B6:1C:4E:51"}}`,
	}
	for _, body := range cases {
		_, err := PrepareChange(*ctx, []byte(body), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
}
