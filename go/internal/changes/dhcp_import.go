package changes

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// MaxReservationImportBytes is the largest CSV body accepted for one import.
	MaxReservationImportBytes = 256 * 1024
	// MaxReservationImportRows is the largest number of data rows accepted for one import.
	MaxReservationImportRows = 500
)

// ReservationImportRowError describes one validation problem tied to its source row.
type ReservationImportRowError struct {
	Row     int    `json:"row"`
	Field   string `json:"field,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

// ReservationImportPreviewRow is one parsed CSV row for the preview endpoint.
type ReservationImportPreviewRow struct {
	Row      int    `json:"row"`
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	Mac      string `json:"mac"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
}

// ReservationImportPreview is the response contract of the read-only preview endpoint.
type ReservationImportPreview struct {
	Rows       []ReservationImportPreviewRow `json:"rows"`
	ValidCount int                           `json:"validCount"`
	ErrorCount int                           `json:"errorCount"`
}

// ReservationImportFailureDetails is attached to IMPORT_VALIDATION_FAILED errors.
type ReservationImportFailureDetails struct {
	Errors []ReservationImportRowError `json:"errors"`
}

type reservationImportDraft struct {
	NetworkName string `json:"networkName"`
	Subnet      string `json:"subnet"`
	CSV         string `json:"csv"`
}

type reservationImportSourceRow struct {
	row           int
	fields        []string
	structureCode string
	structureMsg  string
}

type reservationImportOutcome struct {
	reservations []DhcpReservation
	rows         []ReservationImportPreviewRow
	rowErrors    []ReservationImportRowError
}

var reservationImportHeaderAliases = map[string]string{
	"hostname":    "hostname",
	"name":        "hostname",
	"主机名":         "hostname",
	"ip":          "ip",
	"ip-address":  "ip",
	"address":     "ip",
	"ip地址":        "ip",
	"mac":         "mac",
	"mac-address": "mac",
	"mac地址":       "mac",
}

// ValidateReservationImport parses rawCSV and validates each row against dhcp and the
// selected pool. Rows are checked in order; accepted rows are appended to a working copy
// so later rows also collide with earlier rows in the same batch. It returns the
// normalized reservations (CreatedAt is left nil for the caller to stamp) and every
// row-level error. Fatal input problems (empty/oversized CSV, missing pool, too many
// rows, unreadable quotes) are returned as *AppError.
func ValidateReservationImport(dhcp DhcpData, networkName, subnet, rawCSV string, mode string) ([]DhcpReservation, []ReservationImportRowError, error) {
	out, err := validateReservationImport(dhcp, networkName, subnet, rawCSV, mode)
	if err != nil {
		return nil, nil, err
	}
	return out.reservations, out.rowErrors, nil
}

// PreviewReservationImport runs the same validation as an import and returns the
// per-row preview contract consumed by DhcpImportDialog.
func PreviewReservationImport(dhcp DhcpData, networkName, subnet, rawCSV string, mode string) (ReservationImportPreview, error) {
	out, err := validateReservationImport(dhcp, networkName, subnet, rawCSV, mode)
	if err != nil {
		return ReservationImportPreview{Rows: []ReservationImportPreviewRow{}}, err
	}
	preview := ReservationImportPreview{Rows: out.rows}
	for _, row := range out.rows {
		if row.OK {
			preview.ValidCount++
		} else {
			preview.ErrorCount++
		}
	}
	return preview, nil
}

func validateReservationImport(dhcp DhcpData, networkName, subnet, rawCSV, mode string) (reservationImportOutcome, error) {
	out := reservationImportOutcome{
		reservations: []DhcpReservation{},
		rows:         []ReservationImportPreviewRow{},
		rowErrors:    []ReservationImportRowError{},
	}
	if len(rawCSV) > MaxReservationImportBytes {
		return out, validationError("CSV 内容不能超过 %d KiB。", MaxReservationImportBytes/1024)
	}
	text := strings.TrimPrefix(rawCSV, "\ufeff")
	if strings.TrimSpace(text) == "" {
		return out, validationError("请提供 CSV 内容")
	}
	if !utf8.ValidString(text) {
		return out, validationError("CSV 内容必须是有效的 UTF-8 文本。")
	}
	if hasReservationImportControl(text) {
		return out, validationError("CSV 内容包含不允许的控制字符。")
	}
	networkName = strings.TrimSpace(networkName)
	subnet = strings.TrimSpace(subnet)
	var pool *DhcpPool
	for i := range dhcp.Pools {
		p := &dhcp.Pools[i]
		if p.NetworkName == networkName && p.Subnet == subnet {
			pool = p
			break
		}
	}
	if pool == nil {
		return out, validationError("所选 DHCP 地址池不存在。")
	}
	if _, ok := parseIpv4Cidr(pool.Subnet); !ok {
		return out, validationError("所选 DHCP 地址池不存在。")
	}
	headerCols, rows, err := parseReservationImportCSV(text)
	if err != nil {
		return out, err
	}
	if len(rows) == 0 {
		return out, validationError("CSV 中没有可导入的数据行。")
	}
	working := dhcp
	working.Reservations = append([]DhcpReservation(nil), dhcp.Reservations...)
	usedIDs := make(map[string]bool, len(working.Reservations)+len(rows))
	for _, item := range working.Reservations {
		usedIDs[item.ID] = true
	}
	for _, src := range rows {
		preview := ReservationImportPreviewRow{Row: src.row}
		hostIdx, ipIdx, macIdx := 0, 1, 2
		if headerCols != nil {
			hostIdx, ipIdx, macIdx = headerCols["hostname"], headerCols["ip"], headerCols["mac"]
		}
		fieldAt := func(index int) string {
			if index >= 0 && index < len(src.fields) {
				return strings.TrimSpace(src.fields[index])
			}
			return ""
		}
		preview.Hostname = fieldAt(hostIdx)
		preview.IP = fieldAt(ipIdx)
		preview.Mac = fieldAt(macIdx)

		rowErrs := make([]ReservationImportRowError, 0, 1)
		if src.structureCode != "" {
			rowErrs = append(rowErrs, ReservationImportRowError{
				Row: src.row, Field: "columns", Code: src.structureCode, Message: src.structureMsg,
			})
		} else {
			switch {
			case preview.Hostname == "":
				rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "hostname", Code: "VALIDATION_ERROR", Message: "请输入主机名"})
			case runeLen(preview.Hostname) > 32:
				rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "hostname", Code: "VALIDATION_ERROR", Message: "主机名不能超过 32 个字符"})
			case !dhcpHostnamePattern.MatchString(preview.Hostname):
				rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "hostname", Code: "VALIDATION_ERROR", Message: "主机名只能包含字母、数字和连字符"})
			}
			switch {
			case preview.IP == "":
				rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "ip", Code: "VALIDATION_ERROR", Message: "请输入 IP 地址"})
			case !isValidIpv4(preview.IP):
				rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "ip", Code: "VALIDATION_ERROR", Message: "IP 地址格式无效。"})
			}
			switch {
			case preview.Mac == "":
				rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "mac", Code: "VALIDATION_ERROR", Message: "请输入 MAC 地址"})
			default:
				if _, ok := normalizeMac(preview.Mac); !ok {
					rowErrs = append(rowErrs, ReservationImportRowError{Row: src.row, Field: "mac", Code: "VALIDATION_ERROR", Message: "MAC 地址格式无效（示例：A8:60:B6:1C:4E:21）。"})
				}
			}
		}
		if len(rowErrs) > 0 {
			out.rowErrors = append(out.rowErrors, rowErrs...)
			preview.Error = joinReservationImportMessages(rowErrs)
			out.rows = append(out.rows, preview)
			continue
		}
		draft := reservationDraft{
			Hostname: preview.Hostname, IP: preview.IP, Mac: preview.Mac,
			NetworkName: pool.NetworkName, Subnet: pool.Subnet,
		}
		ctx := &PrepareContext{Mode: mode, DHCP: PrepareDHCP{
			Pools: working.Pools, Leases: working.Leases, Reservations: working.Reservations,
		}}
		checkedPool, mac, draftErr := validateReservationDraft(ctx, &draft, "")
		if draftErr != nil {
			appErr := reservationImportAppError(draftErr)
			out.rowErrors = append(out.rowErrors, ReservationImportRowError{
				Row: src.row, Field: reservationImportErrorField(appErr), Code: appErr.Code, Message: appErr.Message,
			})
			preview.Error = appErr.Message
			out.rows = append(out.rows, preview)
			continue
		}
		id := ""
		if mode == ModeLive {
			id = draft.Hostname
		} else {
			for {
				id = "res-" + randomUUID()[:8]
				if !usedIDs[id] {
					break
				}
			}
		}
		usedIDs[id] = true
		reservation := DhcpReservation{
			ID: id, Hostname: draft.Hostname, IP: draft.IP, Mac: mac,
			NetworkName: checkedPool.NetworkName, Subnet: checkedPool.Subnet,
		}
		working.Reservations = append(working.Reservations, reservation)
		out.reservations = append(out.reservations, reservation)
		preview.Mac = mac
		preview.OK = true
		out.rows = append(out.rows, preview)
	}
	return out, nil
}

func reservationImportAppError(err error) *AppError {
	var appErr *AppError
	if errors.As(err, &appErr) {
		return appErr
	}
	return &AppError{Status: 400, Code: "VALIDATION_ERROR", Message: err.Error()}
}

func reservationImportErrorField(appErr *AppError) string {
	switch appErr.Code {
	case "MAC_RESERVED":
		return "mac"
	case "HOSTNAME_RESERVED":
		return "hostname"
	case "IP_RESERVED", "LEASE_CONFLICT":
		return "ip"
	}
	if appErr.Code == "VALIDATION_ERROR" {
		return "ip"
	}
	return ""
}

func joinReservationImportMessages(errs []ReservationImportRowError) string {
	parts := make([]string, 0, len(errs))
	for _, item := range errs {
		parts = append(parts, strings.TrimSuffix(item.Message, "。"))
	}
	return strings.Join(parts, "；") + "。"
}

func reservationImportFailedError(rowErrors []ReservationImportRowError) *AppError {
	details := append([]ReservationImportRowError(nil), rowErrors...)
	rows := make([]int, 0)
	byRow := make(map[int][]ReservationImportRowError)
	for _, item := range rowErrors {
		if _, ok := byRow[item.Row]; !ok {
			rows = append(rows, item.Row)
		}
		byRow[item.Row] = append(byRow[item.Row], item)
	}
	parts := make([]string, 0, 3)
	for i, row := range rows {
		if i >= 3 {
			break
		}
		parts = append(parts, fmt.Sprintf("第 %d 行：%s", row, strings.TrimSuffix(joinReservationImportMessages(byRow[row]), "。")))
	}
	message := fmt.Sprintf("CSV 校验失败（%d 行 %d 项错误）：%s", len(rows), len(rowErrors), strings.Join(parts, "；"))
	if len(rows) > 3 {
		message += " 等"
	}
	message += "。"
	return &AppError{
		Status:  422,
		Code:    "IMPORT_VALIDATION_FAILED",
		Message: message,
		Details: ReservationImportFailureDetails{Errors: details},
	}
}

func hasReservationImportControl(value string) bool {
	for _, r := range value {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func trimReservationImportFields(fields []string) []string {
	for len(fields) > 0 && strings.TrimSpace(fields[len(fields)-1]) == "" {
		fields = fields[:len(fields)-1]
	}
	return fields
}

func parseReservationImportHeader(record []string) (map[string]int, bool) {
	fields := trimReservationImportFields(record)
	if len(fields) != 3 {
		return nil, false
	}
	cols := make(map[string]int, 3)
	for i, raw := range fields {
		group, ok := reservationImportHeaderAliases[strings.ToLower(strings.TrimSpace(raw))]
		if !ok {
			return nil, false
		}
		if _, duplicate := cols[group]; duplicate {
			return nil, false
		}
		cols[group] = i
	}
	if len(cols) != 3 {
		return nil, false
	}
	return cols, true
}

func detectReservationImportDelimiter(text string) rune {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tabs, commas := 0, 0
		inQuotes := false
		for i := 0; i < len(line); i++ {
			switch line[i] {
			case '"':
				if inQuotes && i+1 < len(line) && line[i+1] == '"' {
					i++
					continue
				}
				inQuotes = !inQuotes
			case '\t':
				if !inQuotes {
					tabs++
				}
			case ',':
				if !inQuotes {
					commas++
				}
			}
		}
		if tabs > commas {
			return '\t'
		}
		return ','
	}
	return ','
}

func parseReservationImportCSV(text string) (map[string]int, []reservationImportSourceRow, error) {
	reader := csv.NewReader(strings.NewReader(text))
	reader.Comma = detectReservationImportDelimiter(text)
	reader.Comment = '#'
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = false

	var headerCols map[string]int
	var rows []reservationImportSourceRow
	seenFirst := false
	for {
		record, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			rowNumber := 1
			var parseErr *csv.ParseError
			if errors.As(readErr, &parseErr) {
				if parseErr.StartLine > 0 {
					rowNumber = parseErr.StartLine
				} else if parseErr.Line > 0 {
					rowNumber = parseErr.Line
				}
			}
			rows = append(rows, reservationImportSourceRow{
				row:           rowNumber,
				structureCode: "CSV_PARSE_ERROR",
				structureMsg:  "CSV 引号格式无效，请检查该行的双引号。",
			})
			if len(rows) > MaxReservationImportRows {
				return nil, nil, validationError("CSV 数据行不能超过 %d 行。", MaxReservationImportRows)
			}
			break
		}
		if len(record) == 0 {
			continue
		}
		if len(record) == 1 && strings.TrimSpace(record[0]) == "" {
			continue
		}
		line, _ := reader.FieldPos(0)
		if !seenFirst {
			seenFirst = true
			if cols, ok := parseReservationImportHeader(record); ok {
				headerCols = cols
				continue
			}
		}
		fields := trimReservationImportFields(record)
		src := reservationImportSourceRow{row: line, fields: fields}
		if len(fields) > 3 {
			src.structureCode = "INVALID_COLUMNS"
			src.structureMsg = "每行只能包含 hostname、ip、mac 三列。"
		}
		rows = append(rows, src)
		if len(rows) > MaxReservationImportRows {
			return nil, nil, validationError("CSV 数据行不能超过 %d 行。", MaxReservationImportRows)
		}
	}
	return headerCols, rows, nil
}
