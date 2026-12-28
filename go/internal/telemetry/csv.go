package telemetry

import (
	"strconv"
	"strings"
	"time"
	"unicode"
)

func startsWithFormula(text string) bool {
	trimmed := strings.TrimLeftFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
	if trimmed == "" {
		return false
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return true
	}
	return false
}

// csvCell neutralizes spreadsheet formulas and quotes cells for RFC 4180 CSV,
// matching the Node exporter's behavior.
func csvCell(value string) string {
	if startsWithFormula(value) {
		value = "'" + value
	}
	if strings.ContainsAny(value, "\",\r\n") {
		return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
	}
	return value
}

var exportHeader = []string{
	"时间 (UTC)",
	"终端",
	"源 IP",
	"源端口",
	"目标 IP",
	"目标端口",
	"协议",
	"域名",
	"应用",
	"类别",
	"上行字节",
	"下行字节",
	"数据包",
	"持续时间 (ms)",
	"处置",
	"风险",
	"风险说明",
	"命中规则",
}

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func formatISOMillis(ts int64) string {
	return time.UnixMilli(ts).UTC().Format("2006-01-02T15:04:05.000Z")
}

func renderCSV(flows []Flow) string {
	var b strings.Builder
	// UTF-8 BOM so Excel/WPS detect the encoding of the Chinese header.
	b.WriteString("\uFEFF")
	header := make([]string, len(exportHeader))
	for i, cell := range exportHeader {
		header[i] = csvCell(cell)
	}
	b.WriteString(strings.Join(header, ","))
	b.WriteString("\r\n")
	for _, flow := range flows {
		cells := []string{
			formatISOMillis(flow.Ts),
			flow.ClientName,
			flow.SrcIP,
			strconv.Itoa(flow.SrcPort),
			flow.DstIP,
			strconv.Itoa(flow.DstPort),
			flow.Protocol,
			derefString(flow.Domain),
			flow.App,
			flow.Category,
			strconv.FormatInt(flow.UploadBytes, 10),
			strconv.FormatInt(flow.DownloadBytes, 10),
			strconv.FormatInt(flow.Packets, 10),
			strconv.FormatInt(flow.DurationMs, 10),
			flow.Action,
			flow.Risk,
			derefString(flow.RiskReason),
			derefString(flow.Rule),
		}
		for i, cell := range cells {
			cells[i] = csvCell(cell)
		}
		b.WriteString(strings.Join(cells, ","))
		b.WriteString("\r\n")
	}
	return b.String()
}
