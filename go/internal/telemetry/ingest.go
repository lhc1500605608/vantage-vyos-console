package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxIngestBatch is the maximum number of flows accepted in one HTTP request.
	MaxIngestBatch = 500
	// MaxIngestBodyBytes bounds the HTTP ingestion request body.
	MaxIngestBodyBytes = 1 << 20
	maxSafeInteger     = int64(9_007_199_254_740_991)
	futureSkewMs       = int64(300_000)
	maxAgeMs           = int64(366 * 86_400_000)
)

var allowedFlowKeys = map[string]struct{}{
	"ts": {}, "clientId": {}, "clientName": {}, "srcIp": {}, "dstIp": {}, "srcPort": {}, "dstPort": {},
	"protocol": {}, "domain": {}, "app": {}, "category": {}, "uploadBytes": {}, "downloadBytes": {},
	"packets": {}, "durationMs": {}, "action": {}, "risk": {}, "riskReason": {}, "rule": {}, "country": {}, "asn": {},
}

type stringField struct {
	present bool
	null    bool
	value   string
}

func invalidField(field, reason string) *APIError {
	return validationError("字段 " + field + " " + reason)
}

func readStringField(m map[string]any, key string) (stringField, error) {
	raw, ok := m[key]
	if !ok {
		return stringField{}, nil
	}
	if raw == nil {
		return stringField{null: true}, nil
	}
	text, ok := raw.(string)
	if !ok {
		return stringField{}, invalidField(key, "必须是字符串。")
	}
	return stringField{present: true, value: strings.TrimSpace(text)}, nil
}

func readOptionalString(m map[string]any, key string, nullable bool, minLen, maxLen int, def string) (string, error) {
	field, err := readStringField(m, key)
	if err != nil {
		return "", err
	}
	if !field.present && !field.null {
		return def, nil
	}
	if field.null {
		if nullable {
			return "", nil
		}
		return "", invalidField(key, "不能为 null。")
	}
	length := len([]rune(field.value))
	if length < minLen {
		return "", invalidField(key, "不能为空。")
	}
	if length > maxLen {
		return "", invalidField(key, "长度超出限制。")
	}
	return field.value, nil
}

func readOptionalNullableString(m map[string]any, key string, maxLen int) (*string, error) {
	field, err := readStringField(m, key)
	if err != nil {
		return nil, err
	}
	if !field.present {
		return nil, nil
	}
	if field.null {
		return nil, nil
	}
	if len([]rune(field.value)) > maxLen {
		return nil, invalidField(key, "长度超出限制。")
	}
	value := field.value
	return &value, nil
}

func parseJSONInt(raw json.Number, min, max int64) (int64, error) {
	text := raw.String()
	if value, err := strconv.ParseInt(text, 10, 64); err == nil {
		if value < min || value > max {
			return 0, errors.New("out of range")
		}
		return value, nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value != math.Trunc(value) {
		return 0, errors.New("not an integer")
	}
	if value < float64(min) || value > float64(max) {
		return 0, errors.New("out of range")
	}
	return int64(value), nil
}

func readInt(m map[string]any, key string, min, max int64) (int64, bool, error) {
	raw, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	number, ok := raw.(json.Number)
	if !ok {
		return 0, false, invalidField(key, "必须是整数。")
	}
	value, err := parseJSONInt(number, min, max)
	if err != nil {
		return 0, false, invalidField(key, "必须是有效范围内的整数。")
	}
	return value, true, nil
}

func readEnum(m map[string]any, key string, allowed []string, def string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return def, nil
	}
	text, ok := raw.(string)
	if !ok {
		return "", invalidField(key, "必须是字符串。")
	}
	for _, candidate := range allowed {
		if text == candidate {
			return text, nil
		}
	}
	return "", invalidField(key, "取值无效。")
}

func optionalEnum(m map[string]any, key string, allowed []string, def string) (string, error) {
	if raw, ok := m[key]; ok && raw == nil {
		return "", invalidField(key, "不能为 null。")
	}
	return readEnum(m, key, allowed, def)
}

func validIP(value string) bool {
	if value == "" || strings.Contains(value, "%") {
		return false
	}
	return net.ParseIP(value) != nil
}

func validateIngestFlow(raw any, nowMs int64) (FlowInsert, error) {
	flow, ok := raw.(map[string]any)
	if !ok {
		return FlowInsert{}, validationError("流记录必须是 JSON 对象。")
	}
	for key := range flow {
		if _, allowed := allowedFlowKeys[key]; !allowed {
			return FlowInsert{}, validationError("流记录包含未知字段：" + truncateRunes(key, 40))
		}
	}

	ts := nowMs
	if value, present, err := readInt(flow, "ts", 1, math.MaxInt64); err != nil {
		return FlowInsert{}, err
	} else if present {
		ts = value
	}

	srcIP, err := readOptionalString(flow, "srcIp", false, 1, 64, "")
	if err != nil {
		return FlowInsert{}, err
	}
	if srcIP == "" {
		return FlowInsert{}, invalidField("srcIp", "为必填项。")
	}
	if !validIP(srcIP) {
		return FlowInsert{}, invalidField("srcIp", "必须是有效的 IP 地址。")
	}
	dstIP, err := readOptionalString(flow, "dstIp", false, 1, 64, "")
	if err != nil {
		return FlowInsert{}, err
	}
	if dstIP == "" {
		return FlowInsert{}, invalidField("dstIp", "为必填项。")
	}
	if !validIP(dstIP) {
		return FlowInsert{}, invalidField("dstIp", "必须是有效的 IP 地址。")
	}

	dstPort, present, err := readInt(flow, "dstPort", 0, 65535)
	if err != nil {
		return FlowInsert{}, err
	}
	if !present {
		return FlowInsert{}, invalidField("dstPort", "为必填项。")
	}
	srcPort, _, err := readInt(flow, "srcPort", 0, 65535)
	if err != nil {
		return FlowInsert{}, err
	}

	protocol, err := optionalEnum(flow, "protocol", []string{ProtocolTCP, ProtocolUDP, ProtocolICMP, ProtocolOther}, ProtocolOther)
	if err != nil {
		return FlowInsert{}, err
	}
	action, err := optionalEnum(flow, "action", []string{ActionAllow, ActionBlock, ActionReject}, ActionAllow)
	if err != nil {
		return FlowInsert{}, err
	}
	risk, err := optionalEnum(flow, "risk", []string{RiskLow, RiskMedium, RiskHigh, RiskCritical}, RiskLow)
	if err != nil {
		return FlowInsert{}, err
	}

	clientID, err := readOptionalNullableString(flow, "clientId", 80)
	if err != nil {
		return FlowInsert{}, err
	}
	clientName, err := readOptionalString(flow, "clientName", false, 1, 120, srcIP)
	if err != nil {
		return FlowInsert{}, err
	}
	domain, err := readOptionalNullableString(flow, "domain", 253)
	if err != nil {
		return FlowInsert{}, err
	}
	// Explicit null is not accepted for app/category: the default is only used
	// when the field is absent.
	for _, key := range []string{"app", "category"} {
		if raw, present := flow[key]; present && raw == nil {
			return FlowInsert{}, invalidField(key, "不能为 null。")
		}
	}
	if srcPort < 0 || srcPort > 65535 {
		return FlowInsert{}, invalidField("srcPort", "端口号必须在 0 到 65535 之间。")
	}
	if dstPort < 0 || dstPort > 65535 {
		return FlowInsert{}, invalidField("dstPort", "端口号必须在 0 到 65535 之间。")
	}
	srcPortInt := int(srcPort)
	dstPortInt := int(dstPort)
	defaultApp, defaultCategory := ClassifyByPort(protocol, dstPortInt)
	app, err := readOptionalString(flow, "app", false, 1, 80, defaultApp)
	if err != nil {
		return FlowInsert{}, err
	}
	category, err := readOptionalString(flow, "category", false, 1, 40, defaultCategory)
	if err != nil {
		return FlowInsert{}, err
	}
	riskReason, err := readOptionalNullableString(flow, "riskReason", 300)
	if err != nil {
		return FlowInsert{}, err
	}
	rule, err := readOptionalNullableString(flow, "rule", 120)
	if err != nil {
		return FlowInsert{}, err
	}
	country, err := readOptionalNullableString(flow, "country", 64)
	if err != nil {
		return FlowInsert{}, err
	}
	asn, err := readOptionalNullableString(flow, "asn", 120)
	if err != nil {
		return FlowInsert{}, err
	}

	var uploadBytes, downloadBytes, packets, durationMs int64
	for _, item := range []struct {
		key string
		dst *int64
	}{
		{"uploadBytes", &uploadBytes},
		{"downloadBytes", &downloadBytes},
		{"packets", &packets},
		{"durationMs", &durationMs},
	} {
		value, _, err := readInt(flow, item.key, 0, maxSafeInteger)
		if err != nil {
			return FlowInsert{}, err
		}
		*item.dst = value
	}

	if ts > nowMs+futureSkewMs {
		return FlowInsert{}, validationError("流记录时间戳不能晚于当前时间 5 分钟以上。")
	}
	if ts < nowMs-maxAgeMs {
		return FlowInsert{}, validationError("流记录时间戳超过一年，已拒绝。")
	}

	return FlowInsert{
		Ts:            ts,
		ClientID:      clientID,
		ClientName:    clientName,
		SrcIP:         srcIP,
		SrcPort:       srcPortInt,
		DstIP:         dstIP,
		DstPort:       dstPortInt,
		Protocol:      protocol,
		Domain:        domain,
		App:           app,
		Category:      category,
		UploadBytes:   uploadBytes,
		DownloadBytes: downloadBytes,
		Packets:       packets,
		DurationMs:    durationMs,
		Action:        action,
		Risk:          risk,
		RiskReason:    riskReason,
		Rule:          rule,
		Country:       country,
		ASN:           asn,
	}, nil
}

// ParseIngestBody strictly validates a {"flows":[...]} ingestion payload and
// applies defaults identical to parseIngestBody in server/audit/ingest.ts.
func ParseIngestBody(body []byte, now time.Time) ([]FlowInsert, error) {
	return ParseIngestReader(bytes.NewReader(body), now)
}

// ParseIngestReader is ParseIngestBody for a streaming reader.
func ParseIngestReader(reader io.Reader, now time.Time) ([]FlowInsert, error) {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	var top any
	if err := decoder.Decode(&top); err != nil {
		return nil, validationError("流记录格式无效。")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, validationError("流记录格式无效。")
	}
	object, ok := top.(map[string]any)
	if !ok {
		return nil, validationError("流记录格式无效。")
	}
	for key := range object {
		if key != "flows" {
			return nil, validationError("请求包含未知字段：" + truncateRunes(key, 40))
		}
	}
	rawFlows, ok := object["flows"].([]any)
	if !ok {
		return nil, validationError("flows 必须是数组。")
	}
	if len(rawFlows) < 1 || len(rawFlows) > MaxIngestBatch {
		return nil, validationError("每批流记录数量必须在 1–500 条之间。")
	}
	nowMs := now.UnixMilli()
	result := make([]FlowInsert, 0, len(rawFlows))
	for _, raw := range rawFlows {
		flow, err := validateIngestFlow(raw, nowMs)
		if err != nil {
			return nil, err
		}
		result = append(result, flow)
	}
	return result, nil
}
