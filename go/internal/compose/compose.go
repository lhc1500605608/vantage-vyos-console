// Package compose implements Vantage's deliberately restricted native Compose
// subset: strict YAML parsing into a documented data model and a validation
// summary. It never executes host shells or Docker Compose CLIs.
package compose

import (
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"vantage/internal/containers"
	"vantage/internal/model"
)

type Port struct {
	HostIP        string `json:"hostIp"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
}

type VolumeRef struct {
	Source string
	Target string
}

type Service struct {
	Name        string
	Image       string
	Command     []string
	Entrypoint  []string
	Environment map[string]string
	Ports       []Port
	Volumes     []VolumeRef
	Networks    []string
	DependsOn   []string
	Restart     string
	Labels      map[string]string
	Healthcheck *containers.Healthcheck
}

type Network struct {
	Name     string
	Internal bool
}

type Parsed struct {
	Name     string
	Services []Service
	Networks []Network
	Volumes  []string
	Warnings []string
}

var (
	stackNameRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}$`)
	serviceNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,19}$`)
	resourceNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,39}$`)
	envKeyRe        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	labelKeyRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$`)
	containerPathRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	durationRe      = regexp.MustCompile(`^(?:\d+(?:\.\d+)?(?:ms|s|m|h))+$`)
	durationPartRe  = regexp.MustCompile(`(\d+(?:\.\d+)?)(ms|s|m|h)`)
	digitsRe        = regexp.MustCompile(`^\d+$`)
	numberTextRe    = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)
)

const (
	maxYAMLBytes             = 128 * 1024
	maxServices              = 16
	defaultPortHostIP        = "127.0.0.1"
	placeholderDatabasePass  = "change-this-database-password"
	placeholderRedisPassword = "change-this-redis-password"
)

var topKeys = map[string]bool{"name": true, "version": true, "services": true, "networks": true, "volumes": true}

var serviceKeys = map[string]bool{
	"image": true, "restart": true, "command": true, "entrypoint": true, "environment": true,
	"ports": true, "volumes": true, "depends_on": true, "networks": true, "labels": true, "healthcheck": true,
}

var dangerousKeys = map[string]bool{
	"privileged": true, "network_mode": true, "pid": true, "ipc": true, "uts": true, "cap_add": true, "cap_drop": true,
	"devices": true, "device_cgroup_rules": true, "security_opt": true, "user": true, "userns_mode": true,
	"sysctls": true, "cgroup_parent": true, "volumes_from": true, "extends": true, "build": true, "deploy": true,
	"secrets": true, "configs": true, "runtime": true,
}

func bad(message string) error {
	return model.NewAppError(400, "COMPOSE_INVALID", message)
}

func asMap(value any) *orderedMap {
	m, _ := value.(*orderedMap)
	return m
}

func messageOf(err error) string {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return appErr.Message
	}
	return err.Error()
}

func isIPv4(value string) bool {
	if strings.Contains(value, ":") {
		return false
	}
	ip := net.ParseIP(value)
	return ip != nil && ip.To4() != nil && strings.Count(value, ".") == 3
}

func scalarString(value any, label string, max int) (string, error) {
	switch v := value.(type) {
	case string:
		if strings.ContainsRune(v, 0) {
			return "", bad(label + " 包含非法字符。")
		}
		if utf8.RuneCountInString(v) > max {
			return "", bad(fmt.Sprintf("%s 超过 %d 字符。", label, max))
		}
		return v, nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", bad(fmt.Sprintf("%s 必须是字符串、数字或布尔值（不支持从宿主环境透传）。", label))
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case bool:
		if v {
			return "true", nil
		}
		return "false", nil
	default:
		return "", bad(fmt.Sprintf("%s 必须是字符串、数字或布尔值（不支持从宿主环境透传）。", label))
	}
}

func stringList(value any, label string, maxItems int) ([]string, error) {
	if text, ok := value.(string); ok {
		return []string{text}, nil
	}
	items, ok := value.([]any)
	if !ok || len(items) > maxItems {
		return nil, bad(fmt.Sprintf("%s 必须是字符串列表（最多 %d 项）。", label, maxItems))
	}
	out := make([]string, 0, len(items))
	for index, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, bad(fmt.Sprintf("%s[%d] 必须是字符串。", label, index))
		}
		out = append(out, text)
	}
	return out, nil
}

// ParseDuration parses a Compose duration such as 30s, 1m30s or 500ms into milliseconds.
func ParseDuration(raw any, label string, fallbackMs int64) (int64, error) {
	if raw == nil {
		return fallbackMs, nil
	}
	text, ok := scalarText(raw)
	if !ok {
		return 0, bad(fmt.Sprintf("%s 不是有效的 Compose 时长（示例 30s、1m30s、500ms）。", label))
	}
	if number, isNumber := raw.(float64); isNumber {
		text = strconv.FormatFloat(number, 'f', -1, 64) + "s"
	} else if integer, isInt := raw.(int64); isInt {
		text = strconv.FormatInt(integer, 10) + "s"
	}
	trimmed := strings.TrimSpace(text)
	if !durationRe.MatchString(trimmed) {
		return 0, bad(fmt.Sprintf("%s 不是有效的 Compose 时长（示例 30s、1m30s、500ms）。", label))
	}
	total := 0.0
	for _, match := range durationPartRe.FindAllStringSubmatch(trimmed, -1) {
		amount, _ := strconv.ParseFloat(match[1], 64)
		var multiplier float64
		switch match[2] {
		case "ms":
			multiplier = 1
		case "s":
			multiplier = 1000
		case "m":
			multiplier = 60_000
		case "h":
			multiplier = 3_600_000
		}
		total += amount * multiplier
	}
	return int64(math.Round(total)), nil
}

func commandValue(raw any, label string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if text, ok := raw.(string); ok {
		if strings.TrimSpace(text) == "" {
			return nil, nil
		}
		if utf8.RuneCountInString(text) > 4096 || strings.ContainsRune(text, 0) {
			return nil, bad(label + " 长度无效或包含非法字符。")
		}
		return []string{"/bin/sh", "-c", text}, nil
	}
	list, err := stringList(raw, label, 64)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, bad(label + " 必须是非空字符串数组，单参数不超过 2048 字符。")
	}
	joinedLength := 0
	for i, item := range list {
		if utf8.RuneCountInString(item) > 2048 || strings.ContainsRune(item, 0) {
			return nil, bad(label + " 必须是非空字符串数组，单参数不超过 2048 字符。")
		}
		if i > 0 {
			joinedLength++
		}
		joinedLength += len(item)
	}
	if joinedLength > 8192 {
		return nil, bad(label + " 必须是非空字符串数组，单参数不超过 2048 字符。")
	}
	return list, nil
}

// jsNumber mirrors JavaScript Number(value) for the scalar shapes YAML can produce.
func jsNumber(value any) (float64, bool) {
	switch v := value.(type) {
	case int64:
		return float64(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return 0, true
		}
		parsed, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

func parsePort(raw any, label string) (Port, error) {
	if record := asMap(raw); record != nil {
		allowed := map[string]bool{"target": true, "published": true, "protocol": true, "mode": true, "host_ip": true}
		for _, key := range record.keys {
			if !allowed[key] {
				return Port{}, bad(fmt.Sprintf("%s 长语法不支持字段 %s。", label, key))
			}
		}
		if mode, present := record.get("mode"); present && mode != "host" {
			return Port{}, bad(label + " 仅支持 mode: host。")
		}
		targetValue, _ := record.get("target")
		hostValue, _ := record.get("published")
		targetFloat, targetOK := jsNumber(targetValue)
		hostFloat, hostOK := jsNumber(hostValue)
		target := int(targetFloat)
		host := int(hostFloat)
		if !targetOK || !hostOK || float64(target) != targetFloat || float64(host) != hostFloat || target < 1 || target > 65535 || host < 1 || host > 65535 {
			return Port{}, bad(label + " target 与 published 必须是 1–65535 的整数端口。")
		}
		protocol := "tcp"
		if protocolValue, present := record.get("protocol"); present {
			text, ok := protocolValue.(string)
			if !ok {
				return Port{}, bad(label + " protocol 仅支持 tcp 或 udp。")
			}
			protocol = text
		}
		if protocol != "tcp" && protocol != "udp" {
			return Port{}, bad(label + " protocol 仅支持 tcp 或 udp。")
		}
		hostIP := defaultPortHostIP
		if hostIPValue, present := record.get("host_ip"); present {
			if text, ok := scalarText(hostIPValue); ok {
				hostIP = text
			} else {
				return Port{}, bad(label + " host_ip 仅支持 IPv4 地址。")
			}
		}
		if !isIPv4(hostIP) {
			return Port{}, bad(label + " host_ip 仅支持 IPv4 地址。")
		}
		return Port{HostIP: hostIP, HostPort: host, ContainerPort: target, Protocol: protocol}, nil
	}
	switch v := raw.(type) {
	case int64:
		return Port{}, bad(fmt.Sprintf("%s 请写成 \"主机端口:容器端口\"，例如 \"8080:80\"；不支持仅声明容器端口。", label))
	case float64:
		if float64(int64(v)) == v {
			return Port{}, bad(fmt.Sprintf("%s 请写成 \"主机端口:容器端口\"，例如 \"8080:80\"；不支持仅声明容器端口。", label))
		}
		return Port{}, bad(label + " 端口映射格式无效。")
	case string:
		return parsePortString(v, label)
	default:
		return Port{}, bad(label + " 端口映射格式无效。")
	}
}

func parsePortString(raw, label string) (Port, error) {
	parts := strings.Split(strings.TrimSpace(raw), "/")
	mappingPart := parts[0]
	protocolPart := "tcp"
	if len(parts) > 1 {
		protocolPart = parts[1]
	}
	if len(parts) > 2 || (protocolPart != "tcp" && protocolPart != "udp") {
		return Port{}, bad(label + " 协议仅支持 tcp 或 udp。")
	}
	segments := strings.Split(mappingPart, ":")
	if len(segments) < 2 || len(segments) > 3 {
		return Port{}, bad(fmt.Sprintf("%s 请使用 \"主机端口:容器端口\" 或 \"绑定IP:主机端口:容器端口\"。", label))
	}
	hostIP := defaultPortHostIP
	if len(segments) == 3 {
		hostIP = segments[0]
		if !isIPv4(hostIP) {
			return Port{}, bad(label + " 绑定 IP 仅支持 IPv4。")
		}
	}
	hostText := segments[len(segments)-2]
	targetText := segments[len(segments)-1]
	if !digitsRe.MatchString(hostText) || !digitsRe.MatchString(targetText) {
		return Port{}, bad(label + " 仅支持固定数字端口，不支持范围、变量或随机端口。")
	}
	hostPort, hostErr := strconv.Atoi(hostText)
	containerPort, targetErr := strconv.Atoi(targetText)
	if hostErr != nil || targetErr != nil || hostPort < 1 || hostPort > 65535 || containerPort < 1 || containerPort > 65535 {
		return Port{}, bad(label + " 端口必须在 1–65535 之间。")
	}
	return Port{HostIP: hostIP, HostPort: hostPort, ContainerPort: containerPort, Protocol: protocolPart}, nil
}

type envEntry struct {
	key   string
	value any
}

func parseEnvironment(raw any, label string) (map[string]string, error) {
	env := map[string]string{}
	if raw == nil {
		return env, nil
	}
	entries := []envEntry{}
	if items, ok := raw.([]any); ok {
		if len(items) > 50 {
			return nil, bad(label + " 最多 50 项。")
		}
		for index, item := range items {
			text, ok := item.(string)
			if !ok {
				return nil, bad(fmt.Sprintf("%s[%d] 必须是 KEY=VALUE 字符串。", label, index))
			}
			at := strings.Index(text, "=")
			if at <= 0 {
				return nil, bad(fmt.Sprintf("%s[%d] 需要 KEY=VALUE；不支持从宿主环境透传变量。", label, index))
			}
			entries = append(entries, envEntry{key: text[:at], value: text[at+1:]})
		}
	} else if record := asMap(raw); record != nil {
		if record.len() > 50 {
			return nil, bad(label + " 最多 50 项。")
		}
		for _, key := range record.keys {
			value, _ := record.get(key)
			entries = append(entries, envEntry{key: key, value: value})
		}
	} else {
		return nil, bad(label + " 必须是键值映射或 KEY=VALUE 列表。")
	}
	for _, entry := range entries {
		if !envKeyRe.MatchString(entry.key) {
			return nil, bad(fmt.Sprintf("%s 变量名 %s 无效。", label, entry.key))
		}
		value, err := scalarString(entry.value, label+"."+entry.key, 2048)
		if err != nil {
			return nil, err
		}
		env[entry.key] = value
	}
	return env, nil
}

func parseLabels(raw any, label string) (map[string]string, error) {
	labels := map[string]string{}
	if raw == nil {
		return labels, nil
	}
	entries := []envEntry{}
	if items, ok := raw.([]any); ok {
		if len(items) > 30 {
			return nil, bad(label + " 最多 30 项。")
		}
		for _, item := range items {
			text, ok := item.(string)
			if !ok {
				return nil, bad(label + " 列表项必须是 KEY=VALUE。")
			}
			at := strings.Index(text, "=")
			if at <= 0 {
				return nil, bad(label + " 列表项必须是 KEY=VALUE。")
			}
			entries = append(entries, envEntry{key: text[:at], value: text[at+1:]})
		}
	} else if record := asMap(raw); record != nil {
		if record.len() > 30 {
			return nil, bad(label + " 最多 30 项。")
		}
		for _, key := range record.keys {
			value, _ := record.get(key)
			entries = append(entries, envEntry{key: key, value: value})
		}
	} else {
		return nil, bad(label + " 必须是映射或 KEY=VALUE 列表。")
	}
	for _, entry := range entries {
		if !labelKeyRe.MatchString(entry.key) {
			return nil, bad(fmt.Sprintf("%s 标签名 %s 无效。", label, entry.key))
		}
		if strings.HasPrefix(entry.key, "vantage.") {
			return nil, bad(label + " 不能使用保留前缀 vantage.。")
		}
		value, err := scalarString(entry.value, label+"."+entry.key, 256)
		if err != nil {
			return nil, err
		}
		labels[entry.key] = value
	}
	return labels, nil
}

func parseHealthcheck(raw any, serviceName string) (*containers.Healthcheck, error) {
	if raw == nil {
		return nil, nil
	}
	label := "services." + serviceName + ".healthcheck"
	record := asMap(raw)
	if record == nil {
		return nil, bad(label + " 必须是映射。")
	}
	allowed := map[string]bool{"test": true, "interval": true, "timeout": true, "retries": true, "start_period": true, "disable": true}
	for _, key := range record.keys {
		if !allowed[key] {
			return nil, bad(fmt.Sprintf("%s 不支持字段 %s。", label, key))
		}
	}
	if disableValue, present := record.get("disable"); present {
		disable, ok := disableValue.(bool)
		if !ok {
			return nil, bad(label + ".disable 必须是布尔值。")
		}
		if disable {
			return nil, nil
		}
	}
	testValue, _ := record.get("test")
	var test []string
	if text, ok := testValue.(string); ok {
		if strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > 2048 || strings.ContainsRune(text, 0) {
			return nil, bad(label + ".test 无效。")
		}
		test = []string{"CMD-SHELL", text}
	} else {
		list, err := stringList(testValue, label+".test", 32)
		if err != nil {
			return nil, err
		}
		if len(list) == 0 {
			return nil, bad(label + ".test 必须非空。")
		}
		for _, item := range list {
			if utf8.RuneCountInString(item) > 2048 || strings.ContainsRune(item, 0) {
				return nil, bad(label + ".test 必须非空。")
			}
		}
		if list[0] == "NONE" {
			return nil, nil
		}
		if list[0] != "CMD" && list[0] != "CMD-SHELL" {
			return nil, bad(label + ".test 必须以 CMD、CMD-SHELL 或 NONE 开头。")
		}
		if list[0] == "CMD-SHELL" && len(list) != 2 {
			return nil, bad(label + ".test 的 CMD-SHELL 形式只接受一个命令字符串。")
		}
		if list[0] == "CMD" && len(list) < 2 {
			return nil, bad(label + ".test 的 CMD 形式至少需要一个命令。")
		}
		test = list
	}
	intervalRaw, _ := record.get("interval")
	timeoutRaw, _ := record.get("timeout")
	startPeriodRaw, _ := record.get("start_period")
	intervalMs, err := ParseDuration(intervalRaw, label+".interval", 30_000)
	if err != nil {
		return nil, err
	}
	timeoutMs, err := ParseDuration(timeoutRaw, label+".timeout", 5_000)
	if err != nil {
		return nil, err
	}
	startPeriodMs, err := ParseDuration(startPeriodRaw, label+".start_period", 0)
	if err != nil {
		return nil, err
	}
	retries := 3
	if retriesRaw, present := record.get("retries"); present {
		value, ok := jsNumber(retriesRaw)
		if !ok || float64(int(value)) != value {
			return nil, bad(label + ".retries 必须是 1–100 的整数。")
		}
		retries = int(value)
	}
	if intervalMs < 1000 || intervalMs > 86_400_000 || timeoutMs < 1000 || timeoutMs > 3_600_000 || startPeriodMs > 3_600_000 {
		return nil, bad(label + " 的时间间隔超出允许范围（interval 1s–24h、timeout 1s–1h、start_period ≤1h）。")
	}
	if retries < 1 || retries > 100 {
		return nil, bad(label + ".retries 必须是 1–100 的整数。")
	}
	return &containers.Healthcheck{Test: test, IntervalMs: intervalMs, TimeoutMs: timeoutMs, StartPeriodMs: &startPeriodMs, Retries: retries}, nil
}

// Parse validates and converts a Compose YAML document for stackName.
func Parse(yamlText, stackName string) (*Parsed, error) {
	if !stackNameRe.MatchString(stackName) || strings.HasSuffix(stackName, "-") {
		return nil, bad("栈名称须以小写字母开头，仅含小写字母、数字和短横线，长度 2–20，不能以短横线结尾。")
	}
	if strings.TrimSpace(yamlText) == "" {
		return nil, bad("Compose YAML 不能为空。")
	}
	if len(yamlText) > maxYAMLBytes {
		return nil, bad("Compose YAML 超过 128 KB 上限。")
	}
	raw, err := parseYAMLDocument(yamlText)
	if err != nil {
		return nil, bad(err.Error())
	}
	root := asMap(raw)
	if root == nil {
		return nil, bad("Compose 顶层必须是键值映射。")
	}
	for _, key := range root.keys {
		if !topKeys[key] {
			return nil, bad(fmt.Sprintf("Compose 顶层不支持字段 %s；本版支持 services、networks、volumes。", key))
		}
	}
	warnings := []string{}
	if root.has("version") {
		warnings = append(warnings, "version 字段仅为兼容旧版 Compose，已忽略。")
	}
	if root.has("name") {
		warnings = append(warnings, "栈名称由 Vantage 的栈名字段管理，Compose 内的 name 已忽略。")
	}
	servicesRawValue, _ := root.get("services")
	servicesRaw := asMap(servicesRawValue)
	if servicesRaw == nil || servicesRaw.len() == 0 {
		return nil, bad("Compose 至少需要定义一个 services 服务。")
	}
	if servicesRaw.len() > maxServices {
		return nil, bad("单个栈最多支持 16 个服务。")
	}

	networkOrder := []string{}
	networkSpecs := map[string]Network{}
	addNetwork := func(network Network) {
		if _, exists := networkSpecs[network.Name]; !exists {
			networkOrder = append(networkOrder, network.Name)
		}
		networkSpecs[network.Name] = network
	}
	if networksValue, present := root.get("networks"); present && networksValue != nil {
		networksRaw := asMap(networksValue)
		if networksRaw == nil {
			return nil, bad("networks 必须是映射。")
		}
		for _, name := range networksRaw.keys {
			if !resourceNameRe.MatchString(name) {
				return nil, bad(fmt.Sprintf("网络名称 %s 无效。", name))
			}
			value, _ := networksRaw.get(name)
			if value != nil && asMap(value) == nil {
				return nil, bad(fmt.Sprintf("networks.%s 必须是映射或空值。", name))
			}
			config := asMap(value)
			internal := false
			if config != nil {
				for _, key := range config.keys {
					if key != "driver" && key != "internal" {
						return nil, bad(fmt.Sprintf("networks.%s 不支持字段 %s（禁止 external/name/driver_opts 等）。", name, key))
					}
				}
				if driverValue, ok := config.get("driver"); ok && driverValue != "bridge" {
					return nil, bad(fmt.Sprintf("networks.%s: 只支持 bridge 驱动。", name))
				}
				if internalValue, ok := config.get("internal"); ok {
					flag, isBool := internalValue.(bool)
					if !isBool {
						return nil, bad(fmt.Sprintf("networks.%s.internal 必须是布尔值。", name))
					}
					internal = flag
				}
			}
			if len(networkSpecs) >= 10 {
				return nil, bad("单个栈最多支持 10 个网络。")
			}
			addNetwork(Network{Name: name, Internal: internal})
		}
	}

	volumeNames := map[string]bool{}
	volumeOrder := []string{}
	addVolume := func(name string) {
		if !volumeNames[name] {
			volumeNames[name] = true
			volumeOrder = append(volumeOrder, name)
		}
	}
	if volumesValue, present := root.get("volumes"); present && volumesValue != nil {
		volumesRaw := asMap(volumesValue)
		if volumesRaw == nil {
			return nil, bad("volumes 必须是命名卷映射。")
		}
		for _, name := range volumesRaw.keys {
			if !resourceNameRe.MatchString(name) {
				return nil, bad(fmt.Sprintf("卷名称 %s 无效。", name))
			}
			value, _ := volumesRaw.get(name)
			if value != nil && asMap(value) == nil {
				return nil, bad(fmt.Sprintf("volumes.%s 必须是映射或空值。", name))
			}
			config := asMap(value)
			if config != nil {
				for _, key := range config.keys {
					if key != "driver" && key != "driver_opts" && key != "external" && key != "name" {
						return nil, bad(fmt.Sprintf("volumes.%s 不支持字段 %s。", name, key))
					}
				}
				if driverValue, ok := config.get("driver"); ok && driverValue != "local" {
					return nil, bad(fmt.Sprintf("volumes.%s: 只支持 local 驱动。", name))
				}
				if driverOpts, ok := config.get("driver_opts"); ok {
					opts := asMap(driverOpts)
					if opts == nil || opts.len() > 0 {
						return nil, bad(fmt.Sprintf("volumes.%s: 禁止 driver_opts（可能挂载宿主路径）。", name))
					}
				}
				if externalValue, ok := config.get("external"); ok {
					external, isBool := externalValue.(bool)
					if !isBool {
						return nil, bad(fmt.Sprintf("volumes.%s.external 必须是布尔值。", name))
					}
					if external {
						return nil, bad(fmt.Sprintf("volumes.%s: 不支持外部卷。", name))
					}
				}
				if nameValue, ok := config.get("name"); ok {
					customName, isString := nameValue.(string)
					if !isString || customName != name {
						return nil, bad(fmt.Sprintf("volumes.%s: 不支持自定义外部卷名。", name))
					}
				}
			}
			if len("vantage-stack-"+stackName+"-"+name) > 63 {
				return nil, bad(fmt.Sprintf("volumes.%s: 生成的引擎卷名超过 63 字符，请缩短栈名或卷名。", name))
			}
			if len(volumeOrder) >= 15 {
				return nil, bad("单个栈最多支持 15 个命名卷。")
			}
			addVolume(name)
		}
	}

	services := make([]Service, 0, servicesRaw.len())
	for _, name := range servicesRaw.keys {
		if !serviceNameRe.MatchString(name) {
			return nil, bad(fmt.Sprintf("服务名称 %s 无效（小写字母开头，可含数字、下划线、短横线，最多 20 字符）。", name))
		}
		rawValue, _ := servicesRaw.get(name)
		serviceRaw := asMap(rawValue)
		if serviceRaw == nil {
			return nil, bad(fmt.Sprintf("services.%s 必须是映射。", name))
		}
		for _, key := range serviceRaw.keys {
			if dangerousKeys[key] {
				return nil, bad(fmt.Sprintf("services.%s.%s 属于高权限或宿主耦合能力，本版 Compose 安全子集禁止使用。", name, key))
			}
			if !serviceKeys[key] {
				return nil, bad(fmt.Sprintf("services.%s 不支持字段 %s。", name, key))
			}
		}
		imageValue, _ := serviceRaw.get("image")
		imageText, isString := imageValue.(string)
		if !isString || strings.TrimSpace(imageText) == "" {
			return nil, bad(fmt.Sprintf("services.%s.image 必填。", name))
		}
		image, err := containers.NormalizeImageReference(imageText)
		if err != nil {
			return nil, bad(fmt.Sprintf("services.%s.image 无效：%s", name, messageOf(err)))
		}
		restart := "no"
		if restartValue, present := serviceRaw.get("restart"); present && restartValue != nil {
			text, ok := scalarText(restartValue)
			if !ok {
				text = "[object Object]"
			}
			restart = text
		}
		switch restart {
		case "no", "always", "unless-stopped", "on-failure":
		default:
			return nil, bad(fmt.Sprintf("services.%s.restart 仅支持 no、always、unless-stopped、on-failure。", name))
		}
		environmentValue, _ := serviceRaw.get("environment")
		environment, err := parseEnvironment(environmentValue, "services."+name+".environment")
		if err != nil {
			return nil, err
		}
		labelsValue, _ := serviceRaw.get("labels")
		labels, err := parseLabels(labelsValue, "services."+name+".labels")
		if err != nil {
			return nil, err
		}
		ports := []Port{}
		if portsValue, present := serviceRaw.get("ports"); present && portsValue != nil {
			items, ok := portsValue.([]any)
			if !ok || len(items) > 20 {
				return nil, bad(fmt.Sprintf("services.%s.ports 必须是最多 20 项的列表。", name))
			}
			bindings := map[string]bool{}
			for index, item := range items {
				port, err := parsePort(item, fmt.Sprintf("services.%s.ports[%d]", name, index))
				if err != nil {
					return nil, err
				}
				key := fmt.Sprintf("%s:%d", port.Protocol, port.HostPort)
				if bindings[key] {
					return nil, bad(fmt.Sprintf("services.%s.ports 重复绑定主机端口 %d/%s。", name, port.HostPort, port.Protocol))
				}
				bindings[key] = true
				ports = append(ports, port)
				if port.HostIP == "0.0.0.0" {
					warnings = append(warnings, fmt.Sprintf("服务 %s 的端口 %d/%s 显式绑定 0.0.0.0（所有网口），在软路由/多网卡宿主机上可能通过 PREROUTING DNAT 绕过 VyOS INPUT 防火墙；建议改用 127.0.0.1 或指定内网地址。", name, port.HostPort, port.Protocol))
				}
			}
		}
		mounts := []VolumeRef{}
		if mountsValue, present := serviceRaw.get("volumes"); present && mountsValue != nil {
			items, ok := mountsValue.([]any)
			if !ok || len(items) > 20 {
				return nil, bad(fmt.Sprintf("services.%s.volumes 必须是最多 20 项的列表。", name))
			}
			targets := map[string]bool{}
			for index, item := range items {
				label := fmt.Sprintf("services.%s.volumes[%d]", name, index)
				var source, target string
				switch v := item.(type) {
				case string:
					parts := strings.Split(v, ":")
					if len(parts) != 2 {
						return nil, bad(label + ` 仅支持 "命名卷:容器路径"，禁止宿主目录 bind 与额外挂载选项。`)
					}
					source, target = parts[0], parts[1]
				case *orderedMap:
					for _, key := range v.keys {
						if key != "type" && key != "source" && key != "target" && key != "read_only" {
							return nil, bad(fmt.Sprintf("%s 不支持字段 %s。", label, key))
						}
					}
					typeValue, _ := v.get("type")
					if typeValue != "volume" {
						return nil, bad(label + " 仅支持 type: volume（禁止 bind/tmpfs）。")
					}
					if readOnly, ok := v.get("read_only"); ok {
						flag, isBool := readOnly.(bool)
						if !isBool {
							return nil, bad(label + ".read_only 必须是布尔值。")
						}
						if flag {
							return nil, bad(label + " 暂不支持只读挂载。")
						}
					}
					if sourceValue, ok := v.get("source"); ok {
						if text, ok := sourceValue.(string); ok {
							source = text
						}
					}
					if targetValue, ok := v.get("target"); ok {
						if text, ok := targetValue.(string); ok {
							target = text
						}
					}
				default:
					return nil, bad(label + " 格式无效。")
				}
				if !resourceNameRe.MatchString(source) || strings.Contains(source, "..") {
					return nil, bad(label + " 的源必须是合法命名卷；宿主目录 bind 被禁止。")
				}
				if !strings.HasPrefix(target, "/") || strings.Contains(target, "..") || strings.ContainsRune(target, 0) || !containerPathRe.MatchString(target) || target == "/" {
					return nil, bad(label + " 的容器路径必须是安全的绝对 POSIX 路径。")
				}
				if targets[target] {
					return nil, bad(fmt.Sprintf("services.%s.volumes 重复挂载目标 %s。", name, target))
				}
				if !volumeNames[source] {
					if len(volumeOrder) >= 15 {
						return nil, bad("单个栈最多支持 15 个命名卷。")
					}
					addVolume(source)
					warnings = append(warnings, fmt.Sprintf("命名卷 %s 已在顶层自动声明。", source))
				}
				if len("vantage-stack-"+stackName+"-"+source) > 63 {
					return nil, bad(fmt.Sprintf("命名卷 %s 生成的引擎名称超过 63 字符，请缩短栈名或卷名。", source))
				}
				targets[target] = true
				mounts = append(mounts, VolumeRef{Source: source, Target: target})
			}
		}
		dependsOn := []string{}
		if dependsValue, present := serviceRaw.get("depends_on"); present && dependsValue != nil {
			list, err := stringList(dependsValue, "services."+name+".depends_on", 15)
			if err != nil {
				return nil, err
			}
			dependsOn = list
		}
		seenDepends := map[string]bool{}
		for _, dependency := range dependsOn {
			if dependency == name || seenDepends[dependency] {
				return nil, bad(fmt.Sprintf("services.%s.depends_on 含重复或自依赖。", name))
			}
			seenDepends[dependency] = true
			if !servicesRaw.has(dependency) {
				return nil, bad(fmt.Sprintf("services.%s.depends_on 引用了不存在的服务 %s。", name, dependency))
			}
		}
		var networks []string
		networksValue, present := serviceRaw.get("networks")
		switch {
		case !present || networksValue == nil:
			networks = []string{"default"}
		case isArray(networksValue):
			networks, err = stringList(networksValue, "services."+name+".networks", 10)
			if err != nil {
				return nil, err
			}
		default:
			if record := asMap(networksValue); record != nil {
				networks = append([]string{}, record.keys...)
				for _, network := range record.keys {
					value, _ := record.get(network)
					if value == nil {
						continue
					}
					if options := asMap(value); options != nil && options.len() == 0 {
						continue
					}
					return nil, bad(fmt.Sprintf("services.%s.networks.%s: 暂不支持 aliases/ipv4_address 等高级选项。", name, network))
				}
			} else {
				return nil, bad(fmt.Sprintf("services.%s.networks 必须是网络名称列表或映射。", name))
			}
		}
		if len(networks) == 0 {
			return nil, bad(fmt.Sprintf("services.%s.networks 不能为空或重复。", name))
		}
		seenNetworks := map[string]bool{}
		for _, network := range networks {
			if seenNetworks[network] {
				return nil, bad(fmt.Sprintf("services.%s.networks 不能为空或重复。", name))
			}
			seenNetworks[network] = true
			if !resourceNameRe.MatchString(network) {
				return nil, bad(fmt.Sprintf("服务 %s 的网络名称 %s 无效。", name, network))
			}
			if _, exists := networkSpecs[network]; !exists {
				if len(networkSpecs) >= 10 {
					return nil, bad("单个栈最多支持 10 个网络。")
				}
				addNetwork(Network{Name: network, Internal: false})
			}
			if len("vantage-stack-"+stackName+"-"+network) > 63 {
				return nil, bad(fmt.Sprintf("网络 %s 生成的引擎名称超过 63 字符，请缩短栈名或网络名。", network))
			}
		}
		commandRaw, _ := serviceRaw.get("command")
		command, err := commandValue(commandRaw, "services."+name+".command")
		if err != nil {
			return nil, err
		}
		entrypointRaw, _ := serviceRaw.get("entrypoint")
		entrypoint, err := commandValue(entrypointRaw, "services."+name+".entrypoint")
		if err != nil {
			return nil, err
		}
		healthRaw, _ := serviceRaw.get("healthcheck")
		healthcheck, err := parseHealthcheck(healthRaw, name)
		if err != nil {
			return nil, err
		}
		services = append(services, Service{
			Name:        name,
			Image:       image,
			Command:     command,
			Entrypoint:  entrypoint,
			Environment: environment,
			Ports:       ports,
			Volumes:     mounts,
			Networks:    networks,
			DependsOn:   dependsOn,
			Restart:     restart,
			Labels:      labels,
			Healthcheck: healthcheck,
		})
	}

	// Stable Kahn topological order; ties keep YAML declaration order.
	ordered := make([]Service, 0, len(services))
	remaining := map[string]bool{}
	for _, service := range services {
		remaining[service.Name] = true
	}
	for len(remaining) > 0 {
		found := -1
		for i, service := range services {
			if !remaining[service.Name] {
				continue
			}
			ready := true
			for _, dependency := range service.DependsOn {
				if remaining[dependency] {
					ready = false
					break
				}
			}
			if ready {
				found = i
				break
			}
		}
		if found < 0 {
			return nil, bad("services.depends_on 存在循环依赖或自依赖，无法确定启动顺序。")
		}
		delete(remaining, services[found].Name)
		ordered = append(ordered, services[found])
	}
	if _, exists := networkSpecs["default"]; !exists {
		for _, service := range ordered {
			for _, network := range service.Networks {
				if network == "default" {
					addNetwork(Network{Name: "default", Internal: false})
					break
				}
			}
			if _, ok := networkSpecs["default"]; ok {
				break
			}
		}
	}
	networks := make([]Network, 0, len(networkOrder))
	for _, name := range networkOrder {
		networks = append(networks, networkSpecs[name])
	}
	return &Parsed{Name: stackName, Services: ordered, Networks: networks, Volumes: volumeOrder, Warnings: dedupeStrings(warnings)}, nil
}

func isArray(value any) bool {
	_, ok := value.([]any)
	return ok
}

func dedupeStrings(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

// Summary converts a parsed stack into the validation DTO.
func Summary(parsed *Parsed, secretRefs []string) containers.ComposeValidationResult {
	name := parsed.Name
	services := make([]containers.ComposeServiceSummary, 0, len(parsed.Services))
	for _, service := range parsed.Services {
		deps := append([]string{}, service.DependsOn...)
		services = append(services, containers.ComposeServiceSummary{
			Name:           service.Name,
			Image:          service.Image,
			Ports:          len(service.Ports),
			DependsOn:      deps,
			HasHealthcheck: service.Healthcheck != nil,
		})
	}
	networks := make([]string, 0, len(parsed.Networks))
	for _, network := range parsed.Networks {
		networks = append(networks, network.Name)
	}
	volumes := append([]string{}, parsed.Volumes...)
	if volumes == nil {
		volumes = []string{}
	}
	warnings := append([]string{}, parsed.Warnings...)
	if warnings == nil {
		warnings = []string{}
	}
	refs := dedupeStrings(secretRefs)
	sortStrings(refs)
	if refs == nil {
		refs = []string{}
	}
	return containers.ComposeValidationResult{
		Valid:      true,
		Name:       &name,
		Services:   services,
		Networks:   networks,
		Volumes:    volumes,
		Warnings:   warnings,
		SecretRefs: refs,
		Error:      nil,
	}
}

func sortStrings(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}

// InvalidValidation is the validation DTO for a rejected document.
func InvalidValidation(message string) containers.ComposeValidationResult {
	return containers.ComposeValidationResult{
		Valid:      false,
		Name:       nil,
		Services:   []containers.ComposeServiceSummary{},
		Networks:   []string{},
		Volumes:    []string{},
		Warnings:   []string{},
		SecretRefs: []string{},
		Error:      &message,
	}
}

// Validate checks a Compose document and returns its summary or a structured error.
func Validate(yamlText, stackName string) containers.ComposeValidationResult {
	parsed, err := Parse(yamlText, stackName)
	if err != nil {
		return InvalidValidation(messageOf(err))
	}
	return Summary(parsed, nil)
}

// ContainsSamplePlaceholder reports whether any environment value still carries a
// known sample placeholder password.
func ContainsSamplePlaceholder(values []string) bool {
	for _, value := range values {
		if strings.Contains(value, placeholderDatabasePass) || strings.Contains(value, placeholderRedisPassword) {
			return true
		}
	}
	return false
}
