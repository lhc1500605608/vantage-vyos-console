package containers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"vantage/internal/model"
)

const (
	preferredAPI         = "/v1.47"
	maxResponseBytes     = 32 * 1024 * 1024
	maxErrorBody         = 16 * 1024
	maxPullLineBytes     = 4 * 1024 * 1024
	pullProgressInterval = 100
	maxLogBytes          = 4 * 1024 * 1024
	maxLogLine           = 500
	maxLogTail           = 5000
	maxLogFrame          = 8 * 1024 * 1024
	protocolMessage      = "Podman/Docker 兼容引擎返回了无法解析的数据。"
)

var (
	settledLayerRe   = regexp.MustCompile(`(?i)(?:\bcomplete\b|already exists|already pulled|up to date)`)
	healthStatusRe   = regexp.MustCompile(`(?i)\(\s*(?:health:\s*)?(healthy|unhealthy|starting)\s*\)`)
	ansiEscapeRe     = regexp.MustCompile(`[\x{001b}\x{009b}](?:\[[0-?]*[ -/]*[@-~]|\][^\x{0007}\x{001b}]*(?:\x{0007}|\x{001b}\\)?|[@-_])`)
	portMapKeyRe     = regexp.MustCompile(`^(\d{1,5})/(tcp|udp)$`)
	apiVersionRe     = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.\d+)?$`)
	numericTextRe    = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
	fractionalTimeRe = regexp.MustCompile(`(\.\d{3})\d+`)
	controlRunesRe   = regexp.MustCompile(`[\x00-\x1f\x7f]+`)
	whitespaceRe     = regexp.MustCompile(`\s+`)
	logCleanRe       = regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f]`)
	credURIRe        = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	credQueryRe      = regexp.MustCompile(`(?i)([?&](?:access_token|token|sig|signature|password|passwd|secret|api_key|apikey|key|auth|authorization|x-amz-signature)=)[^&\s"']+`)
	credAuthRe       = regexp.MustCompile(`(?i)\b(authorization)\b(\s*[:=]\s*)(?:bearer|basic|token)?\s*[A-Za-z0-9._~+/=-]+`)
	credBearerRe     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	credKVRe         = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|token|secret|apikey|api_key|authorization|auth)\b(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
)

func unavailable(message string) *model.AppError {
	return model.NewAppError(503, "DOCKER_UNAVAILABLE", message)
}

func endSentence(text string) string {
	if strings.HasSuffix(text, "。") || strings.HasSuffix(text, ".") || strings.HasSuffix(text, "!") || strings.HasSuffix(text, "！") || strings.HasSuffix(text, "?") || strings.HasSuffix(text, "？") || strings.HasSuffix(text, "…") {
		return text
	}
	return text + "。"
}

func failureMessage(err error) string {
	if appErr, ok := err.(*model.AppError); ok {
		return appErr.Message
	}
	return protocolMessage
}

func asUnavailable(err error) *model.AppError {
	if err == nil {
		return unavailable("无法连接 Podman/Docker 兼容引擎。")
	}
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return appErr
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return unavailable("Podman/Docker 兼容引擎响应超时。")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return unavailable("Podman/Docker 兼容引擎响应超时。")
	}
	if errors.Is(err, context.Canceled) {
		return unavailable("Podman/Docker 兼容引擎请求已取消。")
	}
	return unavailable("无法连接 Podman/Docker 兼容引擎。")
}

// ── JSON helpers ────────────────────────────────────────────────────────────

func asRecord(value any) map[string]any {
	m, _ := value.(map[string]any)
	return m
}

func asArray(value any) []any {
	a, ok := value.([]any)
	if !ok {
		return nil
	}
	return a
}

func str(value any) string {
	s, _ := value.(string)
	return s
}

func strArray(value any) []string {
	arr, ok := value.([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func toFloat(value any) (float64, bool) {
	switch n := value.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case json.Number:
		f, err := n.Float64()
		if err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func finiteNumber(value any) *float64 {
	if f, ok := toFloat(value); ok {
		return &f
	}
	return nil
}

func countNumber(value any) *int64 {
	f, ok := toFloat(value)
	if !ok || f < 0 {
		return nil
	}
	return Ptr(int64(f))
}

func positiveNumber(value any) *int64 {
	f, ok := toFloat(value)
	if !ok || f <= 0 {
		return nil
	}
	return Ptr(int64(f))
}

func nonNegativeNumber(value any) *float64 {
	if f, ok := toFloat(value); ok && f >= 0 {
		return &f
	}
	return nil
}

func firstText(values ...any) *string {
	for _, value := range values {
		if s, ok := value.(string); ok && strings.TrimSpace(s) != "" {
			trimmed := strings.TrimSpace(s)
			return &trimmed
		}
	}
	return nil
}

func firstPositive(values ...any) *int64 {
	for _, value := range values {
		if n := positiveNumber(value); n != nil {
			return n
		}
	}
	return nil
}

func firstCount(values ...any) *int64 {
	for _, value := range values {
		if n := countNumber(value); n != nil {
			return n
		}
	}
	return nil
}

func boolValue(value any) bool {
	b, _ := value.(bool)
	return b
}

func safeJSON(body []byte) any {
	if len(body) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil
	}
	return value
}

func safeJSONText(text string) any {
	return safeJSON([]byte(text))
}

func epochMs(value any) *int64 {
	if f, ok := toFloat(value); ok && f > 0 {
		if f < 1e12 {
			return Ptr(int64(math.Round(f * 1000)))
		}
		return Ptr(int64(math.Round(f)))
	}
	if s, ok := value.(string); ok {
		text := strings.TrimSpace(s)
		if text == "" {
			return nil
		}
		if numericTextRe.MatchString(text) {
			f, err := strconv.ParseFloat(text, 64)
			if err != nil {
				return nil
			}
			return epochMs(f)
		}
		normalized := fractionalTimeRe.ReplaceAllString(text, "$1")
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if parsed, err := time.Parse(layout, normalized); err == nil {
				ms := parsed.UnixMilli()
				if ms > 0 {
					return &ms
				}
			}
		}
		return nil
	}
	return nil
}

func sanitizeText(input string, max int) string {
	text := controlRunesRe.ReplaceAllString(input, " ")
	text = strings.TrimSpace(whitespaceRe.ReplaceAllString(text, " "))
	text = credURIRe.ReplaceAllString(text, "${1}***@")
	text = credQueryRe.ReplaceAllString(text, "${1}***")
	text = credAuthRe.ReplaceAllString(text, "${1}${2}***")
	text = credBearerRe.ReplaceAllString(text, "${1} ***")
	text = credKVRe.ReplaceAllString(text, "${1}${2}***")
	return ClipRunes(text, max)
}

func sanitizeProgressText(value string) string {
	text := controlRunesRe.ReplaceAllString(value, " ")
	text = strings.TrimSpace(whitespaceRe.ReplaceAllString(text, " "))
	return ClipRunes(text, 200)
}

func extractDetail(body []byte) string {
	parsed := asRecord(safeJSON(body))
	if parsed == nil {
		return ""
	}
	nested := asRecord(parsed["errorDetail"])
	var raw string
	if message := str(parsed["message"]); message != "" {
		raw = message
	} else if nested != nil && str(nested["message"]) != "" {
		raw = str(nested["message"])
	} else if errText := str(parsed["error"]); errText != "" {
		raw = errText
	}
	if raw == "" {
		return ""
	}
	return sanitizeText(raw, 200)
}

func safeLabels(value any) map[string]string {
	source := asRecord(value)
	labels := map[string]string{}
	if source == nil {
		return labels
	}
	for key, item := range source {
		if key == "__proto__" {
			continue
		}
		if text, ok := item.(string); ok {
			labels[key] = text
		}
	}
	return labels
}

func portNumber(value any) (int, bool) {
	if f, ok := toFloat(value); ok {
		n := int(f)
		if float64(n) == f && n >= 1 && n <= 65535 {
			return n, true
		}
		return 0, false
	}
	if s, ok := value.(string); ok && len(s) >= 1 && len(s) <= 5 && numericTextRe.MatchString(s) && !strings.Contains(s, ".") {
		n, err := strconv.Atoi(s)
		if err == nil && n >= 1 && n <= 65535 {
			return n, true
		}
	}
	return 0, false
}

func mapPortList(value any) []InstalledAppPort {
	items := asArray(value)
	ports := []InstalledAppPort{}
	for _, item := range items {
		entry := asRecord(item)
		if entry == nil {
			continue
		}
		hostPort, okHost := portNumber(entry["PublicPort"])
		containerPort, okContainer := portNumber(entry["PrivatePort"])
		protocol := entry["Type"]
		if !okHost || !okContainer || (protocol != "tcp" && protocol != "udp") {
			continue
		}
		var hostIP *string
		if ip := str(entry["IP"]); ip != "" {
			hostIP = Ptr(ip)
		}
		ports = append(ports, InstalledAppPort{
			Name:          fmt.Sprintf("%d/%s", containerPort, protocol),
			HostPort:      hostPort,
			ContainerPort: containerPort,
			Protocol:      protocol.(string),
			HostIP:        hostIP,
		})
	}
	return ports
}

func mapPortMap(value any) []InstalledAppPort {
	bindings := asRecord(value)
	ports := []InstalledAppPort{}
	if bindings == nil {
		return ports
	}
	keys := make([]string, 0, len(bindings))
	for key := range bindings {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		match := portMapKeyRe.FindStringSubmatch(key)
		if match == nil {
			continue
		}
		list := asArray(bindings[key])
		containerPort, ok := portNumber(match[1])
		if !ok {
			continue
		}
		protocol := "tcp"
		if match[2] == "udp" {
			protocol = "udp"
		}
		for _, item := range list {
			binding := asRecord(item)
			if binding == nil {
				continue
			}
			hostPort, okHost := portNumber(binding["HostPort"])
			if !okHost {
				continue
			}
			var hostIP *string
			if ip := str(binding["HostIp"]); ip != "" {
				hostIP = Ptr(ip)
			}
			ports = append(ports, InstalledAppPort{
				Name:          fmt.Sprintf("%d/%s", containerPort, protocol),
				HostPort:      hostPort,
				ContainerPort: containerPort,
				Protocol:      protocol,
				HostIP:        hostIP,
			})
		}
	}
	return ports
}

func mapContainerState(value any) string {
	switch strings.ToLower(strings.TrimSpace(str(value))) {
	case "running":
		return StateRunning
	case "exited", "stopped":
		return StateExited
	case "paused":
		return StatePaused
	case "dead":
		return StateDead
	case "removing":
		return StateRemoving
	case "restarting":
		return StateRestarting
	case "created":
		return StateCreated
	default:
		return StateUnknown
	}
}

func mapHealthStatus(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "healthy":
		return HealthHealthy
	case "unhealthy":
		return HealthUnhealthy
	case "starting":
		return HealthStarting
	case "none", "":
		return HealthNone
	default:
		return HealthUnknown
	}
}

func healthFromStatusText(text string) string {
	match := healthStatusRe.FindStringSubmatch(text)
	if match == nil {
		return HealthNone
	}
	return mapHealthStatus(match[1])
}

func mapHealth(healthObject any, fallbackStatusText string) string {
	if record := asRecord(healthObject); record != nil {
		if explicit := strings.TrimSpace(str(record["Status"])); explicit != "" {
			return mapHealthStatus(explicit)
		}
	}
	return healthFromStatusText(fallbackStatusText)
}

func describeState(status string, exitCode *int64) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running":
		return "运行中"
	case "paused":
		return "已暂停"
	case "restarting":
		return "重启中"
	case "removing":
		return "删除中"
	case "created":
		return "已创建"
	case "exited", "stopped":
		if exitCode != nil && *exitCode != 0 {
			return fmt.Sprintf("已停止（退出码 %d）", *exitCode)
		}
		return "已停止"
	case "dead":
		return "已终止"
	default:
		trimmed := strings.TrimSpace(status)
		if trimmed == "" {
			return "未知状态"
		}
		return trimmed
	}
}

func appIDFromLabels(labels map[string]string) *string {
	if value, ok := labels["vantage.instance"]; ok {
		return &value
	}
	return nil
}

func mapListedContainer(raw map[string]any) *DockerContainer {
	id := str(raw["Id"])
	if id == "" {
		return nil
	}
	names := []string{}
	for _, name := range strArray(raw["Names"]) {
		cleaned := strings.TrimLeft(name, "/")
		if cleaned != "" {
			names = append(names, cleaned)
		}
	}
	labels := safeLabels(raw["Labels"])
	stateObject := asRecord(raw["State"])
	var stateValue any = raw["State"]
	var healthValue any
	if stateObject != nil {
		stateValue = stateObject["Status"]
		healthValue = stateObject["Health"]
	}
	status := strings.TrimSpace(str(raw["Status"]))
	fallback := status
	if fallback == "" && stateObject != nil {
		fallback = str(stateObject["Status"])
	}
	name := id
	if len(name) > 12 {
		name = name[:12]
	}
	if len(names) > 0 {
		name = names[0]
	}
	image := str(raw["Image"])
	if image == "" {
		image = str(raw["ImageID"])
	}
	return &DockerContainer{
		ID:               id,
		Name:             name,
		Image:            image,
		imageID:          str(raw["ImageID"]),
		Command:          str(raw["Command"]),
		State:            mapContainerState(stateValue),
		Health:           mapHealth(healthValue, fallback),
		StatusText:       status,
		CreatedAt:        derefInt64(epochMs(raw["Created"])),
		StartedAt:        nil,
		WritableBytes:    countNumber(raw["SizeRw"]),
		Ports:            mapPortList(raw["Ports"]),
		Labels:           labels,
		AppID:            appIDFromLabels(labels),
		CPUPercent:       nil,
		MemoryBytes:      nil,
		MemoryLimitBytes: nil,
		RestartCount:     nil,
	}
}

func derefInt64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

func mapInspectContainer(raw any) (DockerContainer, error) {
	item := asRecord(raw)
	if item == nil {
		return DockerContainer{}, unavailable(protocolMessage)
	}
	id := str(item["Id"])
	if id == "" {
		return DockerContainer{}, unavailable(protocolMessage)
	}
	config := asRecord(item["Config"])
	stateObj := asRecord(item["State"])
	hostConfig := asRecord(item["HostConfig"])
	network := asRecord(item["NetworkSettings"])
	var labels map[string]string
	if config != nil {
		labels = safeLabels(config["Labels"])
	} else {
		labels = map[string]string{}
	}
	entrypoint := []string{}
	cmd := []string{}
	if config != nil {
		entrypoint = commandField(config["Entrypoint"])
		cmd = commandField(config["Cmd"])
	}
	command := strings.TrimSpace(strings.Join(append(entrypoint, cmd...), " "))
	status := ""
	var exitCode *int64
	if stateObj != nil {
		status = str(stateObj["Status"])
		if status == "" && stateObj["Running"] == true {
			status = "running"
		}
		if f := finiteNumber(stateObj["ExitCode"]); f != nil {
			exitCode = Ptr(int64(*f))
		}
	}
	var ports []InstalledAppPort
	if network != nil {
		ports = mapPortMap(network["Ports"])
	}
	if len(ports) == 0 && hostConfig != nil {
		ports = mapPortMap(hostConfig["PortBindings"])
	}
	name := strings.TrimLeft(str(item["Name"]), "/")
	if name == "" {
		name = id
		if len(name) > 12 {
			name = name[:12]
		}
	}
	resultCommand := ""
	if command != "" {
		resultCommand = ClipRunes(command, 300)
	}
	var healthValue any
	if stateObj != nil {
		healthValue = stateObj["Health"]
	}
	return DockerContainer{
		ID:               id,
		Name:             name,
		Image:            firstNonEmptyString(str(strFromRecord(config, "Image")), str(item["Image"])),
		imageID:          firstNonEmptyString(str(item["Image"]), str(item["ImageID"])),
		Command:          resultCommand,
		State:            mapContainerState(status),
		Health:           mapHealth(healthValue, status),
		StatusText:       describeState(status, exitCode),
		CreatedAt:        derefInt64(epochMs(item["Created"])),
		StartedAt:        epochMsFromRecord(stateObj, "StartedAt"),
		WritableBytes:    countNumber(item["SizeRw"]),
		Ports:            ports,
		Labels:           labels,
		AppID:            appIDFromLabels(labels),
		CPUPercent:       nil,
		MemoryBytes:      nil,
		MemoryLimitBytes: nil,
		RestartCount:     countNumber(item["RestartCount"]),
	}, nil
}

func strFromRecord(record map[string]any, key string) any {
	if record == nil {
		return nil
	}
	return record[key]
}

func epochMsFromRecord(record map[string]any, key string) *int64 {
	if record == nil {
		return nil
	}
	return epochMs(record[key])
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func commandField(value any) []string {
	if arr, ok := value.([]any); ok {
		return strArray(arr)
	}
	if s, ok := value.(string); ok && s != "" {
		return []string{s}
	}
	return []string{}
}

func mapImage(raw any, imageRefCounts map[string]int) *DockerImage {
	item := asRecord(raw)
	if item == nil {
		return nil
	}
	id := str(item["Id"])
	if id == "" {
		return nil
	}
	repoTags := []string{}
	for _, tag := range strArray(item["RepoTags"]) {
		if tag != "" && tag != "<none>:<none>" {
			repoTags = append(repoTags, tag)
		}
	}
	reported := countNumber(item["Containers"])
	containers := int64(imageRefCounts[id])
	if reported != nil {
		containers = *reported
	}
	size := int64(0)
	if f := finiteNumber(item["Size"]); f != nil {
		size = int64(*f)
		if size < 0 {
			size = 0
		}
	}
	return &DockerImage{
		ID:         id,
		RepoTags:   repoTags,
		SizeBytes:  size,
		CreatedAt:  derefInt64(epochMs(item["Created"])),
		Containers: int(containers),
		Dangling:   len(repoTags) == 0,
	}
}

var builtinNetworkNames = map[string]bool{"bridge": true, "host": true, "none": true}

func mapNetwork(raw any) *DockerNetwork {
	item := asRecord(raw)
	if item == nil {
		return nil
	}
	id := str(item["Id"])
	name := str(item["Name"])
	if id == "" && name == "" {
		return nil
	}
	ipam := asRecord(item["IPAM"])
	var configs []map[string]any
	if ipam != nil {
		for _, entry := range asArray(ipam["Config"]) {
			if record := asRecord(entry); record != nil {
				configs = append(configs, record)
			}
		}
	}
	var primary map[string]any
	for _, entry := range configs {
		if strings.TrimSpace(str(entry["Subnet"])) != "" || strings.TrimSpace(str(entry["Gateway"])) != "" {
			primary = entry
			break
		}
	}
	var subnet, gateway *string
	if primary != nil {
		if s := strings.TrimSpace(str(primary["Subnet"])); s != "" {
			subnet = &s
		}
		if g := strings.TrimSpace(str(primary["Gateway"])); g != "" {
			gateway = &g
		}
	}
	containers := []string{}
	if attached := asRecord(item["Containers"]); attached != nil {
		for containerID, entry := range attached {
			name := str(asRecord(entry)["Name"])
			if name == "" {
				name = containerID
			}
			if name != "" {
				containers = append(containers, name)
			}
		}
		sort.Strings(containers)
	}
	if id == "" {
		id = name
	}
	if name == "" {
		name = id
	}
	driver := str(item["Driver"])
	if driver == "" {
		driver = "bridge"
	}
	scope := str(item["Scope"])
	if scope == "" {
		scope = "local"
	}
	return &DockerNetwork{
		ID:         id,
		Name:       name,
		Driver:     driver,
		Scope:      scope,
		Subnet:     subnet,
		Gateway:    gateway,
		Internal:   boolValue(item["Internal"]),
		Containers: containers,
		CreatedAt:  derefInt64(epochMs(item["Created"])),
		Builtin:    builtinNetworkNames[name],
	}
}

func mapVolume(raw any, inUse bool) *DockerVolume {
	item := asRecord(raw)
	if item == nil {
		return nil
	}
	name := str(item["Name"])
	if name == "" {
		return nil
	}
	var sizeBytes *int64
	if usage := asRecord(item["UsageData"]); usage != nil {
		if size := finiteNumber(usage["Size"]); size != nil && *size >= 0 {
			sizeBytes = Ptr(int64(*size))
		}
	}
	driver := str(item["Driver"])
	if driver == "" {
		driver = "local"
	}
	var mountpoint *string
	if mp := str(item["Mountpoint"]); mp != "" {
		mountpoint = &mp
	}
	return &DockerVolume{
		Name:       name,
		Driver:     driver,
		Mountpoint: mountpoint,
		CreatedAt:  derefInt64(epochMs(item["CreatedAt"])),
		Labels:     safeLabels(item["Labels"]),
		InUse:      inUse,
		SizeBytes:  sizeBytes,
	}
}

func detectEngine(version map[string]any, info map[string]any, pingHeader http.Header) string {
	componentText := ""
	if version != nil {
		for _, entry := range asArray(version["Components"]) {
			if record := asRecord(entry); record != nil {
				componentText += str(record["Name"]) + " " + str(record["Version"]) + " "
			}
		}
	}
	var infoVersion map[string]any
	if info != nil {
		infoVersion = asRecord(info["version"])
	}
	parts := []string{}
	if version != nil {
		parts = append(parts, str(version["Version"]))
	}
	parts = append(parts, componentText)
	if info != nil {
		parts = append(parts, str(info["ServerVersion"]), str(info["Name"]), str(info["ServerName"]))
	}
	if infoVersion != nil {
		parts = append(parts, str(infoVersion["Version"]))
	}
	if pingHeader != nil {
		parts = append(parts, pingHeader.Get("Server"))
	}
	evidence := strings.ToLower(strings.Join(parts, " "))
	if strings.Contains(evidence, "podman") || strings.Contains(evidence, "libpod") {
		return "podman"
	}
	if version != nil && (str(version["Version"]) != "" || str(version["ApiVersion"]) != "" || asArray(version["Components"]) != nil) {
		return "docker"
	}
	if info != nil && (str(info["ServerVersion"]) != "" || str(info["Name"]) != "") {
		return "docker"
	}
	if info != nil && (infoVersion != nil || asRecord(info["host"]) != nil || asRecord(info["store"]) != nil) {
		return "podman"
	}
	return "unknown"
}

func parseAPIVersion(value string) (int, int, bool) {
	match := apiVersionRe.FindStringSubmatch(strings.TrimSpace(value))
	if match == nil {
		return 0, 0, false
	}
	major, _ := strconv.Atoi(match[1])
	minor, _ := strconv.Atoi(match[2])
	return major, minor, true
}

func prefixForAPI(value string) string {
	major, minor, ok := parseAPIVersion(value)
	if !ok || major != 1 {
		return ""
	}
	if minor >= 47 {
		return preferredAPI
	}
	return fmt.Sprintf("/v1.%d", minor)
}

func splitImageRef(image string) (string, *string) {
	value := strings.TrimSpace(image)
	if strings.Contains(value, "@") {
		return value, nil
	}
	colon := strings.LastIndex(value, ":")
	if colon > strings.LastIndex(value, "/") {
		tag := value[colon+1:]
		if tag == "" {
			tag = "latest"
		}
		return value[:colon], &tag
	}
	return value, Ptr("latest")
}

// encodeSegment encodes a single path segment (container, network, volume).
func encodeSegment(value string) (string, error) {
	if value == "" || value == "." || value == ".." {
		return "", validationErr("资源引用格式无效。")
	}
	return url.PathEscape(value), nil
}

// encodeImagePath keeps literal slashes and encodes every segment.
func encodeImagePath(reference string) (string, error) {
	parts := strings.Split(reference, "/")
	encoded := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", validationErr("镜像引用格式无效。")
		}
		encoded = append(encoded, url.PathEscape(part))
	}
	return strings.Join(encoded, "/"), nil
}

func normalizeTail(tail int) int {
	if tail < 1 {
		return 200
	}
	if tail > maxLogTail {
		return maxLogTail
	}
	return tail
}

// ── Endpoint resolution ─────────────────────────────────────────────────────

type liveEndpoint struct {
	raw     string
	network string
	address string
	baseURL string
}

func resolveEndpoint(host string) (liveEndpoint, error) {
	raw := strings.TrimSpace(host)
	if raw == "" {
		return liveEndpoint{}, fmt.Errorf("容器引擎端点不能为空。")
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "unix://"):
		socketPath := raw[len("unix://"):]
		if !strings.HasPrefix(socketPath, "/") || len(socketPath) < 2 || strings.ContainsRune(socketPath, 0) {
			return liveEndpoint{}, fmt.Errorf("unix 容器引擎端点必须是绝对套接字路径，例如 unix:///run/podman/podman.sock。")
		}
		return liveEndpoint{raw: raw, network: "unix", address: socketPath, baseURL: "http://docker"}, nil
	case strings.HasPrefix(lower, "npipe://"):
		pipe := strings.ReplaceAll(raw[len("npipe://"):], "/", "\\")
		if pipe == "" || strings.ContainsRune(pipe, 0) {
			return liveEndpoint{}, fmt.Errorf("npipe 容器引擎端点缺少管道名称。")
		}
		if strings.HasPrefix(pipe, ".\\pipe\\") {
			pipe = "\\" + pipe
		} else if strings.HasPrefix(pipe, "\\pipe\\") {
			pipe = "\\." + pipe
		} else if !strings.HasPrefix(pipe, "\\\\") {
			pipe = "\\\\.\\" + strings.TrimLeft(pipe, "\\")
		}
		if len(pipe) <= len("\\\\.\\pipe\\") {
			return liveEndpoint{}, fmt.Errorf("npipe 容器引擎端点缺少管道名称。")
		}
		return liveEndpoint{raw: raw, network: "npipe", address: pipe, baseURL: "http://docker"}, nil
	case strings.HasPrefix(lower, "tcp://") || strings.HasPrefix(lower, "http://"):
		httpURL := raw
		if strings.HasPrefix(lower, "tcp://") {
			httpURL = "http://" + raw[len("tcp://"):]
		}
		parsed, err := url.Parse(httpURL)
		if err != nil {
			return liveEndpoint{}, fmt.Errorf("TCP 容器引擎端点格式无效。")
		}
		if parsed.Scheme != "http" {
			return liveEndpoint{}, fmt.Errorf("TCP 容器引擎端点仅支持 tcp:// 或 http://。")
		}
		if parsed.User != nil {
			return liveEndpoint{}, fmt.Errorf("TCP 容器引擎端点不支持内嵌凭据。")
		}
		if (parsed.Path != "/" && parsed.Path != "") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return liveEndpoint{}, fmt.Errorf("TCP 容器引擎端点不能包含路径或查询参数。")
		}
		hostname := strings.Trim(parsed.Hostname(), "[]")
		if hostname == "" {
			return liveEndpoint{}, fmt.Errorf("TCP 容器引擎端点缺少主机名。")
		}
		port := 2375
		if parsed.Port() != "" {
			parsedPort, err := strconv.Atoi(parsed.Port())
			if err != nil || parsedPort < 1 || parsedPort > 65535 {
				return liveEndpoint{}, fmt.Errorf("TCP 容器引擎端点端口无效。")
			}
			port = parsedPort
		}
		address := net.JoinHostPort(hostname, strconv.Itoa(port))
		return liveEndpoint{raw: raw, network: "tcp", address: address, baseURL: "http://" + address}, nil
	default:
		return liveEndpoint{}, fmt.Errorf("容器引擎端点仅支持 unix://、npipe://，或显式允许的 tcp:// / http:// 回环实验端点。")
	}
}

// ── Log demultiplexing ──────────────────────────────────────────────────────

func isMultiplexHeader(buf []byte, offset int) bool {
	return offset+4 <= len(buf) && (buf[offset] == 0 || buf[offset] == 1 || buf[offset] == 2) && buf[offset+1] == 0 && buf[offset+2] == 0 && buf[offset+3] == 0
}

type logCollector struct {
	mode    int // 0 pending, 1 multiplex, 2 raw
	carry   []byte
	data    []byte
	dropped bool
}

func (c *logCollector) appendData(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	if len(chunk) >= maxLogBytes {
		c.data = append([]byte(nil), chunk[len(chunk)-maxLogBytes:]...)
		c.dropped = true
		return
	}
	c.data = append(c.data, chunk...)
	if len(c.data) > maxLogBytes {
		excess := len(c.data) - maxLogBytes
		c.data = append([]byte(nil), c.data[excess:]...)
		c.dropped = true
	}
}

func (c *logCollector) Push(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	data := chunk
	if len(c.carry) > 0 {
		data = append(append([]byte(nil), c.carry...), chunk...)
		c.carry = nil
	}
	if c.mode == 0 {
		if len(data) < 8 {
			c.carry = append([]byte(nil), data...)
			return
		}
		if isMultiplexHeader(data, 0) {
			c.mode = 1
		} else {
			c.mode = 2
		}
	}
	if c.mode == 2 {
		c.appendData(data)
		return
	}
	offset := 0
	for len(data)-offset >= 8 {
		if !isMultiplexHeader(data, offset) {
			c.appendData(data[offset:])
			return
		}
		size := int(uint32(data[offset+4])<<24 | uint32(data[offset+5])<<16 | uint32(data[offset+6])<<8 | uint32(data[offset+7]))
		if size > maxLogFrame {
			c.appendData(data[offset:])
			return
		}
		if len(data)-offset-8 < size {
			break
		}
		if size > 0 {
			c.appendData(data[offset+8 : offset+8+size])
		}
		offset += 8 + size
	}
	if offset < len(data) {
		c.carry = append([]byte(nil), data[offset:]...)
	}
}

func (c *logCollector) Finish(count int) ([]string, bool) {
	if len(c.carry) > 0 {
		if c.mode == 1 {
			if len(c.carry) > 8 && isMultiplexHeader(c.carry, 0) {
				c.appendData(c.carry[8:])
			}
		} else {
			c.appendData(c.carry)
		}
		c.carry = nil
	}
	text := strings.ReplaceAll(string(c.data), "\r\n", "\n")
	rawLines := strings.Split(text, "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	clipped := c.dropped
	cleaned := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		value := ansiEscapeRe.ReplaceAllString(line, "")
		value = logCleanRe.ReplaceAllString(value, "")
		value = strings.ReplaceAll(value, "\r", "")
		if utf8.RuneCountInString(value) > maxLogLine {
			value = string([]rune(value)[:maxLogLine]) + "…"
			clipped = true
		}
		cleaned = append(cleaned, value)
	}
	truncated := clipped || len(cleaned) > count
	if count < 0 {
		count = 0
	}
	if len(cleaned) > count {
		cleaned = cleaned[len(cleaned)-count:]
	}
	if cleaned == nil {
		cleaned = []string{}
	}
	return cleaned, truncated
}

// ── Pull stream helpers ─────────────────────────────────────────────────────

type lineDecoder struct {
	carry  []byte
	onLine func(string)
}

func (d *lineDecoder) Push(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	data := chunk
	if len(d.carry) > 0 {
		data = append(append([]byte(nil), d.carry...), chunk...)
		d.carry = nil
	}
	start := 0
	for {
		idx := bytes.IndexByte(data[start:], '\n')
		if idx < 0 {
			break
		}
		d.onLine(string(data[start : start+idx]))
		start += idx + 1
	}
	if start < len(data) {
		rest := data[start:]
		if len(rest) <= maxPullLineBytes {
			d.carry = append([]byte(nil), rest...)
		}
	}
}

func (d *lineDecoder) Finish() {
	if len(d.carry) == 0 {
		return
	}
	d.onLine(string(d.carry))
	d.carry = nil
}

type layerProgress struct {
	current float64
	total   float64
}

type pullProgressTracker struct {
	onProgress func(ImagePullProgress)
	layers     map[string]*layerProgress
	lastEmitAt int64
	lastStatus string
	now        func() int64
}

func newPullProgressTracker(onProgress func(ImagePullProgress)) *pullProgressTracker {
	return &pullProgressTracker{
		onProgress: onProgress,
		layers:     map[string]*layerProgress{},
		now:        func() int64 { return time.Now().UnixMilli() },
	}
}

func (t *pullProgressTracker) update(record map[string]any) {
	detail := asRecord(record["progressDetail"])
	var current, total *float64
	if detail != nil {
		current = nonNegativeNumber(detail["current"])
		total = nonNegativeNumber(detail["total"])
	}
	id := str(record["id"])
	rawStatus := strings.TrimSpace(str(record["status"]))
	streamLine := ""
	for _, line := range strings.Split(str(record["stream"]), "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if trimmed != "" {
			streamLine = trimmed
			break
		}
	}
	statusText := rawStatus
	if statusText == "" {
		statusText = streamLine
	}
	status := sanitizeProgressText(statusText)
	hasDetail := detail != nil && (current != nil || total != nil)
	if hasDetail {
		entry := t.layers[id]
		if entry == nil {
			entry = &layerProgress{}
			t.layers[id] = entry
		}
		if current != nil {
			entry.current = *current
		}
		if total != nil {
			entry.total = *total
		}
	} else if id != "" && settledLayerRe.MatchString(rawStatus) {
		if entry := t.layers[id]; entry != nil && entry.total > 0 {
			entry.current = entry.total
		}
	}
	if status == "" {
		return
	}
	now := t.now()
	if status != t.lastStatus || settledLayerRe.MatchString(status) || now-t.lastEmitAt >= pullProgressInterval {
		agg := t.aggregate()
		t.emit(ImagePullProgress{Status: status, Current: agg.current, Total: agg.total, Percent: agg.percent})
	}
}

func (t *pullProgressTracker) finish() {
	agg := t.aggregate()
	var percent *int64
	if agg.total != nil {
		percent = Ptr(int64(100))
	}
	t.emit(ImagePullProgress{Status: "镜像拉取完成", Current: agg.total, Total: agg.total, Percent: percent})
}

func (t *pullProgressTracker) aggregate() struct{ current, total, percent *int64 } {
	var sumCurrent, sumTotal float64
	known := false
	for _, layer := range t.layers {
		if layer.total > 0 {
			known = true
			sumTotal += layer.total
			c := layer.current
			if c < 0 {
				c = 0
			}
			if c > layer.total {
				c = layer.total
			}
			sumCurrent += c
		}
	}
	if !known || sumTotal <= 0 {
		return struct{ current, total, percent *int64 }{}
	}
	pct := int64(math.Round((sumCurrent / sumTotal) * 100))
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return struct{ current, total, percent *int64 }{
		current: Ptr(int64(math.Round(sumCurrent))),
		total:   Ptr(int64(math.Round(sumTotal))),
		percent: &pct,
	}
}

func (t *pullProgressTracker) emit(progress ImagePullProgress) {
	t.lastEmitAt = t.now()
	t.lastStatus = progress.Status
	if t.onProgress == nil {
		return
	}
	func() {
		defer func() { _ = recover() }()
		t.onProgress(progress)
	}()
}
