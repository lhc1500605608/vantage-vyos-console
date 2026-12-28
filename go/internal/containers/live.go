package containers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vantage/internal/model"
)

// LiveOptions configures the Podman/Docker-compatible live backend.
type LiveOptions struct {
	// Host is unix:///path.sock, npipe:////./pipe/name, or an explicitly allowed tcp:// / http:// endpoint.
	Host string
	// TimeoutMs bounds each compatibility-API request (default 30000).
	TimeoutMs int
	// ResolveHealth inspects Vantage-managed running containers for health/restart data absent from the list endpoint.
	ResolveHealth bool
}

type rawResponse struct {
	status  int
	headers http.Header
	body    []byte
}

type apiContext struct {
	label         string
	notFound      string
	conflict      string
	conflictCode  string
	forbidden     string
	forbiddenCode string
}

type apiOptions struct {
	jsonBody  any
	hasJSON   bool
	allow     []int
	timeoutMs int
}

// LiveBackend speaks the Docker-compatible HTTP API exposed by Podman (preferred)
// and Docker. It never shells out; every call is an HTTP request over a unix
// socket, Windows named pipe or loopback TCP endpoint.
type LiveBackend struct {
	endpoint      liveEndpoint
	transport     *http.Transport
	client        *http.Client
	timeout       time.Duration
	resolveHealth bool

	mu                   sync.Mutex
	versionPrefix        *string
	negotiatedAPIVersion string
	probeMu              sync.Mutex
}

var _ Backend = (*LiveBackend)(nil)

// NewLiveBackend validates the endpoint and builds a live backend.
func NewLiveBackend(opts LiveOptions) (*LiveBackend, error) {
	ep, err := resolveEndpoint(opts.Host)
	if err != nil {
		return nil, err
	}
	timeoutMs := opts.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 30000
	}
	if timeoutMs < 50 {
		timeoutMs = 50
	}
	b := &LiveBackend{
		endpoint:      ep,
		timeout:       time.Duration(timeoutMs) * time.Millisecond,
		resolveHealth: opts.ResolveHealth,
	}
	dialer := &net.Dialer{}
	b.transport = &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			switch ep.network {
			case "unix":
				return dialer.DialContext(ctx, "unix", ep.address)
			case "tcp":
				return dialer.DialContext(ctx, "tcp", ep.address)
			case "npipe":
				return dialNamedPipe(ctx, ep.address)
			}
			return nil, fmt.Errorf("unsupported container endpoint")
		},
	}
	b.client = &http.Client{Transport: b.transport}
	return b, nil
}

func (b *LiveBackend) Simulated() bool { return false }

func detailPartOrHTTP(detail string, status int) string {
	if detail != "" {
		return "：" + detail
	}
	return fmt.Sprintf("（Podman/Docker 兼容引擎返回 HTTP %d）", status)
}

func (b *LiveBackend) failure(res *rawResponse, c apiContext) *model.AppError {
	detail := extractDetail(res.body)
	suffix := ""
	if detail != "" {
		suffix = "：" + detail
	}
	switch res.status {
	case 404:
		message := c.notFound
		if message == "" {
			message = fmt.Sprintf("%s失败：找不到指定的资源。", c.label)
		}
		return model.NewAppError(404, "DOCKER_NOT_FOUND", message)
	case 409:
		code := c.conflictCode
		if code == "" {
			code = "DOCKER_CONFLICT"
		}
		message := c.conflict
		if message == "" {
			message = endSentence(c.label + "冲突" + suffix)
		}
		return model.NewAppError(409, code, message)
	}
	if res.status == 403 && c.forbidden != "" {
		code := c.forbiddenCode
		if code == "" {
			code = "DOCKER_CONFLICT"
		}
		return model.NewAppError(409, code, c.forbidden)
	}
	if res.status == 401 || res.status == 403 {
		return unavailable(fmt.Sprintf("Podman/Docker 兼容引擎拒绝访问（HTTP %d），请检查套接字或端点的访问权限。", res.status))
	}
	return unavailable(endSentence(c.label + "失败" + detailPartOrHTTP(detail, res.status)))
}

// doRequest performs one HTTP exchange. stream=true forwards 2xx bodies chunk by chunk.
func (b *LiveBackend) doRequest(ctx context.Context, method, path string, body []byte, timeout time.Duration, unversioned, stream bool, onChunk func([]byte) error) (*rawResponse, error) {
	prefix := ""
	if !unversioned {
		var err error
		prefix, err = b.ensurePrefix(ctx)
		if err != nil {
			return nil, err
		}
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	fullURL := b.endpoint.baseURL + prefix + path
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, fullURL, reader)
	if err != nil {
		return nil, unavailable(protocolMessage)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = int64(len(body))
	} else if method == http.MethodPost || method == http.MethodPut {
		req.Body = http.NoBody
		req.ContentLength = 0
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, asUnavailable(err)
	}
	defer resp.Body.Close()
	if stream && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		buf := make([]byte, 32*1024)
		for {
			n, readErr := resp.Body.Read(buf)
			if n > 0 && onChunk != nil {
				if cbErr := onChunk(buf[:n]); cbErr != nil {
					return nil, unavailable(protocolMessage)
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				if reqCtx.Err() != nil {
					return nil, asUnavailable(reqCtx.Err())
				}
				return nil, asUnavailable(readErr)
			}
		}
		return &rawResponse{status: resp.StatusCode, headers: resp.Header}, nil
	}
	limit := int64(maxResponseBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || stream {
		limit = maxErrorBody
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if readErr != nil {
		if reqCtx.Err() != nil {
			return nil, asUnavailable(reqCtx.Err())
		}
		return nil, asUnavailable(readErr)
	}
	if int64(len(data)) > limit {
		if limit == maxErrorBody {
			data = data[:maxErrorBody]
		} else {
			return nil, unavailable("Podman/Docker 兼容引擎的响应过大。")
		}
	}
	return &rawResponse{status: resp.StatusCode, headers: resp.Header, body: data}, nil
}

func (b *LiveBackend) send(ctx context.Context, method, path string, options apiOptions) (*rawResponse, error) {
	var body []byte
	if options.hasJSON {
		encoded, err := json.Marshal(options.jsonBody)
		if err != nil {
			return nil, unavailable(protocolMessage)
		}
		body = encoded
	}
	timeout := b.timeout
	if options.timeoutMs > 0 {
		timeout = time.Duration(options.timeoutMs) * time.Millisecond
	}
	return b.doRequest(ctx, method, path, body, timeout, false, false, nil)
}

func (b *LiveBackend) sendUnversioned(ctx context.Context, method, path string) (*rawResponse, error) {
	return b.doRequest(ctx, method, path, nil, b.timeout, true, false, nil)
}

func (b *LiveBackend) stream(ctx context.Context, method, path string, timeout time.Duration, onChunk func([]byte) error) (*rawResponse, error) {
	return b.doRequest(ctx, method, path, nil, timeout, false, true, onChunk)
}

func (b *LiveBackend) api(ctx context.Context, method, path string, c apiContext, opts apiOptions) (any, error) {
	res, err := b.send(ctx, method, path, opts)
	if err != nil {
		return nil, err
	}
	success := res.status >= 200 && res.status < 300
	allowed := false
	for _, code := range opts.allow {
		if res.status == code {
			allowed = true
			break
		}
	}
	if !success && !allowed {
		return nil, b.failure(res, c)
	}
	if len(res.body) == 0 {
		return nil, nil
	}
	parsed := safeJSON(res.body)
	if parsed == nil {
		return nil, unavailable(protocolMessage)
	}
	return parsed, nil
}

// ── API version negotiation ─────────────────────────────────────────────────

func (b *LiveBackend) ensurePrefix(ctx context.Context) (string, error) {
	b.mu.Lock()
	if b.versionPrefix != nil {
		prefix := *b.versionPrefix
		b.mu.Unlock()
		return prefix, nil
	}
	b.mu.Unlock()
	b.probeMu.Lock()
	defer b.probeMu.Unlock()
	b.mu.Lock()
	if b.versionPrefix != nil {
		prefix := *b.versionPrefix
		b.mu.Unlock()
		return prefix, nil
	}
	b.mu.Unlock()
	prefix, negotiated, err := b.probe(ctx)
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	b.versionPrefix = &prefix
	b.negotiatedAPIVersion = negotiated
	b.mu.Unlock()
	return prefix, nil
}

func (b *LiveBackend) probe(ctx context.Context) (string, string, error) {
	responded := false
	apiVersion := ""
	var lastErr error
	tryRaw := func(path string) *rawResponse {
		res, err := b.sendUnversioned(ctx, http.MethodGet, path)
		if err != nil {
			lastErr = err
			return nil
		}
		return res
	}
	if ping := tryRaw("/_ping"); ping != nil {
		responded = true
		if ping.status == 200 {
			apiVersion = ping.headers.Get("Api-Version")
		}
	}
	if _, _, ok := parseAPIVersion(apiVersion); !ok {
		apiVersion = ""
		if version := tryRaw("/version"); version != nil {
			responded = true
			if version.status == 200 {
				candidate := strings.TrimSpace(str(asRecord(safeJSON(version.body))["ApiVersion"]))
				if _, _, valid := parseAPIVersion(candidate); valid {
					apiVersion = candidate
				}
			}
		}
	}
	if _, _, ok := parseAPIVersion(apiVersion); !ok && responded {
		// Some compat servers only register versioned routes; /v1.41 is the usual Podman compat baseline.
		if version := tryRaw("/v1.41/version"); version != nil && version.status == 200 {
			candidate := strings.TrimSpace(str(asRecord(safeJSON(version.body))["ApiVersion"]))
			if _, _, valid := parseAPIVersion(candidate); valid {
				apiVersion = candidate
			}
		}
	}
	if !responded {
		return "", "", asUnavailable(lastErr)
	}
	return prefixForAPI(apiVersion), apiVersion, nil
}

// ── Snapshot ────────────────────────────────────────────────────────────────

func (b *LiveBackend) unavailableSnapshot(reason string) DockerSnapshot {
	return DockerSnapshot{
		Engine: DockerEngineInfo{
			Available: false,
			Simulated: false,
			Engine:    "unknown",
			Endpoint:  b.endpoint.raw,
			Error:     &reason,
		},
		Containers: []DockerContainer{},
		Images:     []DockerImage{},
		Networks:   []DockerNetwork{},
		Volumes:    []DockerVolume{},
	}
}

func firstInt64(values ...*int64) *int64 {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func (b *LiveBackend) Snapshot(ctx context.Context) (DockerSnapshot, error) {
	if _, err := b.ensurePrefix(ctx); err != nil {
		return b.unavailableSnapshot(failureMessage(err)), nil
	}
	infoCtx := apiContext{label: "读取容器引擎状态", notFound: "Podman/Docker 兼容引擎不支持所需接口（HTTP 404）。"}
	var (
		wg             sync.WaitGroup
		pingRes        *rawResponse
		pingErr        error
		versionRes     *rawResponse
		versionErr     error
		infoVal        any
		infoErr        error
		containerItems []any
		containerErr   error
		imagesVal      any
		imagesErr      error
		networksVal    any
		networksErr    error
		volumesVal     any
		volumesErr     error
	)
	wg.Add(7)
	go func() { defer wg.Done(); pingRes, pingErr = b.sendUnversioned(ctx, http.MethodGet, "/_ping") }()
	go func() { defer wg.Done(); versionRes, versionErr = b.sendUnversioned(ctx, http.MethodGet, "/version") }()
	go func() { defer wg.Done(); infoVal, infoErr = b.api(ctx, http.MethodGet, "/info", infoCtx, apiOptions{}) }()
	go func() { defer wg.Done(); containerItems, containerErr = b.fetchContainerList(ctx, infoCtx) }()
	go func() {
		defer wg.Done()
		imagesVal, imagesErr = b.api(ctx, http.MethodGet, "/images/json", infoCtx, apiOptions{})
	}()
	go func() {
		defer wg.Done()
		networksVal, networksErr = b.api(ctx, http.MethodGet, "/networks", infoCtx, apiOptions{})
	}()
	go func() {
		defer wg.Done()
		volumesVal, volumesErr = b.api(ctx, http.MethodGet, "/volumes", infoCtx, apiOptions{})
	}()
	wg.Wait()

	pingOk := pingErr == nil && pingRes != nil && pingRes.status == 200
	var versionRecord map[string]any
	if versionErr == nil && versionRes != nil && versionRes.status == 200 {
		versionRecord = asRecord(safeJSON(versionRes.body))
	}
	if !pingOk && versionRecord == nil {
		reason := ""
		switch {
		case versionErr != nil:
			reason = failureMessage(versionErr)
		case versionRes != nil && versionRes.status == 200:
			reason = protocolMessage
		default:
			if versionRes != nil {
				reason = b.failure(versionRes, infoCtx).Message
			} else {
				reason = protocolMessage
			}
		}
		return b.unavailableSnapshot(reason), nil
	}

	problems := []string{}
	var info map[string]any
	if infoErr != nil {
		problems = append(problems, failureMessage(infoErr))
	} else if info = asRecord(infoVal); info == nil {
		problems = append(problems, protocolMessage)
	}
	if containerErr != nil {
		problems = append(problems, failureMessage(containerErr))
	}
	var imageItems []any
	if imagesErr != nil {
		problems = append(problems, failureMessage(imagesErr))
	} else if imageItems = asArray(imagesVal); imageItems == nil {
		problems = append(problems, protocolMessage)
	}
	var networkItems []any
	if networksErr != nil {
		problems = append(problems, failureMessage(networksErr))
	} else if networkItems = asArray(networksVal); networkItems == nil {
		problems = append(problems, protocolMessage)
	}
	var volumeItems []any
	if volumesErr != nil {
		problems = append(problems, failureMessage(volumesErr))
	} else if volumeRecord := asRecord(volumesVal); volumeRecord == nil {
		problems = append(problems, protocolMessage)
	} else if rawVolumes := volumeRecord["Volumes"]; rawVolumes != nil {
		if volumeItems = asArray(rawVolumes); volumeItems == nil {
			problems = append(problems, protocolMessage)
		}
	}

	containers := []DockerContainer{}
	mountedVolumes := map[string]bool{}
	imageRefCounts := map[string]int{}
	for _, raw := range containerItems {
		record := asRecord(raw)
		if record == nil {
			continue
		}
		container := mapListedContainer(record)
		if container == nil {
			continue
		}
		containers = append(containers, *container)
		if imageID := str(record["ImageID"]); imageID != "" {
			imageRefCounts[imageID]++
		}
		for _, rawMount := range asArray(record["Mounts"]) {
			entry := asRecord(rawMount)
			if entry == nil {
				continue
			}
			name := str(entry["Name"])
			mountType := str(entry["Type"])
			if name != "" && (mountType == "" || mountType == "volume") {
				mountedVolumes[name] = true
			}
		}
	}
	if b.resolveHealth {
		indices := []int{}
		for i := range containers {
			if containers[i].State != StateRunning {
				continue
			}
			managed := false
			for key := range containers[i].Labels {
				if strings.HasPrefix(key, "vantage.") {
					managed = true
					break
				}
			}
			if managed {
				indices = append(indices, i)
			}
		}
		var enrichWG sync.WaitGroup
		for _, index := range indices {
			enrichWG.Add(1)
			go func(i int) {
				defer enrichWG.Done()
				id := containers[i].ID
				raw, err := b.api(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", infoCtx, apiOptions{})
				if err != nil {
					return
				}
				inspected, err := mapInspectContainer(raw)
				if err != nil {
					return
				}
				if inspected.Health != HealthNone && inspected.Health != HealthUnknown {
					containers[i].Health = inspected.Health
				}
				if inspected.RestartCount != nil {
					containers[i].RestartCount = inspected.RestartCount
				}
				if inspected.StartedAt != nil {
					containers[i].StartedAt = inspected.StartedAt
				}
				if containers[i].WritableBytes == nil && inspected.WritableBytes != nil {
					containers[i].WritableBytes = inspected.WritableBytes
				}
			}(index)
		}
		enrichWG.Wait()
	}

	images := []DockerImage{}
	for _, raw := range imageItems {
		if image := mapImage(raw, imageRefCounts); image != nil {
			images = append(images, *image)
		}
	}
	networks := []DockerNetwork{}
	for _, raw := range networkItems {
		if network := mapNetwork(raw); network != nil {
			networks = append(networks, *network)
		}
	}
	volumes := []DockerVolume{}
	for _, raw := range volumeItems {
		if volume := mapVolume(raw, false); volume != nil {
			volume.InUse = mountedVolumes[volume.Name]
			volumes = append(volumes, *volume)
		}
	}

	var infoVersion, podmanHost, podmanStore map[string]any
	if info != nil {
		infoVersion = asRecord(info["version"])
		podmanHost = asRecord(info["host"])
		podmanStore = asRecord(info["store"])
	}
	var component, componentDetails map[string]any
	if versionRecord != nil {
		for _, entry := range asArray(versionRecord["Components"]) {
			record := asRecord(entry)
			if record != nil && str(record["Version"]) != "" {
				component = record
				componentDetails = asRecord(record["Details"])
				break
			}
		}
	}
	pingHeaders := http.Header{}
	if pingOk {
		pingHeaders = pingRes.headers
	}
	var runningDerived, stoppedDerived *int64
	if containerItems != nil {
		var running, stopped int64
		for _, container := range containers {
			if container.State == StateRunning {
				running++
			}
			if container.State == StateExited || container.State == StateCreated || container.State == StateDead {
				stopped++
			}
		}
		runningDerived = &running
		stoppedDerived = &stopped
	}
	var imageCount *int64
	if imageItems != nil {
		count := int64(len(images))
		imageCount = &count
	}
	b.mu.Lock()
	negotiated := b.negotiatedAPIVersion
	b.mu.Unlock()
	var versionMap map[string]any
	if versionRecord != nil {
		versionMap = versionRecord
	}
	var componentDetailsOs, componentDetailsOS, componentDetailsArch, componentDetailsArchLower any
	if componentDetails != nil {
		componentDetailsOs = componentDetails["Os"]
		componentDetailsOS = componentDetails["OS"]
		componentDetailsArch = componentDetails["Arch"]
		componentDetailsArchLower = componentDetails["arch"]
	}
	var componentVersion any
	if component != nil {
		componentVersion = component["Version"]
	}
	var podmanHostOS, podmanHostArch, podmanHostCPUs, podmanHostMem any
	if podmanHost != nil {
		podmanHostOS = podmanHost["os"]
		podmanHostArch = podmanHost["arch"]
		podmanHostCPUs = podmanHost["cpus"]
		podmanHostMem = podmanHost["memTotal"]
	}
	var podmanStoreDriver any
	if podmanStore != nil {
		podmanStoreDriver = podmanStore["graphDriverName"]
	}
	var infoVersionAPIVersion, infoVersionVersion any
	if infoVersion != nil {
		infoVersionAPIVersion = infoVersion["APIVersion"]
		infoVersionVersion = infoVersion["Version"]
	}
	var serverVersion, infoAPIVersion, operatingSystem, infoOS, infoOs, architecture, driver, graphDriver, containersRunningRaw, containersStoppedRaw, imagesRaw any
	if info != nil {
		serverVersion = info["ServerVersion"]
		infoAPIVersion = info["ApiVersion"]
		operatingSystem = info["OperatingSystem"]
		infoOS = info["OS"]
		infoOs = info["Os"]
		architecture = info["Architecture"]
		driver = info["Driver"]
		graphDriver = info["GraphDriverName"]
		containersRunningRaw = info["ContainersRunning"]
		containersStoppedRaw = info["ContainersStopped"]
		imagesRaw = info["Images"]
	}
	var versionAPIVersion, versionVersion, versionOs, versionOS, versionArch any
	if versionMap != nil {
		versionAPIVersion = versionMap["ApiVersion"]
		versionVersion = versionMap["Version"]
		versionOs = versionMap["Os"]
		versionOS = versionMap["OS"]
		versionArch = versionMap["Arch"]
	}
	engine := DockerEngineInfo{
		Available:         true,
		Simulated:         false,
		Engine:            detectEngine(versionMap, info, pingHeaders),
		Endpoint:          b.endpoint.raw,
		Version:           firstText(serverVersion, versionVersion, componentVersion, infoVersionVersion),
		APIVersion:        firstText(versionAPIVersion, infoAPIVersion, infoVersionAPIVersion, negotiated),
		OS:                firstText(operatingSystem, infoOS, infoOs, podmanHostOS, versionOs, versionOS, componentDetailsOs, componentDetailsOS),
		Architecture:      firstText(architecture, podmanHostArch, versionArch, componentDetailsArch, componentDetailsArchLower),
		CPUs:              firstPositive(recordValue(info, "NCPU"), recordValue(info, "CPUs"), podmanHostCPUs),
		MemoryBytes:       firstPositive(recordValue(info, "MemTotal"), podmanHostMem),
		StorageDriver:     firstText(driver, graphDriver, podmanStoreDriver),
		ContainersRunning: firstInt64(countNumber(containersRunningRaw), runningDerived),
		ContainersStopped: firstInt64(countNumber(containersStoppedRaw), stoppedDerived),
		Images:            firstInt64(countNumber(imagesRaw), imageCount),
	}
	if len(problems) > 0 {
		message := "部分信息读取失败：" + problems[0]
		engine.Error = &message
	}
	return DockerSnapshot{Engine: engine, Containers: containers, Images: images, Networks: networks, Volumes: volumes}, nil
}

func recordValue(record map[string]any, key string) any {
	if record == nil {
		return nil
	}
	return record[key]
}

// fetchContainerList asks for size=1 (SizeRw), falling back when an engine rejects the parameter.
func (b *LiveBackend) fetchContainerList(ctx context.Context, c apiContext) ([]any, error) {
	sized, sizedErr := b.api(ctx, http.MethodGet, "/containers/json?all=1&size=1", c, apiOptions{})
	if sizedErr == nil {
		if items := asArray(sized); items != nil {
			return items, nil
		}
	}
	plain, plainErr := b.api(ctx, http.MethodGet, "/containers/json?all=1", c, apiOptions{})
	if plainErr != nil {
		return nil, plainErr
	}
	items := asArray(plain)
	if items == nil {
		return nil, unavailable(protocolMessage)
	}
	return items, nil
}

// ── Logs ────────────────────────────────────────────────────────────────────

func (b *LiveBackend) Logs(ctx context.Context, reference string, tail int) (ContainerLogs, error) {
	count := normalizeTail(tail)
	container, err := b.inspectContainer(ctx, reference)
	if err != nil {
		return ContainerLogs{}, err
	}
	encoded, err := encodeSegment(reference)
	if err != nil {
		return ContainerLogs{}, err
	}
	params := url.Values{}
	params.Set("stdout", "1")
	params.Set("stderr", "1")
	params.Set("tail", strconv.Itoa(count))
	params.Set("timestamps", "0")
	collector := &logCollector{}
	res, err := b.stream(ctx, http.MethodGet, "/containers/"+encoded+"/logs?"+params.Encode(), b.timeout, func(chunk []byte) error {
		collector.Push(chunk)
		return nil
	})
	if err != nil {
		return ContainerLogs{}, err
	}
	if res.status < 200 || res.status >= 300 {
		return ContainerLogs{}, b.failure(res, apiContext{label: "读取容器日志", notFound: "找不到指定的容器。"})
	}
	lines, truncated := collector.Finish(count)
	return ContainerLogs{ContainerID: container.ID, Name: container.Name, Lines: lines, Tail: count, Truncated: truncated, Simulated: false}, nil
}

// ── Container lifecycle ─────────────────────────────────────────────────────

func toNanos(milliseconds int64) int64 {
	if milliseconds <= 0 {
		return 0
	}
	return milliseconds * 1_000_000
}

func (b *LiveBackend) CreateAndStart(ctx context.Context, spec ContainerSpec) (DockerContainer, error) {
	requested := spec.Networks
	if len(requested) == 0 {
		requested = []string{"vantage-apps"}
	}
	networkNames := []string{}
	seen := map[string]bool{}
	for _, name := range requested {
		if name == "host" || name == "none" {
			return DockerContainer{}, validationErr("不允许使用 host 或 none 网络模式。")
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		networkNames = append(networkNames, name)
	}
	networkIDs := make([]string, 0, len(networkNames))
	for _, name := range networkNames {
		id, err := b.ensureNetwork(ctx, name)
		if err != nil {
			return DockerContainer{}, err
		}
		networkIDs = append(networkIDs, id)
	}
	if _, err := b.PullImage(ctx, spec.Image, nil); err != nil {
		return DockerContainer{}, err
	}

	exposedPorts := map[string]any{}
	portBindings := map[string][]map[string]string{}
	for _, port := range spec.Ports {
		key := fmt.Sprintf("%d/%s", port.ContainerPort, port.Protocol)
		exposedPorts[key] = map[string]any{}
		hostIP := "0.0.0.0"
		if port.HostIP != nil && strings.TrimSpace(*port.HostIP) != "" {
			hostIP = strings.TrimSpace(*port.HostIP)
		}
		portBindings[key] = []map[string]string{{"HostIp": hostIP, "HostPort": strconv.Itoa(port.HostPort)}}
	}
	envKeys := make([]string, 0, len(spec.Env))
	for key := range spec.Env {
		envKeys = append(envKeys, key)
	}
	sort.Strings(envKeys)
	envList := make([]string, 0, len(envKeys))
	for _, key := range envKeys {
		envList = append(envList, key+"="+spec.Env[key])
	}
	labels := map[string]string{}
	for key, value := range spec.Labels {
		labels[key] = value
	}
	binds := make([]string, 0, len(spec.Volumes))
	for _, volume := range spec.Volumes {
		binds = append(binds, volume.Name+":"+volume.MountPath)
	}
	restartPolicy := spec.RestartPolicy
	if restartPolicy == "" {
		restartPolicy = "unless-stopped"
	}
	payload := map[string]any{
		"Image":        spec.Image,
		"Env":          envList,
		"Labels":       labels,
		"ExposedPorts": exposedPorts,
		"HostConfig": map[string]any{
			"PortBindings": portBindings,
			"Binds":        binds,
			"RestartPolicy": map[string]any{
				"Name": restartPolicy,
			},
			"NetworkMode": networkNames[0],
		},
	}
	if len(spec.Command) > 0 {
		payload["Cmd"] = append([]string{}, spec.Command...)
	}
	if len(spec.Entrypoint) > 0 {
		payload["Entrypoint"] = append([]string{}, spec.Entrypoint...)
	}
	if spec.Healthcheck != nil {
		check := map[string]any{
			"Test":     append([]string{}, spec.Healthcheck.Test...),
			"Interval": toNanos(spec.Healthcheck.IntervalMs),
			"Timeout":  toNanos(spec.Healthcheck.TimeoutMs),
			"Retries":  spec.Healthcheck.Retries,
		}
		if spec.Healthcheck.StartPeriodMs != nil {
			check["StartPeriod"] = toNanos(*spec.Healthcheck.StartPeriodMs)
		}
		payload["Healthcheck"] = check
	}
	nameSegment, err := encodeSegment(spec.Name)
	if err != nil {
		return DockerContainer{}, err
	}
	created, err := b.api(ctx, http.MethodPost, "/containers/create?name="+nameSegment, apiContext{
		label:        "创建容器",
		notFound:     "创建容器失败：镜像或网络不存在。",
		conflict:     fmt.Sprintf("容器名称 %s 已存在。", spec.Name),
		conflictCode: "DOCKER_CONFLICT",
	}, apiOptions{jsonBody: payload, hasJSON: true})
	if err != nil {
		return DockerContainer{}, err
	}
	id := str(asRecord(created)["Id"])
	if id == "" {
		return DockerContainer{}, unavailable(protocolMessage)
	}
	if err := func() error {
		for index := 1; index < len(networkIDs); index++ {
			networkSegment, encErr := encodeSegment(networkIDs[index])
			if encErr != nil {
				return encErr
			}
			_, connectErr := b.api(ctx, http.MethodPost, "/networks/"+networkSegment+"/connect", apiContext{
				label:        "连接容器网络",
				notFound:     "连接容器网络失败：目标网络不存在。",
				conflict:     "容器无法连接到所选网络，可能存在网络冲突。",
				conflictCode: "DOCKER_CONFLICT",
			}, apiOptions{jsonBody: map[string]any{"Container": id, "EndpointConfig": map[string]any{"Aliases": []string{spec.Name}}}, hasJSON: true})
			if connectErr != nil {
				var appErr *model.AppError
				if errors.As(connectErr, &appErr) {
					if appErr.Status == 409 {
						return connectErr
					}
					return model.NewAppError(503, "DOCKER_UNAVAILABLE", appErr.Message)
				}
				return connectErr
			}
		}
		idSegment, encErr := encodeSegment(id)
		if encErr != nil {
			return encErr
		}
		_, startErr := b.api(ctx, http.MethodPost, "/containers/"+idSegment+"/start", apiContext{
			label:        "启动容器",
			notFound:     "找不到刚创建的容器。",
			conflict:     "容器当前状态不允许启动，或存在端口等资源冲突。",
			conflictCode: "DOCKER_CONFLICT",
		}, apiOptions{allow: []int{304}})
		return startErr
	}(); err != nil {
		b.discardContainer(id)
		return DockerContainer{}, err
	}
	inspected, err := b.inspectContainer(ctx, id)
	if err == nil {
		return inspected, nil
	}
	var appErr *model.AppError
	if errors.As(err, &appErr) && appErr.Code == "DOCKER_NOT_FOUND" {
		return DockerContainer{}, err
	}
	now := time.Now().UnixMilli()
	ports := make([]InstalledAppPort, 0, len(spec.Ports))
	for _, port := range spec.Ports {
		if port.HostIP == nil {
			port.HostIP = Ptr("0.0.0.0")
		}
		ports = append(ports, port)
	}
	health := HealthNone
	if spec.Healthcheck != nil {
		health = HealthStarting
	}
	command := strings.Join(spec.Command, " ")
	if command == "" {
		command = strings.Join(spec.Entrypoint, " ")
	}
	return DockerContainer{
		ID:            id,
		Name:          spec.Name,
		Image:         spec.Image,
		Command:       command,
		State:         StateRunning,
		Health:        health,
		StatusText:    "运行中",
		CreatedAt:     now,
		StartedAt:     &now,
		WritableBytes: nil,
		Ports:         ports,
		Labels:        cloneLabels(spec.Labels),
		AppID:         appIDFromLabels(spec.Labels),
	}, nil
}

func (b *LiveBackend) discardContainer(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()
	segment, err := encodeSegment(id)
	if err != nil {
		return
	}
	_, _ = b.api(ctx, http.MethodDelete, "/containers/"+segment+"?force=1&v=0", apiContext{label: "清理容器"}, apiOptions{})
}

func (b *LiveBackend) Start(ctx context.Context, reference string) (DockerContainer, error) {
	return b.lifecycle(ctx, reference, "start")
}

func (b *LiveBackend) Stop(ctx context.Context, reference string) (DockerContainer, error) {
	return b.lifecycle(ctx, reference, "stop")
}

func (b *LiveBackend) Restart(ctx context.Context, reference string) (DockerContainer, error) {
	return b.lifecycle(ctx, reference, "restart")
}

func (b *LiveBackend) lifecycle(ctx context.Context, reference, action string) (DockerContainer, error) {
	var verb, conflict string
	switch action {
	case "start":
		verb, conflict = "启动", "容器当前状态不允许启动，或存在端口等资源冲突。"
	case "stop":
		verb, conflict = "停止", "容器当前状态不允许停止。"
	default:
		verb, conflict = "重启", "容器当前状态不允许重启，或存在端口等资源冲突。"
	}
	segment, err := encodeSegment(reference)
	if err != nil {
		return DockerContainer{}, err
	}
	_, err = b.api(ctx, http.MethodPost, "/containers/"+segment+"/"+action, apiContext{
		label:        verb + "容器",
		notFound:     "找不到指定的容器。",
		conflict:     conflict,
		conflictCode: "DOCKER_CONFLICT",
	}, apiOptions{allow: []int{304}})
	if err != nil {
		return DockerContainer{}, err
	}
	return b.refreshContainer(ctx, reference)
}

func (b *LiveBackend) RemoveContainer(ctx context.Context, reference string, removeVolumes bool) (RemovedContainer, error) {
	container, err := b.inspectContainer(ctx, reference)
	if err != nil {
		return RemovedContainer{}, err
	}
	segment, err := encodeSegment(container.ID)
	if err != nil {
		return RemovedContainer{}, err
	}
	v := "0"
	if removeVolumes {
		v = "1"
	}
	_, err = b.api(ctx, http.MethodDelete, "/containers/"+segment+"?v="+v, apiContext{
		label:        "删除容器",
		notFound:     "找不到指定的容器。",
		conflict:     "容器正在运行，无法删除；请先停止容器。",
		conflictCode: "DOCKER_CONFLICT",
	}, apiOptions{})
	if err != nil {
		return RemovedContainer{}, err
	}
	return RemovedContainer{ID: container.ID, Name: container.Name}, nil
}

func (b *LiveBackend) inspectContainer(ctx context.Context, reference string) (DockerContainer, error) {
	segment, err := encodeSegment(reference)
	if err != nil {
		return DockerContainer{}, err
	}
	raw, err := b.api(ctx, http.MethodGet, "/containers/"+segment+"/json", apiContext{label: "读取容器信息", notFound: "找不到指定的容器。"}, apiOptions{})
	if err != nil {
		return DockerContainer{}, err
	}
	return mapInspectContainer(raw)
}

func (b *LiveBackend) refreshContainer(ctx context.Context, reference string) (DockerContainer, error) {
	inspected, err := b.inspectContainer(ctx, reference)
	if err == nil {
		return inspected, nil
	}
	var appErr *model.AppError
	if errors.As(err, &appErr) && appErr.Code == "DOCKER_NOT_FOUND" {
		return DockerContainer{}, err
	}
	snapshot, snapErr := b.Snapshot(ctx)
	if snapErr == nil {
		for _, container := range snapshot.Containers {
			if container.ID == reference || container.Name == reference || (len(reference) >= 12 && strings.HasPrefix(container.ID, reference)) {
				return container, nil
			}
		}
	}
	return DockerContainer{}, err
}

// ensureNetwork returns the engine network id, creating a plain bridge network when missing.
func (b *LiveBackend) ensureNetwork(ctx context.Context, name string) (string, error) {
	segment, err := encodeSegment(name)
	if err != nil {
		return "", err
	}
	raw, err := b.api(ctx, http.MethodGet, "/networks/"+segment, apiContext{label: "检查网络", notFound: "网络不存在。"}, apiOptions{})
	if err == nil {
		if id := str(asRecord(raw)["Id"]); id != "" {
			return id, nil
		}
		return name, nil
	}
	var appErr *model.AppError
	if !errors.As(err, &appErr) || appErr.Status != 404 {
		return "", err
	}
	created, err := b.api(ctx, http.MethodPost, "/networks/create", apiContext{
		label:        "创建网络",
		notFound:     "创建网络失败：Podman/Docker 网络驱动或地址配置不受支持。",
		conflict:     fmt.Sprintf("网络名称 %s 已存在。", name),
		conflictCode: "DOCKER_CONFLICT",
	}, apiOptions{jsonBody: map[string]any{"Name": name, "Driver": "bridge", "Internal": false, "CheckDuplicate": true}, hasJSON: true})
	if err != nil {
		var conflictErr *model.AppError
		if errors.As(err, &conflictErr) && conflictErr.Status == 409 {
			return name, nil
		}
		return "", err
	}
	if id := str(asRecord(created)["Id"]); id != "" {
		return id, nil
	}
	return name, nil
}

// ── Image pull ──────────────────────────────────────────────────────────────

type pulledImageInfo struct {
	id   *string
	tags []string
	size *int64
}

func (b *LiveBackend) PullImage(ctx context.Context, reference string, onProgress func(ImagePullProgress)) (ImagePullResult, error) {
	fromImage, tag := splitImageRef(reference)
	if fromImage == "" {
		return ImagePullResult{}, validationErr("镜像引用格式无效。")
	}
	fullReference := fromImage
	if tag != nil {
		fullReference = fromImage + ":" + *tag
	}
	if _, err := encodeImagePath(fullReference); err != nil {
		return ImagePullResult{}, err
	}
	params := url.Values{}
	params.Set("fromImage", fromImage)
	if tag != nil {
		params.Set("tag", *tag)
	}
	tracker := newPullProgressTracker(onProgress)
	failures := []string{}
	var decodeErr error
	decoder := &lineDecoder{onLine: func(line string) {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "{") {
			return
		}
		record := asRecord(safeJSONText(trimmed))
		if record == nil {
			return
		}
		detail := asRecord(record["errorDetail"])
		var failureStatus int
		if f, ok := toFloat(record["response"]); ok && f >= 400 {
			failureStatus = int(f)
		}
		cause := strings.TrimSpace(str(record["cause"]))
		nestedMessage := ""
		if detail != nil {
			nestedMessage = strings.TrimSpace(str(detail["message"]))
		}
		recordMessage := strings.TrimSpace(str(record["message"]))
		message := ""
		switch {
		case strings.TrimSpace(str(record["error"])) != "":
			message = str(record["error"])
		case nestedMessage != "":
			message = nestedMessage
		case failureStatus != 0 && recordMessage != "":
			message = recordMessage
		case failureStatus != 0 && cause != "":
			message = cause
		case cause != "" && recordMessage != "":
			message = recordMessage
		}
		if message != "" {
			failures = append(failures, message)
			return
		}
		tracker.update(record)
	}}
	streamTimeoutMs := b.timeout.Milliseconds() * 6
	if streamTimeoutMs < 120_000 {
		streamTimeoutMs = 120_000
	}
	if streamTimeoutMs > 600_000 {
		streamTimeoutMs = 600_000
	}
	res, err := b.stream(ctx, http.MethodPost, "/images/create?"+params.Encode(), time.Duration(streamTimeoutMs)*time.Millisecond, func(chunk []byte) error {
		decoder.Push(chunk)
		return decodeErr
	})
	if err != nil {
		return ImagePullResult{}, err
	}
	if res.status < 200 || res.status >= 300 {
		return ImagePullResult{}, b.failure(res, apiContext{label: fmt.Sprintf("拉取镜像 %s ", fullReference)})
	}
	decoder.Finish()
	if len(failures) > 0 {
		problem := failures[len(failures)-1]
		safe := sanitizeText(problem, 200)
		if safe != "" {
			return ImagePullResult{}, unavailable(endSentence(fmt.Sprintf("拉取镜像 %s 失败：%s", fullReference, safe)))
		}
		return ImagePullResult{}, unavailable(fmt.Sprintf("拉取镜像 %s 失败。", fullReference))
	}
	tracker.finish()
	info := b.lookupPulledImage(ctx, fullReference)
	return ImagePullResult{Reference: fullReference, ImageID: info.id, Tags: info.tags, SizeBytes: info.size}, nil
}

func (b *LiveBackend) lookupPulledImage(ctx context.Context, reference string) pulledImageInfo {
	encoded, err := encodeImagePath(reference)
	if err != nil {
		return pulledImageInfo{tags: []string{}}
	}
	raw, err := b.api(ctx, http.MethodGet, "/images/"+encoded+"/json", apiContext{label: "读取镜像信息", notFound: "找不到刚拉取的镜像。"}, apiOptions{})
	if err != nil {
		return pulledImageInfo{tags: []string{}}
	}
	record := asRecord(raw)
	if record == nil {
		return pulledImageInfo{tags: []string{}}
	}
	tags := []string{}
	for _, tag := range strArray(record["RepoTags"]) {
		if tag != "" && tag != "<none>:<none>" {
			tags = append(tags, tag)
		}
	}
	var id *string
	if value := str(record["Id"]); value != "" {
		id = &value
	}
	return pulledImageInfo{id: id, tags: tags, size: countNumber(record["Size"])}
}

// ── Images ──────────────────────────────────────────────────────────────────

func (b *LiveBackend) inspectImageRef(ctx context.Context, reference string) (string, []string, error) {
	encoded, err := encodeImagePath(reference)
	if err != nil {
		return "", nil, err
	}
	raw, err := b.api(ctx, http.MethodGet, "/images/"+encoded+"/json", apiContext{label: "读取镜像信息", notFound: "找不到指定的镜像。"}, apiOptions{})
	if err != nil {
		return "", nil, err
	}
	record := asRecord(raw)
	id := str(record["Id"])
	if record == nil || id == "" {
		return "", nil, unavailable(protocolMessage)
	}
	tags := []string{}
	for _, tag := range strArray(record["RepoTags"]) {
		if tag != "" && tag != "<none>:<none>" {
			tags = append(tags, tag)
		}
	}
	return id, tags, nil
}

func (b *LiveBackend) RemoveImage(ctx context.Context, reference string) (RemovedImage, error) {
	id, tags, err := b.inspectImageRef(ctx, reference)
	if err != nil {
		return RemovedImage{}, err
	}
	encoded, err := encodeImagePath(reference)
	if err != nil {
		return RemovedImage{}, err
	}
	_, err = b.api(ctx, http.MethodDelete, "/images/"+encoded+"?force=0", apiContext{
		label:        "删除镜像",
		notFound:     "找不到指定的镜像。",
		conflict:     "镜像仍被容器使用或被多个标签引用，无法删除。",
		conflictCode: "DOCKER_IMAGE_IN_USE",
	}, apiOptions{})
	if err != nil {
		return RemovedImage{}, err
	}
	return RemovedImage{ID: id, Tags: tags}, nil
}

func (b *LiveBackend) PruneImages(ctx context.Context) (PruneResult, error) {
	params := url.Values{}
	params.Set("filters", `{"dangling":["true"]}`)
	raw, err := b.api(ctx, http.MethodPost, "/images/prune?"+params.Encode(), apiContext{label: "清理悬空镜像"}, apiOptions{})
	if err != nil {
		return PruneResult{}, err
	}
	record := asRecord(raw)
	if record == nil {
		return PruneResult{}, unavailable(protocolMessage)
	}
	removed := 0
	if deleted := asArray(record["ImagesDeleted"]); deleted != nil {
		removed = len(deleted)
	}
	reclaimed := int64(0)
	if n := countNumber(record["SpaceReclaimed"]); n != nil {
		reclaimed = *n
	}
	return PruneResult{Removed: removed, ReclaimedBytes: reclaimed}, nil
}

// ── Networks ────────────────────────────────────────────────────────────────

func (b *LiveBackend) CreateNetwork(ctx context.Context, spec NetworkSpec) (DockerNetwork, error) {
	payload := map[string]any{"Name": spec.Name, "Driver": "bridge", "Internal": spec.Internal, "CheckDuplicate": true}
	if spec.Subnet != "" || spec.Gateway != "" {
		config := map[string]string{}
		if spec.Subnet != "" {
			config["Subnet"] = spec.Subnet
		}
		if spec.Gateway != "" {
			config["Gateway"] = spec.Gateway
		}
		payload["IPAM"] = map[string]any{"Driver": "default", "Config": []any{config}}
	}
	created, err := b.api(ctx, http.MethodPost, "/networks/create", apiContext{
		label:        "创建网络",
		notFound:     "创建网络失败：Podman/Docker 网络驱动或地址配置不受支持。",
		conflict:     fmt.Sprintf("网络名称 %s 已存在。", spec.Name),
		conflictCode: "DOCKER_CONFLICT",
	}, apiOptions{jsonBody: payload, hasJSON: true})
	if err != nil {
		return DockerNetwork{}, err
	}
	id := str(asRecord(created)["Id"])
	if id == "" {
		return DockerNetwork{}, unavailable(protocolMessage)
	}
	segment, err := encodeSegment(id)
	if err == nil {
		if raw, getErr := b.api(ctx, http.MethodGet, "/networks/"+segment, apiContext{label: "读取新建网络", notFound: "找不到刚创建的网络。"}, apiOptions{}); getErr == nil {
			if mapped := mapNetwork(raw); mapped != nil {
				return *mapped, nil
			}
		}
	}
	var subnet, gateway *string
	if spec.Subnet != "" {
		s := spec.Subnet
		subnet = &s
	}
	if spec.Gateway != "" {
		g := spec.Gateway
		gateway = &g
	}
	return DockerNetwork{
		ID:         id,
		Name:       spec.Name,
		Driver:     "bridge",
		Scope:      "local",
		Subnet:     subnet,
		Gateway:    gateway,
		Internal:   spec.Internal,
		Containers: []string{},
		CreatedAt:  time.Now().UnixMilli(),
		Builtin:    false,
	}, nil
}

func (b *LiveBackend) RemoveNetwork(ctx context.Context, reference string) (RemovedNetwork, error) {
	segment, err := encodeSegment(reference)
	if err != nil {
		return RemovedNetwork{}, err
	}
	raw, err := b.api(ctx, http.MethodGet, "/networks/"+segment, apiContext{label: "读取网络信息", notFound: "找不到指定的网络。"}, apiOptions{})
	if err != nil {
		return RemovedNetwork{}, err
	}
	network := mapNetwork(raw)
	if network == nil {
		return RemovedNetwork{}, unavailable(protocolMessage)
	}
	if network.Builtin {
		return RemovedNetwork{}, model.NewAppError(409, "DOCKER_NETWORK_BUILTIN", "Podman/Docker 内置网络不能删除。")
	}
	idSegment, err := encodeSegment(network.ID)
	if err != nil {
		return RemovedNetwork{}, err
	}
	_, err = b.api(ctx, http.MethodDelete, "/networks/"+idSegment, apiContext{
		label:         "删除网络",
		notFound:      "找不到指定的网络。",
		conflict:      "仍有容器连接到该网络，不能删除。",
		conflictCode:  "DOCKER_NETWORK_IN_USE",
		forbidden:     "该网络由 Podman/Docker 预定义，不能删除。",
		forbiddenCode: "DOCKER_NETWORK_BUILTIN",
	}, apiOptions{})
	if err != nil {
		return RemovedNetwork{}, err
	}
	return RemovedNetwork{ID: network.ID, Name: network.Name}, nil
}

// ── Volumes ─────────────────────────────────────────────────────────────────

func (b *LiveBackend) CreateVolume(ctx context.Context, name string) (DockerVolume, error) {
	segment, err := encodeSegment(name)
	if err != nil {
		return DockerVolume{}, err
	}
	_, probeErr := b.api(ctx, http.MethodGet, "/volumes/"+segment, apiContext{label: "检查存储卷", notFound: "存储卷不存在。"}, apiOptions{})
	if probeErr == nil {
		return DockerVolume{}, model.NewAppError(409, "DOCKER_CONFLICT", fmt.Sprintf("存储卷 %s 已存在。", name))
	}
	var appErr *model.AppError
	if !errors.As(probeErr, &appErr) || appErr.Status != 404 {
		return DockerVolume{}, probeErr
	}
	raw, err := b.api(ctx, http.MethodPost, "/volumes/create", apiContext{
		label:        "创建存储卷",
		notFound:     "创建存储卷失败：Podman/Docker 卷驱动不受支持。",
		conflict:     fmt.Sprintf("存储卷 %s 已存在。", name),
		conflictCode: "DOCKER_CONFLICT",
	}, apiOptions{jsonBody: map[string]any{"Name": name, "Driver": "local"}, hasJSON: true})
	if err != nil {
		return DockerVolume{}, err
	}
	volume := mapVolume(raw, false)
	if volume == nil {
		return DockerVolume{}, unavailable(protocolMessage)
	}
	return *volume, nil
}

func (b *LiveBackend) RemoveVolume(ctx context.Context, name string) (RemovedVolume, error) {
	segment, err := encodeSegment(name)
	if err != nil {
		return RemovedVolume{}, err
	}
	_, err = b.api(ctx, http.MethodDelete, "/volumes/"+segment+"?force=0", apiContext{
		label:        "删除存储卷",
		notFound:     "找不到指定的存储卷。",
		conflict:     "存储卷正在被容器使用，不能删除。",
		conflictCode: "DOCKER_VOLUME_IN_USE",
	}, apiOptions{})
	if err != nil {
		return RemovedVolume{}, err
	}
	return RemovedVolume{Name: name}, nil
}
