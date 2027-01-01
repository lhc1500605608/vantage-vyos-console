package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vantage/internal/auth"
	"vantage/internal/compose"
	"vantage/internal/containers"
	"vantage/internal/httpapi"
	"vantage/internal/model"
	"vantage/internal/registry"
	"vantage/internal/store"
)

// Module bundles the container-engine services exposed through Register.
type Module struct {
	Backend  containers.Backend
	Pulls    *containers.PullService
	Center   *AppCenter
	Stacks   *StacksService
	Insights *containers.InsightsService
	// Registry is nil when optional container management is disabled.
	Registry *registry.Client

	srv              *httpapi.Server
	activeLogStreams atomic.Int32
}

const maxConcurrentLogStreams = 8

func (m *Module) audit(r *http.Request, action, target, detail string) {
	if m.srv != nil {
		m.srv.Audit(r, action, target, detail)
	}
}

type storeKV struct{ store *store.Store }

func (a *storeKV) Get(key string) (string, bool, error) { return a.store.GetKv(key) }
func (a *storeKV) Set(key, value string) error          { return a.store.SetKv(key, value) }

type vaultAdapter struct{ vault *auth.Vault }

func (a *vaultAdapter) Available() bool { return a.vault.Available() }
func (a *vaultAdapter) Has(name string) (bool, error) {
	return a.vault.Has(name)
}
func (a *vaultAdapter) ExtractReferences(template string) ([]string, error) {
	return a.vault.ExtractReferences(template)
}
func (a *vaultAdapter) ResolveReferences(template string) (string, error) {
	return a.vault.ResolveReferences(template)
}

type authComposeCipher struct{ key []byte }

func (c *authComposeCipher) Encrypt(plaintext string) (string, error) {
	return auth.EncryptSecret(plaintext, c.key)
}
func (c *authComposeCipher) Decrypt(encoded string) (string, error) {
	return auth.DecryptSecret(encoded, c.key)
}

// NewModule builds the demo or live container backend from cfg and wires the
// App Center, pull jobs and Compose stack service (persistence via srv.Store,
// encryption via VANTAGE_DATA_KEY, secrets via srv.Vault).
func NewModule(srv *httpapi.Server) (*Module, error) {
	if srv == nil || srv.Config == nil {
		return nil, errors.New("apps: missing server config")
	}
	cfg := srv.Config
	var backend containers.Backend
	if cfg.Mode == model.ModeDemo {
		backend = containers.NewDemoBackend()
	} else if !cfg.Containers.Enabled {
		backend = containers.NewDisabledBackend()
	} else {
		live, err := containers.NewLiveBackend(containers.LiveOptions{
			Host:          cfg.Containers.Host,
			TimeoutMs:     cfg.Containers.TimeoutMs,
			ResolveHealth: true,
		})
		if err != nil {
			return nil, err
		}
		backend = live
	}
	pulls := containers.NewPullService(backend)
	center := NewAppCenter(backend, CenterConfig{
		Mode:          string(cfg.Mode),
		PluginDir:     cfg.Containers.PluginDir,
		PublicHost:    cfg.Containers.PublicHost,
		DefaultBindIP: cfg.Containers.DefaultBindIP,
	})
	opts := StackOptions{Mode: string(cfg.Mode)}
	if srv.Store != nil {
		opts.Store = &storeKV{store: srv.Store}
	}
	if srv.Vault != nil {
		opts.Secrets = &vaultAdapter{vault: srv.Vault}
	}
	key, err := auth.ParseDataKey(cfg.VantageDataKey)
	if err != nil {
		return nil, err
	}
	if key != nil {
		opts.Cipher = &authComposeCipher{key: key}
	}
	stacks, err := NewStacksService(backend, opts)
	if err != nil {
		return nil, err
	}
	var hub *registry.Client
	if cfg.Containers.Enabled {
		hub, err = registry.New(cfg.Registry.APIURL, time.Duration(cfg.Registry.TimeoutMs)*time.Millisecond, time.Minute)
		if err != nil {
			return nil, fmt.Errorf("apps: registry client: %w", err)
		}
	}
	return &Module{
		Backend:  backend,
		Pulls:    pulls,
		Center:   center,
		Stacks:   stacks,
		Insights: containers.NewInsightsService(backend, stackInsightsProvider{stacks: stacks}),
		Registry: hub,
		srv:      srv,
	}, nil
}

type stackInsightsProvider struct {
	stacks *StacksService
}

func (p stackInsightsProvider) ComposeInsights(ctx context.Context) (containers.ComposeInsightCounts, error) {
	unavailable := containers.ComposeInsightCounts{Available: false}
	if p.stacks == nil {
		return unavailable, nil
	}
	data, err := p.stacks.List(ctx)
	if err != nil {
		return unavailable, err
	}
	if !data.Engine.Available {
		return unavailable, nil
	}
	counts := containers.ComposeInsightCounts{Available: true}
	for _, stack := range data.Stacks {
		switch stack.Status {
		case "running":
			counts.Running++
		case "degraded", "failed":
			counts.Abnormal++
		}
	}
	return counts, nil
}

// Register builds the container/apps/stacks module and mounts every route on the
// core server mux. Call it once after httpapi.Open/Build.
func Register(srv *httpapi.Server) error {
	module, err := NewModule(srv)
	if err != nil {
		return err
	}
	module.Mount(srv)
	return nil
}

type routeHandler func(w http.ResponseWriter, r *http.Request) error

func (m *Module) endpoint(h routeHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r); err != nil {
			httpapi.WriteError(w, err)
		}
	})
}

func requireUser(r *http.Request) (*model.SessionUser, error) {
	user := httpapi.UserFromRequest(r)
	if user == nil {
		return nil, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	return user, nil
}

func forbidden(message string) error {
	return model.NewAppError(403, "FORBIDDEN", message)
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	return httpapi.DecodeJSON(r, dst)
}

func decodeLenientJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return errors.New("校验参数无效。")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

// Mount registers all /api/containers*, /api/images/*, /api/networks*,
// /api/volumes*, /api/apps* and /api/stacks* routes on srv.
func (m *Module) Mount(srv *httpapi.Server) {
	mux := srv.Mux()
	admin := httpapi.RequireRole(model.RoleAdmin)
	operatorOrAdmin := httpapi.RequireRole(model.RoleAdmin, model.RoleOperator)

	// ── Container engine: containers, images, networks, volumes ─────────────
	mux.Handle("GET /api/containers", m.endpoint(m.handleContainers))
	mux.Handle("GET /api/containers/insights", m.endpoint(m.handleContainerInsights))
	mux.Handle("GET /api/containers/{id}/logs", m.endpoint(m.handleContainerLogs))
	mux.Handle("GET /api/containers/{id}/logs/stream", m.endpoint(m.handleContainerLogsStream))
	mux.Handle("POST /api/containers/{id}/update", m.endpoint(m.handleUpdateContainer))
	for _, action := range []string{"start", "stop", "restart"} {
		mux.Handle("POST /api/containers/{id}/"+action, m.endpoint(m.containerActionHandler(action)))
	}
	mux.Handle("DELETE /api/containers/{id}", m.endpoint(m.handleRemoveContainer))

	mux.Handle("DELETE /api/images/{id}", httpapi.RequirePermission(model.PermContainersUnmanagedAdmin)(m.endpoint(m.handleRemoveImage)))
	mux.Handle("POST /api/images/prune", httpapi.RequirePermission(model.PermContainersUnmanagedAdmin)(m.endpoint(m.handlePruneImages)))
	mux.Handle("POST /api/images/pull", admin(m.endpoint(m.handlePullImage)))
	mux.Handle("GET /api/images/pulls", operatorOrAdmin(m.endpoint(m.handleListPulls)))
	mux.Handle("GET /api/images/pulls/{id}", operatorOrAdmin(m.endpoint(m.handleGetPull)))

	mux.Handle("POST /api/networks", httpapi.RequirePermission(model.PermContainersUnmanagedAdmin)(m.endpoint(m.handleCreateNetwork)))
	mux.Handle("DELETE /api/networks/{id}", httpapi.RequirePermission(model.PermContainersUnmanagedAdmin)(m.endpoint(m.handleRemoveNetwork)))
	mux.Handle("POST /api/volumes", httpapi.RequirePermission(model.PermContainersUnmanagedAdmin)(m.endpoint(m.handleCreateVolume)))
	mux.Handle("DELETE /api/volumes/{name}", httpapi.RequirePermission(model.PermContainersUnmanagedAdmin)(m.endpoint(m.handleRemoveVolume)))

	// ── App Center (Docker Store) ───────────────────────────────────────────
	mux.Handle("GET /api/apps", m.endpoint(m.handleGetApps))
	mux.Handle("POST /api/apps/reload", admin(m.endpoint(m.handleReloadApps)))
	mux.Handle("POST /api/apps/install", admin(m.endpoint(m.handleInstallApp)))
	if m.Registry != nil {
		mux.Handle("GET /api/registry/search", m.endpoint(m.handleRegistrySearch))
		mux.Handle("GET /api/registry/repositories/{namespace}/{name}", m.endpoint(m.handleRegistryRepository))
		mux.Handle("POST /api/registry/install", admin(m.endpoint(m.handleRegistryInstall)))
	}
	for _, action := range []string{"start", "stop", "restart"} {
		mux.Handle("POST /api/apps/{id}/"+action, httpapi.RequirePermission(model.PermContainersManagedOperate)(m.endpoint(m.appActionHandler(action))))
	}
	mux.Handle("POST /api/apps/{id}/uninstall", admin(m.endpoint(m.handleUninstallApp)))

	// ── Native Compose stacks ───────────────────────────────────────────────
	mux.Handle("GET /api/stacks", httpapi.RequirePermission(model.PermContainersManagedOperate, model.PermComposeYAMLRead)(m.endpoint(m.handleListStacks)))
	mux.Handle("GET /api/stacks/examples", httpapi.RequirePermission(model.PermContainersManagedOperate)(m.endpoint(m.handleExamples)))
	mux.Handle("POST /api/stacks/validate", httpapi.RequirePermission(model.PermContainersManagedOperate)(m.endpoint(m.handleValidateStack)))
	mux.Handle("POST /api/stacks", httpapi.RequirePermission(model.PermComposeDeploy)(m.endpoint(m.handleDeployStack)))
	for _, action := range []string{"start", "stop", "restart"} {
		mux.Handle("POST /api/stacks/{name}/"+action, httpapi.RequirePermission(model.PermContainersManagedOperate)(m.endpoint(m.stackLifecycleHandler(action))))
	}
	mux.Handle("POST /api/stacks/{name}/redeploy", httpapi.RequirePermission(model.PermComposeDeploy)(m.endpoint(m.handleRedeployStack)))
	mux.Handle("POST /api/stacks/{name}/down", httpapi.RequirePermission(model.PermComposeDeploy)(m.endpoint(m.handleDownStack)))

	// Vault deletion-in-use check hook owned by the core admin secrets endpoints.
	if srv != nil && m.Stacks != nil {
		srv.SecretUsage = m.Stacks.NamesUsingSecret
	}
}

// ── Container handlers ──────────────────────────────────────────────────────

func (m *Module) handleContainers(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	data, err := m.Center.GetContainers(r.Context())
	if err != nil {
		return err
	}
	httpapi.WriteJSON(w, http.StatusOK, containers.DockerDataForUser(data, user))
	return nil
}

func (m *Module) handleContainerInsights(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	if m.Insights == nil {
		return model.NewAppError(503, "DOCKER_UNAVAILABLE", "容器洞察服务不可用。")
	}
	data, err := m.Insights.Get(r.Context())
	if err != nil {
		return err
	}
	httpapi.WriteJSON(w, http.StatusOK, containers.ContainerInsightsForUser(data, user))
	return nil
}

func (m *Module) handleContainerLogs(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	rawTail := ""
	hasTail := false
	if values, ok := r.URL.Query()["tail"]; ok {
		hasTail = true
		if len(values) > 0 {
			rawTail = values[0]
		}
	}
	tail := 200
	if hasTail {
		valid := rawTail != ""
		for _, ch := range rawTail {
			if ch < '0' || ch > '9' {
				valid = false
			}
		}
		if valid {
			parsed, convErr := strconv.Atoi(rawTail)
			if convErr != nil || parsed < 1 || parsed > 500 {
				valid = false
			} else {
				tail = parsed
			}
		}
		if !valid {
			return model.NewAppError(400, "VALIDATION_ERROR", "日志行数 tail 必须在 1–500 之间。")
		}
	}
	reference := r.PathValue("id")
	raw, err := m.Center.GetContainers(r.Context())
	if err != nil {
		return err
	}
	target := containers.FindContainer(raw.Containers, reference)
	if !containers.CanUseContainer(user, target, containers.CapabilityLogs) {
		return forbidden("当前账号没有查看该容器日志的权限。")
	}
	containerRef := reference
	if target != nil {
		containerRef = target.ID
	}
	logs, err := m.Center.Logs(r.Context(), containerRef, tail)
	if err != nil {
		return err
	}
	httpapi.WriteJSON(w, http.StatusOK, logs)
	return nil
}

func (m *Module) handleContainerLogsStream(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	tail := 100
	if rawTail := r.URL.Query().Get("tail"); rawTail != "" {
		if parsed, convErr := strconv.Atoi(rawTail); convErr == nil && parsed >= 1 && parsed <= 500 {
			tail = parsed
		}
	}
	reference := r.PathValue("id")
	raw, err := m.Center.GetContainers(r.Context())
	if err != nil {
		return err
	}
	target := containers.FindContainer(raw.Containers, reference)
	if !containers.CanUseContainer(user, target, containers.CapabilityLogs) {
		return forbidden("当前账号没有查看该容器日志的权限。")
	}
	containerRef := reference
	if target != nil {
		containerRef = target.ID
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		return model.NewAppError(500, "STREAM_UNSUPPORTED", "当前响应通道不支持流式推送。")
	}
	if m.activeLogStreams.Add(1) > maxConcurrentLogStreams {
		m.activeLogStreams.Add(-1)
		return model.NewAppError(429, "TOO_MANY_STREAMS", "实时日志并发连接数已达上限，请先关闭其他日志窗口。")
	}
	defer m.activeLogStreams.Add(-1)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	streamCtx, cancelStream := context.WithCancel(r.Context())
	defer cancelStream()

	var (
		writeMu   sync.Mutex
		lastCheck = time.Now()
	)
	checkAuth := func(force bool) bool {
		if m.srv == nil {
			return true
		}
		if !force && time.Since(lastCheck) < 2*time.Second {
			return true
		}
		lastCheck = time.Now()
		if !m.srv.VerifyRequestAuthStillValid(r) {
			cancelStream()
			return false
		}
		return true
	}

	sendLine := func(line string) error {
		encoded, err := json.Marshal(line)
		if err != nil {
			return nil
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		if !checkAuth(false) {
			return context.Canceled
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", encoded); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	keepaliveDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-keepaliveDone:
				return
			case <-ticker.C:
				ticks++
				writeMu.Lock()
				valid := checkAuth(true)
				if valid && ticks%4 == 0 {
					_, _ = w.Write([]byte(": keepalive\n\n"))
					flusher.Flush()
				}
				writeMu.Unlock()
				if !valid {
					return
				}
			}
		}
	}()
	defer close(keepaliveDone)

	_ = m.Center.StreamLogs(streamCtx, containerRef, tail, sendLine)
	return nil
}

func (m *Module) handleUpdateContainer(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	reference := r.PathValue("id")
	raw, err := m.Center.GetContainers(r.Context())
	if err != nil {
		return err
	}
	target := containers.FindContainer(raw.Containers, reference)
	if !containers.CanUseContainer(user, target, containers.CapabilityDelete) {
		return forbidden("当前账号没有更新并重建该容器的权限。")
	}
	containerRef := reference
	targetName := reference
	if target != nil {
		containerRef = target.ID
		targetName = target.Name
	}
	updated, err := m.Center.UpdateContainer(r.Context(), containerRef)
	if err != nil {
		m.srv.AuditResult(r, "containers.update", targetName, "更新镜像并重建容器失败："+err.Error(), "failure")
		return err
	}
	m.srv.Audit(r, "containers.update", updated.Name, fmt.Sprintf("拉取最新镜像 %s 并重建容器完成", updated.Image))
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"container": updated})
	return nil
}

func (m *Module) containerActionHandler(action string) routeHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		user, err := requireUser(r)
		if err != nil {
			return err
		}
		reference := r.PathValue("id")
		raw, err := m.Center.GetContainers(r.Context())
		if err != nil {
			return err
		}
		target := containers.FindContainer(raw.Containers, reference)
		if !containers.CanUseContainer(user, target, containers.CapabilityOperate) {
			return forbidden("当前账号没有执行此容器操作的权限。")
		}
		containerRef := reference
		if target != nil {
			containerRef = target.ID
		}
		container, err := m.Center.ContainerAction(r.Context(), containerRef, action)
		if err != nil {
			return err
		}
		m.audit(r, "container."+action, container.Name, container.Image+" · "+container.StatusText)
		httpapi.WriteJSON(w, http.StatusOK, containers.ContainerForUser(container, user))
		return nil
	}
}

func (m *Module) handleRemoveContainer(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	reference := r.PathValue("id")
	raw, err := m.Center.GetContainers(r.Context())
	if err != nil {
		return err
	}
	target := containers.FindContainer(raw.Containers, reference)
	if !containers.CanUseContainer(user, target, containers.CapabilityDelete) {
		return forbidden("当前账号没有删除该容器操作的权限。")
	}
	var body struct {
		RemoveVolumes bool `json:"removeVolumes"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		return err
	}
	containerRef := reference
	if target != nil {
		containerRef = target.ID
	}
	removed, err := m.Center.RemoveContainer(r.Context(), containerRef, body.RemoveVolumes)
	if err != nil {
		return err
	}
	detail := "保留存储卷"
	if body.RemoveVolumes {
		detail = "同时删除匿名/命名卷（由引擎决定）"
	}
	m.audit(r, "container.removed", removed.Name, detail)
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": removed.ID, "name": removed.Name})
	return nil
}

func shortImageIdentifier(id string) string {
	trimmed := strings.TrimPrefix(id, "sha256:")
	if len(trimmed) > 12 {
		return trimmed[:12]
	}
	return trimmed
}

func (m *Module) handleRemoveImage(w http.ResponseWriter, r *http.Request) error {
	removed, err := m.Center.RemoveImage(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	target := shortImageIdentifier(removed.ID)
	if len(removed.Tags) > 0 {
		target = removed.Tags[0]
	}
	m.audit(r, "image.removed", target, "删除未使用镜像")
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": removed.ID, "tags": nonNilStringsList(removed.Tags)})
	return nil
}

func nonNilStringsList(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (m *Module) handlePruneImages(w http.ResponseWriter, r *http.Request) error {
	result, err := m.Center.PruneImages(r.Context())
	if err != nil {
		return err
	}
	m.audit(r, "image.pruned", "悬空镜像清理", fmt.Sprintf("移除 %d 个，回收 %d 字节", result.Removed, result.ReclaimedBytes))
	httpapi.WriteJSON(w, http.StatusOK, result)
	return nil
}

func (m *Module) handlePullImage(w http.ResponseWriter, r *http.Request) error {
	var input containers.PullInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	job, err := m.Pulls.Start(r.Context(), input)
	if err != nil {
		return err
	}
	mode := "真实拉取"
	if job.Simulated {
		mode = "演示模拟拉取"
	}
	m.audit(r, "image.pull.started", job.Reference, fmt.Sprintf("%s · job=%s", mode, job.ID))
	httpapi.WriteJSON(w, http.StatusAccepted, job)
	return nil
}

func (m *Module) handleListPulls(w http.ResponseWriter, _ *http.Request) error {
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"jobs": m.Pulls.List()})
	return nil
}

func (m *Module) handleGetPull(w http.ResponseWriter, r *http.Request) error {
	job, err := m.Pulls.Get(r.PathValue("id"))
	if err != nil {
		return err
	}
	httpapi.WriteJSON(w, http.StatusOK, job)
	return nil
}

func (m *Module) handleCreateNetwork(w http.ResponseWriter, r *http.Request) error {
	var input NetworkInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	network, err := m.Center.CreateNetwork(r.Context(), input)
	if err != nil {
		return err
	}
	subnet := "自动子网"
	if network.Subnet != nil && *network.Subnet != "" {
		subnet = *network.Subnet
	}
	m.audit(r, "network.created", network.Name, network.Driver+" · "+subnet)
	httpapi.WriteJSON(w, http.StatusOK, network)
	return nil
}

func (m *Module) handleRemoveNetwork(w http.ResponseWriter, r *http.Request) error {
	removed, err := m.Center.RemoveNetwork(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	m.audit(r, "network.removed", removed.Name, "")
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": removed.ID, "name": removed.Name})
	return nil
}

func (m *Module) handleCreateVolume(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	var input VolumeInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	volume, err := m.Center.CreateVolume(r.Context(), input)
	if err != nil {
		return err
	}
	m.audit(r, "volume.created", volume.Name, "")
	if user.Role != model.RoleAdmin {
		volume.Mountpoint = nil
	}
	httpapi.WriteJSON(w, http.StatusOK, volume)
	return nil
}

func (m *Module) handleRemoveVolume(w http.ResponseWriter, r *http.Request) error {
	removed, err := m.Center.RemoveVolume(r.Context(), r.PathValue("name"))
	if err != nil {
		return err
	}
	m.audit(r, "volume.removed", removed.Name, "")
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "name": removed.Name})
	return nil
}

// ── App Center handlers ─────────────────────────────────────────────────────

func (m *Module) handleGetApps(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	center, err := m.Center.GetCenter(r.Context())
	if err != nil {
		return err
	}
	if user.Role != model.RoleAdmin {
		center.Engine.Endpoint = ""
	}
	if center.Catalog == nil {
		center.Catalog = []containers.AppTemplateStatus{}
	}
	if center.Installed == nil {
		center.Installed = []containers.InstalledApp{}
	}
	if center.PluginErrors == nil {
		center.PluginErrors = []containers.PluginError{}
	}
	httpapi.WriteJSON(w, http.StatusOK, center)
	return nil
}

func (m *Module) handleReloadApps(w http.ResponseWriter, r *http.Request) error {
	result := m.Center.ReloadCatalog()
	m.audit(r, "apps.catalog.reloaded", "声明式插件目录", fmt.Sprintf("已加载 %d 个模板，%d 个无效清单", result.Loaded, len(result.Errors)))
	httpapi.WriteJSON(w, http.StatusOK, result)
	return nil
}

func (m *Module) handleInstallApp(w http.ResponseWriter, r *http.Request) error {
	var input InstallInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	installed, err := m.Center.Install(r.Context(), input)
	if err != nil {
		return err
	}
	portTexts := make([]string, 0, len(installed.Ports))
	for _, port := range installed.Ports {
		portTexts = append(portTexts, fmt.Sprintf("%d/%s", port.HostPort, port.Protocol))
	}
	m.audit(r, "app.installed", fmt.Sprintf("%s@%s", installed.Name, installed.ID), fmt.Sprintf("%s · 端口 %s", installed.Image, strings.Join(portTexts, ", ")))
	httpapi.WriteJSON(w, http.StatusOK, installed)
	return nil
}

func (m *Module) appActionHandler(action string) routeHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		appItem, err := m.Center.AppAction(r.Context(), r.PathValue("id"), action)
		if err != nil {
			return err
		}
		m.audit(r, "app."+action, fmt.Sprintf("%s@%s", appItem.Name, appItem.ID), appItem.StatusText)
		httpapi.WriteJSON(w, http.StatusOK, appItem)
		return nil
	}
}

func (m *Module) handleUninstallApp(w http.ResponseWriter, r *http.Request) error {
	var body struct {
		RemoveVolumes bool `json:"removeVolumes"`
	}
	if err := decodeOptionalJSON(r, &body); err != nil {
		return err
	}
	result, err := m.Center.Uninstall(r.Context(), r.PathValue("id"), body.RemoveVolumes)
	if err != nil {
		return err
	}
	detail := "卸载并保留数据卷"
	if result.VolumesRemoved {
		detail = "卸载并删除应用命名卷"
	}
	m.audit(r, "app.uninstalled", fmt.Sprintf("%s@%s", result.Removed.Name, result.Removed.ID), detail)
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": result.Removed, "volumesRemoved": result.VolumesRemoved})
	return nil
}

// ── Stacks handlers ─────────────────────────────────────────────────────────

func (m *Module) handleListStacks(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	data, err := m.Stacks.List(r.Context())
	if err != nil {
		return err
	}
	if data.Stacks == nil {
		data.Stacks = []containers.ComposeStack{}
	}
	httpapi.WriteJSON(w, http.StatusOK, containers.SanitizeStackDataForUser(data, user))
	return nil
}

func (m *Module) handleExamples(w http.ResponseWriter, _ *http.Request) error {
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"examples": Examples()})
	return nil
}

func (m *Module) handleValidateStack(w http.ResponseWriter, r *http.Request) error {
	var input ValidateInput
	if err := decodeLenientJSON(r, &input); err != nil {
		httpapi.WriteJSON(w, http.StatusOK, compose.InvalidValidation("校验参数无效。"))
		return nil
	}
	httpapi.WriteJSON(w, http.StatusOK, m.Stacks.Validate(input))
	return nil
}

func (m *Module) handleDeployStack(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	var input DeployInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	stack, err := m.Stacks.Deploy(r.Context(), input)
	if err != nil {
		return err
	}
	m.audit(r, "stack.deployed", stack.Name, fmt.Sprintf("%d 个服务 · 网络 %d · 命名卷 %d", stack.TotalCount, len(stack.Networks), len(stack.Volumes)))
	httpapi.WriteJSON(w, http.StatusCreated, containers.SanitizeStackForUser(stack, user))
	return nil
}

func (m *Module) stackLifecycleHandler(action string) routeHandler {
	return func(w http.ResponseWriter, r *http.Request) error {
		user, err := requireUser(r)
		if err != nil {
			return err
		}
		stack, err := m.Stacks.Lifecycle(r.Context(), r.PathValue("name"), action)
		if err != nil {
			return err
		}
		m.audit(r, "stack."+action, stack.Name, fmt.Sprintf("%d/%d 个服务运行中", stack.RunningCount, stack.TotalCount))
		httpapi.WriteJSON(w, http.StatusOK, containers.SanitizeStackForUser(stack, user))
		return nil
	}
}

func (m *Module) handleRedeployStack(w http.ResponseWriter, r *http.Request) error {
	user, err := requireUser(r)
	if err != nil {
		return err
	}
	var input RedeployInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	stack, err := m.Stacks.Redeploy(r.Context(), r.PathValue("name"), input)
	if err != nil {
		return err
	}
	m.audit(r, "stack.redeployed", stack.Name, fmt.Sprintf("%d 个服务 · 保留命名数据卷", stack.TotalCount))
	httpapi.WriteJSON(w, http.StatusOK, containers.SanitizeStackForUser(stack, user))
	return nil
}

func (m *Module) handleDownStack(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	var input DownInput
	if err := decodeOptionalJSON(r, &input); err != nil {
		return err
	}
	result, err := m.Stacks.Down(r.Context(), name, input)
	if err != nil {
		return err
	}
	detail := "已移除容器与网络，保留命名卷"
	if len(result.VolumesRemoved) > 0 {
		detail = "已删除命名卷：" + strings.Join(result.VolumesRemoved, ", ")
	}
	m.audit(r, "stack.down", result.Name, detail)
	httpapi.WriteJSON(w, http.StatusOK, result)
	return nil
}
