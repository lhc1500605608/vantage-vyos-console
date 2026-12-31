package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"vantage/internal/changes"
	"vantage/internal/clienthistory"
	"vantage/internal/hostfacts"
	"vantage/internal/httpapi"
	"vantage/internal/model"
	"vantage/internal/store"
	"vantage/internal/telemetry"
)

// DefaultGuardAPISocket is guardd's restricted API socket. In live mode all
// apply/confirm/rollback operations are submitted through it unless
// VANTAGE_GUARD_SOCKET points elsewhere (or is set to "direct"/"off" to fall
// back to the plain VyOS HTTP API without a watchdog).
const DefaultGuardAPISocket = "/run/vantage/guardd-api.sock"

const maxChangeBody = 1 << 20

// Module owns the router, change-engine and telemetry services registered on an
// httpapi.Server. Call Register for the simple path, or NewModule + Mount when
// the caller also needs Close for orderly shutdown.
type Module struct {
	srv       *httpapi.Server
	router    Service
	changes   *changes.Service
	telemetry *telemetry.Service
	policies  *clientPolicyEngine
	history   *clienthistory.Service
}

// Register builds the router/change/telemetry services from srv's config and
// store and mounts all of their routes on srv's mux: overview/interfaces/routes/
// wan/firewall/nat/clients/dhcp/security/system/config-runnning/search/wireguard,
// security event resolution, /api/changes*, /api/audit/* and /api/ingest/flows.
// It must be called exactly once per server (telemetry routes are mounted here).
func Register(srv *httpapi.Server) error {
	mod, err := NewModule(srv)
	if err != nil {
		return err
	}
	mod.Mount(srv)
	return nil
}

// NewModule builds (but does not mount) the module services.
func NewModule(srv *httpapi.Server) (*Module, error) {
	if srv == nil || srv.Config == nil || srv.Store == nil {
		return nil, errors.New("router: server, config and store are required")
	}
	cfg := srv.Config
	db := srv.Store.DB()
	if db == nil {
		return nil, errors.New("router: store has no database handle")
	}

	tel := telemetry.New(db, telemetry.ConfigFromCore(cfg))
	startCtx, cancelStart := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStart()
	if err := tel.Start(startCtx); err != nil {
		return nil, fmt.Errorf("router: start telemetry: %w", err)
	}

	httpIngest := cfg.IngestToken != ""

	var rs Service
	var liveService *LiveService
	if cfg.Mode == model.ModeLive {
		live, err := NewLiveService(LiveOptions{
			APIURL: cfg.Vyos.APIURL, APIKey: cfg.Vyos.APIKey,
			TLSInsecure: cfg.Vyos.TLSInsecure, AllowHTTP: cfg.Vyos.AllowHTTP, TimeoutMs: cfg.Vyos.TimeoutMs,
			Version: cfg.Vyos.Version, Site: cfg.Vyos.Site,
			ConfirmSeconds: cfg.ConfirmSeconds, NetflowPort: cfg.Netflow.Port, HTTPIngest: httpIngest,
			Telemetry: tel, DB: db, Guard: guardClientFromEnv(), Secrets: vaultSecretStore(srv),
			// Read-only local host observation (iproute2/procfs/sysfs/Kea
			// leases/systemctl) for runtime interfaces, routes, health, leases
			// and endpoints. Bounded and cached inside LiveService.
			// VyOS normally runs sshd as the templated ssh@default.service instance.
			Facts: hostfacts.New(hostfacts.Options{ServiceUnits: append(append([]string(nil), hostfacts.DefaultServiceUnits...), "ssh@default.service")}),
		})
		if err != nil {
			_ = tel.Close()
			return nil, fmt.Errorf("router: live router: %w", err)
		}
		rs = live
		liveService = live
	} else {
		demo, err := NewDemoService(db, DemoOptions{
			Telemetry: tel, ConfirmSeconds: cfg.ConfirmSeconds,
			NetflowPort: cfg.Netflow.Port, HTTPIngest: httpIngest,
		})
		if err != nil {
			_ = tel.Close()
			return nil, fmt.Errorf("router: demo router: %w", err)
		}
		rs = demo
	}

	trail := srv.Trail
	if trail == nil {
		trail = store.NewAuditTrail(db)
	}
	audit := changes.AuditSinkFunc(func(ctx context.Context, entry changes.AuditEntry) {
		_ = trail.Log(store.AuditEntry{
			ActorID: entry.ActorID, ActorName: entry.ActorName, Action: entry.Action, Target: entry.Target,
			Result: entry.Result, Detail: entry.Detail, IP: entry.IP,
		})
	})
	changeSvc := changes.NewService(db, rs, changes.Options{ConfirmSeconds: cfg.ConfirmSeconds, Audit: audit})
	initCtx, cancelInit := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelInit()
	if err := changeSvc.Initialize(initCtx); err != nil {
		_ = tel.Close()
		return nil, fmt.Errorf("router: initialize changes: %w", err)
	}

	policyEngine, err := newClientPolicyEngine(db, liveService, changeSvc, trail)
	if err != nil {
		_ = tel.Close()
		return nil, fmt.Errorf("router: initialize client policies: %w", err)
	}
	historySvc, err := clienthistory.New(db, func(ctx context.Context) (clienthistory.Sample, error) {
		data, err := rs.Clients(ctx)
		if err != nil {
			return clienthistory.Sample{}, err
		}
		sample := clienthistory.Sample{At: time.Now(), Clients: []clienthistory.ObservedClient{}}
		if data == nil {
			return sample, nil
		}
		sample.Available = data.Mode != changes.ModeLive || data.NeighborDataAvailable || data.LeaseDataAvailable
		for _, client := range data.Clients {
			if !client.Online || strings.TrimSpace(client.ID) == "" {
				continue
			}
			observed := clienthistory.ObservedClient{ID: client.ID, Name: client.Name, IP: client.IP, MAC: client.Mac, Online: true}
			if client.Interface != nil {
				observed.Interface = *client.Interface
			}
			sample.Clients = append(sample.Clients, observed)
		}
		return sample, nil
	}, clienthistory.Options{})
	if err != nil {
		policyEngine.Close()
		_ = tel.Close()
		return nil, fmt.Errorf("router: initialize client history: %w", err)
	}
	if err := historySvc.Register(srv); err != nil {
		historySvc.Stop()
		policyEngine.Close()
		_ = tel.Close()
		return nil, fmt.Errorf("router: register client history: %w", err)
	}
	policyEngine.start(context.Background())
	historySvc.Start(context.Background())
	return &Module{srv: srv, router: rs, changes: changeSvc, telemetry: tel, policies: policyEngine, history: historySvc}, nil
}

func vaultSecretStore(srv *httpapi.Server) SecretStore {
	if srv == nil || srv.Vault == nil || !srv.Vault.Available() {
		return nil
	}
	return srv.Vault
}

func guardClientFromEnv() GuardClient {
	socket := strings.TrimSpace(os.Getenv("VANTAGE_GUARD_SOCKET"))
	if socket == "" {
		socket = DefaultGuardAPISocket
	}
	switch strings.ToLower(socket) {
	case "off", "none", "disabled", "direct":
		return nil
	}
	return &SocketGuardClient{Socket: socket}
}

// Mount registers every route on the server's mux.
func (m *Module) Mount(srv *httpapi.Server) {
	srv.ClientDirectory = m.clientDirectory
	m.telemetry.Register(srv)
	m.registerClientPolicyRoutes()
	m.registerDHCPImportRoutes()

	srv.HandleFunc("GET /api/overview", m.handleOverview)
	srv.HandleFunc("GET /api/interfaces", m.handleInterfaces)
	srv.HandleFunc("GET /api/routes", m.handleRoutes)
	srv.HandleFunc("GET /api/wan", m.handleWan)
	srv.HandleFunc("GET /api/firewall", m.handleFirewall)
	srv.HandleFunc("GET /api/nat", m.handleNat)
	srv.HandleFunc("GET /api/clients", m.handleClients)
	srv.HandleFunc("GET /api/dhcp", m.handleDHCP)
	srv.HandleFunc("GET /api/security", m.handleSecurity)
	srv.HandleFunc("GET /api/audit/conntrack", m.handleConntrack)
	srv.HandleFunc("GET /api/system", m.handleSystem)
	srv.HandleFunc("GET /api/config/running", httpapi.WrapRole(m.handleConfigRunning, model.RoleAdmin))
	srv.HandleFunc("GET /api/search", m.handleSearch)
	srv.HandleFunc("GET /api/vpn/wireguard", m.handleWireGuard)
	srv.HandleFunc("POST /api/security/events/{id}/resolve", httpapi.WrapRole(m.handleResolveEvent, model.RoleAdmin, model.RoleOperator))

	srv.HandleFunc("GET /api/changes", m.handleChangesState)
	srv.HandleFunc("POST /api/changes", httpapi.WrapRole(m.handleStageChange, model.RoleAdmin, model.RoleOperator))
	srv.HandleFunc("POST /api/changes/{id}/apply", httpapi.WrapPermission(m.handleApplyChange, model.PermChangesApply))
	srv.HandleFunc("POST /api/changes/{id}/confirm", httpapi.WrapPermission(m.handleConfirmChange, model.PermChangesApply))
	srv.HandleFunc("POST /api/changes/{id}/discard", httpapi.WrapRole(m.handleDiscardChange, model.RoleAdmin, model.RoleOperator))
}

// clientDirectory exposes discovered clients to sibling modules (e.g. Wake-on-LAN target
// binding) without coupling them to the router Service interface.
func (m *Module) clientDirectory(ctx context.Context) ([]httpapi.ClientIdentity, error) {
	data, err := m.router.Clients(ctx)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return []httpapi.ClientIdentity{}, nil
	}
	clients := make([]httpapi.ClientIdentity, 0, len(data.Clients))
	for _, client := range data.Clients {
		name := client.Name
		if name == "" && client.Hostname != nil {
			name = *client.Hostname
		}
		if name == "" {
			name = client.IP
		}
		interfaceName := ""
		if client.Interface != nil {
			interfaceName = *client.Interface
		}
		clients = append(clients, httpapi.ClientIdentity{ID: client.ID, Name: name, MAC: client.Mac, IP: client.IP, Interface: interfaceName})
	}
	return clients, nil
}

// Close stops the change confirmation timers and telemetry background work.
func (m *Module) Close() error {
	if m == nil {
		return nil
	}
	if m.history != nil {
		m.history.Stop()
	}
	if m.policies != nil {
		m.policies.Close()
	}
	if m.changes != nil {
		m.changes.Close()
	}
	if m.telemetry != nil {
		return m.telemetry.Close()
	}
	return nil
}

// Router exposes the underlying router service (used by tests and integrators).
func (m *Module) Router() Service { return m.router }

// Changes exposes the underlying change engine.
func (m *Module) Changes() *changes.Service { return m.changes }

// fail writes err in the standard error envelope, translating the changes
// package's typed errors into the core model.
func fail(w http.ResponseWriter, err error) {
	var appErr *changes.AppError
	if errors.As(err, &appErr) {
		httpapi.WriteError(w, &model.AppError{Status: appErr.Status, Code: appErr.Code, Message: appErr.Message, Details: appErr.Details})
		return
	}
	httpapi.WriteError(w, err)
}

func actorFrom(user *model.SessionUser) changes.Actor {
	return changes.Actor{ID: user.ID, DisplayName: user.DisplayName, Role: string(user.Role)}
}

func (m *Module) requestIP(r *http.Request) string {
	return httpapi.RequestIP(r, m.srv.Config.TrustProxy)
}

func (m *Module) handleOverview(w http.ResponseWriter, r *http.Request) {
	rangeStr := "24h"
	if r.URL.Query().Get("range") == "1h" {
		rangeStr = "1h"
	}
	data, err := m.router.Overview(r.Context(), rangeStr)
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Interfaces(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleRoutes(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Routes(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleWan(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Wan(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleFirewall(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Firewall(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleNat(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Nat(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleClients(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Clients(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleDHCP(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.DHCP(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleSecurity(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Security(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleConntrack(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.Conntrack(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleSystem(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.System(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleConfigRunning(w http.ResponseWriter, r *http.Request) {
	text, err := m.router.ConfigText(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	m.srv.Audit(r, "config.snapshot.read", "运行配置脱敏快照", fmt.Sprintf("读取 %d 行脱敏配置", len(strings.Split(text, "\n"))))
	httpapi.WriteJSON(w, http.StatusOK, map[string]string{"text": text})
}

func (m *Module) handleSearch(w http.ResponseWriter, r *http.Request) {
	query := truncateRunes(strings.TrimSpace(r.URL.Query().Get("q")), 80)
	if query == "" {
		httpapi.WriteJSON(w, http.StatusOK, &SearchResults{Clients: []SearchClient{}, Rules: []SearchRule{}, Routes: []SearchRoute{}, Flows: []SearchFlow{}})
		return
	}
	data, err := m.router.Search(r.Context(), query)
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleWireGuard(w http.ResponseWriter, r *http.Request) {
	data, err := m.router.WireGuard(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, data)
}

func (m *Module) handleResolveEvent(w http.ResponseWriter, r *http.Request) {
	user := httpapi.UserFromRequest(r)
	if user == nil {
		fail(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
		return
	}
	var body struct {
		Resolved *bool `json:"resolved"`
	}
	if err := httpapi.DecodeJSON(r, &body); err != nil {
		fail(w, err)
		return
	}
	if body.Resolved == nil {
		fail(w, changes.NewAppError(400, "VALIDATION_ERROR", "请提供 resolved 布尔值。"))
		return
	}
	eventID := r.PathValue("id")
	if err := m.router.ResolveEvent(r.Context(), eventID, *body.Resolved); err != nil {
		fail(w, err)
		return
	}
	detail := "重新打开事件"
	if *body.Resolved {
		detail = "标记为已处理"
	}
	m.srv.Audit(r, "security.event.resolved", eventID, detail)
	httpapi.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (m *Module) handleChangesState(w http.ResponseWriter, r *http.Request) {
	state, err := m.changes.State(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, state)
}

func readBodyLimited(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxChangeBody+1))
	if err != nil {
		return nil, changes.NewAppError(400, "INVALID_REQUEST", "请求体或内容编码无效。")
	}
	if len(raw) > maxChangeBody {
		return nil, changes.NewAppError(413, "PAYLOAD_TOO_LARGE", "请求体超过大小限制。")
	}
	return raw, nil
}

func (m *Module) handleStageChange(w http.ResponseWriter, r *http.Request) {
	user := httpapi.UserFromRequest(r)
	if user == nil {
		fail(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
		return
	}
	raw, err := readBodyLimited(r)
	if err != nil {
		fail(w, err)
		return
	}
	record, err := m.changes.Stage(r.Context(), json.RawMessage(raw), actorFrom(user), m.requestIP(r))
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, struct {
		Change *changes.ChangeRecord `json:"change"`
	}{Change: record})
}

// verifyApplyProof enforces Node's high-risk apply gate: accounts with MFA
// enabled must supply a fresh TOTP code or a single-use passkey action token.
func (m *Module) verifyApplyProof(w http.ResponseWriter, r *http.Request, user *model.SessionUser) bool {
	if !user.MfaEnabled {
		return true
	}
	raw, err := readBodyLimited(r)
	if err != nil {
		fail(w, err)
		return false
	}
	var body struct {
		TOTPCode     string `json:"totpCode"`
		PasskeyToken string `json:"passkeyToken"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			fail(w, model.NewAppError(400, "INVALID_JSON", "请求体不是有效的 JSON。"))
			return false
		}
	}
	totp := strings.TrimSpace(body.TOTPCode)
	passkey := strings.TrimSpace(body.PasskeyToken)
	if totp == "" && passkey == "" {
		fail(w, model.NewAppError(403, "MFA_REQUIRED", "此高风险操作需要身份验证器动态码。", map[string]any{"mfaRequired": true}))
		return false
	}
	now := time.Now().UnixMilli()
	if totp != "" {
		if _, err := m.srv.MFA.VerifyForAction(user.ID, totp, now); err != nil {
			fail(w, err)
			return false
		}
		return true
	}
	if !m.srv.WebAuthn.ConsumeActionToken(passkey, user.ID, "changes.apply", now) {
		fail(w, model.NewAppError(400, "MFA_PASSKEY_INVALID", "通行密钥验证已失效或已使用，请重新验证。"))
		return false
	}
	return true
}

func (m *Module) handleApplyChange(w http.ResponseWriter, r *http.Request) {
	user := httpapi.UserFromRequest(r)
	if user == nil {
		fail(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
		return
	}
	if !m.verifyApplyProof(w, r, user) {
		return
	}
	record, err := m.changes.Apply(r.Context(), r.PathValue("id"), actorFrom(user), m.requestIP(r))
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, struct {
		Change *changes.ChangeRecord `json:"change"`
	}{Change: record})
}

func (m *Module) handleConfirmChange(w http.ResponseWriter, r *http.Request) {
	user := httpapi.UserFromRequest(r)
	if user == nil {
		fail(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
		return
	}
	result, err := m.changes.Confirm(r.Context(), r.PathValue("id"), actorFrom(user), m.requestIP(r))
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, result)
}

func (m *Module) handleDiscardChange(w http.ResponseWriter, r *http.Request) {
	user := httpapi.UserFromRequest(r)
	if user == nil {
		fail(w, model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。"))
		return
	}
	id := r.PathValue("id")
	state, err := m.changes.State(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	actor := actorFrom(user)
	for i := range state.Staged {
		if state.Staged[i].ID == id && !m.changes.CanDiscard(&state.Staged[i], actor) {
			fail(w, model.NewAppError(403, "FORBIDDEN", "只能放弃由自己暂存的更改。"))
			return
		}
	}
	record, err := m.changes.Discard(r.Context(), id, actor, m.requestIP(r))
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, struct {
		Change *changes.ChangeRecord `json:"change"`
	}{Change: record})
}
