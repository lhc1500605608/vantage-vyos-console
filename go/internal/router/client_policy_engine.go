package router

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vantage/internal/changes"
	"vantage/internal/store"
)

const clientPolicyTick = 10 * time.Second

type clientPolicyEngine struct {
	db       *sql.DB
	live     *LiveService
	changes  *changes.Service
	audit    *store.AuditTrail
	now      func() time.Time
	interval time.Duration

	wake   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
}

func newClientPolicyEngine(db *sql.DB, live *LiveService, changeSvc *changes.Service, audit *store.AuditTrail) (*clientPolicyEngine, error) {
	if db == nil {
		return nil, errors.New("client policy engine requires database")
	}
	if err := ensureClientPolicySchema(db); err != nil {
		return nil, fmt.Errorf("client policy schema: %w", err)
	}
	e := &clientPolicyEngine{db: db, live: live, changes: changeSvc, audit: audit, now: time.Now, interval: clientPolicyTick, wake: make(chan struct{}, 1)}
	return e, nil
}

func (e *clientPolicyEngine) start(parent context.Context) {
	if e == nil {
		return
	}
	e.ctx, e.cancel = context.WithCancel(parent)
	e.wg.Add(1)
	go e.loop()
}

func (e *clientPolicyEngine) Close() {
	if e == nil || e.cancel == nil {
		return
	}
	e.cancel()
	e.wg.Wait()
}

func (e *clientPolicyEngine) notify() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *clientPolicyEngine) loop() {
	defer e.wg.Done()
	e.runOnce()
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.wake:
		case <-ticker.C:
		}
		e.runOnce()
	}
}

func (e *clientPolicyEngine) runOnce() {
	if e.ctx == nil || e.ctx.Err() != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(e.ctx, 120*time.Second)
	defer cancel()
	_ = e.reconcile(ctx)
}

type policyQoSClass struct {
	ClientID    string `json:"clientId"`
	Direction   string `json:"direction"`
	RateKbps    int    `json:"rateKbps"`
	Target      string `json:"target"`
	AddressNode string `json:"addressNode"`
	ClassID     int    `json:"classId"`
}

type policyQoSDesired struct {
	Interface string
	Policy    string
	Classes   []policyQoSClass
}

type policyOutcome struct {
	wantedRate     bool
	rateApplied    bool
	blocked        bool
	scheduleActive bool
	errors         []string
	waits          []string
}

type policyPlan struct {
	ops          []changes.VyosOp
	qosSignature string
	qosChanged   bool
	outcomes     map[string]*policyOutcome
	desiredByID  map[string]ClientPolicy
}

func policyHasPrefix(s, prefix string) bool { return strings.HasPrefix(s, prefix) }

func (e *clientPolicyEngine) reconcile(ctx context.Context) error {
	now := e.now()
	policies, err := loadClientPolicies(ctx, e.db, true)
	if err != nil {
		return err
	}
	if len(policies) == 0 {
		return nil
	}
	// Never interleave automation with a user's pending guardd transaction.
	if e.changes != nil {
		if state, err := e.changes.State(ctx); err == nil && state.PendingConfirm != nil {
			e.markAttempt(ctx, now, "等待其他变更确认")
			return nil
		}
	}
	if e.live == nil || e.live.backend == nil {
		e.markAttempt(ctx, now, "未连接路由器写入通道")
		return nil
	}
	raw, err := e.live.readConfig(ctx)
	if err != nil {
		e.markAttempt(ctx, now, sanitizePolicyError(err))
		return err
	}
	clientData, err := e.live.Clients(ctx)
	if err != nil {
		e.markAttempt(ctx, now, sanitizePolicyError(err))
		return err
	}
	wan, err := e.live.Wan(ctx)
	if err != nil {
		e.markAttempt(ctx, now, sanitizePolicyError(err))
		return err
	}
	chains, _ := parseFirewall(raw)
	qosRaw := configMapValue(raw, "qos")
	reserved := []int{}
	if e.changes != nil {
		reserved = e.changes.ReservedFirewallRuleIDs(ctx)
	}
	storedSignature, _, _ := loadQoSSignature(ctx, e.db)
	plan := e.buildPlan(policies, raw, chains, qosRaw, clientData, wan, reserved, now, storedSignature)

	applyErr := error(nil)
	if len(plan.ops) > 0 {
		applyErr = e.applyOps(ctx, plan.ops)
	}
	if applyErr == nil {
		if plan.qosChanged {
			success := now.UnixMilli()
			_ = saveQoSState(ctx, e.db, plan.qosSignature, success, "", &success)
		}
		e.storeOutcomes(ctx, policies, plan, nil, now)
	} else {
		if plan.qosChanged {
			_ = saveQoSState(ctx, e.db, "", now.UnixMilli(), sanitizePolicyError(applyErr), nil)
		}
		e.storeOutcomes(ctx, policies, plan, applyErr, now)
		if e.audit != nil {
			_ = e.audit.Log(store.AuditEntry{ActorName: "Vantage 策略引擎", Action: "client.policy.apply", Target: "终端策略", Result: "failure", Detail: sanitizePolicyError(applyErr)})
		}
		return applyErr
	}
	if len(plan.ops) > 0 && e.audit != nil {
		qosCount, blockCount := 0, 0
		for _, p := range plan.outcomes {
			if p.rateApplied {
				qosCount++
			}
			if p.blocked {
				blockCount++
			}
		}
		_ = e.audit.Log(store.AuditEntry{ActorName: "Vantage 策略引擎", Action: "client.policy.apply", Target: "终端策略", Result: "success", Detail: fmt.Sprintf("限速生效 %d 台，时段断网生效 %d 台", qosCount, blockCount)})
	}
	return nil
}

func (e *clientPolicyEngine) markAttempt(ctx context.Context, now time.Time, message string) {
	_, _ = e.db.ExecContext(ctx, `UPDATE client_policies SET last_sync_at=?, last_status='pending', last_error=? WHERE desired=1 AND last_status <> 'synced'`, now.UnixMilli(), message)
}

func (e *clientPolicyEngine) storeOutcomes(ctx context.Context, policies []ClientPolicy, plan *policyPlan, applyErr error, now time.Time) {
	at := now.UnixMilli()
	for i := range policies {
		p := &policies[i]
		o := plan.outcomes[p.ClientID]
		if o == nil {
			continue
		}
		if !p.desired {
			if applyErr == nil {
				_, _ = e.db.ExecContext(ctx, `DELETE FROM client_policies WHERE client_id=? AND desired=0`, p.ClientID)
			}
			continue
		}
		p.lastSyncAt = at
		if applyErr != nil {
			p.lastStatus, p.lastError = "error", sanitizePolicyError(applyErr)
			// Keep previously confirmed flags: guardd rolls back failed commits.
			_ = savePolicyRuntime(ctx, e.db, *p)
			continue
		}
		p.blockedNow = o.blocked
		p.rateApplied = o.rateApplied
		p.lastError = ""
		if len(o.errors) > 0 {
			p.lastStatus, p.lastError = "error", strings.Join(uniquePolicyMessages(o.errors), "；")
		} else if len(o.waits) > 0 {
			p.lastStatus, p.lastError = "waiting", strings.Join(uniquePolicyMessages(o.waits), "；")
		} else {
			p.lastStatus = "synced"
			p.lastSuccessAt = at
		}
		_ = savePolicyRuntime(ctx, e.db, *p)
	}
}

func uniquePolicyMessages(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range items {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (e *clientPolicyEngine) applyOps(ctx context.Context, ops []changes.VyosOp) error {
	if len(ops) > 512 {
		return errors.New("策略操作数超过单次提交上限，请减少同时启用的终端数")
	}
	rawOps := opsToVyosChanges(ops)
	summary := fmt.Sprintf("Vantage client policy sync (%d operations)", len(rawOps))
	backend := e.live.backend
	if guard, ok := backend.(*GuardBackend); ok {
		if guard == nil || guard.Guard == nil {
			return errors.New("未连接 guardd")
		}
		tx, err := guard.Guard.Apply(ctx, summary, rawOps)
		if err != nil {
			return policyGuardError(err)
		}
		if tx == nil || tx.TxID == "" {
			return errors.New("guardd 未返回事务编号")
		}
		if _, err := guard.Guard.Confirm(ctx, tx.TxID); err != nil {
			return policyGuardError(err)
		}
		return nil
	}
	if direct, ok := backend.(*DirectBackend); ok && direct != nil && direct.Client != nil {
		minutes := direct.ConfirmSeconds / 60
		if minutes < 1 {
			minutes = 1
		}
		if _, err := direct.Client.Configure(ctx, ops, minutes); err != nil {
			return err
		}
		if _, err := direct.Client.ConfirmConfigure(ctx); err != nil {
			return err
		}
		_, _ = direct.Client.SaveConfig(ctx)
		return nil
	}
	return errors.New("当前路由器不支持受保护写入")
}

func policyGuardError(err error) error {
	var call *GuardCallError
	if errors.As(err, &call) {
		if call.Code == "ACTIVE_TRANSACTION" {
			return errors.New("路由器正在处理其他变更")
		}
		return fmt.Errorf("guardd: %s", call.Message)
	}
	return err
}

func sanitizePolicyError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	msg = strings.ReplaceAll(strings.ReplaceAll(msg, "\r", " "), "\n", " ")
	if len([]rune(msg)) > 240 {
		msg = string([]rune(msg)[:240]) + "…"
	}
	return msg
}

func configMapValue(m configMap, key string) configMap {
	v, _ := m[key].(map[string]any)
	return v
}

func rawEgressBinding(qosRaw configMap, iface string) string {
	ifaces := configMapValue(qosRaw, "interface")
	if ifaces == nil {
		return ""
	}
	entry, _ := ifaces[iface].(map[string]any)
	if entry == nil {
		return ""
	}
	v, _ := entry[policyQoSEgressKey].(string)
	return v
}

func rawOwnedQoSPolicies(qosRaw configMap) map[string]bool {
	out := map[string]bool{}
	policy := configMapValue(qosRaw, "policy")
	shaper := configMapValue(policy, "shaper")
	for name := range shaper {
		if strings.HasPrefix(name, policyQoSPrefix) {
			out[name] = true
		}
	}
	return out
}

func rawOwnedQoSBindings(qosRaw configMap) map[string]string {
	out := map[string]string{}
	ifaces := configMapValue(qosRaw, "interface")
	for iface, raw := range ifaces {
		entry, _ := raw.(map[string]any)
		if entry == nil {
			continue
		}
		name, _ := entry[policyQoSEgressKey].(string)
		if strings.HasPrefix(name, policyQoSPrefix) {
			out[iface] = name
		}
	}
	return out
}

func qosPolicyName(iface string) string {
	sum := sha256.Sum256([]byte(iface))
	return policyQoSPrefix + hex.EncodeToString(sum[:5])
}

type policyAddressTarget struct {
	Family string
	Addr   netip.Addr
	Text   string
}

func policyTargets(device *ClientDevice) (ipv4 netip.Addr, hasV4 bool, block []policyAddressTarget) {
	seen := map[string]bool{}
	addrs := []string{}
	if device != nil {
		addrs = append(addrs, device.IPs...)
		addrs = append(addrs, device.IP)
	}
	for _, raw := range addrs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		if addr.Is4() {
			if !hasV4 {
				ipv4, hasV4 = addr, true
			}
			key := "ipv4:" + addr.String()
			if !seen[key] {
				seen[key] = true
				block = append(block, policyAddressTarget{Family: changes.FirewallFamilyIPv4, Addr: addr, Text: addr.String()})
			}
		} else if addr.IsGlobalUnicast() {
			key := "ipv6:" + addr.String()
			if !seen[key] {
				seen[key] = true
				block = append(block, policyAddressTarget{Family: changes.FirewallFamilyIPv6, Addr: addr, Text: addr.String()})
			}
		}
	}
	return
}

func (e *clientPolicyEngine) buildPlan(policies []ClientPolicy, raw configMap, chains changes.FirewallSet, qosRaw configMap, clientData *ClientData, wan *WanData, reserved []int, now time.Time, storedSignature string) *policyPlan {
	plan := &policyPlan{outcomes: map[string]*policyOutcome{}, desiredByID: map[string]ClientPolicy{}}
	clients := map[string]*ClientDevice{}
	for i := range clientData.Clients {
		id := clientData.Clients[i].ID
		if normalized, err := normalizePolicyClientID(id); err == nil {
			id = normalized
		}
		clients[id] = &clientData.Clients[i]
	}
	// Index existing rules by ownership and collect IDs to avoid collisions.
	existing := map[string][]struct {
		family  string
		id      int
		target  string
		enabled bool
		action  string
	}{}
	usedIDs := map[int]bool{}
	for _, rid := range reserved {
		usedIDs[rid] = true
	}
	for _, chain := range changes.ChainNames {
		state := chains[chain]
		if state == nil {
			continue
		}
		scan := func(family string, rules []changes.FirewallRule) {
			for _, rule := range rules {
				usedIDs[rule.ID] = true
				if chain != changes.ChainForward || policyStrDeref(rule.ManagedBy) != "schedule" || policyStrDeref(rule.ClientID) == "" {
					continue
				}
				id := policyStrDeref(rule.ClientID)
				if normalized, err := normalizePolicyClientID(id); err == nil {
					id = normalized
				}
				existing[id] = append(existing[id], struct {
					family  string
					id      int
					target  string
					enabled bool
					action  string
				}{family, rule.ID, policyStrDeref(rule.Source), rule.Enabled, rule.Action})
			}
		}
		scan(changes.FirewallFamilyIPv4, state.Rules)
		if state.IPv6 != nil {
			scan(changes.FirewallFamilyIPv6, state.IPv6.Rules)
		}
	}
	// IDs occupied by schedule rules we are about to replace/remove can be reused.
	for i := range policies {
		p := &policies[i]
		plan.desiredByID[p.ClientID] = *p
		active, next, _ := policyScheduleAt(*p, now)
		o := &policyOutcome{scheduleActive: active}
		plan.outcomes[p.ClientID] = o
		if p.Timezone != "" {
			if _, err := time.LoadLocation(p.Timezone); err != nil {
				o.errors = append(o.errors, "时区无效")
			}
		}
		_ = next
		var dev *ClientDevice
		if p.desired {
			dev = clients[p.ClientID]
			// An explicit IP-keyed policy remains meaningful even when the
			// neighbor entry is currently absent.
			if dev == nil {
				if raw, ok := strings.CutPrefix(p.ClientID, "ip:"); ok {
					if addr, err := netip.ParseAddr(raw); err == nil && addr.Is4() && !addr.IsLoopback() && !addr.IsMulticast() && !addr.IsLinkLocalUnicast() {
						dev = &ClientDevice{ClientDevice: changes.ClientDevice{ID: p.ClientID, Name: addr.String(), IP: addr.String(), Online: true}, IPs: []string{addr.String()}}
						clients[p.ClientID] = dev
					}
				}
			}
		}
		ipv4, hasV4, blockTargets := policyTargets(dev)
		wantRate := p.desired && (p.UploadKbps > 0 || p.DownloadKbps > 0)
		o.wantedRate = wantRate
		wantBlock := p.desired && active && len(blockTargets) > 0
		old := existing[p.ClientID]
		exact := wantBlock && len(old) == len(blockTargets)
		if exact {
			for _, t := range blockTargets {
				found := false
				for _, rule := range old {
					if rule.enabled && rule.action == "drop" && rule.family == t.Family && rule.target == t.Text {
						found = true
					}
				}
				if !found {
					exact = false
				}
			}
		}
		if exact {
			o.blocked = true
		} else {
			for _, rule := range old {
				plan.ops = append(plan.ops, changes.VyosOp{Op: "delete", Path: []string{"firewall", rule.family, changes.ChainForward, "filter", "rule", strconv.Itoa(rule.id)}})
				delete(usedIDs, rule.id)
			}
			if wantBlock {
				ids := make([]int, 0, len(blockTargets))
				reuse := make([]int, 0, len(old))
				for _, rule := range old {
					reuse = append(reuse, rule.id)
				}
				for range blockTargets {
					id := 0
					if len(reuse) > 0 {
						id = reuse[0]
						reuse = reuse[1:]
					} else {
						for candidate := 10; candidate <= 999990; candidate += 10 {
							if !usedIDs[candidate] {
								id = candidate
								break
							}
						}
					}
					if id == 0 {
						o.errors = append(o.errors, "没有可用的防火墙规则编号")
						break
					}
					usedIDs[id] = true
					ids = append(ids, id)
				}
				if len(ids) == len(blockTargets) {
					for i, t := range blockTargets {
						base := []string{"firewall", t.Family, changes.ChainForward, "filter", "rule", strconv.Itoa(ids[i])}
						plan.ops = append(plan.ops,
							policySetOp(appendCopyPath(base, "action"), "drop"),
							policySetOp(appendCopyPath(base, "description"), policyManagedDescription(p.ClientID)),
							policySetOp(appendCopyPath(base, "source", "address"), t.Text),
						)
					}
					o.blocked = true
				}
			} else if wantBlock {
				o.waits = append(o.waits, "等待终端上线后执行时段断网")
			}
		}
		if active && p.desired && p.ScheduleEnabled && len(blockTargets) == 0 {
			o.waits = append(o.waits, "等待终端上线后执行时段断网")
		}
		if wantRate {
			if !hasV4 {
				o.waits = append(o.waits, "需要终端的 IPv4 地址才能限速")
			}
			if dev == nil && !hasV4 {
				// Already represented as waiting.
			}
		}
		_ = ipv4
	}
	plan.buildQoS(policies, clients, raw, qosRaw, clientData, wan, storedSignature)
	return plan
}

// buildQoS is completed in client_policy_qos.go; declared as a method there.
func policyManagedDescription(clientID string) string {
	return policyManagedTag + clientID + "] 分时段断网"
}

func policySetOp(path []string, value string) changes.VyosOp {
	v := value
	return changes.VyosOp{Op: "set", Path: path, Value: &v}
}

func appendCopyPath(base []string, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	out = append(out, extra...)
	return out
}

func policySortedInterfaces(m map[string]policyQoSDesired) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func policyJSONHash(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func policyStrDeref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
