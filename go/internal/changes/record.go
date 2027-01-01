package changes

import (
	"context"
	"encoding/json"
)

// VyosOp is one VyOS configuration operation. Value is nil for valueless flags
// (for example `log` or `disable`) and is omitted from JSON in that case.
type VyosOp struct {
	Op    string   `json:"op"`
	Path  []string `json:"path"`
	Value *string  `json:"value,omitempty"`
}

// Action is a prepared configuration action. The wire shape matches Node's
// ChangeAction: {"type": "...", "payload": {...}}. Payload stays raw so actions
// persisted by the Node backend round-trip unchanged.
type Action struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

// NewAction marshals payload into an Action. It panics only if payload cannot
// be marshalled, which cannot happen for the concrete payload structs.
func NewAction(typ string, payload any) Action {
	raw, err := json.Marshal(payload)
	if err != nil {
		panic("changes: marshal action payload: " + err.Error())
	}
	return Action{Type: typ, Payload: raw}
}

// Decode unmarshals the action payload into v.
func (a Action) Decode(v any) error {
	if len(a.Payload) == 0 {
		return validationError("变更动作缺少负载。")
	}
	if err := json.Unmarshal(a.Payload, v); err != nil {
		return validationError("变更动作负载无效。")
	}
	return nil
}

const (
	ActFirewallRuleAdd          = "firewall.rule.add"
	ActFirewallRuleEdit         = "firewall.rule.edit"
	ActFirewallRuleToggle       = "firewall.rule.toggle"
	ActFirewallRuleDelete       = "firewall.rule.delete"
	ActFirewallRuleSwap         = "firewall.rule.swap"
	ActFirewallDefaultSet       = "firewall.chain.default.set"
	ActFirewallAliasAdd         = "firewall.alias.add"
	ActFirewallAliasUpdate      = "firewall.alias.update"
	ActFirewallAliasDelete      = "firewall.alias.delete"
	ActNatRuleAdd               = "nat.rule.add"
	ActNatPortForwardWizard     = "nat.port_forward.wizard"
	ActNatRuleToggle            = "nat.rule.toggle"
	ActNatRuleDelete            = "nat.rule.delete"
	ActRouteAdd                 = "route.add"
	ActRouteToggle              = "route.toggle"
	ActRouteDelete              = "route.delete"
	ActInterfaceDescSet         = "interface.description.set"
	ActInterfaceAdminSet        = "interface.admin.set"
	ActInterfaceVirtualCreate   = "interface.virtual.create"
	ActInterfaceVirtualDelete   = "interface.virtual.delete"
	ActInterfaceBridgeMemberSet = "interface.bridge.member.set"
	ActClientBlock              = "client.block"
	ActClientUnblock            = "client.unblock"
	ActSecurityBlockSource      = "security.block_source"
	ActSecurityUnblock          = "security.unblock_source"
	ActDhcpReservationAdd       = "dhcp.reservation.add"
	ActDhcpReservationImport    = "dhcp.reservation.import"
	ActDhcpReservationUpdate    = "dhcp.reservation.update"
	ActDhcpReservationDel       = "dhcp.reservation.delete"
	ActDhcpPoolUpsert           = "dhcp.pool.upsert"
	ActDhcpPoolDelete           = "dhcp.pool.delete"
	ActDnsHostMappingUpsert     = "dns.host_mapping.upsert"
	ActDnsHostMappingDelete     = "dns.host_mapping.delete"
	ActWireGuardPeerAdd         = "wireguard.peer.add"
	ActWireGuardPeerEdit        = "wireguard.peer.edit"
	ActWireGuardPeerDelete      = "wireguard.peer.delete"
	ActPPPoeSessionEdit         = "pppoe.session.edit"
	ActPPPoeSessionCreate       = "pppoe.session.create"
	ActPPPoeSessionDelete       = "pppoe.session.delete"
	ActPPPoeAuthSet             = "pppoe.authentication.set"
	ActPPPoeMTUSet              = "pppoe.mtu.set"
)

type PPPoeMTUSetPayload struct {
	Name string `json:"name"`
	MTU  int    `json:"mtu"`
	MRU  int    `json:"mru"`
}

type PPPoeAuthSetPayload struct {
	Name           string `json:"name"`
	UsernameSecret string `json:"usernameSecret"`
	PasswordSecret string `json:"passwordSecret"`
}

type PPPoeSessionDeletePayload struct {
	Name string `json:"name"`
}

// ActionFirewallRule is a firewall rule together with the chain it belongs to.
type ActionFirewallRule struct {
	FirewallRule
	Chain string `json:"chain"`
}

type FirewallRuleAddPayload struct {
	Rule ActionFirewallRule `json:"rule"`
}

type FirewallRuleEditPayload struct {
	Rule     ActionFirewallRule `json:"rule"`
	Previous ActionFirewallRule `json:"previous"`
}

type FirewallRuleTogglePayload struct {
	Chain   string `json:"chain"`
	ID      int    `json:"id"`
	Enabled bool   `json:"enabled"`
	Family  string `json:"family,omitempty"`
}

type FirewallRuleDeletePayload struct {
	Chain  string `json:"chain"`
	ID     int    `json:"id"`
	Family string `json:"family,omitempty"`
}

type FirewallDefaultPayload struct {
	Chain         string `json:"chain"`
	DefaultAction string `json:"defaultAction"`
	Family        string `json:"family,omitempty"`
}

type FirewallAliasPayload struct {
	Alias FirewallAlias `json:"alias"`
}

type FirewallAliasUpdatePayload struct {
	Alias    FirewallAlias `json:"alias"`
	Previous FirewallAlias `json:"previous"`
}

type NatRulePayload struct {
	Rule NatRule `json:"rule"`
}

type NatRuleTogglePayload struct {
	ID                   int   `json:"id"`
	Enabled              bool  `json:"enabled"`
	CompanionFirewallIDs []int `json:"companionFirewallIds,omitempty"`
	CompanionDnatIDs     []int `json:"companionDnatIds,omitempty"`
	CompanionSnatIDs     []int `json:"companionSnatIds,omitempty"`
}

type NatRuleDeletePayload struct {
	ID                   int   `json:"id"`
	CompanionFirewallIDs []int `json:"companionFirewallIds,omitempty"`
	CompanionDnatIDs     []int `json:"companionDnatIds,omitempty"`
	CompanionSnatIDs     []int `json:"companionSnatIds,omitempty"`
}

type RoutePayload struct {
	Route StaticRoute `json:"route"`
}

type RouteTogglePayload struct {
	Destination string `json:"destination"`
	Enabled     bool   `json:"enabled"`
}

type RouteDeletePayload struct {
	Destination string `json:"destination"`
}

type InterfaceDescriptionPayload struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description"`
}

type InterfaceAdminSetPayload struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
}

// InterfaceVirtualCreatePayload creates a dummy or bridge interface. Members
// are Ethernet interfaces only; VyOS does not accept dummy as a bridge member.
type InterfaceVirtualCreatePayload struct {
	Type        string   `json:"type"`
	Name        string   `json:"name"`
	Address     string   `json:"address,omitempty"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members,omitempty"`
	Enabled     *bool    `json:"enabled,omitempty"`
}

type InterfaceVirtualDeletePayload struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type InterfaceBridgeMemberSetPayload struct {
	Bridge   string `json:"bridge"`
	Member   string `json:"member"`
	Attached bool   `json:"attached"`
}

type ClientBlockPayload struct {
	ClientID string             `json:"clientId"`
	Rule     ActionFirewallRule `json:"rule"`
}

type ClientRuleRef struct {
	Chain  string `json:"chain"`
	ID     int    `json:"id"`
	Family string `json:"family,omitempty"`
}

type ClientUnblockPayload struct {
	ClientID string          `json:"clientId"`
	RuleID   int             `json:"ruleId,omitempty"`
	Rules    []ClientRuleRef `json:"rules,omitempty"`
}

type SecurityBlockSourcePayload struct {
	IP      string               `json:"ip"`
	Reason  string               `json:"reason"`
	EventID string               `json:"eventId,omitempty"`
	GroupID string               `json:"groupId"`
	Rules   []ActionFirewallRule `json:"rules"`
}

type SecurityUnblockSourcePayload struct {
	GroupID string         `json:"groupId"`
	IP      string         `json:"ip"`
	Rules   []ChainRuleRef `json:"rules"`
}

type DhcpReservationPayload struct {
	Reservation DhcpReservation `json:"reservation"`
}

type DhcpReservationImportPayload struct {
	NetworkName  string            `json:"networkName"`
	Subnet       string            `json:"subnet"`
	Reservations []DhcpReservation `json:"reservations"`
}

type DhcpReservationUpdatePayload struct {
	Reservation DhcpReservation `json:"reservation"`
	Previous    DhcpReservation `json:"previous"`
}

type WireGuardPeerPayload struct {
	Interface string        `json:"interface"`
	Peer      WireGuardPeer `json:"peer"`
}

type WireGuardPeerEditPayload struct {
	Interface string        `json:"interface"`
	Peer      WireGuardPeer `json:"peer"`
	Previous  WireGuardPeer `json:"previous"`
}

// PPPoeSessionSettings is the deliberately narrow writable view of an existing
// PPPoE session. Authentication, addresses, routing and load-balancing are not
// represented and are never read into or generated from this payload.
type PPPoeSessionSettings struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	MTU         *int   `json:"mtu"`
	// MRU is read-only context used by preflight; it is never accepted from a
	// draft, emitted into an action payload, or modified by this write slice.
	MRU *int `json:"-"`
}

type PPPoeSessionEditPayload struct {
	Session  PPPoeSessionSettings `json:"session"`
	Previous PPPoeSessionSettings `json:"previous"`
}

// PPPoeSessionCreatePayload stores only Vault secret names, never credentials.
// New sessions are always created disabled; enabling is a separate guarded edit.
type PPPoeSessionCreatePayload struct {
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	SourceInterface string `json:"sourceInterface"`
	UsernameSecret  string `json:"usernameSecret"`
	PasswordSecret  string `json:"passwordSecret"`
	MTU             *int   `json:"mtu,omitempty"`
	MRU             *int   `json:"mru,omitempty"`
}

// ChangeRecord is the public view of a stored change (no action/snapshot).
type ChangeRecord struct {
	ID              string  `json:"id"`
	Kind            string  `json:"kind"`
	Title           string  `json:"title"`
	Summary         string  `json:"summary"`
	Risk            string  `json:"risk"`
	Diff            string  `json:"diff"`
	OperationsCount int     `json:"operationsCount"`
	Status          string  `json:"status"`
	ActorID         *int64  `json:"actorId"`
	ActorName       string  `json:"actorName"`
	CreatedAt       int64   `json:"createdAt"`
	AppliedAt       *int64  `json:"appliedAt"`
	ConfirmDeadline *int64  `json:"confirmDeadline"`
	ConfirmedAt     *int64  `json:"confirmedAt"`
	ResolvedAt      *int64  `json:"resolvedAt"`
	Note            *string `json:"note"`
}

// StoredChange adds the executable action and rollback snapshot.
type StoredChange struct {
	ChangeRecord
	Action       Action  `json:"action"`
	SnapshotJSON *string `json:"snapshotJson"`
}

// PreparedChange is the reviewable output of PrepareChange.
type PreparedChange struct {
	Kind       string   `json:"kind"`
	Title      string   `json:"title"`
	Summary    string   `json:"summary"`
	Risk       string   `json:"risk"`
	Diff       string   `json:"diff"`
	Operations []VyosOp `json:"operations"`
	Action     Action   `json:"action"`
}

// ChangesState is the GET /api/changes payload.
type ChangesState struct {
	Staged         []ChangeRecord `json:"staged"`
	PendingConfirm *ChangeRecord  `json:"pendingConfirm"`
	History        []ChangeRecord `json:"history"`
	ConfirmSeconds int            `json:"confirmSeconds"`
}

// Change statuses.
const (
	StatusStaged         = "staged"
	StatusPendingConfirm = "pending_confirm"
	StatusApplied        = "applied"
	StatusDiscarded      = "discarded"
	StatusReverted       = "reverted"
)

// ApplyResult carries the rollback snapshot returned by a router backend.
type ApplyResult struct {
	Snapshot *string
}

// ConfirmResult is the POST /api/changes/:id/confirm payload.
type ConfirmResult struct {
	Change   *ChangeRecord `json:"change"`
	Warnings []string      `json:"warnings"`
}

// Router is the subset of the router service the change engine drives.
type Router interface {
	Mode() string
	PrepareChange(ctx context.Context, input json.RawMessage) (*PreparedChange, error)
	ApplyChange(ctx context.Context, change *StoredChange) (ApplyResult, error)
	ConfirmChange(ctx context.Context, change *StoredChange) ([]string, error)
	RevertChange(ctx context.Context, change *StoredChange, snapshot *string) error
}
