// Package model holds the JSON contracts shared with the Vantage web client and
// the small error type used by every API module.
package model

import (
	"fmt"
	"sort"
)

type OperatingMode string

const (
	ModeDemo OperatingMode = "demo"
	ModeLive OperatingMode = "live"
)

type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

func IsRole(v string) bool {
	return v == string(RoleAdmin) || v == string(RoleOperator) || v == string(RoleViewer)
}

type Permission string

const (
	PermContainersManagedOperate   Permission = "containers.managed.operate"
	PermContainersUnmanagedRead    Permission = "containers.unmanaged.read"
	PermContainersUnmanagedLogs    Permission = "containers.unmanaged.logs"
	PermContainersUnmanagedOperate Permission = "containers.unmanaged.operate"
	PermContainersUnmanagedAdmin   Permission = "containers.unmanaged.admin"
	PermComposeYAMLRead            Permission = "compose.yaml.read"
	PermComposeDeploy              Permission = "compose.deploy"
	PermChangesApply               Permission = "changes.apply"
)

// Permissions is the canonical sorted list from shared/permissions.ts.
var Permissions = []Permission{
	PermChangesApply,
	PermComposeDeploy,
	PermComposeYAMLRead,
	PermContainersManagedOperate,
	PermContainersUnmanagedAdmin,
	PermContainersUnmanagedLogs,
	PermContainersUnmanagedOperate,
	PermContainersUnmanagedRead,
}

// PermissionMeta describes a grantable permission (labels/descriptions mirror shared/permissions.ts).
type PermissionMeta struct {
	ID          Permission `json:"id"`
	Label       string     `json:"label"`
	Description string     `json:"description"`
	GrantableTo []Role     `json:"grantableTo"`
}

var PermissionMetaByID = map[Permission]PermissionMeta{
	PermContainersManagedOperate:   {PermContainersManagedOperate, "管理托管容器", "启停、重启 Vantage 托管容器并查看其日志。", []Role{RoleOperator, RoleViewer}},
	PermContainersUnmanagedRead:    {PermContainersUnmanagedRead, "查看宿主机非托管容器", "查看宿主机上非托管容器的运行状态（命令行与宿主路径仍会脱敏）。", []Role{RoleOperator, RoleViewer}},
	PermContainersUnmanagedLogs:    {PermContainersUnmanagedLogs, "查看非托管容器日志", "读取宿主机非托管容器的实时日志。", []Role{RoleOperator}},
	PermContainersUnmanagedOperate: {PermContainersUnmanagedOperate, "操作非托管容器", "启停、重启宿主机上的非托管容器。", []Role{RoleOperator}},
	PermContainersUnmanagedAdmin:   {PermContainersUnmanagedAdmin, "管理非托管容器资源", "删除非托管容器，并管理宿主机镜像、网络与存储卷。", []Role{RoleOperator}},
	PermComposeYAMLRead:            {PermComposeYAMLRead, "读取 Compose YAML", "查看 Compose 栈的原始 YAML 定义（可能包含环境变量密钥）。", []Role{RoleOperator}},
	PermComposeDeploy:              {PermComposeDeploy, "部署 Compose 栈", "部署、重部署与下线 Compose 栈。", []Role{RoleOperator}},
	PermChangesApply:               {PermChangesApply, "应用路由器变更", "应用与确认 VyOS 路由器配置变更（高危）。", []Role{RoleOperator}},
}

func IsPermission(v string) bool {
	_, ok := PermissionMetaByID[Permission(v)]
	return ok
}

func DefaultPermissionsForRole(role Role) []Permission {
	if role == RoleAdmin {
		return append([]Permission(nil), Permissions...)
	}
	if role == RoleOperator {
		return []Permission{PermContainersManagedOperate}
	}
	return []Permission{}
}

func GrantablePermissionsForRole(role Role) []Permission {
	out := []Permission{}
	for _, p := range Permissions {
		if role == RoleAdmin {
			out = append(out, p)
			continue
		}
		for _, r := range PermissionMetaByID[p].GrantableTo {
			if r == role {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func SortPermissions(in []Permission) []Permission {
	seen := map[Permission]struct{}{}
	out := make([]Permission, 0, len(in))
	for _, p := range in {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// HasPermission mirrors shared/permissions.ts hasPermission: admins implicitly hold every permission.
func HasPermission(u *SessionUser, p Permission) bool {
	if u == nil {
		return false
	}
	if u.Role == RoleAdmin {
		return true
	}
	for _, held := range u.Permissions {
		if held == p {
			return true
		}
	}
	return false
}

type MfaPolicy string

const (
	MfaPolicyOptional   MfaPolicy = "optional"
	MfaPolicyAdmins     MfaPolicy = "admins"
	MfaPolicyPrivileged MfaPolicy = "privileged"
	MfaPolicyAll        MfaPolicy = "all"
)

func IsMfaPolicy(v string) bool {
	return v == string(MfaPolicyOptional) || v == string(MfaPolicyAdmins) || v == string(MfaPolicyPrivileged) || v == string(MfaPolicyAll)
}

type MfaMethod string

const (
	MfaMethodTOTP     MfaMethod = "totp"
	MfaMethodPasskey  MfaMethod = "passkey"
	MfaMethodRecovery MfaMethod = "recovery"
)

// MFA policy tier from server/mfa-policy.ts.
var mfaPrivilegedPermissions = map[Permission]bool{
	PermChangesApply:               true,
	PermComposeDeploy:              true,
	PermComposeYAMLRead:            true,
	PermContainersUnmanagedRead:    true,
	PermContainersUnmanagedLogs:    true,
	PermContainersUnmanagedOperate: true,
	PermContainersUnmanagedAdmin:   true,
}

func IsMfaEnrollmentRequired(policy MfaPolicy, role Role, permissions []Permission, enabled, mfaEnabled bool) bool {
	if policy == MfaPolicyOptional || mfaEnabled {
		return false
	}
	switch policy {
	case MfaPolicyAll:
		return enabled
	case MfaPolicyAdmins:
		return role == RoleAdmin
	case MfaPolicyPrivileged:
		if role == RoleAdmin || role == RoleOperator {
			return true
		}
		for _, p := range permissions {
			if mfaPrivilegedPermissions[p] {
				return true
			}
		}
	}
	return false
}

type SessionUser struct {
	ID                    int64        `json:"id"`
	Username              string       `json:"username"`
	DisplayName           string       `json:"displayName"`
	Email                 string       `json:"email"`
	AvatarURL             string       `json:"avatarUrl,omitempty"`
	Role                  Role         `json:"role"`
	Enabled               bool         `json:"enabled"`
	Permissions           []Permission `json:"permissions"`
	MfaEnabled            bool         `json:"mfaEnabled"`
	MfaEnrollmentRequired bool         `json:"mfaEnrollmentRequired"`
}

type ManagedUser struct {
	ID                     int64        `json:"id"`
	Username               string       `json:"username"`
	DisplayName            string       `json:"displayName"`
	Email                  string       `json:"email"`
	AvatarURL              string       `json:"avatarUrl,omitempty"`
	Role                   Role         `json:"role"`
	Enabled                bool         `json:"enabled"`
	Permissions            []Permission `json:"permissions"`
	CreatedAt              int64        `json:"createdAt"`
	UpdatedAt              *int64       `json:"updatedAt"`
	SessionCount           int64        `json:"sessionCount"`
	MfaEnabled             bool         `json:"mfaEnabled"`
	TotpEnabled            bool         `json:"totpEnabled"`
	PasskeyCount           int64        `json:"passkeyCount"`
	RecoveryCodesRemaining int64        `json:"recoveryCodesRemaining"`
}

type DemoAccount struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	Role        Role   `json:"role"`
	DisplayName string `json:"displayName"`
}

type MetaFeatures struct {
	Containers bool `json:"containers"`
	Registry   bool `json:"registry"`
}

type Meta struct {
	Mode     OperatingMode `json:"mode"`
	Product  string        `json:"product"`
	Version  string        `json:"version"`
	Features MetaFeatures  `json:"features"`
	// DemoAccounts is a pointer so demo mode always emits an array (even when empty) while live mode omits it.
	DemoAccounts *[]DemoAccount `json:"demoAccounts,omitempty"`
}

type AuthInfo struct {
	User           *SessionUser   `json:"user"`
	Mode           OperatingMode  `json:"mode"`
	Session        *SessionPolicy `json:"session,omitempty"`
	MfaRequired    bool           `json:"mfaRequired,omitempty"`
	ChallengeToken string         `json:"challengeToken,omitempty"`
	ExpiresAt      int64          `json:"expiresAt,omitempty"`
}

// SessionPolicy tells the browser how long an authenticated session may stay idle or alive.
type SessionPolicy struct {
	IdleMinutes int `json:"idleMinutes"`
	TTLHours    int `json:"ttlHours"`
}

type LoginChallenge struct {
	MfaRequired    bool          `json:"mfaRequired"`
	ChallengeToken string        `json:"challengeToken"`
	ExpiresAt      int64         `json:"expiresAt"`
	Mode           OperatingMode `json:"mode"`
	Methods        []MfaMethod   `json:"methods,omitempty"`
}

type MfaStatus struct {
	Available              bool        `json:"available"`
	Enabled                bool        `json:"enabled"`
	TotpEnabled            bool        `json:"totpEnabled"`
	PasskeyCount           int64       `json:"passkeyCount"`
	RecoveryCodesRemaining int64       `json:"recoveryCodesRemaining"`
	MfaMethods             []MfaMethod `json:"mfaMethods"`
	Policy                 MfaPolicy   `json:"policy"`
	EnrollmentRequired     bool        `json:"enrollmentRequired"`
}

type MfaStatusLegacy struct {
	Available bool `json:"available"`
	Enabled   bool `json:"enabled"`
}

type MfaSetupResult struct {
	Secret     string `json:"secret"`
	OtpauthURI string `json:"otpauthUri"`
	ExpiresAt  int64  `json:"expiresAt"`
	// ServerNow lets browsers with a skewed local clock count the enrollment validity using server time.
	ServerNow int64 `json:"serverNow"`
}

type MfaEnableResult struct {
	Ok            bool     `json:"ok"`
	Enabled       bool     `json:"enabled"`
	RecoveryCodes []string `json:"recoveryCodes,omitempty"`
}

type MfaDisableResult struct {
	Ok      bool `json:"ok"`
	Enabled bool `json:"enabled"`
}

type MfaRecoveryCodesResult struct {
	RecoveryCodes []string `json:"recoveryCodes"`
	Remaining     int64    `json:"remaining"`
}

type WebAuthnCredentialMetadata struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	CreatedAt  int64    `json:"createdAt"`
	LastUsedAt *int64   `json:"lastUsedAt"`
	DeviceType *string  `json:"deviceType"`
	BackedUp   bool     `json:"backedUp"`
	Transports []string `json:"transports"`
}

type WebAuthnStatus struct {
	Enabled bool `json:"enabled"`
}

type WebAuthnCredentialList struct {
	Available   bool                         `json:"available"`
	Credentials []WebAuthnCredentialMetadata `json:"credentials"`
}

type WebAuthnRegistrationResult struct {
	Verified      bool                       `json:"verified"`
	Credential    WebAuthnCredentialMetadata `json:"credential"`
	RecoveryCodes []string                   `json:"recoveryCodes,omitempty"`
}

type WebAuthnRemoveResult struct {
	Ok         bool   `json:"ok"`
	ID         string `json:"id"`
	MfaEnabled bool   `json:"mfaEnabled"`
}

type WebAuthnStepUpResult struct {
	PasskeyToken string `json:"passkeyToken"`
	ExpiresAt    int64  `json:"expiresAt"`
}

type WebAuthnAuthenticationOptionsResult struct {
	ChallengeID string `json:"challengeId"`
	Options     any    `json:"options"`
}

type SecretMetadata struct {
	Name      string `json:"name"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
	CreatedBy *int64 `json:"createdBy"`
	UpdatedBy *int64 `json:"updatedBy"`
}

type SecretListResult struct {
	Available bool             `json:"available"`
	Secrets   []SecretMetadata `json:"secrets"`
}

type SecretUpsertResult struct {
	Created bool           `json:"created"`
	Secret  SecretMetadata `json:"secret"`
}

type SecretDeleteResult struct {
	Ok   bool   `json:"ok"`
	Name string `json:"name"`
}

type AuditLogEntry struct {
	ID        int64   `json:"id"`
	TS        int64   `json:"ts"`
	ActorName string  `json:"actorName"`
	Action    string  `json:"action"`
	Target    string  `json:"target"`
	Result    string  `json:"result"`
	Detail    *string `json:"detail"`
	IP        *string `json:"ip"`
}

type AuditLogPage struct {
	Items      []AuditLogEntry `json:"items"`
	Total      int64           `json:"total"`
	Page       int64           `json:"page"`
	TotalPages int64           `json:"totalPages"`
}

type ErrorEnvelope struct {
	Error ErrorBody `json:"error"`
}

type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// AppError is the module-wide API error. Handlers return it through httpapi.WriteError.
type AppError struct {
	Status  int
	Code    string
	Message string
	Details any
}

func (e *AppError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

func NewAppError(status int, code, message string, details ...any) *AppError {
	e := &AppError{Status: status, Code: code, Message: message}
	if len(details) > 0 {
		e.Details = details[0]
	}
	return e
}
