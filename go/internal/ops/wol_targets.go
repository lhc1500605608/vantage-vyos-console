package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vantage/internal/store"
)

const (
	wolTargetsMax         = 128
	wolTargetNameMax      = 64
	wolTargetHostMax      = 253
	wolTargetInterfaceMax = 32
	wolTargetNoteMax      = 200
	wolTargetClientIDMax  = 128
	wolWakeSummaryMax     = 300
)

var (
	errClientDirectoryUnavailable = errors.New("wol: client directory unavailable")
	wolInterfacePattern           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]*$`)
)

// ClientBinding is the minimal discovered-client snapshot used to bind a WoL target.
type ClientBinding struct {
	ID        string
	Name      string
	MAC       string
	IP        string
	Interface string
}

// ClientDirectoryFunc resolves the currently discovered clients.
type ClientDirectoryFunc func(ctx context.Context) ([]ClientBinding, error)

type WolTargetConfig struct {
	DB      *sql.DB
	WOL     *WolService
	Clock   func() time.Time
	Clients ClientDirectoryFunc
}

// WolTargetService persists named Wake-on-LAN devices and records their last wake outcome.
type WolTargetService struct {
	db      *sql.DB
	wol     *WolService
	clock   func() time.Time
	clients ClientDirectoryFunc
}

func NewWolTargetService(cfg WolTargetConfig) *WolTargetService {
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &WolTargetService{db: cfg.DB, wol: cfg.WOL, clock: clock, clients: cfg.Clients}
}

// WolTargetInput is the decoded create/update payload; nil means the field was omitted.
type WolTargetInput struct {
	Name      *string
	MAC       *string
	Host      *string
	Broadcast *string
	Interface *string
	Note      *string
	ClientID  *string
	Enabled   *bool
}

// DecodeWolTargetInput strictly decodes a JSON create/update payload (unknown fields rejected).
func DecodeWolTargetInput(body []byte) (WolTargetInput, error) {
	object, err := decodeObject(body)
	if err != nil {
		return WolTargetInput{}, err
	}
	var input WolTargetInput
	targets := map[string]**string{
		"name":      &input.Name,
		"mac":       &input.MAC,
		"host":      &input.Host,
		"broadcast": &input.Broadcast,
		"interface": &input.Interface,
		"note":      &input.Note,
		"clientId":  &input.ClientID,
	}
	for key, raw := range object {
		switch key {
		case "name", "mac", "host", "broadcast", "interface", "note", "clientId", "enabled":
		default:
			return WolTargetInput{}, validationError("唤醒设备参数包含不支持的字段：%s。", key)
		}
		if key == "enabled" {
			continue
		}
		if strings.TrimSpace(string(raw)) == "null" {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return WolTargetInput{}, validationError("字段 %s 必须是字符串。", key)
		}
		*targets[key] = &value
	}
	if raw, ok := object["enabled"]; ok {
		if strings.TrimSpace(string(raw)) == "null" {
			return WolTargetInput{}, validationError("字段 enabled 必须是布尔值。")
		}
		var value bool
		if err := json.Unmarshal(raw, &value); err != nil {
			return WolTargetInput{}, validationError("字段 enabled 必须是布尔值。")
		}
		input.Enabled = &value
	}
	return input, nil
}

func wolTargetNotFound() *Error {
	return &Error{Status: 404, Code: "WOL_TARGET_NOT_FOUND", Message: "唤醒设备不存在或已被删除。"}
}

func wolTargetExists() *Error {
	return &Error{Status: 409, Code: "WOL_TARGET_EXISTS", Message: "该 MAC 地址已绑定到其他唤醒设备，请勿重复添加。"}
}

func parseWolTargetID(raw string) (int64, error) {
	if raw == "" || raw[0] < '1' || raw[0] > '9' || len(raw) > 16 {
		return 0, wolTargetNotFound()
	}
	for index := 0; index < len(raw); index++ {
		if raw[index] < '0' || raw[index] > '9' {
			return 0, wolTargetNotFound()
		}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, wolTargetNotFound()
	}
	return id, nil
}

func trimmedPtr(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

func truncateText(value string, max int) string {
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

func normalizeWolTargetName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", validationError("请输入设备名称。")
	}
	if utf8.RuneCountInString(name) > wolTargetNameMax {
		return "", validationError("设备名称长度不能超过 %d 个字符。", wolTargetNameMax)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", validationError("设备名称不能包含控制字符。")
		}
	}
	return name, nil
}

func normalizeWolClientID(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if utf8.RuneCountInString(value) > wolTargetClientIDMax {
		return "", validationError("绑定的设备标识无效。")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", validationError("绑定的设备标识无效。")
		}
	}
	return value, nil
}

func normalizeOptionalWolHost(raw string) (*string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, nil
	}
	if len(value) > wolTargetHostMax {
		return nil, validationError("IP/主机名长度不能超过 %d 个字符。", wolTargetHostMax)
	}
	host, err := NormalizeDiagnosticHost(value)
	if err != nil {
		return nil, validationError("IP/主机名无效：请输入有效的 IPv4/IPv6 地址或主机名。")
	}
	return &host, nil
}

func normalizeOptionalWolBroadcast(raw string) (*string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, nil
	}
	if len(value) > 45 {
		return nil, validationError("广播地址长度不能超过 45 个字符。")
	}
	if err := ValidateDirectedBroadcast(value); err != nil {
		return nil, err
	}
	return &value, nil
}

func normalizeOptionalWolInterface(raw string) (*string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, nil
	}
	if len(value) > wolTargetInterfaceMax || !wolInterfacePattern.MatchString(value) {
		return nil, validationError("网络接口名称无效：最多 %d 个字符，仅允许字母、数字、点、下划线、冒号、@ 与连字符。", wolTargetInterfaceMax)
	}
	return &value, nil
}

func normalizeOptionalWolNote(raw string) (*string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, nil
	}
	if utf8.RuneCountInString(value) > wolTargetNoteMax {
		return nil, validationError("备注长度不能超过 %d 个字符。", wolTargetNoteMax)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return nil, validationError("备注不能包含控制字符。")
		}
	}
	return &value, nil
}

func wolErrorMessage(err error) string {
	var opsErr *Error
	if errors.As(err, &opsErr) {
		return opsErr.Message
	}
	return "发送唤醒包失败，请稍后重试。"
}

func (s *WolTargetService) listClients(ctx context.Context) ([]ClientBinding, error) {
	if s.clients == nil {
		return nil, errClientDirectoryUnavailable
	}
	clients, err := s.clients(ctx)
	if err != nil {
		return nil, err
	}
	return clients, nil
}

// prepareTarget validates and normalizes create/update input. A bound client is authoritative
// for MAC and IP; when the same bound client is currently undiscovered the stored snapshot is
// kept so edits still work without trusting client-supplied MAC values.
func (s *WolTargetService) prepareTarget(ctx context.Context, input WolTargetInput, existing *WolTarget) (WolTarget, error) {
	clientID, err := normalizeWolClientID(trimmedPtr(input.ClientID))
	if err != nil {
		return WolTarget{}, err
	}
	nameInput := trimmedPtr(input.Name)
	macInput := trimmedPtr(input.MAC)
	hostInput := trimmedPtr(input.Host)

	target := WolTarget{Enabled: true}
	if existing != nil {
		target.Enabled = existing.Enabled
	}
	if input.Enabled != nil {
		target.Enabled = *input.Enabled
	}

	var binding *ClientBinding
	if clientID != "" {
		clients, resolveErr := s.listClients(ctx)
		if resolveErr == nil {
			for index := range clients {
				if clients[index].ID == clientID {
					candidate := clients[index]
					binding = &candidate
					break
				}
			}
		}
		if binding == nil && (existing == nil || existing.ClientID == nil || *existing.ClientID != clientID) {
			if resolveErr != nil {
				return WolTarget{}, &Error{Status: 503, Code: "WOL_CLIENT_DIRECTORY_UNAVAILABLE", Message: "当前无法读取已发现设备列表，请取消设备绑定后手动填写 MAC，或稍后重试。"}
			}
			return WolTarget{}, &Error{Status: 400, Code: "WOL_CLIENT_NOT_FOUND", Message: "所选设备不在当前已发现设备列表中，请刷新设备列表后重试。"}
		}
	}

	var nameCandidate string
	if clientID != "" {
		if binding != nil {
			mac, ok := NormalizeMAC(binding.MAC)
			if !ok {
				return WolTarget{}, &Error{Status: 400, Code: "WOL_CLIENT_NO_MAC", Message: "所选设备没有可用于唤醒的有效 MAC 地址。"}
			}
			sameBinding := existing != nil && existing.ClientID != nil && *existing.ClientID == clientID
			target.MAC = mac
			id := binding.ID
			target.ClientID = &id
			clientName := truncateText(strings.TrimSpace(binding.Name), wolTargetNameMax)
			if clientName == "" {
				clientName = truncateText(strings.TrimSpace(binding.IP), wolTargetNameMax)
			}
			if clientName == "" {
				clientName = mac
			}
			target.ClientName = &clientName
			host, hostErr := normalizeOptionalWolHost(binding.IP)
			if hostErr != nil {
				host = nil
			}
			if host == nil && hostInput != "" {
				host, err = normalizeOptionalWolHost(hostInput)
				if err != nil {
					return WolTarget{}, err
				}
			}
			if host == nil && sameBinding && existing != nil {
				host = existing.Host
			}
			target.Host = host
			nameCandidate = nameInput
			if nameCandidate == "" {
				nameCandidate = clientName
			}
		} else {
			snapshot := *existing
			target.MAC = snapshot.MAC
			target.ClientID = snapshot.ClientID
			target.ClientName = snapshot.ClientName
			if hostInput != "" {
				host, hostErr := normalizeOptionalWolHost(hostInput)
				if hostErr != nil {
					return WolTarget{}, hostErr
				}
				target.Host = host
			} else {
				target.Host = snapshot.Host
			}
			nameCandidate = nameInput
			if nameCandidate == "" {
				nameCandidate = snapshot.Name
			}
		}
	} else {
		mac, ok := NormalizeMAC(macInput)
		if !ok {
			if macInput == "" {
				return WolTarget{}, validationError("请输入目标网卡 MAC 地址，或选择要绑定的已发现设备。")
			}
			return WolTarget{}, validationError("MAC 地址无效：需要非零、非广播的单播 MAC。")
		}
		target.MAC = mac
		host, hostErr := normalizeOptionalWolHost(hostInput)
		if hostErr != nil {
			return WolTarget{}, hostErr
		}
		target.Host = host
		nameCandidate = nameInput
	}

	name, err := normalizeWolTargetName(nameCandidate)
	if err != nil {
		return WolTarget{}, err
	}
	target.Name = name

	broadcast, err := normalizeOptionalWolBroadcast(trimmedPtr(input.Broadcast))
	if err != nil {
		return WolTarget{}, err
	}
	target.Broadcast = broadcast
	interfaceName, err := normalizeOptionalWolInterface(trimmedPtr(input.Interface))
	if err != nil {
		return WolTarget{}, err
	}
	target.Interface = interfaceName
	note, err := normalizeOptionalWolNote(trimmedPtr(input.Note))
	if err != nil {
		return WolTarget{}, err
	}
	target.Note = note
	return target, nil
}

const wolTargetColumns = `id, name, mac, host, broadcast, "interface", note, client_id, client_name, enabled, last_wake_at, last_wake_ok, last_wake_simulated, last_wake_bytes, last_wake_summary, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func nullableString(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	text := value.String
	return &text
}

func scanWolTarget(scanner rowScanner) (WolTarget, error) {
	var (
		target                                                  WolTarget
		host, broadcast, iface, note, clientID, clientName, sum sql.NullString
		enabled                                                 int
		lastAt, lastOK, lastSim, lastBytes                      sql.NullInt64
	)
	if err := scanner.Scan(
		&target.ID, &target.Name, &target.MAC, &host, &broadcast, &iface, &note,
		&clientID, &clientName, &enabled, &lastAt, &lastOK, &lastSim, &lastBytes,
		&sum, &target.CreatedAt, &target.UpdatedAt,
	); err != nil {
		return WolTarget{}, err
	}
	target.Host = nullableString(host)
	target.Broadcast = nullableString(broadcast)
	target.Interface = nullableString(iface)
	target.Note = nullableString(note)
	target.ClientID = nullableString(clientID)
	target.ClientName = nullableString(clientName)
	target.Enabled = enabled != 0
	if lastAt.Valid {
		value := lastAt.Int64
		target.LastWakeAt = &value
	}
	if lastOK.Valid {
		value := lastOK.Int64 != 0
		target.LastWakeOK = &value
	}
	if lastSim.Valid {
		value := lastSim.Int64 != 0
		target.LastWakeSimulated = &value
	}
	if lastBytes.Valid {
		value := int(lastBytes.Int64)
		target.LastWakeBytes = &value
	}
	target.LastWakeSummary = nullableString(sum)
	return target, nil
}

func nullableText(value *string) any {
	if value == nil || *value == "" {
		return nil
	}
	return *value
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *WolTargetService) List(ctx context.Context) ([]WolTarget, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("wol targets: no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+wolTargetColumns+" FROM wol_targets ORDER BY id ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	targets := make([]WolTarget, 0)
	for rows.Next() {
		target, err := scanWolTarget(rows)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

func (s *WolTargetService) Get(ctx context.Context, id int64) (WolTarget, error) {
	if s == nil || s.db == nil {
		return WolTarget{}, errors.New("wol targets: no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := scanWolTarget(s.db.QueryRowContext(ctx, "SELECT "+wolTargetColumns+" FROM wol_targets WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return WolTarget{}, wolTargetNotFound()
	}
	if err != nil {
		return WolTarget{}, err
	}
	return target, nil
}

func ensureUniqueWolMAC(ctx context.Context, tx *sql.Tx, mac string, excludeID int64) error {
	var existingID int64
	err := tx.QueryRowContext(ctx, "SELECT id FROM wol_targets WHERE mac = ? AND id <> ? LIMIT 1", mac, excludeID).Scan(&existingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return wolTargetExists()
}

func (s *WolTargetService) Create(ctx context.Context, input WolTargetInput) (WolTarget, error) {
	if s == nil || s.db == nil {
		return WolTarget{}, errors.New("wol targets: no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := s.prepareTarget(ctx, input, nil)
	if err != nil {
		return WolTarget{}, err
	}
	now := s.clock().UnixMilli()
	err = store.Tx(s.db, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM wol_targets").Scan(&count); err != nil {
			return err
		}
		if count >= wolTargetsMax {
			return &Error{Status: 409, Code: "WOL_TARGET_LIMIT", Message: fmt.Sprintf("最多保存 %d 个唤醒设备，请先删除不再使用的设备。", wolTargetsMax)}
		}
		if err := ensureUniqueWolMAC(ctx, tx, target.MAC, 0); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			`INSERT INTO wol_targets(name, mac, host, broadcast, "interface", note, client_id, client_name, enabled, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			target.Name, target.MAC, nullableText(target.Host), nullableText(target.Broadcast), nullableText(target.Interface),
			nullableText(target.Note), nullableText(target.ClientID), nullableText(target.ClientName), boolToInt(target.Enabled), now, now,
		)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		target.ID = id
		return nil
	})
	if err != nil {
		if store.IsUniqueConstraint(err) {
			return WolTarget{}, wolTargetExists()
		}
		return WolTarget{}, err
	}
	target.CreatedAt = now
	target.UpdatedAt = now
	return target, nil
}

func (s *WolTargetService) Update(ctx context.Context, id int64, input WolTargetInput) (WolTarget, error) {
	if s == nil || s.db == nil {
		return WolTarget{}, errors.New("wol targets: no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	existing, err := s.Get(ctx, id)
	if err != nil {
		return WolTarget{}, err
	}
	target, err := s.prepareTarget(ctx, input, &existing)
	if err != nil {
		return WolTarget{}, err
	}
	now := s.clock().UnixMilli()
	err = store.Tx(s.db, func(tx *sql.Tx) error {
		if err := ensureUniqueWolMAC(ctx, tx, target.MAC, id); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE wol_targets SET name = ?, mac = ?, host = ?, broadcast = ?, "interface" = ?, note = ?, client_id = ?, client_name = ?, enabled = ?, updated_at = ? WHERE id = ?`,
			target.Name, target.MAC, nullableText(target.Host), nullableText(target.Broadcast), nullableText(target.Interface),
			nullableText(target.Note), nullableText(target.ClientID), nullableText(target.ClientName), boolToInt(target.Enabled), now, id,
		)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return wolTargetNotFound()
		}
		return nil
	})
	if err != nil {
		if store.IsUniqueConstraint(err) {
			return WolTarget{}, wolTargetExists()
		}
		return WolTarget{}, err
	}
	target.ID = id
	target.CreatedAt = existing.CreatedAt
	target.UpdatedAt = now
	target.LastWakeAt = existing.LastWakeAt
	target.LastWakeOK = existing.LastWakeOK
	target.LastWakeSimulated = existing.LastWakeSimulated
	target.LastWakeBytes = existing.LastWakeBytes
	target.LastWakeSummary = existing.LastWakeSummary
	return target, nil
}

func (s *WolTargetService) Delete(ctx context.Context, id int64) (WolTarget, error) {
	if s == nil || s.db == nil {
		return WolTarget{}, errors.New("wol targets: no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	existing, err := s.Get(ctx, id)
	if err != nil {
		return WolTarget{}, err
	}
	result, err := s.db.ExecContext(ctx, "DELETE FROM wol_targets WHERE id = ?", id)
	if err != nil {
		return WolTarget{}, err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return WolTarget{}, err
	}
	if affected == 0 {
		return WolTarget{}, wolTargetNotFound()
	}
	return existing, nil
}

// Wake sends (or simulates, in demo mode) the magic packet for a saved target and persists
// lastWakeAt/lastWakeOk/lastWakeSimulated/lastWakeBytes/lastWakeSummary. On a send failure the
// failure is recorded and the returned target carries the recorded outcome alongside the error.
func (s *WolTargetService) Wake(ctx context.Context, id int64) (WolTarget, WolResult, error) {
	if s == nil || s.db == nil {
		return WolTarget{}, WolResult{}, errors.New("wol targets: no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target, err := s.Get(ctx, id)
	if err != nil {
		return WolTarget{}, WolResult{}, err
	}
	if !target.Enabled {
		return target, WolResult{}, &Error{Status: 409, Code: "WOL_TARGET_DISABLED", Message: "该唤醒设备已停用，请先在编辑中启用。"}
	}
	if s.wol == nil {
		return target, WolResult{}, errors.New("wol targets: no wake service")
	}
	request := WakeRequest{MAC: target.MAC}
	if target.Broadcast != nil {
		request.Broadcast = target.Broadcast
	}
	result, wakeErr := s.wol.Wake(ctx, request)
	now := s.clock().UnixMilli()
	ok := wakeErr == nil && result.OK
	simulated := result.Simulated
	summary := result.Summary
	var bytesValue any
	if wakeErr != nil {
		summary = wolErrorMessage(wakeErr)
	}
	summary = truncateText(summary, wolWakeSummaryMax)
	if ok {
		bytesValue = result.BytesSent
		value := result.BytesSent
		target.LastWakeBytes = &value
	} else {
		target.LastWakeBytes = nil
	}
	target.LastWakeAt = &now
	target.LastWakeOK = &ok
	target.LastWakeSimulated = &simulated
	target.LastWakeSummary = &summary
	if _, updateErr := s.db.ExecContext(ctx,
		"UPDATE wol_targets SET last_wake_at = ?, last_wake_ok = ?, last_wake_simulated = ?, last_wake_bytes = ?, last_wake_summary = ? WHERE id = ?",
		now, boolToInt(ok), boolToInt(simulated), bytesValue, summary, id,
	); updateErr != nil {
		log.Printf("[vantage] record Wake-on-LAN outcome for target %d: %v", id, updateErr)
	}
	if wakeErr != nil {
		return target, WolResult{}, wakeErr
	}
	return target, result, nil
}
