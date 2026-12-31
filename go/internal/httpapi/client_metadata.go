package httpapi

import (
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	clientMetadataGroupMax   = 32
	clientMetadataNoteMax    = 200
	clientMetadataIDMax      = 128
	clientMetadataBulkMax    = 500
	clientMetadataAudit      = "client.metadata.update"
	clientMetadataBulkTarget = "client_metadata:bulk"
)

// Demo/legacy client ids are short slugs; live ids are mac:<mac> or ip:<ip>.
var legacyClientIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type clientMetadataInput struct {
	ClientID string `json:"clientId"`
	Group    string `json:"group"`
	Note     string `json:"note"`
}

type clientMetadataItem struct {
	ClientID  string `json:"clientId"`
	Group     string `json:"group"`
	Note      string `json:"note"`
	UpdatedAt int64  `json:"updatedAt"`
}

type clientMetadataList struct {
	Items []clientMetadataItem `json:"items"`
}

type clientMetadataSaveResponse struct {
	OK      bool                `json:"ok"`
	Cleared bool                `json:"cleared,omitempty"`
	Item    *clientMetadataItem `json:"item,omitempty"`
}

type clientMetadataBulkInput struct {
	ClientIDs []string `json:"clientIds"`
	Group     string   `json:"group"`
}

type clientMetadataBulkResponse struct {
	OK      bool                 `json:"ok"`
	Updated int                  `json:"updated"`
	Items   []clientMetadataItem `json:"items"`
}

func clientMetadataValidationError(message string) error {
	return model.NewAppError(400, "VALIDATION_ERROR", message)
}

// normalizeClientMetadataID accepts the live mac:/ip: ids plus demo slug ids and returns the
// canonical key so labels follow a client across MAC case or IPv6 spelling changes.
func normalizeClientMetadataID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > clientMetadataIDMax {
		return "", clientMetadataValidationError("终端标识无效。")
	}
	if rest, ok := strings.CutPrefix(id, "mac:"); ok {
		mac, err := net.ParseMAC(rest)
		if err != nil || len(mac) != 6 {
			return "", clientMetadataValidationError("终端标识无效。")
		}
		return "mac:" + strings.ToLower(mac.String()), nil
	}
	if rest, ok := strings.CutPrefix(id, "ip:"); ok {
		return normalizeIPClientMetadataID(rest)
	}
	if addr, err := netip.ParseAddr(id); err == nil && addr.Zone() == "" {
		return "ip:" + addr.Unmap().String(), nil
	}
	if legacyClientIDPattern.MatchString(id) {
		return id, nil
	}
	return "", clientMetadataValidationError("终端标识无效。")
}

func normalizeIPClientMetadataID(raw string) (string, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return "", clientMetadataValidationError("终端标识无效。")
	}
	return "ip:" + addr.Unmap().String(), nil
}

func normalizeClientMetadataText(raw, field string, maxRunes int) (string, error) {
	value := strings.TrimSpace(raw)
	if !utf8.ValidString(value) {
		return "", clientMetadataValidationError(field + "无效。")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", clientMetadataValidationError(field + "不能包含控制字符。")
		}
	}
	if utf8.RuneCountInString(value) > maxRunes {
		return "", clientMetadataValidationError(field + "不能超过 " + strconv.Itoa(maxRunes) + " 个字符。")
	}
	return value, nil
}

func clientMetadataAuditDetail(group, note string) string {
	switch {
	case group != "" && note != "":
		return "保存分组与备注"
	case group != "":
		return "保存分组"
	default:
		return "保存备注"
	}
}

func (s *Server) registerClientMetadataRoutes() {
	operator := RequireRole(model.RoleAdmin, model.RoleOperator)
	s.mux.Handle("GET /api/clients/metadata", RequireAuth(s.handle(s.clientMetadataList)))
	s.mux.Handle("POST /api/clients/metadata", operator(s.handle(s.clientMetadataPost)))
	s.mux.Handle("POST /api/clients/metadata/bulk", operator(s.handle(s.clientMetadataBulk)))
	s.mux.Handle("PUT /api/clients/metadata/{clientId}", operator(s.handle(s.clientMetadataPut)))
	s.mux.Handle("DELETE /api/clients/metadata/{clientId}", operator(s.handle(s.clientMetadataDelete)))
}

func (s *Server) clientMetadataList(w http.ResponseWriter, r *http.Request) error {
	stored, err := s.Store.ListClientMetadata(r.Context())
	if err != nil {
		return err
	}
	items := make([]clientMetadataItem, 0, len(stored))
	for _, item := range stored {
		items = append(items, clientMetadataItem{
			ClientID:  item.ClientID,
			Group:     item.Group,
			Note:      item.Note,
			UpdatedAt: item.UpdatedAt,
		})
	}
	WriteJSON(w, http.StatusOK, clientMetadataList{Items: items})
	return nil
}

func (s *Server) clientMetadataPost(w http.ResponseWriter, r *http.Request) error {
	var input clientMetadataInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	if strings.TrimSpace(input.ClientID) == "" {
		return clientMetadataValidationError("缺少终端标识。")
	}
	return s.saveClientMetadata(w, r, input.ClientID, input)
}

func (s *Server) clientMetadataPut(w http.ResponseWriter, r *http.Request) error {
	var input clientMetadataInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	return s.saveClientMetadata(w, r, r.PathValue("clientId"), input)
}

func (s *Server) clientMetadataBulk(w http.ResponseWriter, r *http.Request) error {
	var input clientMetadataBulkInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	ids := make([]string, 0, len(input.ClientIDs))
	seen := make(map[string]struct{}, len(input.ClientIDs))
	for _, rawID := range input.ClientIDs {
		clientID, err := normalizeClientMetadataID(rawID)
		if err != nil {
			return err
		}
		if _, duplicate := seen[clientID]; duplicate {
			continue
		}
		seen[clientID] = struct{}{}
		ids = append(ids, clientID)
	}
	if len(ids) == 0 {
		return clientMetadataValidationError("请至少选择一台终端。")
	}
	if len(ids) > clientMetadataBulkMax {
		return clientMetadataValidationError("一次最多批量设置 500 台终端。")
	}
	group, err := normalizeClientMetadataText(input.Group, "分组名称", clientMetadataGroupMax)
	if err != nil {
		return err
	}
	updated, stored, err := s.Store.BulkSetClientGroup(r.Context(), ids, group, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	items := make([]clientMetadataItem, 0, len(stored))
	for _, item := range stored {
		items = append(items, clientMetadataItem{
			ClientID:  item.ClientID,
			Group:     item.Group,
			Note:      item.Note,
			UpdatedAt: item.UpdatedAt,
		})
	}
	s.AuditResult(r, clientMetadataAudit, clientMetadataBulkTarget,
		"批量设置 "+strconv.Itoa(updated)+" 台终端分组", "success")
	WriteJSON(w, http.StatusOK, clientMetadataBulkResponse{OK: true, Updated: updated, Items: items})
	return nil
}

func (s *Server) saveClientMetadata(w http.ResponseWriter, r *http.Request, rawClientID string, input clientMetadataInput) error {
	clientID, err := normalizeClientMetadataID(rawClientID)
	if err != nil {
		return err
	}
	if bodyID := strings.TrimSpace(input.ClientID); bodyID != "" {
		canonical, err := normalizeClientMetadataID(bodyID)
		if err != nil {
			return err
		}
		if canonical != clientID {
			return clientMetadataValidationError("终端标识与请求路径不一致。")
		}
	}
	group, err := normalizeClientMetadataText(input.Group, "分组名称", clientMetadataGroupMax)
	if err != nil {
		return err
	}
	note, err := normalizeClientMetadataText(input.Note, "备注", clientMetadataNoteMax)
	if err != nil {
		return err
	}
	if group == "" && note == "" {
		if err := s.Store.DeleteClientMetadata(r.Context(), clientID); err != nil {
			return err
		}
		s.Audit(r, clientMetadataAudit, clientID, "清除终端分组与备注")
		WriteJSON(w, http.StatusOK, clientMetadataSaveResponse{OK: true, Cleared: true})
		return nil
	}
	updatedAt := time.Now().UnixMilli()
	if err := s.Store.UpsertClientMetadata(r.Context(), store.ClientMetadata{
		ClientID: clientID, Group: group, Note: note, UpdatedAt: updatedAt,
	}); err != nil {
		return err
	}
	s.Audit(r, clientMetadataAudit, clientID, clientMetadataAuditDetail(group, note))
	item := clientMetadataItem{ClientID: clientID, Group: group, Note: note, UpdatedAt: updatedAt}
	WriteJSON(w, http.StatusOK, clientMetadataSaveResponse{OK: true, Item: &item})
	return nil
}

func (s *Server) clientMetadataDelete(w http.ResponseWriter, r *http.Request) error {
	clientID, err := normalizeClientMetadataID(r.PathValue("clientId"))
	if err != nil {
		return err
	}
	if err := s.Store.DeleteClientMetadata(r.Context(), clientID); err != nil {
		return err
	}
	s.Audit(r, clientMetadataAudit, clientID, "清除终端分组与备注")
	WriteJSON(w, http.StatusOK, clientMetadataSaveResponse{OK: true, Cleared: true})
	return nil
}
