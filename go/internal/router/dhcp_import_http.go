package router

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"vantage/internal/changes"
	"vantage/internal/httpapi"
	"vantage/internal/model"
)

func (m *Module) registerDHCPImportRoutes() {
	m.srv.HandleFunc("POST /api/dhcp/reservations/import/validate", httpapi.WrapRole(m.handleReservationImportPreview, model.RoleAdmin, model.RoleOperator))
}

func (m *Module) handleReservationImportPreview(w http.ResponseWriter, r *http.Request) {
	var in struct {
		NetworkName string `json:"networkName"`
		Subnet      string `json:"subnet"`
		CSV         string `json:"csv"`
	}
	body := http.MaxBytesReader(w, r.Body, 384<<10)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		fail(w, changes.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "输入参数无效。"))
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		fail(w, changes.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "输入参数无效。"))
		return
	}
	data, err := m.router.DHCP(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	preview, err := changes.PreviewReservationImport(data.DhcpData, in.NetworkName, in.Subnet, in.CSV, m.router.Mode())
	if err != nil {
		fail(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, preview)
}
