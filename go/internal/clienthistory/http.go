package clienthistory

import (
	"errors"
	"net/http"

	"vantage/internal/httpapi"
	"vantage/internal/model"
)

// Register mounts the read-only history endpoints. Authentication is enforced
// both by the outer httpapi pipeline and the explicit RequireAuth wrapper.
func (s *Service) Register(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("clienthistory: nil httpapi server")
	}
	if s == nil || s.db == nil {
		return errors.New("clienthistory: nil service")
	}
	mux := srv.Mux()
	mux.Handle("GET /api/clients/history", httpapi.RequireAuth(http.HandlerFunc(s.handleReport)))
	mux.Handle("GET /api/clients/history/{clientId}", httpapi.RequireAuth(http.HandlerFunc(s.handleDetail)))
	return nil
}

func (s *Service) handleReport(w http.ResponseWriter, r *http.Request) {
	report, err := s.Report(r.Context(), r.URL.Query().Get("range"))
	if err != nil {
		writeHistoryError(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, report)
}

func (s *Service) handleDetail(w http.ResponseWriter, r *http.Request) {
	detail, err := s.Detail(r.Context(), r.PathValue("clientId"), r.URL.Query().Get("range"))
	if err != nil {
		writeHistoryError(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, detail)
}

func writeHistoryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidRange):
		httpapi.WriteError(w, model.NewAppError(http.StatusBadRequest, "INVALID_RANGE", "时间范围仅支持 24h、7d、30d。"))
	case errors.Is(err, ErrInvalidClientID):
		httpapi.WriteError(w, model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "终端标识无效。"))
	case errors.Is(err, ErrClientNotFound):
		httpapi.WriteError(w, model.NewAppError(http.StatusNotFound, "NOT_FOUND", "未找到该终端的在线记录。"))
	default:
		httpapi.WriteError(w, err)
	}
}
