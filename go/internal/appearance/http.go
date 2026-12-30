package appearance

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"vantage/internal/httpapi"
	"vantage/internal/model"
)

// maxUploadBody leaves room for multipart framing around one maximum-size image.
const maxUploadBody = MaxImageBytes + 64<<10

// Register builds the appearance service from the shared store and mounts its routes.
func Register(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("appearance: nil httpapi server")
	}
	if srv.Store == nil {
		return errors.New("appearance: httpapi server has no store")
	}
	svc, err := New(srv.Store.DB())
	if err != nil {
		return err
	}
	return svc.Register(srv)
}

// Register mounts GET /api/appearance (public), PUT /api/appearance (admin),
// POST /api/appearance/assets (admin upload) and the public asset endpoint.
// Origin / X-Vantage-Client CSRF checks run in httpapi.Server.ServeHTTP.
func (s *Service) Register(srv *httpapi.Server) error {
	if srv == nil {
		return errors.New("appearance: nil httpapi server")
	}
	admin := httpapi.RequireRole(model.RoleAdmin)
	mux := srv.Mux()
	mux.HandleFunc("GET /api/appearance", s.handleGet)
	mux.Handle("PUT /api/appearance", admin(s.handlePut(srv)))
	mux.HandleFunc("GET /api/appearance/assets/{id}", s.handleAsset)
	mux.Handle("POST /api/appearance/assets", admin(s.handleUpload(srv)))
	return nil
}

func (s *Service) handleGet(w http.ResponseWriter, _ *http.Request) {
	cfg, err := s.Get()
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, cfg)
}

func (s *Service) handlePut(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := httpapi.UserFromRequest(r)
		if user == nil {
			httpapi.WriteError(w, model.NewAppError(http.StatusUnauthorized, "UNAUTHENTICATED", "请先登录控制台。"))
			return
		}
		var update Update
		if err := httpapi.DecodeJSON(r, &update); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		saved, err := s.Save(update.config(), &user.ID)
		if err != nil {
			srv.AuditResult(r, "appearance.update", "外观设置", "更新外观设置失败", "failure")
			httpapi.WriteError(w, err)
			return
		}
		srv.Audit(r, "appearance.update", "外观设置", "已更新外观设置")
		httpapi.WriteJSON(w, http.StatusOK, saved)
	}
}

func (s *Service) handleUpload(srv *httpapi.Server) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxUploadBody {
			httpapi.WriteError(w, model.NewAppError(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "图片不能超过 5 MB。"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadBody)
		data, err := readUploadedImage(r)
		if err != nil {
			srv.AuditResult(r, "appearance.asset.upload", "外观图片", "上传外观图片失败", "failure")
			httpapi.WriteError(w, err)
			return
		}
		asset, err := s.PutAsset(data)
		if err != nil {
			srv.AuditResult(r, "appearance.asset.upload", "外观图片", "上传外观图片失败", "failure")
			httpapi.WriteError(w, err)
			return
		}
		srv.Audit(r, "appearance.asset.upload", "外观图片", fmt.Sprintf("已上传外观图片（%s，%d 字节）", asset.Mime, asset.Size))
		httpapi.WriteJSON(w, http.StatusCreated, asset)
	}
}

// readUploadedImage reads at most one "file" part; client filenames and declared
// content types are ignored (type detection uses magic bytes only).
func readUploadedImage(r *http.Request) ([]byte, error) {
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, model.NewAppError(http.StatusBadRequest, "INVALID_UPLOAD", "上传请求无效。")
	}
	for parts := 0; parts < 8; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, uploadReadError(err)
		}
		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}
		chunk, readErr := io.ReadAll(io.LimitReader(part, MaxImageBytes+1))
		_ = part.Close()
		if readErr != nil {
			return nil, uploadReadError(readErr)
		}
		if len(chunk) > MaxImageBytes {
			return nil, model.NewAppError(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "图片不能超过 5 MB。")
		}
		if len(chunk) == 0 {
			return nil, validationError("请选择要上传的图片。")
		}
		return chunk, nil
	}
	return nil, validationError("请选择要上传的图片。")
}

func uploadReadError(err error) error {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return model.NewAppError(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "图片不能超过 5 MB。")
	}
	return model.NewAppError(http.StatusBadRequest, "INVALID_UPLOAD", "上传请求无效。")
}

func (s *Service) handleAsset(w http.ResponseWriter, r *http.Request) {
	mime, data, ok, err := s.Asset(r.PathValue("id"))
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	if !ok {
		httpapi.WriteError(w, model.NewAppError(http.StatusNotFound, "NOT_FOUND", "图片不存在。"))
		return
	}
	header := w.Header()
	header.Set("Content-Type", mime)
	header.Set("Content-Length", strconv.Itoa(len(data)))
	header.Set("Cache-Control", "public, max-age=31536000, immutable")
	header.Set("Content-Disposition", `inline; filename="appearance`+assetExtension(mime)+`"`)
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}

func assetExtension(mime string) string {
	switch mime {
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/webp":
		return ".webp"
	default:
		return ""
	}
}
