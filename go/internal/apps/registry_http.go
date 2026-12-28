package apps

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"vantage/internal/httpapi"
	"vantage/internal/model"
	"vantage/internal/registry"
)

func registryAPIError(err error) error {
	var upstream *registry.UpstreamError
	if errors.As(err, &upstream) {
		switch upstream.Status {
		case http.StatusTooManyRequests:
			return model.NewAppError(http.StatusTooManyRequests, "REGISTRY_RATE_LIMITED", upstream.Reason)
		case http.StatusNotFound:
			return model.NewAppError(http.StatusNotFound, "REGISTRY_IMAGE_NOT_FOUND", upstream.Reason)
		case http.StatusBadRequest:
			return model.NewAppError(http.StatusBadRequest, "REGISTRY_QUERY_INVALID", upstream.Reason)
		}
		return model.NewAppError(http.StatusBadGateway, "REGISTRY_UPSTREAM_ERROR", upstream.Reason)
	}
	return model.NewAppError(http.StatusBadGateway, "REGISTRY_UNAVAILABLE", "镜像仓库目录服务暂时不可用，请稍后重试。")
}

func registryBoundedInt(raw string, fallback, max int) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > max {
		return 0, errors.New("invalid integer")
	}
	return value, nil
}

// handleRegistrySearch proxies bounded public Docker Hub repository search.
// Any authenticated console user with access to the store may browse; only admins can install.
func (m *Module) handleRegistrySearch(w http.ResponseWriter, r *http.Request) error {
	if _, err := requireUser(r); err != nil {
		return err
	}
	if m.Registry == nil {
		return model.NewAppError(http.StatusServiceUnavailable, "REGISTRY_DISABLED", "容器镜像管理未启用。")
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if query == "" || len([]rune(query)) > 100 || strings.ContainsAny(query, "\x00\r\n") {
		return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "搜索关键词长度须为 1–100 个字符，且不能包含换行或空字节。")
	}
	page, err := registryBoundedInt(r.URL.Query().Get("page"), 1, 1000)
	if err != nil {
		return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "搜索页码无效。")
	}
	limit, err := registryBoundedInt(r.URL.Query().Get("limit"), 20, 50)
	if err != nil {
		return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "每页数量必须在 1–50 之间。")
	}
	result, err := m.Registry.Search(r.Context(), query, page, limit)
	if err != nil {
		return registryAPIError(err)
	}
	httpapi.WriteJSON(w, http.StatusOK, result)
	return nil
}

func (m *Module) handleRegistryRepository(w http.ResponseWriter, r *http.Request) error {
	if _, err := requireUser(r); err != nil {
		return err
	}
	if m.Registry == nil {
		return model.NewAppError(http.StatusServiceUnavailable, "REGISTRY_DISABLED", "容器镜像管理未启用。")
	}
	namespace, name := r.PathValue("namespace"), r.PathValue("name")
	if !registry.ValidRepositoryPart(namespace) || !registry.ValidRepositoryPart(name) {
		return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "镜像仓库名称格式无效。")
	}
	limit, err := registryBoundedInt(r.URL.Query().Get("limit"), 30, 100)
	if err != nil {
		return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", "标签数量必须在 1–100 之间。")
	}
	result, err := m.Registry.Repository(r.Context(), namespace, name, limit)
	if err != nil {
		return registryAPIError(err)
	}
	httpapi.WriteJSON(w, http.StatusOK, result)
	return nil
}

func (m *Module) handleRegistryInstall(w http.ResponseWriter, r *http.Request) error {
	var input RegistryInstallInput
	if err := httpapi.DecodeJSON(r, &input); err != nil {
		return err
	}
	installed, err := m.Center.InstallRegistry(r.Context(), input)
	if err != nil {
		return err
	}
	portTexts := make([]string, 0, len(installed.Ports))
	for _, port := range installed.Ports {
		portTexts = append(portTexts, fmt.Sprintf("%d/%s", port.HostPort, port.Protocol))
	}
	m.audit(r, "app.installed", fmt.Sprintf("%s@%s", installed.Name, installed.ID), fmt.Sprintf("registry · %s · 端口 %s", installed.Image, strings.Join(portTexts, ", ")))
	httpapi.WriteJSON(w, http.StatusOK, installed)
	return nil
}
