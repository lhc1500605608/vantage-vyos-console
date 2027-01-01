package upgrade

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"vantage/internal/httpapi"
	"vantage/internal/ipc"
	"vantage/internal/model"
	"vantage/internal/version"
)

// Module serves admin-only version check and safe self-upgrade endpoints.
type Module struct {
	srv         *httpapi.Server
	guardSocket string
	dataDir     string
	repo        string
	httpClient  *http.Client

	mu           sync.Mutex
	cachedLatest *ReleaseInfo
	cachedAt     time.Time
	cachedErr    string
	applying     bool
}

// StatusResponse is returned by GET /api/system/upgrade/status.
type StatusResponse struct {
	Current          version.BuildInfo `json:"current"`
	DeploymentMode   string            `json:"deploymentMode"` // "native" | "docker" | "standalone"
	CanSelfUpgrade   bool              `json:"canSelfUpgrade"`
	Repo             string            `json:"repo"`
	Latest           *ReleaseInfo      `json:"latest,omitempty"`
	UpdateAvailable  bool              `json:"updateAvailable"`
	CheckError       string            `json:"checkError,omitempty"`
	CheckedAt        *int64            `json:"checkedAt,omitempty"`
	Applying         bool              `json:"applying"`
	DockerUpgradeCmd string            `json:"dockerUpgradeCmd,omitempty"`
	CLIUpgradeCmd    string            `json:"cliUpgradeCmd,omitempty"`
}

// Register mounts /api/system/upgrade/* endpoints on the API server.
func Register(srv *httpapi.Server) error {
	repo := strings.TrimSpace(os.Getenv("VANTAGE_RELEASE_REPO"))
	if repo == "" || !repoNamePattern.MatchString(repo) {
		repo = version.Repo
	}
	m := &Module{
		srv:         srv,
		guardSocket: strings.TrimSpace(srv.Config.BackupSocket),
		dataDir:     srv.Config.DataDir,
		repo:        repo,
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return errors.New("refusing non-HTTPS redirect")
				}
				return nil
			},
		},
	}

	admin := httpapi.RequireRole(model.RoleAdmin)
	mux := srv.Mux()
	mux.Handle("GET /api/system/upgrade/status", admin(http.HandlerFunc(m.handleStatus)))
	mux.Handle("POST /api/system/upgrade/apply", admin(http.HandlerFunc(m.handleApplyGitHub)))
	mux.Handle("POST /api/system/upgrade/upload", admin(http.HandlerFunc(m.handleApplyUpload)))
	mux.Handle("GET /api/system/logs", admin(http.HandlerFunc(m.handleSystemLogs)))
	return nil
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	httpapi.WriteError(w, model.NewAppError(status, code, message))
}

func (m *Module) detectDeploymentMode() (mode string, canSelfUpgrade bool) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("VANTAGE_DEPLOYMENT_MODE")), "docker") {
		return "docker", false
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker", false
	}
	if m.guardSocket != "" {
		if st, err := os.Stat(m.guardSocket); err == nil && st.Mode()&os.ModeSocket != 0 {
			return "native", true
		}
	}
	return "standalone", false
}

func (m *Module) handleStatus(w http.ResponseWriter, r *http.Request) {
	refresh := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	latest, checkedAt, checkErr := m.getLatestRelease(r.Context(), refresh)

	depMode, canSelf := m.detectDeploymentMode()
	cur := version.Info()
	updateAvail := false
	if latest != nil && latest.Tag != "" {
		updateAvail = CompareSemver(cur.Version, latest.Tag) < 0
	}

	m.mu.Lock()
	applying := m.applying
	m.mu.Unlock()

	resp := StatusResponse{
		Current:         cur,
		DeploymentMode:  depMode,
		CanSelfUpgrade:  canSelf,
		Repo:            m.repo,
		Latest:          latest,
		UpdateAvailable: updateAvail,
		CheckError:      checkErr,
		Applying:        applying,
		CLIUpgradeCmd:   fmt.Sprintf("sudo sh /config/vantage/vantage-deploy.sh upgrade --version latest"),
	}
	if !checkedAt.IsZero() {
		ms := checkedAt.UnixMilli()
		resp.CheckedAt = &ms
	}
	if depMode == "docker" {
		resp.DockerUpgradeCmd = "docker compose pull && docker compose up -d"
	}
	httpapi.WriteJSON(w, http.StatusOK, resp)
}

type githubReleaseDTO struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	HTMLURL     string `json:"html_url"`
	Body        string `json:"body"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func (m *Module) getLatestRelease(ctx context.Context, forceRefresh bool) (*ReleaseInfo, time.Time, string) {
	m.mu.Lock()
	if !forceRefresh && !m.cachedAt.IsZero() && time.Since(m.cachedAt) < 10*time.Minute {
		var cp *ReleaseInfo
		if m.cachedLatest != nil {
			v := *m.cachedLatest
			cp = &v
		}
		t := m.cachedAt
		e := m.cachedErr
		m.mu.Unlock()
		return cp, t, e
	}
	m.mu.Unlock()

	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", m.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, time.Now(), err.Error()
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "vantage-vyos-console/"+version.Version)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		msg := "无法连接 GitHub Releases（可改用离线升级包）"
		m.cacheResult(nil, msg)
		return nil, time.Now(), msg
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		msg := "当前仓库尚未发布正式 Release（可改用离线升级包）"
		m.cacheResult(nil, msg)
		return nil, time.Now(), msg
	}
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("GitHub Releases 返回 HTTP %d", resp.StatusCode)
		m.cacheResult(nil, msg)
		return nil, time.Now(), msg
	}

	var dto githubReleaseDTO
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&dto); err != nil {
		msg := "解析 Release 元数据失败"
		m.cacheResult(nil, msg)
		return nil, time.Now(), msg
	}

	wantSuffix := fmt.Sprintf("-linux-%s.tar.gz", runtime.GOARCH)
	info := &ReleaseInfo{
		Tag:         strings.TrimSpace(dto.TagName),
		Name:        strings.TrimSpace(dto.Name),
		PublishedAt: strings.TrimSpace(dto.PublishedAt),
		HTMLURL:     strings.TrimSpace(dto.HTMLURL),
		Notes:       strings.TrimSpace(dto.Body),
	}
	if info.Name == "" {
		info.Name = info.Tag
	}
	for _, a := range dto.Assets {
		if strings.HasSuffix(a.Name, wantSuffix) {
			info.AssetName = a.Name
			info.AssetURL = a.BrowserDownloadURL
			info.AssetSize = a.Size
		} else if a.Name == "SHA256SUMS" {
			info.SHA256URL = a.BrowserDownloadURL
			info.SHA256Available = true
		}
	}

	m.cacheResult(info, "")
	return info, time.Now(), ""
}

func (m *Module) cacheResult(info *ReleaseInfo, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cachedLatest = info
	m.cachedErr = errMsg
	m.cachedAt = time.Now()
}

func (m *Module) acquireApplyLock() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applying {
		return false
	}
	m.applying = true
	return true
}

func (m *Module) releaseApplyLock() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applying = false
}

func (m *Module) handleApplyGitHub(w http.ResponseWriter, r *http.Request) {
	depMode, canSelf := m.detectDeploymentMode()
	if !canSelf {
		writeAPIError(w, http.StatusConflict, "UPGRADE_NOT_SUPPORTED",
			fmt.Sprintf("当前部署模式（%s）不支持在线自升级，请使用 Docker 或 CLI 升级。", depMode))
		return
	}
	if !m.acquireApplyLock() {
		writeAPIError(w, http.StatusConflict, "UPGRADE_IN_PROGRESS", "已有升级任务正在执行，请稍候。")
		return
	}
	defer m.releaseApplyLock()

	latest, _, checkErr := m.getLatestRelease(r.Context(), true)
	if checkErr != "" || latest == nil {
		writeAPIError(w, http.StatusBadGateway, "RELEASE_UNAVAILABLE", "无法获取最新版本信息："+checkErr)
		return
	}
	if latest.AssetURL == "" || latest.AssetName == "" {
		writeAPIError(w, http.StatusBadRequest, "ASSET_MISSING", fmt.Sprintf("Release %s 缺少 linux-%s 升级包。", latest.Tag, runtime.GOARCH))
		return
	}
	if !latest.SHA256Available || latest.SHA256URL == "" {
		writeAPIError(w, http.StatusBadRequest, "SHA256_MISSING", "为保证升级安全，在线升级要求 Release 包含 SHA256SUMS 校验文件。")
		return
	}
	if err := ValidateBundleName(latest.AssetName); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_ASSET", err.Error())
		return
	}
	if err := ValidateAllowedReleaseURL(latest.AssetURL, m.repo); err != nil {
		writeAPIError(w, http.StatusBadRequest, "DISALLOWED_URL", err.Error())
		return
	}
	if err := ValidateAllowedReleaseURL(latest.SHA256URL, m.repo); err != nil {
		writeAPIError(w, http.StatusBadRequest, "DISALLOWED_URL", err.Error())
		return
	}

	dlClient := &http.Client{
		Timeout: 180 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return ValidateAllowedReleaseURL(req.URL.String(), m.repo)
		},
	}

	// 1. Download SHA256SUMS
	sumsReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, latest.SHA256URL, nil)
	sumsReq.Header.Set("User-Agent", "vantage-vyos-console/"+version.Version)
	sumsResp, err := dlClient.Do(sumsReq)
	if err != nil || sumsResp.StatusCode != http.StatusOK {
		if sumsResp != nil {
			sumsResp.Body.Close()
		}
		writeAPIError(w, http.StatusBadGateway, "DOWNLOAD_FAILED", "下载 SHA256SUMS 失败。")
		return
	}
	sumsBytes, err := io.ReadAll(io.LimitReader(sumsResp.Body, 256<<10))
	sumsResp.Body.Close()
	if err != nil {
		writeAPIError(w, http.StatusBadGateway, "DOWNLOAD_FAILED", "读取 SHA256SUMS 失败。")
		return
	}
	expectedSHA, ok := ParseSHA256Sums(string(sumsBytes), latest.AssetName)
	if !ok {
		writeAPIError(w, http.StatusBadRequest, "SHA256_NOT_FOUND", "SHA256SUMS 中未找到对应架构升级包的校验值。")
		return
	}

	// 2. Download tarball into staging dir and compute SHA256 on the fly
	stagingDir := filepath.Join(m.dataDir, "upgrade-staging")
	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "STAGE_FAILED", err.Error())
		return
	}
	_ = os.Chmod(stagingDir, 0o755)
	dstPath := filepath.Join(stagingDir, latest.AssetName)

	assetReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, latest.AssetURL, nil)
	assetReq.Header.Set("User-Agent", "vantage-vyos-console/"+version.Version)
	assetResp, err := dlClient.Do(assetReq)
	if err != nil || assetResp.StatusCode != http.StatusOK {
		if assetResp != nil {
			assetResp.Body.Close()
		}
		writeAPIError(w, http.StatusBadGateway, "DOWNLOAD_FAILED", "下载升级包失败。")
		return
	}
	defer assetResp.Body.Close()

	actualSHA, writeErr := writeStreamAndHash(assetResp.Body, dstPath, MaxBundleBytes)
	if writeErr != nil {
		_ = os.Remove(dstPath)
		writeAPIError(w, http.StatusBadGateway, "DOWNLOAD_FAILED", "保存升级包失败："+writeErr.Error())
		return
	}
	if actualSHA != expectedSHA {
		_ = os.Remove(dstPath)
		writeAPIError(w, http.StatusBadRequest, "SHA256_MISMATCH", "升级包 SHA-256 校验不匹配，已终止升级。")
		return
	}

	result, err := m.invokeGuarddUpgrade(r.Context(), &GuardApplyRequest{
		BundleName:     latest.AssetName,
		ExpectedSHA256: expectedSHA,
		TargetVersion:  latest.Tag,
	})
	if err != nil {
		_ = os.Remove(dstPath)
		m.srv.AuditResult(r, "system.upgrade.apply", latest.Tag, err.Error(), "failure")
		writeAPIError(w, http.StatusBadGateway, "UPGRADE_FAILED", err.Error())
		return
	}

	m.srv.AuditResult(r, "system.upgrade.apply", result.AppliedVersion, "snapshot="+result.RollbackSnapshot, "success")
	httpapi.WriteJSON(w, http.StatusOK, result)
}

func (m *Module) handleApplyUpload(w http.ResponseWriter, r *http.Request) {
	depMode, canSelf := m.detectDeploymentMode()
	if !canSelf {
		writeAPIError(w, http.StatusConflict, "UPGRADE_NOT_SUPPORTED",
			fmt.Sprintf("当前部署模式（%s）不支持在线自升级，请使用 Docker 或 CLI 升级。", depMode))
		return
	}
	if !m.acquireApplyLock() {
		writeAPIError(w, http.StatusConflict, "UPGRADE_IN_PROGRESS", "已有升级任务正在执行，请稍候。")
		return
	}
	defer m.releaseApplyLock()

	r.Body = http.MaxBytesReader(w, r.Body, MaxBundleBytes+(1<<20))
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_UPLOAD", "上传升级包解析失败（最大 80 MiB）。")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	file, _, err := r.FormFile("bundle")
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "MISSING_BUNDLE", "请选择 .tar.gz 升级包文件。")
		return
	}
	defer file.Close()

	expectedSHA := strings.ToLower(strings.TrimSpace(r.FormValue("sha256")))
	if expectedSHA != "" {
		if err := ValidateSHA256(expectedSHA); err != nil {
			writeAPIError(w, http.StatusBadRequest, "INVALID_SHA256", "提供的 SHA-256 校验值格式无效（应为 64 位十六进制）。")
			return
		}
	}

	stagingDir := filepath.Join(m.dataDir, "upgrade-staging")
	if err := os.MkdirAll(stagingDir, 0o755); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "STAGE_FAILED", err.Error())
		return
	}
	_ = os.Chmod(stagingDir, 0o755)
	bundleName := fmt.Sprintf("upload-%d.tar.gz", time.Now().UnixMilli())
	dstPath := filepath.Join(stagingDir, bundleName)

	actualSHA, writeErr := writeStreamAndHash(file, dstPath, MaxBundleBytes)
	if writeErr != nil {
		_ = os.Remove(dstPath)
		writeAPIError(w, http.StatusBadRequest, "UPLOAD_FAILED", "保存上传文件失败："+writeErr.Error())
		return
	}
	if expectedSHA != "" && actualSHA != expectedSHA {
		_ = os.Remove(dstPath)
		writeAPIError(w, http.StatusBadRequest, "SHA256_MISMATCH", "上传的升级包 SHA-256 与预期不符。")
		return
	}

	result, err := m.invokeGuarddUpgrade(r.Context(), &GuardApplyRequest{
		BundleName:     bundleName,
		ExpectedSHA256: actualSHA,
	})
	if err != nil {
		_ = os.Remove(dstPath)
		m.srv.AuditResult(r, "system.upgrade.upload", bundleName, err.Error(), "failure")
		writeAPIError(w, http.StatusBadGateway, "UPGRADE_FAILED", err.Error())
		return
	}

	m.srv.AuditResult(r, "system.upgrade.upload", result.AppliedVersion, "snapshot="+result.RollbackSnapshot, "success")
	httpapi.WriteJSON(w, http.StatusOK, result)
}

func (m *Module) invokeGuarddUpgrade(ctx context.Context, req *GuardApplyRequest) (*GuardApplyResult, error) {
	callCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(callCtx, "unix", m.guardSocket)
	if err != nil {
		return nil, fmt.Errorf("连接守护进程失败：%w", err)
	}
	defer conn.Close()
	if dl, ok := callCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	wire, err := json.Marshal(ipc.Request{
		Op:          "self-upgrade",
		SelfUpgrade: req,
	})
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(wire, '\n')); err != nil {
		return nil, fmt.Errorf("发送升级指令失败：%w", err)
	}
	line, err := bufio.NewReader(io.LimitReader(conn, ipc.MaxLineBytes)).ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("读取守护进程响应失败：%w", err)
	}
	var resp ipc.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("解析守护进程响应失败：%w", err)
	}
	if !resp.OK || resp.SelfUpgrade == nil {
		msg := resp.Error
		if msg == "" {
			msg = "守护进程拒绝了升级请求"
		}
		return nil, errors.New(msg)
	}
	return resp.SelfUpgrade, nil
}

func writeStreamAndHash(src io.Reader, dstPath string, maxBytes int64) (string, error) {
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, maxBytes+1))
	closeErr := out.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n == 0 || n > maxBytes {
		return "", fmt.Errorf("file size %d out of bounds", n)
	}
	_ = os.Chmod(dstPath, 0o644)
	return hex.EncodeToString(h.Sum(nil)), nil
}
