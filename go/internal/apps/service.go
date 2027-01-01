// Package apps implements the Docker Store (App Center) over declarative vapp
// manifests and the native Compose stack orchestrator.
package apps

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"vantage/internal/containers"
	"vantage/internal/model"
)

const maskValue = "••••••••"

var (
	slugRe        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)
	networkNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	numberValueRe = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)
)

// CenterConfig carries the non-secret configuration the App Center needs.
type CenterConfig struct {
	Mode          string
	PluginDir     string
	PublicHost    string
	DefaultBindIP string
}

// InstallInput is the POST /api/apps/install body.
type InstallInput struct {
	TemplateID   string            `json:"templateId"`
	InstanceName string            `json:"instanceName"`
	Settings     map[string]string `json:"settings,omitempty"`
	Ports        map[string]int    `json:"ports,omitempty"`
	BindIP       *string           `json:"bindIp,omitempty"`
}

// NetworkInput is the POST /api/networks body.
type NetworkInput struct {
	Name     string `json:"name"`
	Subnet   string `json:"subnet,omitempty"`
	Gateway  string `json:"gateway,omitempty"`
	Internal bool   `json:"internal,omitempty"`
}

// VolumeInput is the POST /api/volumes body.
type VolumeInput struct {
	Name string `json:"name"`
}

// ReloadResult is returned by POST /api/apps/reload.
type ReloadResult struct {
	Loaded int                      `json:"loaded"`
	Errors []containers.PluginError `json:"errors"`
}

// UninstallResult is returned by POST /api/apps/:id/uninstall.
type UninstallResult struct {
	Removed        containers.InstalledApp `json:"removed"`
	VolumesRemoved bool                    `json:"volumesRemoved"`
}

// AppCenter coordinates declarative app manifests with a container backend.
type AppCenter struct {
	backend containers.Backend
	cfg     CenterConfig

	opMu         sync.Mutex
	catalogMu    sync.RWMutex
	manifests    []LoadedManifest
	pluginErrors []containers.PluginError
}

func NewAppCenter(backend containers.Backend, cfg CenterConfig) *AppCenter {
	if cfg.DefaultBindIP == "" {
		cfg.DefaultBindIP = "127.0.0.1"
	}
	center := &AppCenter{backend: backend, cfg: cfg}
	center.ReloadCatalog()
	return center
}

func (c *AppCenter) Config() CenterConfig { return c.cfg }

// ReloadCatalog rescans the template catalog and replaces the in-memory templates.
func (c *AppCenter) ReloadCatalog() ReloadResult {
	result := LoadCatalog(c.cfg.PluginDir)
	manifests := result.Manifests
	if manifests == nil {
		manifests = []LoadedManifest{}
	}
	errs := result.Errors
	if errs == nil {
		errs = []containers.PluginError{}
	}
	c.catalogMu.Lock()
	c.manifests = manifests
	c.pluginErrors = errs
	c.catalogMu.Unlock()
	return ReloadResult{Loaded: len(manifests), Errors: append([]containers.PluginError{}, errs...)}
}

func (c *AppCenter) template(id string) (LoadedManifest, bool) {
	c.catalogMu.RLock()
	defer c.catalogMu.RUnlock()
	for _, item := range c.manifests {
		if item.Manifest.ID == id {
			return item, true
		}
	}
	return LoadedManifest{}, false
}

func (c *AppCenter) deriveInstalled(containersList []containers.DockerContainer) []containers.InstalledApp {
	apps := []containers.InstalledApp{}
	for _, container := range containersList {
		if container.Labels["vantage.managed"] != "true" {
			continue
		}
		templateID := container.Labels["vantage.app"]
		instance := container.Labels["vantage.instance"]
		if instance == "" {
			if container.AppID != nil && *container.AppID != "" {
				instance = *container.AppID
			} else {
				instance = strings.TrimPrefix(container.Name, "vantage-")
			}
		}
		var manifest *containers.AppManifest
		if loaded, ok := c.template(templateID); ok {
			copied := loaded.Manifest
			manifest = &copied
		}
		secretKeys := map[string]bool{}
		for _, key := range strings.Split(container.Labels["vantage.secretKeys"], ",") {
			if key != "" {
				secretKeys[key] = true
			}
		}
		settings := []containers.InstalledAppSetting{}
		if manifest != nil {
			for _, field := range manifest.Env {
				if field.Type == "password" || secretKeys[field.Key] {
					settings = append(settings, containers.InstalledAppSetting{Key: field.Key, Label: field.Label, Value: maskValue, Secret: true})
					continue
				}
				value := ""
				if stored, ok := container.Labels["vantage.setting."+field.Key]; ok {
					value = containers.SafeDecodeURIComponent(stored)
				} else if field.Default != nil {
					value = *field.Default
				}
				settings = append(settings, containers.InstalledAppSetting{Key: field.Key, Label: field.Label, Value: value, Secret: false})
			}
		}
		volumes := []containers.InstalledAppVolume{}
		if manifest != nil {
			for _, volume := range manifest.Volumes {
				name := container.Labels["vantage.volume."+volume.Name]
				if name == "" {
					name = "vantage-" + instance + "-" + volume.Name
				}
				volumes = append(volumes, containers.InstalledAppVolume{Name: name, MountPath: volume.ContainerPath})
			}
		} else if count, convErr := strconv.Atoi(container.Labels["vantage.volume.count"]); convErr == nil && count >= 1 && count <= maxRegistryVolumes {
			for index := 0; index < count; index++ {
				name := container.Labels["vantage.volume.name."+strconv.Itoa(index)]
				mountPath := container.Labels["vantage.volume.path."+strconv.Itoa(index)]
				if name != "" && mountPath != "" {
					volumes = append(volumes, containers.InstalledAppVolume{Name: name, MountPath: mountPath})
				}
			}
		}
		mappedPorts := make([]containers.InstalledAppPort, 0, len(container.Ports))
		for _, port := range container.Ports {
			mapped := port
			if port.HostIP != nil {
				ip := *port.HostIP
				mapped.HostIP = &ip
			}
			if manifest != nil {
				for _, definition := range manifest.Ports {
					if definition.ContainerPort == port.ContainerPort && definition.Protocol == port.Protocol {
						mapped.Name = definition.Name
						break
					}
				}
			}
			mappedPorts = append(mappedPorts, mapped)
		}
		var webURL *string
		if manifest != nil && manifest.Web != nil {
			for _, port := range mappedPorts {
				if port.Name == manifest.Web.Port && port.Protocol == "tcp" && port.HostPort != 0 {
					url := fmt.Sprintf("http://127.0.0.1:%d%s", port.HostPort, manifest.Web.Path)
					webURL = &url
					break
				}
			}
		}
		item := containers.InstalledApp{
			ID:            instance,
			TemplateID:    templateID,
			Name:          templateID,
			Version:       "unknown",
			Icon:          "box",
			Category:      "utility",
			Description:   "由本机容器管理，无匹配模板。",
			ContainerID:   container.ID,
			ContainerName: container.Name,
			Status:        container.State,
			Health:        container.Health,
			StatusText:    container.StatusText,
			Image:         container.Image,
			CreatedAt:     container.CreatedAt,
			Ports:         mappedPorts,
			Volumes:       volumes,
			Settings:      settings,
			WebURL:        webURL,
			CPUPercent:    container.CPUPercent,
			MemoryBytes:   container.MemoryBytes,
			Simulated:     c.backend.Simulated(),
		}
		if manifest != nil {
			item.Name = manifest.Name
			if v := container.Labels["vantage.version"]; v != "" {
				item.Version = v
			} else if manifest.Version != "" {
				item.Version = manifest.Version
			}
			item.Icon = manifest.Icon
			item.Category = manifest.Category
			item.Description = manifest.Description
		} else if display := container.Labels["vantage.displayName"]; display != "" {
			item.Name = display
			if strings.HasPrefix(templateID, registryAppPrefix) {
				tag := container.Labels["vantage.version"]
				if tag == "" {
					tag = "unknown"
				}
				item.Description = "Docker Hub 公开镜像 · " + strings.TrimPrefix(templateID, registryAppPrefix) + ":" + tag
			}
		}
		if v := container.Labels["vantage.version"]; v != "" {
			item.Version = v
		}
		apps = append(apps, item)
	}
	sort.SliceStable(apps, func(i, j int) bool {
		leftName := strings.ToLower(apps[i].Name)
		rightName := strings.ToLower(apps[j].Name)
		if leftName != rightName {
			return leftName < rightName
		}
		if apps[i].Name != apps[j].Name {
			return apps[i].Name < apps[j].Name
		}
		leftID := strings.ToLower(apps[i].ID)
		rightID := strings.ToLower(apps[j].ID)
		if leftID != rightID {
			return leftID < rightID
		}
		return apps[i].ID < apps[j].ID
	})
	return apps
}

func (c *AppCenter) installedState(ctx context.Context) ([]containers.InstalledApp, []containers.DockerContainer, error) {
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return nil, nil, err
	}
	return c.deriveInstalled(snapshot.Containers), snapshot.Containers, nil
}

// GetCenter returns the App Center DTO.
func (c *AppCenter) GetCenter(ctx context.Context) (containers.AppCenterData, error) {
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return containers.AppCenterData{}, err
	}
	installed := c.deriveInstalled(snapshot.Containers)
	c.catalogMu.RLock()
	manifests := append([]LoadedManifest{}, c.manifests...)
	pluginErrors := append([]containers.PluginError{}, c.pluginErrors...)
	c.catalogMu.RUnlock()
	catalog := make([]containers.AppTemplateStatus, 0, len(manifests))
	for _, item := range manifests {
		matches := []string{}
		for _, app := range installed {
			if app.TemplateID == item.Manifest.ID {
				matches = append(matches, app.ID)
			}
		}
		var imageFound *containers.DockerImage
		for i := range snapshot.Images {
			for _, tag := range snapshot.Images[i].RepoTags {
				if tag == item.Manifest.Image {
					imageFound = &snapshot.Images[i]
					break
				}
			}
			if imageFound != nil {
				break
			}
		}
		status := containers.AppTemplateStatus{
			AppManifest:    item.Manifest,
			Source:         item.Source,
			InstalledCount: len(matches),
			InstalledIDs:   matches,
			ImagePresent:   imageFound != nil,
		}
		if imageFound != nil {
			status.ImageSizeBytes = containers.Ptr(imageFound.SizeBytes)
		}
		catalog = append(catalog, status)
	}
	var publicHost *string
	if c.cfg.PublicHost != "" {
		value := c.cfg.PublicHost
		publicHost = &value
	}
	if installed == nil {
		installed = []containers.InstalledApp{}
	}
	return containers.AppCenterData{
		Mode:          c.cfg.Mode,
		Engine:        snapshot.Engine,
		Catalog:       catalog,
		Installed:     installed,
		PluginErrors:  pluginErrors,
		PublicHost:    publicHost,
		DefaultBindIP: c.cfg.DefaultBindIP,
	}, nil
}

// GetContainers returns the DockerData DTO.
func (c *AppCenter) GetContainers(ctx context.Context) (containers.DockerData, error) {
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return containers.DockerData{}, err
	}
	return containers.ToDockerData(c.cfg.Mode, snapshot), nil
}

func validateBindIP(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	invalid := func() error {
		return model.NewAppError(400, "VALIDATION_ERROR", "监听地址须为单播 IPv4，如 127.0.0.1、10.0.0.10、0.0.0.0（全部网口）；不支持组播、保留段、广播和 IPv6。")
	}
	if strings.Contains(value, ":") {
		return "", invalid()
	}
	ip := net.ParseIP(value)
	if ip == nil || ip.To4() == nil || strings.Count(value, ".") != 3 {
		return "", invalid()
	}
	octets := strings.Split(value, ".")
	first, err := strconv.Atoi(octets[0])
	if err != nil {
		return "", invalid()
	}
	if first == 0 {
		allZero := true
		for _, octet := range octets {
			if octet != "0" {
				allZero = false
				break
			}
		}
		if allZero {
			return value, nil
		}
		return "", invalid()
	}
	if first >= 224 {
		return "", invalid()
	}
	return value, nil
}

type validatedInstall struct {
	manifest     containers.AppManifest
	instanceName string
	env          map[string]string
	ports        []containers.AppPortSpec
	bindIP       string
}

func (c *AppCenter) validateInstall(input InstallInput) (validatedInstall, error) {
	if !slugRe.MatchString(input.TemplateID) {
		return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", "模板标识无效。")
	}
	if !slugRe.MatchString(input.InstanceName) || strings.HasSuffix(input.InstanceName, "-") {
		return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", "实例标识须以小写字母开头，仅含小写字母、数字、短横线，长度 2–24。")
	}
	loaded, ok := c.template(input.TemplateID)
	if !ok {
		return validatedInstall{}, model.NewAppError(404, "APP_TEMPLATE_NOT_FOUND", "应用模板不存在。")
	}
	manifest := loaded.Manifest
	bindRaw := c.cfg.DefaultBindIP
	if input.BindIP != nil {
		bindRaw = *input.BindIP
	}
	if input.BindIP != nil && utf8.RuneCountInString(strings.TrimSpace(*input.BindIP)) > 15 {
		return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", "监听地址须为单播 IPv4，如 127.0.0.1、10.0.0.10、0.0.0.0（全部网口）；不支持组播、保留段、广播和 IPv6。")
	}
	bindIP, err := validateBindIP(bindRaw)
	if err != nil {
		return validatedInstall{}, err
	}
	supplied := input.Settings
	if supplied == nil {
		supplied = map[string]string{}
	}
	for key := range supplied {
		known := false
		for _, field := range manifest.Env {
			if field.Key == key {
				known = true
				break
			}
		}
		if !known {
			return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("模板未声明环境变量 %s。", key))
		}
		if utf8.RuneCountInString(supplied[key]) > 512 {
			return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", "环境变量值最长 512 字符。")
		}
	}
	env := map[string]string{}
	for _, field := range manifest.Env {
		value, provided := supplied[field.Key]
		if !provided {
			if field.Default != nil {
				value = *field.Default
				provided = true
			} else {
				provided = false
			}
		}
		if !provided || value == "" {
			if field.Required != nil && *field.Required {
				return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("请填写必填项：%s（%s）。", field.Label, field.Key))
			}
			continue
		}
		if strings.ContainsRune(value, 0) {
			return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 含非法字符。", field.Label))
		}
		switch field.Type {
		case "select":
			allowed := false
			for _, option := range field.Options {
				if option.Value == value {
					allowed = true
					break
				}
			}
			if !allowed {
				return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 不在可选范围内。", field.Label))
			}
		case "number":
			if utf8.RuneCountInString(value) > 32 || !numberValueRe.MatchString(value) {
				return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 必须是数字。", field.Label))
			}
		case "boolean":
			if value != "true" && value != "false" {
				return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 必须为 true 或 false。", field.Label))
			}
		}
		if field.Type == "password" {
			env[field.Key] = value
		} else {
			env[field.Key] = containers.TruncateRunes(value, 256)
		}
	}
	for key := range input.Ports {
		known := false
		for _, port := range manifest.Ports {
			if port.Name == key {
				known = true
				break
			}
		}
		if !known {
			return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("模板未声明端口 %s。", key))
		}
	}
	ports := make([]containers.AppPortSpec, 0, len(manifest.Ports))
	for _, port := range manifest.Ports {
		if override, ok := input.Ports[port.Name]; ok {
			if override < 1 || override > 65535 {
				return validatedInstall{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 的主机端口须在 1–65535 之间。", port.Name))
			}
			port.HostPort = override
		}
		ports = append(ports, port)
	}
	bindings := map[string]bool{}
	for _, port := range ports {
		binding := fmt.Sprintf("%s:%d", port.Protocol, port.HostPort)
		if bindings[binding] {
			return validatedInstall{}, model.NewAppError(400, "APP_PORT_CONFLICT", fmt.Sprintf("多个端口不能同时绑定主机 %d/%s。", port.HostPort, port.Protocol))
		}
		bindings[binding] = true
	}
	return validatedInstall{manifest: manifest, instanceName: input.InstanceName, env: env, ports: ports, bindIP: bindIP}, nil
}

// Install validates the template install request, creates and starts the container.
func (c *AppCenter) Install(ctx context.Context, input InstallInput) (containers.InstalledApp, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	validated, err := c.validateInstall(input)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	manifest := validated.manifest
	instanceName := validated.instanceName
	env := validated.env
	ports := validated.ports
	bindIP := validated.bindIP
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	if !snapshot.Engine.Available {
		return containers.InstalledApp{}, model.NewAppError(503, "CONTAINER_ENGINE_UNAVAILABLE", "引擎不可用，无法安装应用。")
	}
	containerName := "vantage-" + instanceName
	for _, existing := range snapshot.Containers {
		if existing.Labels["vantage.instance"] == instanceName || existing.Name == containerName {
			return containers.InstalledApp{}, model.NewAppError(409, "APP_INSTANCE_EXISTS", fmt.Sprintf("实例标识 %s 已被使用，请更换。", instanceName))
		}
	}
	for _, existing := range snapshot.Containers {
		if existing.State == containers.StateRemoving {
			return containers.InstalledApp{}, model.NewAppError(409, "CONTAINER_BUSY", "有容器正在移除，请稍后再试。")
		}
	}
	for _, port := range ports {
		for _, existing := range snapshot.Containers {
			for _, bound := range existing.Ports {
				if bound.HostPort == port.HostPort && bound.Protocol == port.Protocol {
					return containers.InstalledApp{}, model.NewAppError(409, "APP_PORT_CONFLICT", fmt.Sprintf("主机端口 %d/%s 已被容器 %s 占用（停止后仍保留映射）。", port.HostPort, port.Protocol, existing.Name))
				}
			}
		}
	}
	volumeBindings := make([]containers.VolumeMount, 0, len(manifest.Volumes))
	volumeLabels := map[string]string{}
	volumeNames := make([]string, 0, len(manifest.Volumes))
	for _, volume := range manifest.Volumes {
		name := "vantage-" + instanceName + "-" + volume.Name
		if !networkNameRe.MatchString(name) {
			return containers.InstalledApp{}, model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("存储卷名称 %s 过长，请缩短实例标识。", name))
		}
		volumeBindings = append(volumeBindings, containers.VolumeMount{Name: name, MountPath: volume.ContainerPath})
		volumeLabels["vantage.volume."+volume.Name] = name
		volumeNames = append(volumeNames, name)
	}
	secretKeys := []string{}
	for _, field := range manifest.Env {
		if field.Type == "password" {
			if _, ok := env[field.Key]; ok {
				secretKeys = append(secretKeys, field.Key)
			}
		}
	}
	labels := map[string]string{
		"vantage.managed":     "true",
		"vantage.app":         manifest.ID,
		"vantage.instance":    instanceName,
		"vantage.version":     manifest.Version,
		"vantage.displayName": manifest.Name,
		"vantage.secretKeys":  strings.Join(secretKeys, ","),
		"vantage.volumes":     strings.Join(volumeNames, ","),
	}
	for key, value := range volumeLabels {
		labels[key] = value
	}
	for _, field := range manifest.Env {
		value, ok := env[field.Key]
		if !ok || field.Type == "password" {
			continue
		}
		labels["vantage.setting."+field.Key] = containers.TruncateRunes(containers.EncodeURIComponent(value), 1024)
	}
	for _, port := range ports {
		labels["vantage.port."+port.Name] = strconv.Itoa(port.HostPort)
	}
	specPorts := make([]containers.InstalledAppPort, 0, len(ports))
	for _, port := range ports {
		hostIP := bindIP
		specPorts = append(specPorts, containers.InstalledAppPort{Name: port.Name, HostPort: port.HostPort, ContainerPort: port.ContainerPort, Protocol: port.Protocol, HostIP: &hostIP})
	}
	spec := containers.ContainerSpec{
		Name:    containerName,
		Image:   manifest.Image,
		Env:     env,
		Labels:  labels,
		Command: manifest.Command,
		Ports:   specPorts,
		Volumes: volumeBindings,
	}
	created, err := c.backend.CreateAndStart(ctx, spec)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	installed, _, err := c.installedState(ctx)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	for _, app := range installed {
		if app.ContainerID == created.ID || app.ID == instanceName {
			return app, nil
		}
	}
	return containers.InstalledApp{}, model.NewAppError(502, "APP_STATE_MISMATCH", "容器已创建，但未在引擎状态中找到；请刷新后重试。")
}

func (c *AppCenter) requireInstalled(ctx context.Context, id string) (containers.InstalledApp, error) {
	if !slugRe.MatchString(id) {
		return containers.InstalledApp{}, model.NewAppError(404, "APP_NOT_FOUND", "应用实例不存在。")
	}
	installed, _, err := c.installedState(ctx)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	for _, app := range installed {
		if app.ID == id {
			return app, nil
		}
	}
	return containers.InstalledApp{}, model.NewAppError(404, "APP_NOT_FOUND", "应用实例不存在。")
}

// AppAction runs start/stop/restart against an installed app instance.
func (c *AppCenter) AppAction(ctx context.Context, id, action string) (containers.InstalledApp, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	app, err := c.requireInstalled(ctx, id)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	switch action {
	case "start":
		_, err = c.backend.Start(ctx, app.ContainerID)
	case "stop":
		_, err = c.backend.Stop(ctx, app.ContainerID)
	case "restart":
		_, err = c.backend.Restart(ctx, app.ContainerID)
	default:
		return containers.InstalledApp{}, model.NewAppError(400, "VALIDATION_ERROR", "不支持的应用操作。")
	}
	if err != nil {
		return containers.InstalledApp{}, err
	}
	return c.requireInstalled(ctx, id)
}

func isAppErrorStatus(err error, status int) bool {
	var appErr *model.AppError
	return errors.As(err, &appErr) && appErr.Status == status
}

func (c *AppCenter) removeNamedVolumes(ctx context.Context, names []string) error {
	if len(names) == 0 {
		return nil
	}
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return err
	}
	for _, name := range names {
		found := false
		for _, volume := range snapshot.Volumes {
			if volume.Name == name {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		if _, err := c.backend.RemoveVolume(ctx, name); err != nil {
			if isAppErrorStatus(err, 404) || isAppErrorStatus(err, 409) {
				continue
			}
			return err
		}
	}
	return nil
}

func (c *AppCenter) removeBackendContainer(ctx context.Context, reference string, removeVolumes bool) (containers.RemovedContainer, error) {
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return containers.RemovedContainer{}, err
	}
	for _, item := range snapshot.Containers {
		if item.ID == reference || item.Name == reference {
			if item.State == containers.StateRunning || item.State == containers.StateRestarting || item.State == containers.StatePaused {
				if _, err := c.backend.Stop(ctx, item.ID); err != nil {
					return containers.RemovedContainer{}, err
				}
			}
			break
		}
	}
	return c.backend.RemoveContainer(ctx, reference, removeVolumes)
}

// Uninstall stops and removes the app container, optionally deleting its named volumes.
func (c *AppCenter) Uninstall(ctx context.Context, id string, removeVolumes bool) (UninstallResult, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	app, err := c.requireInstalled(ctx, id)
	if err != nil {
		return UninstallResult{}, err
	}
	if _, err := c.removeBackendContainer(ctx, app.ContainerID, removeVolumes); err != nil {
		return UninstallResult{}, err
	}
	if removeVolumes {
		names := make([]string, 0, len(app.Volumes))
		for _, volume := range app.Volumes {
			names = append(names, volume.Name)
		}
		if err := c.removeNamedVolumes(ctx, names); err != nil {
			return UninstallResult{}, err
		}
	}
	return UninstallResult{Removed: app, VolumesRemoved: removeVolumes}, nil
}

var containerRefRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9_.:/@-]{1,256}$`)
var volumeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// Logs returns recent container logs for an App Center or Compose container reference.
func (c *AppCenter) Logs(ctx context.Context, reference string, tail int) (containers.ContainerLogs, error) {
	if !containerRefRe.MatchString(reference) {
		return containers.ContainerLogs{}, model.NewAppError(400, "VALIDATION_ERROR", "容器引用无效。")
	}
	return c.backend.Logs(ctx, reference, tail)
}

// StreamLogs streams live container stdout/stderr lines via the backend's LogStreamer capability.
func (c *AppCenter) StreamLogs(ctx context.Context, reference string, tail int, onLine func(string) error) error {
	if !containerRefRe.MatchString(reference) {
		return model.NewAppError(400, "VALIDATION_ERROR", "容器引用无效。")
	}
	streamer, ok := c.backend.(containers.LogStreamer)
	if !ok {
		return model.NewAppError(501, "STREAM_UNSUPPORTED", "当前容器后端不支持实时日志流。")
	}
	return streamer.StreamLogs(ctx, reference, tail, onLine)
}

// UpdateContainer pulls the latest image for reference and recreates it with preserved config/volumes.
func (c *AppCenter) UpdateContainer(ctx context.Context, reference string) (containers.DockerContainer, error) {
	if !containerRefRe.MatchString(reference) {
		return containers.DockerContainer{}, model.NewAppError(400, "VALIDATION_ERROR", "容器引用无效。")
	}
	updater, ok := c.backend.(containers.ContainerUpdater)
	if !ok {
		return containers.DockerContainer{}, model.NewAppError(501, "UPDATE_UNSUPPORTED", "当前容器后端不支持一键镜像更新重建。")
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return updater.UpdateContainer(ctx, reference)
}

// ContainerAction runs start/stop/restart directly against any container reference.
func (c *AppCenter) ContainerAction(ctx context.Context, reference, action string) (containers.DockerContainer, error) {
	if !containerRefRe.MatchString(reference) {
		return containers.DockerContainer{}, model.NewAppError(400, "VALIDATION_ERROR", "容器引用无效。")
	}
	switch action {
	case "start":
		return c.backend.Start(ctx, reference)
	case "stop":
		return c.backend.Stop(ctx, reference)
	case "restart":
		return c.backend.Restart(ctx, reference)
	}
	return containers.DockerContainer{}, model.NewAppError(400, "VALIDATION_ERROR", "不支持的容器操作。")
}

// RemoveContainer stops (if needed) and removes a container, cleaning Vantage-managed
// named volumes when removeVolumes is requested.
func (c *AppCenter) RemoveContainer(ctx context.Context, reference string, removeVolumes bool) (containers.RemovedContainer, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if !containerRefRe.MatchString(reference) {
		return containers.RemovedContainer{}, model.NewAppError(400, "VALIDATION_ERROR", "容器引用无效。")
	}
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return containers.RemovedContainer{}, err
	}
	ownedVolumes := []string{}
	for _, item := range snapshot.Containers {
		if item.ID == reference || item.Name == reference {
			if item.Labels["vantage.managed"] == "true" {
				for _, name := range strings.Split(item.Labels["vantage.volumes"], ",") {
					if name != "" {
						ownedVolumes = append(ownedVolumes, name)
					}
				}
			}
			break
		}
	}
	removed, err := c.removeBackendContainer(ctx, reference, removeVolumes)
	if err != nil {
		return containers.RemovedContainer{}, err
	}
	if removeVolumes {
		if err := c.removeNamedVolumes(ctx, ownedVolumes); err != nil {
			return containers.RemovedContainer{}, err
		}
	}
	return removed, nil
}

// RemoveImage deletes an unused image by id or reference.
func (c *AppCenter) RemoveImage(ctx context.Context, reference string) (containers.RemovedImage, error) {
	if !imageRefRe.MatchString(reference) {
		return containers.RemovedImage{}, model.NewAppError(400, "VALIDATION_ERROR", "镜像引用无效。")
	}
	return c.backend.RemoveImage(ctx, reference)
}

// PruneImages removes dangling unused images.
func (c *AppCenter) PruneImages(ctx context.Context) (containers.PruneResult, error) {
	return c.backend.PruneImages(ctx)
}

func ipv4ToInt(address string) (uint32, bool) {
	if strings.Contains(address, ":") {
		return 0, false
	}
	ip := net.ParseIP(address)
	if ip == nil || ip.To4() == nil || strings.Count(address, ".") != 3 {
		return 0, false
	}
	octets := strings.Split(address, ".")
	if len(octets) != 4 {
		return 0, false
	}
	var value uint32
	for _, octet := range octets {
		if len(octet) == 0 || len(octet) > 3 {
			return 0, false
		}
		n, err := strconv.Atoi(octet)
		if err != nil || n < 0 || n > 255 {
			return 0, false
		}
		value = value<<8 | uint32(n)
	}
	return value, true
}

func normalizeIPv4CIDR(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	parts := strings.Split(text, "/")
	if len(parts) != 2 {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "子网须为 IPv4 CIDR，如 172.30.0.0/24。")
	}
	ip, prefixText := parts[0], parts[1]
	host, ok := ipv4ToInt(ip)
	if !ok {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "子网须为 IPv4 CIDR，如 172.30.0.0/24。")
	}
	digitOK := len(prefixText) >= 1 && len(prefixText) <= 2
	for _, ch := range prefixText {
		if ch < '0' || ch > '9' {
			digitOK = false
		}
	}
	if !digitOK {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "网络前缀长度须为 /8–/30。")
	}
	prefix, _ := strconv.Atoi(prefixText)
	if prefix < 8 || prefix > 30 {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "网络前缀长度须为 /8–/30。")
	}
	mask := uint32(0xffffffff) << (32 - prefix)
	if host&mask != host {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "子网地址必须对齐网络前缀（主机位为 0）。")
	}
	return ip + "/" + prefixText, nil
}

func normalizeGateway(raw, subnet string) (string, error) {
	gateway, ok := ipv4ToInt(raw)
	if !ok {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "网关须为有效的 IPv4 地址。")
	}
	parts := strings.Split(subnet, "/")
	if len(parts) != 2 {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "网关必须位于所选子网内。")
	}
	networkAddress, _ := ipv4ToInt(parts[0])
	prefix, err := strconv.Atoi(parts[1])
	if err != nil || prefix < 0 || prefix > 32 {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "网关必须位于所选子网内。")
	}
	mask := uint32(0xffffffff) << (32 - prefix)
	if gateway&mask != networkAddress {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "网关必须位于所选子网内。")
	}
	return raw, nil
}

// CreateNetwork validates the spec and creates a bridge network.
func (c *AppCenter) CreateNetwork(ctx context.Context, input NetworkInput) (containers.DockerNetwork, error) {
	if !networkNameRe.MatchString(input.Name) {
		return containers.DockerNetwork{}, model.NewAppError(400, "VALIDATION_ERROR", "网络名称格式无效。")
	}
	if utf8.RuneCountInString(input.Subnet) > 40 || utf8.RuneCountInString(input.Gateway) > 40 {
		return containers.DockerNetwork{}, model.NewAppError(400, "VALIDATION_ERROR", "子网或网关过长。")
	}
	spec := containers.NetworkSpec{Name: input.Name, Internal: input.Internal}
	if input.Subnet != "" {
		normalized, err := normalizeIPv4CIDR(input.Subnet)
		if err != nil {
			return containers.DockerNetwork{}, err
		}
		spec.Subnet = normalized
	}
	if input.Gateway != "" {
		if spec.Subnet == "" {
			return containers.DockerNetwork{}, model.NewAppError(400, "VALIDATION_ERROR", "指定网关时必须同时指定子网。")
		}
		gateway, err := normalizeGateway(input.Gateway, spec.Subnet)
		if err != nil {
			return containers.DockerNetwork{}, err
		}
		spec.Gateway = gateway
	}
	return c.backend.CreateNetwork(ctx, spec)
}

// RemoveNetwork removes a non-builtin, unused network.
func (c *AppCenter) RemoveNetwork(ctx context.Context, reference string) (containers.RemovedNetwork, error) {
	if !containerRefRe.MatchString(reference) {
		return containers.RemovedNetwork{}, model.NewAppError(400, "VALIDATION_ERROR", "网络引用无效。")
	}
	return c.backend.RemoveNetwork(ctx, reference)
}

// CreateVolume creates a named volume.
func (c *AppCenter) CreateVolume(ctx context.Context, input VolumeInput) (containers.DockerVolume, error) {
	if !networkNameRe.MatchString(input.Name) {
		return containers.DockerVolume{}, model.NewAppError(400, "VALIDATION_ERROR", "存储卷名称无效。")
	}
	return c.backend.CreateVolume(ctx, input.Name)
}

// RemoveVolume deletes an unused named volume.
func (c *AppCenter) RemoveVolume(ctx context.Context, name string) (containers.RemovedVolume, error) {
	if !volumeNameRe.MatchString(name) {
		return containers.RemovedVolume{}, model.NewAppError(400, "VALIDATION_ERROR", "存储卷名称无效。")
	}
	return c.backend.RemoveVolume(ctx, name)
}
