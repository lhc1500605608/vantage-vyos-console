package apps

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"vantage/internal/containers"
	"vantage/internal/model"
	"vantage/internal/registry"
)

const (
	maxRegistryPorts    = 16
	maxRegistryEnv      = 32
	maxRegistryVolumes  = 8
	maxRegistryEnvValue = 2048
	registryAppPrefix   = "registry:"
)

var (
	registryEnvKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	registryVolRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}$`)
)

// RegistryInstallPort maps one container port to a host address/port.
type RegistryInstallPort struct {
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
}

// RegistryInstallEnv is an explicit environment entry; values are never persisted as labels or audit text.
type RegistryInstallEnv struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RegistryInstallVolume creates a named volume scoped to this instance.
type RegistryInstallVolume struct {
	Name          string `json:"name"`
	ContainerPath string `json:"containerPath"`
}

// RegistryInstallInput is the POST /api/registry/install body.
type RegistryInstallInput struct {
	Repository   string                  `json:"repository"`
	Tag          string                  `json:"tag"`
	InstanceName string                  `json:"instanceName"`
	BindIP       *string                 `json:"bindIp,omitempty"`
	Ports        []RegistryInstallPort   `json:"ports,omitempty"`
	Env          []RegistryInstallEnv    `json:"env,omitempty"`
	Volumes      []RegistryInstallVolume `json:"volumes,omitempty"`
}

func registryValidation(message string) error {
	return model.NewAppError(400, "VALIDATION_ERROR", message)
}

func (c *AppCenter) validateRegistryInstall(input RegistryInstallInput) (validated RegistryInstallInput, reference string, bindIP string, env map[string]string, ports []containers.InstalledAppPort, volumes []containers.VolumeMount, labels map[string]string, err error) {
	input.Repository = strings.TrimSpace(input.Repository)
	input.Tag = strings.TrimSpace(input.Tag)
	input.InstanceName = strings.TrimSpace(input.InstanceName)
	parts := strings.Split(input.Repository, "/")
	if len(parts) != 2 || !registry.ValidRepositoryPart(parts[0]) || !registry.ValidRepositoryPart(parts[1]) {
		return validated, "", "", nil, nil, nil, nil, registryValidation("镜像仓库名称须为 Docker Hub 的 namespace/name 格式。")
	}
	if !registry.ValidTag(input.Tag) {
		return validated, "", "", nil, nil, nil, nil, registryValidation("镜像标签格式无效。")
	}
	if !slugRe.MatchString(input.InstanceName) || strings.HasSuffix(input.InstanceName, "-") {
		return validated, "", "", nil, nil, nil, nil, registryValidation("实例标识须为小写字母开头，仅含小写字母、数字、短横线，长度 2–24。")
	}
	bindRaw := c.cfg.DefaultBindIP
	if input.BindIP != nil {
		if utf8.RuneCountInString(strings.TrimSpace(*input.BindIP)) > 15 {
			return validated, "", "", nil, nil, nil, nil, registryValidation("监听地址 bindIp 无效。")
		}
		bindRaw = *input.BindIP
	}
	bindIP, err = validateBindIP(bindRaw)
	if err != nil {
		return validated, "", "", nil, nil, nil, nil, err
	}
	if len(input.Ports) > maxRegistryPorts {
		return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("端口映射最多 %d 条。", maxRegistryPorts))
	}
	if len(input.Env) > maxRegistryEnv {
		return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("环境变量最多 %d 条。", maxRegistryEnv))
	}
	if len(input.Volumes) > maxRegistryVolumes {
		return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("命名卷最多 %d 个。", maxRegistryVolumes))
	}

	env = map[string]string{}
	for _, item := range input.Env {
		if !registryEnvKeyRe.MatchString(item.Key) {
			return validated, "", "", nil, nil, nil, nil, registryValidation("环境变量名须以字母或下划线开头，仅含字母、数字、下划线，最长 128 个字符。")
		}
		if _, exists := env[item.Key]; exists {
			return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("环境变量 %s 重复。", item.Key))
		}
		if utf8.RuneCountInString(item.Value) > maxRegistryEnvValue || strings.ContainsRune(item.Value, 0) {
			return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("环境变量 %s 的值超过 %d 个字符或包含非法空字节。", item.Key, maxRegistryEnvValue))
		}
		env[item.Key] = item.Value
	}

	seenBindings := map[string]bool{}
	seenContainerPorts := map[string]bool{}
	for _, port := range input.Ports {
		protocol := strings.ToLower(strings.TrimSpace(port.Protocol))
		if protocol == "" {
			protocol = "tcp"
		}
		if protocol != "tcp" && protocol != "udp" {
			return validated, "", "", nil, nil, nil, nil, registryValidation("端口协议仅支持 tcp 或 udp。")
		}
		if port.HostPort < 1 || port.HostPort > 65535 || port.ContainerPort < 1 || port.ContainerPort > 65535 {
			return validated, "", "", nil, nil, nil, nil, registryValidation("主机端口与容器端口必须在 1–65535 之间。")
		}
		binding := fmt.Sprintf("%d/%s", port.HostPort, protocol)
		if seenBindings[binding] {
			return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("主机端口 %s 在本次安装中重复映射。", binding))
		}
		seenBindings[binding] = true
		target := fmt.Sprintf("%d/%s", port.ContainerPort, protocol)
		if seenContainerPorts[target] {
			return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("容器端口 %s 在本次安装中重复映射。", target))
		}
		seenContainerPorts[target] = true
		ports = append(ports, containers.InstalledAppPort{Name: "port-" + strconv.Itoa(port.ContainerPort), HostPort: port.HostPort, ContainerPort: port.ContainerPort, Protocol: protocol, HostIP: containers.Ptr(bindIP)})
	}

	volumeNames := make([]string, 0, len(input.Volumes))
	seenVolumes := map[string]bool{}
	for _, volume := range input.Volumes {
		if !registryVolRe.MatchString(volume.Name) || strings.HasSuffix(volume.Name, "-") {
			return validated, "", "", nil, nil, nil, nil, registryValidation("命名卷短名须以小写字母开头，仅含小写字母、数字、短横线，最长 16 个字符。")
		}
		if seenVolumes[volume.Name] {
			return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("命名卷短名 %s 重复。", volume.Name))
		}
		seenVolumes[volume.Name] = true
		fullName := "vantage-" + input.InstanceName + "-" + volume.Name
		if !networkNameRe.MatchString(fullName) {
			return validated, "", "", nil, nil, nil, nil, registryValidation(fmt.Sprintf("命名卷 %s 超过容器引擎长度限制。", fullName))
		}
		mountPath := volume.ContainerPath
		if len(mountPath) == 0 || len(mountPath) > 255 || !strings.HasPrefix(mountPath, "/") || path.Clean(mountPath) != mountPath || mountPath == "/" || strings.ContainsAny(mountPath, "\x00:\r\n\t ") {
			return validated, "", "", nil, nil, nil, nil, registryValidation("容器内卷路径须为规范化绝对路径（如 /data），不能为根目录或包含冒号、空白、控制字符及 ..。")
		}
		volumes = append(volumes, containers.VolumeMount{Name: fullName, MountPath: mountPath})
		volumeNames = append(volumeNames, fullName)
	}

	reference = registry.CanonicalReference(input.Repository, input.Tag)
	shortName := input.Repository
	if parts[0] == "library" {
		shortName = parts[1]
	}
	labels = map[string]string{
		"vantage.managed":              "true",
		"vantage.app":                  registryAppPrefix + input.Repository,
		"vantage.instance":             input.InstanceName,
		"vantage.version":              input.Tag,
		"vantage.displayName":          shortName,
		"vantage.registry":             "docker.io",
		"vantage.registry.repository":  input.Repository,
		"vantage.registry.description": "Docker Hub 公开镜像",
		"vantage.volumes":              strings.Join(volumeNames, ","),
		"vantage.volume.count":         strconv.Itoa(len(volumes)),
	}
	for index, volume := range volumes {
		labels["vantage.volume.name."+strconv.Itoa(index)] = volume.Name
		labels["vantage.volume.path."+strconv.Itoa(index)] = volume.MountPath
	}
	for _, port := range ports {
		labels["vantage.port."+port.Name] = strconv.Itoa(port.HostPort)
	}
	return input, reference, bindIP, env, ports, volumes, labels, nil
}

// InstallRegistry pulls and starts a public Docker Hub image as a Vantage-managed
// container. It uses the same backend as templates but exposes only a deliberately
// small, explicit configuration surface: validated named volumes, ports and env.
func (c *AppCenter) InstallRegistry(ctx context.Context, input RegistryInstallInput) (containers.InstalledApp, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	validated, reference, _, env, ports, volumes, labels, err := c.validateRegistryInstall(input)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	snapshot, err := c.backend.Snapshot(ctx)
	if err != nil {
		return containers.InstalledApp{}, err
	}
	if !snapshot.Engine.Available {
		return containers.InstalledApp{}, model.NewAppError(503, "CONTAINER_ENGINE_UNAVAILABLE", "容器引擎当前不可用，无法安装镜像。")
	}
	instance := validated.InstanceName
	containerName := "vantage-" + instance
	for _, existing := range snapshot.Containers {
		if existing.Labels["vantage.instance"] == instance || existing.Name == containerName {
			return containers.InstalledApp{}, model.NewAppError(409, "APP_INSTANCE_EXISTS", fmt.Sprintf("实例标识 %s 已被使用，请换一个名称。", instance))
		}
		if existing.Labels["vantage.volumes"] != "" {
			for _, volume := range volumes {
				for _, owned := range strings.Split(existing.Labels["vantage.volumes"], ",") {
					if owned == volume.Name {
						return containers.InstalledApp{}, model.NewAppError(409, "APP_INSTANCE_EXISTS", fmt.Sprintf("命名卷 %s 已被其他实例占用，请更换实例标识或卷短名。", volume.Name))
					}
				}
			}
		}
	}
	for _, existing := range snapshot.Containers {
		if existing.State == containers.StateRemoving {
			return containers.InstalledApp{}, model.NewAppError(409, "CONTAINER_BUSY", "有容器正在移除，请稍后重试。")
		}
	}
	for _, port := range ports {
		for _, existing := range snapshot.Containers {
			for _, bound := range existing.Ports {
				if bound.HostPort == port.HostPort && bound.Protocol == port.Protocol {
					return containers.InstalledApp{}, model.NewAppError(409, "APP_PORT_CONFLICT", fmt.Sprintf("主机端口 %d/%s 已被容器 %s 占用（即使已停止也会保留端口映射）。", port.HostPort, port.Protocol, existing.Name))
				}
			}
		}
	}
	spec := containers.ContainerSpec{
		Name: containerName, Image: reference, Env: env, Labels: labels, Ports: ports, Volumes: volumes, RestartPolicy: "unless-stopped",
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
		if app.ContainerID == created.ID || app.ID == instance {
			return app, nil
		}
	}
	return containers.InstalledApp{}, model.NewAppError(502, "APP_STATE_MISMATCH", "容器已创建，但未能在引擎状态中找到它，请刷新容器列表。")
}
