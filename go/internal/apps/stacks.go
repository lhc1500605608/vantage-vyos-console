package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"vantage/internal/compose"
	"vantage/internal/containers"
	"vantage/internal/model"
)

const (
	stacksKVKey      = "container.stacks.v1"
	maxComposeBytes  = 131_072
	redactedSecret   = "<redacted-secret>"
	stackNotFoundMsg = "Compose 栈不存在。"
)

var stackNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,19}$`)
var secretReferenceScan = regexp.MustCompile(`\$\{SECRET:([a-z][a-z0-9_]{1,63})\}`)

// StoredStack is the persisted stack definition (Compose YAML possibly encrypted at rest).
type StoredStack struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	ComposeYAML string  `json:"composeYaml"`
	CreatedAt   int64   `json:"createdAt"`
	UpdatedAt   int64   `json:"updatedAt"`
	LastError   *string `json:"lastError"`
}

// StackOptions wires persistence, encryption and the secrets vault into the stack service.
type StackOptions struct {
	Mode    string
	Store   KVStore        // optional; nil keeps definitions in memory only
	Cipher  Cipher         // optional; when set, Compose YAML is encrypted with enc:v1 at rest
	Secrets SecretResolver // optional; nil means the vault is unavailable
}

// ValidateInput is the POST /api/stacks/validate body.
type ValidateInput struct {
	Name        string `json:"name"`
	ComposeYAML string `json:"composeYaml"`
}

// DeployInput is the POST /api/stacks body.
type DeployInput struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ComposeYAML string `json:"composeYaml"`
}

// RedeployInput is the POST /api/stacks/{name}/redeploy body.
type RedeployInput struct {
	Description *string `json:"description,omitempty"`
	ComposeYAML string  `json:"composeYaml"`
}

// DownInput is the POST /api/stacks/{name}/down body.
type DownInput struct {
	RemoveVolumes bool `json:"removeVolumes,omitempty"`
}

// DownResult is returned by POST /api/stacks/{name}/down.
type DownResult struct {
	Removed        bool     `json:"removed"`
	Name           string   `json:"name"`
	VolumesRemoved []string `json:"volumesRemoved"`
}

// StacksService orchestrates multi-container stacks over the container backend.
// Compose is never passed to a host shell.
type StacksService struct {
	backend containers.Backend
	opts    StackOptions
	mu      sync.Mutex
	stacks  []StoredStack
}

// NewStacksService loads persisted definitions. Decryption failures or a missing
// key for encrypted data surface as errors, never as an empty stack list.
func NewStacksService(backend containers.Backend, opts StackOptions) (*StacksService, error) {
	service := &StacksService{backend: backend, opts: opts, stacks: []StoredStack{}}
	if opts.Store == nil {
		return service, nil
	}
	raw, ok, err := opts.Store.Get(stacksKVKey)
	if err != nil {
		return nil, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return service, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return service, nil
	}
	loaded := make([]StoredStack, 0, len(items))
	for _, item := range items {
		var candidate map[string]json.RawMessage
		if err := json.Unmarshal(item, &candidate); err != nil || candidate == nil {
			continue
		}
		var name string
		if err := json.Unmarshal(candidate["name"], &name); err != nil || !stackNameRe.MatchString(name) {
			continue
		}
		var yamlText string
		if err := json.Unmarshal(candidate["composeYaml"], &yamlText); err != nil {
			continue
		}
		var createdAt, updatedAt float64
		if err := json.Unmarshal(candidate["createdAt"], &createdAt); err != nil {
			continue
		}
		if err := json.Unmarshal(candidate["updatedAt"], &updatedAt); err != nil {
			continue
		}
		if IsEncryptedValue(yamlText) {
			if opts.Cipher == nil {
				return nil, fmt.Errorf("无法解密已加密的持久化数据：检测到已加密数据，但未配置 VANTAGE_DATA_KEY。请设置与加密时相同的 VANTAGE_DATA_KEY 后重启服务；不会回退为明文读取。")
			}
			decrypted, decryptErr := opts.Cipher.Decrypt(yamlText)
			if decryptErr != nil {
				return nil, decryptErr
			}
			yamlText = decrypted
		}
		description := ""
		if rawDesc, exists := candidate["description"]; exists {
			_ = json.Unmarshal(rawDesc, &description)
		}
		var lastError *string
		if rawErr, exists := candidate["lastError"]; exists {
			var text string
			if err := json.Unmarshal(rawErr, &text); err == nil {
				lastError = &text
			}
		}
		loaded = append(loaded, StoredStack{
			Name:        name,
			Description: description,
			ComposeYAML: yamlText,
			CreatedAt:   int64(createdAt),
			UpdatedAt:   int64(updatedAt),
			LastError:   lastError,
		})
	}
	service.stacks = loaded
	return service, nil
}

func (s *StacksService) saveLocked() error {
	if s.opts.Store == nil {
		return nil
	}
	persisted := make([]StoredStack, 0, len(s.stacks))
	for _, stack := range s.stacks {
		copyStack := stack
		if s.opts.Cipher != nil {
			encrypted, err := s.opts.Cipher.Encrypt(stack.ComposeYAML)
			if err != nil {
				return err
			}
			copyStack.ComposeYAML = encrypted
		}
		persisted = append(persisted, copyStack)
	}
	encoded, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	return s.opts.Store.Set(stacksKVKey, string(encoded))
}

func (s *StacksService) extractRefs(value string) ([]string, error) {
	if s.opts.Secrets != nil {
		return s.opts.Secrets.ExtractReferences(value)
	}
	return ExtractSecretReferences(value)
}

func (s *StacksService) collectReferences(parsed *compose.Parsed) ([]string, error) {
	names := map[string]bool{}
	for _, service := range parsed.Services {
		for _, value := range service.Environment {
			refs, err := s.extractRefs(value)
			if err != nil {
				return nil, err
			}
			for _, name := range refs {
				names[name] = true
			}
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sortStringsAsc(out)
	return out, nil
}

// Validate checks a Compose document without creating any resources.
func (s *StacksService) Validate(input ValidateInput) containers.ComposeValidationResult {
	if utf8.RuneCountInString(input.Name) > 40 || len(input.ComposeYAML) > maxComposeBytes {
		return compose.InvalidValidation("校验参数无效。")
	}
	parsed, err := compose.Parse(input.ComposeYAML, input.Name)
	if err != nil {
		return compose.InvalidValidation(errorText(err))
	}
	refs, err := s.collectReferences(parsed)
	if err != nil {
		return compose.InvalidValidation(errorText(err))
	}
	result := compose.Summary(parsed, refs)
	if len(refs) > 0 {
		vaultAvailable := s.opts.Secrets != nil && s.opts.Secrets.Available()
		if !vaultAvailable {
			result.Warnings = append(result.Warnings, fmt.Sprintf("密钥库不可用：未配置有效的 VANTAGE_DATA_KEY，无法解析引用的密钥 %s；部署前请配置数据加密密钥并定义这些密钥。", strings.Join(refs, "、")))
		} else {
			for _, name := range refs {
				has, hasErr := s.opts.Secrets.Has(name)
				if hasErr != nil || !has {
					result.Warnings = append(result.Warnings, fmt.Sprintf("引用的密钥 %s 尚未在密钥库中定义。", name))
				}
			}
		}
	}
	return result
}

// resolveEnvironments resolves ${SECRET:name} in environment values only. Returned
// copies are ephemeral and never persisted.
func (s *StacksService) resolveEnvironments(parsed *compose.Parsed) (map[string]map[string]string, error) {
	resolved := map[string]map[string]string{}
	for _, service := range parsed.Services {
		environment := map[string]string{}
		for key, value := range service.Environment {
			refs, err := s.extractRefs(value)
			if err != nil {
				return nil, err
			}
			if len(refs) == 0 {
				environment[key] = value
				continue
			}
			if s.opts.Secrets == nil || !s.opts.Secrets.Available() {
				return nil, model.NewAppError(503, "SECRET_VAULT_UNAVAILABLE", secretVaultUnavailable)
			}
			resolvedValue, err := s.opts.Secrets.ResolveReferences(value)
			if err != nil {
				return nil, err
			}
			environment[key] = resolvedValue
		}
		resolved[service.Name] = environment
	}
	return resolved, nil
}

func (s *StacksService) resolvedSecretValues(parsed *compose.Parsed, resolved map[string]map[string]string) []string {
	values := map[string]bool{}
	collect := func() {
		for _, service := range parsed.Services {
			for key, raw := range service.Environment {
				if !strings.Contains(raw, "${SECRET:") {
					continue
				}
				refs, err := s.extractRefs(raw)
				if err == nil {
					for _, name := range refs {
						if s.opts.Secrets == nil {
							continue
						}
						if value, resolveErr := s.opts.Secrets.ResolveReferences("${SECRET:" + name + "}"); resolveErr == nil {
							values[value] = true
						}
					}
				}
				if full, ok := resolved[service.Name][key]; ok && full != "" {
					values[full] = true
				}
			}
		}
	}
	func() {
		defer func() { _ = recover() }()
		collect()
	}()
	out := make([]string, 0, len(values))
	for value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func scrubSecretValues(text string, secrets []string) string {
	result := text
	for _, secret := range secrets {
		result = strings.ReplaceAll(result, secret, redactedSecret)
	}
	return result
}

// NamesUsingSecret returns sorted stack names whose stored raw definitions
// reference the given vault secret. Never returns values.
func (s *StacksService) NamesUsingSecret(name string) []string {
	if !secretNameRe.MatchString(name) {
		return []string{}
	}
	references := s.SecretReferences()
	if names, ok := references[name]; ok {
		return names
	}
	return []string{}
}

// SecretReferences maps vault secret names to sorted stack names, derived only
// from stored raw Compose definitions.
func (s *StacksService) SecretReferences() map[string][]string {
	s.mu.Lock()
	stacks := append([]StoredStack{}, s.stacks...)
	s.mu.Unlock()
	bySecret := map[string]map[string]bool{}
	for _, stored := range stacks {
		parsed, err := compose.Parse(stored.ComposeYAML, stored.Name)
		if err != nil {
			continue
		}
		stackRefs := map[string]bool{}
		for _, service := range parsed.Services {
			for _, value := range service.Environment {
				refs, extractErr := s.extractRefs(value)
				if extractErr != nil || refs == nil {
					refs = nil
					for _, match := range secretReferenceScan.FindAllStringSubmatch(value, -1) {
						refs = append(refs, match[1])
					}
				}
				for _, name := range refs {
					stackRefs[name] = true
				}
			}
		}
		for name := range stackRefs {
			if bySecret[name] == nil {
				bySecret[name] = map[string]bool{}
			}
			bySecret[name][stored.Name] = true
		}
	}
	result := map[string][]string{}
	keys := make([]string, 0, len(bySecret))
	for name := range bySecret {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		names := make([]string, 0, len(bySecret[name]))
		for stack := range bySecret[name] {
			names = append(names, stack)
		}
		sort.Strings(names)
		result[name] = names
	}
	return result
}

func actualNetwork(stack, network string) string {
	return "vantage-stack-" + stack + "-" + network
}

func actualVolume(stack, volume string) string {
	return "vantage-stack-" + stack + "-" + volume
}

func stackContainerName(stack, service string) string {
	return "vantage-stack-" + stack + "-" + service
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return containers.ClipRunes(appErr.Message, 240)
	}
	return containers.ClipRunes(err.Error(), 240)
}

func appErrorMessage(err error) string {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return appErr.Message
	}
	return err.Error()
}

func assertNoSamplePlaceholders(services []compose.Service, resolved map[string]map[string]string, source string) error {
	affected := []string{}
	for _, service := range services {
		environment := service.Environment
		if source == "resolved" {
			if value, ok := resolved[service.Name]; ok {
				environment = value
			} else {
				environment = map[string]string{}
			}
		}
		for key, value := range environment {
			if strings.Contains(value, "change-this-database-password") || strings.Contains(value, "change-this-redis-password") {
				affected = append(affected, fmt.Sprintf("服务 %s 的环境变量 %s", service.Name, key))
				break
			}
		}
	}
	if len(affected) == 0 {
		return nil
	}
	if source == "raw" {
		return model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 仍包含示例占位密码，请先修改为强密码后再部署（不要使用 change-this-database-password 或 change-this-redis-password）。", strings.Join(affected, "、")))
	}
	return model.NewAppError(400, "VALIDATION_ERROR", fmt.Sprintf("%s 经密钥库解析后仍包含示例占位密码，请更换为强密码后再部署。", strings.Join(affected, "、")))
}

func (s *StacksService) requireStored(name string) (*StoredStack, error) {
	for i := range s.stacks {
		if s.stacks[i].Name == name {
			return &s.stacks[i], nil
		}
	}
	return nil, model.NewAppError(404, "STACK_NOT_FOUND", stackNotFoundMsg)
}

func (s *StacksService) parseStored(stored *StoredStack) (*compose.Parsed, error) {
	return compose.Parse(stored.ComposeYAML, stored.Name)
}

func (s *StacksService) derive(stored StoredStack, snapshot containers.DockerSnapshot) containers.ComposeStack {
	var parsed *compose.Parsed
	var parseError *string
	parsedValue, err := s.parseStored(&stored)
	if err != nil {
		message := errorText(err)
		parseError = &message
	} else {
		parsed = parsedValue
	}
	services := []containers.ComposeServiceStatus{}
	if parsed != nil {
		for _, service := range parsed.Services {
			name := stackContainerName(stored.Name, service.Name)
			var found *containers.DockerContainer
			for i := range snapshot.Containers {
				c := &snapshot.Containers[i]
				if c.Labels["vantage.stack"] == stored.Name && c.Labels["vantage.service"] == service.Name {
					found = c
					break
				}
			}
			if found == nil {
				for i := range snapshot.Containers {
					if snapshot.Containers[i].Name == name {
						found = &snapshot.Containers[i]
						break
					}
				}
			}
			status := containers.ComposeServiceStatus{
				Name:          service.Name,
				ContainerName: name,
				Image:         service.Image,
				State:         "missing",
				StatusText:    "容器不存在",
				Health:        containers.HealthNone,
				DependsOn:     append([]string{}, service.DependsOn...),
			}
			if found != nil {
				status.ContainerID = containers.Ptr(found.ID)
				status.State = found.State
				status.StatusText = found.StatusText
				status.Health = found.Health
				status.CPUPercent = found.CPUPercent
				status.MemoryBytes = found.MemoryBytes
				status.Ports = make([]containers.InstalledAppPort, 0, len(found.Ports))
				for _, port := range found.Ports {
					copied := port
					if port.HostIP != nil {
						ip := *port.HostIP
						copied.HostIP = &ip
					}
					status.Ports = append(status.Ports, copied)
				}
			} else {
				status.Ports = make([]containers.InstalledAppPort, 0, len(service.Ports))
				for index, port := range service.Ports {
					status.Ports = append(status.Ports, containers.InstalledAppPort{
						Name:          fmt.Sprintf("port-%d", index+1),
						HostPort:      port.HostPort,
						ContainerPort: port.ContainerPort,
						Protocol:      port.Protocol,
						HostIP:        containers.Ptr(port.HostIP),
					})
				}
			}
			services = append(services, status)
		}
	}
	runningCount := 0
	for _, service := range services {
		if service.State == containers.StateRunning {
			runningCount++
		}
	}
	totalCount := len(services)
	status := "degraded"
	switch {
	case parseError != nil || (stored.LastError != nil && runningCount == 0):
		status = "failed"
	case totalCount == 0:
		status = "unknown"
	case runningCount == totalCount && allServicesHealthy(services):
		status = "running"
	case runningCount == 0 && allServicesStopped(services):
		status = "stopped"
	case runningCount == 0 && anyServiceMissing(services):
		status = "failed"
	}
	networks := []string{}
	volumes := []string{}
	if parsed != nil {
		for _, network := range parsed.Networks {
			networks = append(networks, actualNetwork(stored.Name, network.Name))
		}
		for _, volume := range parsed.Volumes {
			volumes = append(volumes, actualVolume(stored.Name, volume))
		}
	}
	lastError := stored.LastError
	if parseError != nil {
		lastError = parseError
	}
	yamlText := stored.ComposeYAML
	return containers.ComposeStack{
		Name:         stored.Name,
		Description:  stored.Description,
		Status:       status,
		Services:     services,
		RunningCount: runningCount,
		TotalCount:   totalCount,
		Networks:     networks,
		Volumes:      volumes,
		CreatedAt:    stored.CreatedAt,
		UpdatedAt:    stored.UpdatedAt,
		ComposeYAML:  &yamlText,
		Simulated:    s.backend.Simulated(),
		LastError:    lastError,
	}
}

func allServicesHealthy(services []containers.ComposeServiceStatus) bool {
	for _, service := range services {
		if service.Health == containers.HealthUnhealthy {
			return false
		}
	}
	return true
}

func allServicesStopped(services []containers.ComposeServiceStatus) bool {
	for _, service := range services {
		switch service.State {
		case containers.StateExited, containers.StateStopped, containers.StateCreated, containers.StateDead:
		default:
			return false
		}
	}
	return true
}

func anyServiceMissing(services []containers.ComposeServiceStatus) bool {
	for _, service := range services {
		if service.State == "missing" {
			return true
		}
	}
	return false
}

// List returns all stack summaries with live service status.
func (s *StacksService) List(ctx context.Context) (containers.ComposeStackData, error) {
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return containers.ComposeStackData{}, err
	}
	s.mu.Lock()
	stored := append([]StoredStack{}, s.stacks...)
	s.mu.Unlock()
	stacks := make([]containers.ComposeStack, 0, len(stored))
	for _, item := range stored {
		stacks = append(stacks, s.derive(item, snapshot))
	}
	sort.SliceStable(stacks, func(i, j int) bool { return stacks[i].Name < stacks[j].Name })
	return containers.ComposeStackData{Mode: s.opts.Mode, Engine: snapshot.Engine, Stacks: stacks}, nil
}

// Get returns one stack summary.
func (s *StacksService) Get(ctx context.Context, name string) (containers.ComposeStack, error) {
	s.mu.Lock()
	stored, err := s.requireStored(name)
	var copied StoredStack
	if err == nil {
		copied = *stored
	}
	s.mu.Unlock()
	if err != nil {
		return containers.ComposeStack{}, err
	}
	snapshot, snapErr := s.backend.Snapshot(ctx)
	if snapErr != nil {
		return containers.ComposeStack{}, snapErr
	}
	return s.derive(copied, snapshot), nil
}

func (s *StacksService) validateAgainstEngine(parsed *compose.Parsed, snapshot containers.DockerSnapshot, redeploy bool) error {
	if !snapshot.Engine.Available {
		return model.NewAppError(503, "CONTAINER_ENGINE_UNAVAILABLE", "容器引擎当前不可用，无法部署 Compose 栈。")
	}
	for _, service := range parsed.Services {
		name := stackContainerName(parsed.Name, service.Name)
		for _, existing := range snapshot.Containers {
			if existing.Name == name || existing.Labels["vantage.stack"] == parsed.Name {
				return model.NewAppError(409, "STACK_CONFLICT", fmt.Sprintf("容器名称 %s 已被占用。", name))
			}
		}
	}
	seenPorts := map[string]string{}
	for _, service := range parsed.Services {
		for _, port := range service.Ports {
			key := fmt.Sprintf("%s:%d", port.Protocol, port.HostPort)
			if localConflict, exists := seenPorts[key]; exists {
				return model.NewAppError(409, "STACK_PORT_CONFLICT", fmt.Sprintf("栈内主机端口 %d/%s 被 %s 与 %s 重复使用。", port.HostPort, port.Protocol, localConflict, service.Name))
			}
			seenPorts[key] = service.Name
			for _, existing := range snapshot.Containers {
				for _, binding := range existing.Ports {
					if binding.HostPort == port.HostPort && binding.Protocol == port.Protocol {
						return model.NewAppError(409, "STACK_PORT_CONFLICT", fmt.Sprintf("主机端口 %d/%s 已被容器 %s 占用（包括停止容器保留的映射）。", port.HostPort, port.Protocol, existing.Name))
					}
				}
			}
		}
	}
	for _, network := range parsed.Networks {
		name := actualNetwork(parsed.Name, network.Name)
		for _, existing := range snapshot.Networks {
			if existing.Name == name && !redeploy {
				return model.NewAppError(409, "STACK_RESOURCE_CONFLICT", fmt.Sprintf("网络 %s 已存在，请先清理同名残留栈。", name))
			}
		}
	}
	return nil
}

func serviceSpec(parsed *compose.Parsed, service compose.Service, environment map[string]string) containers.ContainerSpec {
	volumeBindings := make([]containers.VolumeMount, 0, len(service.Volumes))
	volumeNames := make([]string, 0, len(service.Volumes))
	for _, volume := range service.Volumes {
		name := actualVolume(parsed.Name, volume.Source)
		volumeBindings = append(volumeBindings, containers.VolumeMount{Name: name, MountPath: volume.Target})
		volumeNames = append(volumeNames, name)
	}
	ports := make([]containers.InstalledAppPort, 0, len(service.Ports))
	for index, port := range service.Ports {
		ports = append(ports, containers.InstalledAppPort{
			Name:          fmt.Sprintf("port-%d", index+1),
			HostPort:      port.HostPort,
			ContainerPort: port.ContainerPort,
			Protocol:      port.Protocol,
			HostIP:        containers.Ptr(port.HostIP),
		})
	}
	networks := make([]string, 0, len(service.Networks))
	for _, network := range service.Networks {
		networks = append(networks, actualNetwork(parsed.Name, network))
	}
	labels := map[string]string{}
	for key, value := range service.Labels {
		labels[key] = value
	}
	labels["vantage.compose"] = "true"
	labels["vantage.stack"] = parsed.Name
	labels["vantage.service"] = service.Name
	labels["vantage.restart"] = service.Restart
	labels["vantage.volumes"] = strings.Join(volumeNames, ",")
	env := map[string]string{}
	for key, value := range environment {
		env[key] = value
	}
	return containers.ContainerSpec{
		Name:          stackContainerName(parsed.Name, service.Name),
		Image:         service.Image,
		Env:           env,
		Ports:         ports,
		Volumes:       volumeBindings,
		Labels:        labels,
		Command:       service.Command,
		Entrypoint:    service.Entrypoint,
		Networks:      networks,
		RestartPolicy: service.Restart,
		Healthcheck:   service.Healthcheck,
	}
}

func (s *StacksService) cleanupCreated(ctx context.Context, containerIDs, volumeNames, networkNames []string) {
	for i := len(containerIDs) - 1; i >= 0; i-- {
		if _, err := s.backend.RemoveContainer(ctx, containerIDs[i], false); err != nil {
			if _, stopErr := s.backend.Stop(ctx, containerIDs[i]); stopErr == nil {
				_, _ = s.backend.RemoveContainer(ctx, containerIDs[i], false)
			}
		}
	}
	for i := len(volumeNames) - 1; i >= 0; i-- {
		_, _ = s.backend.RemoveVolume(ctx, volumeNames[i])
	}
	for i := len(networkNames) - 1; i >= 0; i-- {
		_, _ = s.backend.RemoveNetwork(ctx, networkNames[i])
	}
}

func (s *StacksService) createResources(ctx context.Context, stored StoredStack, parsed *compose.Parsed, resolved map[string]map[string]string) error {
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return err
	}
	if err := s.validateAgainstEngine(parsed, snapshot, true); err != nil {
		return err
	}
	createdNetworks := []string{}
	createdVolumes := []string{}
	createdContainers := []string{}
	rollback := func(cause error) error {
		s.cleanupCreated(ctx, createdContainers, createdVolumes, createdNetworks)
		secrets := s.resolvedSecretValues(parsed, resolved)
		var appErr *model.AppError
		if errors.As(cause, &appErr) {
			safe := scrubSecretValues(appErr.Message, secrets)
			if safe != appErr.Message {
				return model.NewAppError(appErr.Status, appErr.Code, safe)
			}
			return cause
		}
		safeDetail := containers.ClipRunes(scrubSecretValues(appErrorMessage(cause), secrets), 240)
		return model.NewAppError(502, "STACK_DEPLOY_FAILED", fmt.Sprintf("Compose 栈部署失败，已回滚本次创建的容器与资源：%s", safeDetail))
	}
	hasNetwork := func(name string) bool {
		for _, existing := range snapshot.Networks {
			if existing.Name == name {
				return true
			}
		}
		return false
	}
	hasVolume := func(name string) bool {
		for _, existing := range snapshot.Volumes {
			if existing.Name == name {
				return true
			}
		}
		return false
	}
	for _, network := range parsed.Networks {
		name := actualNetwork(stored.Name, network.Name)
		if hasNetwork(name) {
			continue
		}
		if _, err := s.backend.CreateNetwork(ctx, containers.NetworkSpec{Name: name, Internal: network.Internal}); err != nil {
			return rollback(err)
		}
		createdNetworks = append(createdNetworks, name)
	}
	for _, volume := range parsed.Volumes {
		name := actualVolume(stored.Name, volume)
		if hasVolume(name) {
			continue
		}
		if _, err := s.backend.CreateVolume(ctx, name); err != nil {
			return rollback(err)
		}
		createdVolumes = append(createdVolumes, name)
	}
	for _, service := range parsed.Services {
		environment := resolved[service.Name]
		created, err := s.backend.CreateAndStart(ctx, serviceSpec(parsed, service, environment))
		if err != nil {
			return rollback(err)
		}
		createdContainers = append(createdContainers, created.ID)
	}
	return nil
}

// Deploy validates and creates a stack (networks, volumes, containers in dependency order).
func (s *StacksService) Deploy(ctx context.Context, input DeployInput) (containers.ComposeStack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len([]rune(input.Name)) > 40 || len(input.ComposeYAML) > maxComposeBytes {
		return containers.ComposeStack{}, model.NewAppError(400, "VALIDATION_ERROR", "部署参数无效。")
	}
	description := strings.TrimSpace(input.Description)
	if utf8.RuneCountInString(description) > 160 {
		return containers.ComposeStack{}, model.NewAppError(400, "VALIDATION_ERROR", "部署参数无效。")
	}
	for _, existing := range s.stacks {
		if existing.Name == input.Name {
			return containers.ComposeStack{}, model.NewAppError(409, "STACK_EXISTS", fmt.Sprintf("Compose 栈 %s 已存在；请编辑后重新部署或先下线。", input.Name))
		}
	}
	parsed, err := compose.Parse(input.ComposeYAML, input.Name)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	if err := assertNoSamplePlaceholders(parsed.Services, nil, "raw"); err != nil {
		return containers.ComposeStack{}, err
	}
	resolved, err := s.resolveEnvironments(parsed)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	if err := assertNoSamplePlaceholders(parsed.Services, resolved, "resolved"); err != nil {
		return containers.ComposeStack{}, err
	}
	now := time.Now().UnixMilli()
	stored := StoredStack{Name: input.Name, Description: description, ComposeYAML: input.ComposeYAML, CreatedAt: now, UpdatedAt: now}
	if err := s.createResources(ctx, stored, parsed, resolved); err != nil {
		message := errorText(err)
		stored.LastError = &message
		exists := false
		for _, existing := range s.stacks {
			if existing.Name == input.Name {
				exists = true
				break
			}
		}
		if !exists {
			s.stacks = append(s.stacks, stored)
			_ = s.saveLocked()
		}
		return containers.ComposeStack{}, err
	}
	s.stacks = append(s.stacks, stored)
	if err := s.saveLocked(); err != nil {
		return containers.ComposeStack{}, err
	}
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	return s.derive(stored, snapshot), nil
}

func (s *StacksService) removeStackContainers(ctx context.Context, name string) error {
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return err
	}
	owned := []containers.DockerContainer{}
	for _, item := range snapshot.Containers {
		if item.Labels["vantage.stack"] == name {
			owned = append(owned, item)
		}
	}
	for i := len(owned) - 1; i >= 0; i-- {
		container := owned[i]
		if container.State == containers.StateRunning || container.State == containers.StateRestarting || container.State == containers.StatePaused {
			if _, err := s.backend.Stop(ctx, container.ID); err != nil {
				return err
			}
		}
		if _, err := s.backend.RemoveContainer(ctx, container.ID, false); err != nil {
			return err
		}
	}
	return nil
}

// Redeploy validates a new YAML, recreates stack containers while keeping named
// volumes and networks, and records lastError on failure.
func (s *StacksService) Redeploy(ctx context.Context, name string, input RedeployInput) (containers.ComposeStack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.requireStored(name)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	if len(input.ComposeYAML) > maxComposeBytes {
		return containers.ComposeStack{}, model.NewAppError(400, "VALIDATION_ERROR", "重新部署参数无效。")
	}
	if input.Description != nil && utf8.RuneCountInString(strings.TrimSpace(*input.Description)) > 160 {
		return containers.ComposeStack{}, model.NewAppError(400, "VALIDATION_ERROR", "重新部署参数无效。")
	}
	parsed, err := compose.Parse(input.ComposeYAML, name)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	if err := assertNoSamplePlaceholders(parsed.Services, nil, "raw"); err != nil {
		return containers.ComposeStack{}, err
	}
	resolved, err := s.resolveEnvironments(parsed)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	if err := assertNoSamplePlaceholders(parsed.Services, resolved, "resolved"); err != nil {
		return containers.ComposeStack{}, err
	}
	if err := s.removeStackContainers(ctx, name); err != nil {
		return containers.ComposeStack{}, err
	}
	stored.ComposeYAML = input.ComposeYAML
	if input.Description != nil {
		stored.Description = strings.TrimSpace(*input.Description)
	}
	stored.UpdatedAt = time.Now().UnixMilli()
	stored.LastError = nil
	if err := s.createResources(ctx, *stored, parsed, resolved); err != nil {
		message := errorText(err)
		stored.LastError = &message
		_ = s.saveLocked()
		return containers.ComposeStack{}, err
	}
	if err := s.saveLocked(); err != nil {
		return containers.ComposeStack{}, err
	}
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	return s.derive(*stored, snapshot), nil
}

func (s *StacksService) containersByService(ctx context.Context, stored StoredStack, parsed *compose.Parsed) (map[string]string, error) {
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	result := map[string]string{}
	for _, service := range parsed.Services {
		id := ""
		for _, container := range snapshot.Containers {
			if container.Labels["vantage.stack"] == stored.Name && container.Labels["vantage.service"] == service.Name {
				id = container.ID
				break
			}
		}
		if id == "" {
			return nil, model.NewAppError(409, "STACK_SERVICE_MISSING", fmt.Sprintf("服务 %s 的容器不存在；请重新部署栈。", service.Name))
		}
		result[service.Name] = id
	}
	return result, nil
}

// Lifecycle starts, stops or restarts every stack service in dependency order
// (reverse order for stop).
func (s *StacksService) Lifecycle(ctx context.Context, name, action string) (containers.ComposeStack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.requireStored(name)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	if action != "start" && action != "stop" && action != "restart" {
		return containers.ComposeStack{}, model.NewAppError(400, "VALIDATION_ERROR", "不支持的栈操作。")
	}
	parsed, err := s.parseStored(stored)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	containersByService, err := s.containersByService(ctx, *stored, parsed)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	ordered := make([]compose.Service, len(parsed.Services))
	copy(ordered, parsed.Services)
	if action == "stop" {
		for i, j := 0, len(ordered)-1; i < j; i, j = i+1, j-1 {
			ordered[i], ordered[j] = ordered[j], ordered[i]
		}
	}
	run := func() error {
		for _, service := range ordered {
			id := containersByService[service.Name]
			var opErr error
			switch action {
			case "start":
				_, opErr = s.backend.Start(ctx, id)
			case "stop":
				_, opErr = s.backend.Stop(ctx, id)
			default:
				_, opErr = s.backend.Restart(ctx, id)
			}
			if opErr != nil {
				return opErr
			}
		}
		return nil
	}
	if err := run(); err != nil {
		message := errorText(err)
		stored.LastError = &message
		stored.UpdatedAt = time.Now().UnixMilli()
		_ = s.saveLocked()
		return containers.ComposeStack{}, err
	}
	stored.LastError = nil
	stored.UpdatedAt = time.Now().UnixMilli()
	if err := s.saveLocked(); err != nil {
		return containers.ComposeStack{}, err
	}
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return containers.ComposeStack{}, err
	}
	return s.derive(*stored, snapshot), nil
}

// Down stops and removes stack containers and networks, then removes the stack
// definition. Named volumes are kept unless input.RemoveVolumes is true.
func (s *StacksService) Down(ctx context.Context, name string, input DownInput) (DownResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.requireStored(name)
	if err != nil {
		return DownResult{}, err
	}
	parsed, err := s.parseStored(stored)
	if err != nil {
		return DownResult{}, err
	}
	if err := s.removeStackContainers(ctx, name); err != nil {
		return DownResult{}, err
	}
	volumesRemoved := []string{}
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return DownResult{}, err
	}
	if input.RemoveVolumes {
		for _, volume := range parsed.Volumes {
			actual := actualVolume(name, volume)
			found := false
			for _, existing := range snapshot.Volumes {
				if existing.Name == actual {
					found = true
					break
				}
			}
			if !found {
				continue
			}
			if _, err := s.backend.RemoveVolume(ctx, actual); err != nil {
				var appErr *model.AppError
				if errors.As(err, &appErr) && (appErr.Status == 404 || appErr.Status == 409) {
					continue
				}
				return DownResult{}, err
			}
			volumesRemoved = append(volumesRemoved, actual)
		}
	}
	for _, network := range parsed.Networks {
		actual := actualNetwork(name, network.Name)
		found := false
		for _, existing := range snapshot.Networks {
			if existing.Name == actual {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		if _, err := s.backend.RemoveNetwork(ctx, actual); err != nil {
			var appErr *model.AppError
			if errors.As(err, &appErr) && (appErr.Status == 404 || appErr.Status == 409) {
				continue
			}
			return DownResult{}, err
		}
	}
	remaining := make([]StoredStack, 0, len(s.stacks))
	for _, item := range s.stacks {
		if item.Name != name {
			remaining = append(remaining, item)
		}
	}
	s.stacks = remaining
	if err := s.saveLocked(); err != nil {
		return DownResult{}, err
	}
	return DownResult{Removed: true, Name: name, VolumesRemoved: volumesRemoved}, nil
}
