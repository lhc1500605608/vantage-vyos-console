package apps

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"vantage/internal/containers"
)

//go:embed templates/*.vapp.json
var embeddedTemplates embed.FS

// LoadedManifest is a validated declarative app template plus its provenance.
type LoadedManifest struct {
	Manifest containers.AppManifest
	Source   string // "builtin" | "local"
	File     string
}

// CatalogLoadResult is the outcome of scanning the template catalog.
type CatalogLoadResult struct {
	Manifests []LoadedManifest
	Errors    []containers.PluginError
}

var builtinIDs = map[string]bool{
	"adguard-home":        true,
	"beszel":              true,
	"cloudflared":         true,
	"ddns-go":             true,
	"filebrowser":         true,
	"home-assistant":      true,
	"lucky":               true,
	"nginx-proxy-manager": true,
	"openspeedtest":       true,
	"syncthing":           true,
	"tailscale":           true,
	"uptime-kuma":         true,
	"vaultwarden":         true,
}

const maxManifestBytes = 256 * 1024

var (
	manifestIDRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	manifestEnvKeyRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,47}$`)
	manifestImageRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$`)
	manifestPathRe   = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	manifestVerRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,31}$`)
	manifestWebRe    = regexp.MustCompile(`^/[A-Za-z0-9._/?=&%-]*$`)
	numberDefaultRe  = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)
)

var manifestIcons = map[string]bool{
	"shield-check": true, "route": true, "activity": true, "house": true, "folder": true, "refresh-cw": true,
	"server": true, "globe": true, "database": true, "box": true, "network": true, "terminal": true,
}

var manifestCategories = map[string]bool{
	"dns": true, "proxy": true, "monitoring": true, "storage": true, "home": true, "network": true, "security": true, "utility": true,
}

type rawPort struct {
	Name          *string `json:"name"`
	Label         *string `json:"label"`
	ContainerPort *int    `json:"containerPort"`
	Protocol      *string `json:"protocol"`
	HostPort      *int    `json:"hostPort"`
}

type rawVolume struct {
	Name          *string `json:"name"`
	Label         *string `json:"label"`
	ContainerPath *string `json:"containerPath"`
	Description   *string `json:"description"`
}

type rawOption struct {
	Label *string `json:"label"`
	Value *string `json:"value"`
}

type rawEnv struct {
	Key         *string      `json:"key"`
	Label       *string      `json:"label"`
	Description *string      `json:"description"`
	Type        *string      `json:"type"`
	Required    *bool        `json:"required"`
	Default     *string      `json:"default"`
	Options     *[]rawOption `json:"options"`
}

type rawWeb struct {
	Port *string `json:"port"`
	Path *string `json:"path"`
}

type rawManifest struct {
	SchemaVersion *int         `json:"schemaVersion"`
	ID            *string      `json:"id"`
	Name          *string      `json:"name"`
	Version       *string      `json:"version"`
	Description   *string      `json:"description"`
	Category      *string      `json:"category"`
	Icon          *string      `json:"icon"`
	Image         *string      `json:"image"`
	Command       *[]string    `json:"command"`
	Website       *string      `json:"website"`
	Tags          *[]string    `json:"tags"`
	Ports         *[]rawPort   `json:"ports"`
	Volumes       *[]rawVolume `json:"volumes"`
	Env           *[]rawEnv    `json:"env"`
	Web           *rawWeb      `json:"web"`
	MinMemoryMB   *int         `json:"minMemoryMB"`
	Notes         *[]string    `json:"notes"`
}

func textLen(s string) int {
	return utf8.RuneCountInString(s)
}

func trimmedLengthOK(value string, min, max int) (string, bool) {
	trimmed := strings.TrimSpace(value)
	n := textLen(trimmed)
	return trimmed, n >= min && n <= max
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// parseAppManifest validates a *.vapp.json document against the App Manifest v1
// schema (strict unknown-field rejection, safe images/paths, no host coupling).
func parseAppManifest(data []byte) (containers.AppManifest, error) {
	var zero containers.AppManifest
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return zero, errors.New("清单顶层必须是 JSON 对象")
	}
	for _, key := range []string{"schemaVersion", "id", "name", "version", "description", "category", "icon", "image", "tags", "ports", "volumes", "env"} {
		raw, present := top[key]
		if !present || string(bytes.TrimSpace(raw)) == "null" {
			return zero, errors.New("清单缺少必填字段 " + key)
		}
	}
	var raw rawManifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		message := err.Error()
		if strings.HasPrefix(message, "json: unknown field ") {
			return zero, errors.New("清单包含不支持的字段 " + strings.TrimPrefix(message, "json: unknown field "))
		}
		return zero, errors.New("清单结构无效：" + message)
	}
	if raw.SchemaVersion == nil || *raw.SchemaVersion != 1 {
		return zero, errors.New("schemaVersion 必须为 1")
	}
	if raw.ID == nil || !manifestIDRe.MatchString(*raw.ID) {
		return zero, errors.New("清单 id 须为小写字母开头的短横线命名")
	}
	name, ok := trimmedLengthOK(derefString(raw.Name), 1, 60)
	if !ok {
		return zero, errors.New("清单 name 长度须为 1–60 个字符")
	}
	if raw.Version == nil || !manifestVerRe.MatchString(*raw.Version) {
		return zero, errors.New("版本号格式无效")
	}
	description, ok := trimmedLengthOK(derefString(raw.Description), 1, 400)
	if !ok {
		return zero, errors.New("清单 description 长度须为 1–400 个字符")
	}
	if raw.Category == nil || !manifestCategories[*raw.Category] {
		return zero, errors.New("清单 category 无效")
	}
	if raw.Icon == nil || !manifestIcons[*raw.Icon] {
		return zero, errors.New("清单 icon 无效")
	}
	if raw.Image == nil || textLen(*raw.Image) > 200 || !manifestImageRe.MatchString(*raw.Image) {
		return zero, errors.New("镜像引用格式无效（仅小写仓库路径、可选 tag 或 digest）")
	}
	manifest := containers.AppManifest{
		SchemaVersion: 1,
		ID:            *raw.ID,
		Name:          name,
		Version:       *raw.Version,
		Description:   description,
		Category:      *raw.Category,
		Icon:          *raw.Icon,
		Image:         *raw.Image,
	}
	if raw.Command != nil {
		command := *raw.Command
		if len(command) < 1 || len(command) > 32 {
			return zero, errors.New("command 必须包含 1–32 个参数")
		}
		total := 0
		for i, item := range command {
			if textLen(item) > 2048 || strings.ContainsRune(item, 0) {
				return zero, errors.New("command 参数长度无效或包含非法字符")
			}
			if i > 0 {
				total++
			}
			total += textLen(item)
		}
		if total > 8192 {
			return zero, errors.New("command 总长度超过限制")
		}
		manifest.Command = command
	}
	if raw.Website != nil {
		site := *raw.Website
		parsed, err := url.Parse(site)
		if err != nil || textLen(site) > 240 || parsed.Scheme != "https" || parsed.Host == "" || strings.ContainsAny(site, " \t\r\n") {
			return zero, errors.New("官网仅允许 https:// URL")
		}
		manifest.Website = site
	}
	tags := []string{}
	if raw.Tags != nil {
		if len(*raw.Tags) > 10 {
			return zero, errors.New("tags 最多 10 项")
		}
		for _, item := range *raw.Tags {
			tag, ok := trimmedLengthOK(item, 1, 20)
			if !ok {
				return zero, errors.New("tags 每项长度须为 1–20 个字符")
			}
			tags = append(tags, tag)
		}
	}
	manifest.Tags = tags

	ports := []containers.AppPortSpec{}
	portNames := map[string]bool{}
	if raw.Ports != nil {
		if len(*raw.Ports) > 12 {
			return zero, errors.New("ports 最多 12 项")
		}
		for _, item := range *raw.Ports {
			if item.Name == nil || !manifestIDRe.MatchString(*item.Name) {
				return zero, errors.New("端口 name 须为小写字母开头的短横线命名")
			}
			if portNames[*item.Name] {
				return zero, errors.New("端口名重复：" + *item.Name)
			}
			portNames[*item.Name] = true
			label, ok := trimmedLengthOK(derefString(item.Label), 1, 40)
			if !ok {
				return zero, errors.New("端口 label 长度须为 1–40 个字符")
			}
			if item.ContainerPort == nil || *item.ContainerPort < 1 || *item.ContainerPort > 65535 || item.HostPort == nil || *item.HostPort < 1 || *item.HostPort > 65535 {
				return zero, errors.New("端口号必须在 1–65535 之间")
			}
			if item.Protocol == nil || (*item.Protocol != "tcp" && *item.Protocol != "udp") {
				return zero, errors.New("端口 protocol 仅支持 tcp 或 udp")
			}
			ports = append(ports, containers.AppPortSpec{Name: *item.Name, Label: label, ContainerPort: *item.ContainerPort, Protocol: *item.Protocol, HostPort: *item.HostPort})
		}
	}
	manifest.Ports = ports

	volumes := []containers.AppVolumeSpec{}
	volumeNames := map[string]bool{}
	if raw.Volumes != nil {
		if len(*raw.Volumes) > 12 {
			return zero, errors.New("volumes 最多 12 项")
		}
		for _, item := range *raw.Volumes {
			if item.Name == nil || !manifestIDRe.MatchString(*item.Name) {
				return zero, errors.New("存储卷 name 须为小写字母开头的短横线命名")
			}
			if volumeNames[*item.Name] {
				return zero, errors.New("存储卷名重复：" + *item.Name)
			}
			volumeNames[*item.Name] = true
			label, ok := trimmedLengthOK(derefString(item.Label), 1, 40)
			if !ok {
				return zero, errors.New("存储卷 label 长度须为 1–40 个字符")
			}
			path := derefString(item.ContainerPath)
			if textLen(path) > 180 || !manifestPathRe.MatchString(path) || containsDotDotSegment(path) {
				return zero, errors.New("容器挂载路径必须是绝对 POSIX 路径")
			}
			spec := containers.AppVolumeSpec{Name: *item.Name, Label: label, ContainerPath: path}
			if item.Description != nil {
				desc, ok := trimmedLengthOK(*item.Description, 0, 160)
				if !ok {
					return zero, errors.New("存储卷 description 不能超过 160 个字符")
				}
				spec.Description = desc
			}
			volumes = append(volumes, spec)
		}
	}
	manifest.Volumes = volumes

	env := []containers.AppEnvField{}
	envKeys := map[string]bool{}
	if raw.Env != nil {
		if len(*raw.Env) > 20 {
			return zero, errors.New("env 最多 20 项")
		}
		for _, item := range *raw.Env {
			key := derefString(item.Key)
			if !manifestEnvKeyRe.MatchString(key) {
				return zero, errors.New("环境变量名仅允许大写字母、数字、下划线")
			}
			if envKeys[key] {
				return zero, errors.New("环境变量重复：" + key)
			}
			envKeys[key] = true
			label, ok := trimmedLengthOK(derefString(item.Label), 1, 50)
			if !ok {
				return zero, errors.New("环境变量 label 长度须为 1–50 个字符")
			}
			field := containers.AppEnvField{Key: key, Label: label, Type: derefString(item.Type)}
			switch field.Type {
			case "text", "password", "select", "number", "boolean":
			default:
				return zero, errors.New("环境变量 type 无效：" + key)
			}
			if item.Description != nil {
				desc, ok := trimmedLengthOK(*item.Description, 0, 180)
				if !ok {
					return zero, errors.New("环境变量 description 不能超过 180 个字符")
				}
				field.Description = desc
			}
			if item.Required != nil {
				field.Required = item.Required
			}
			if item.Default != nil {
				if textLen(*item.Default) > 512 {
					return zero, errors.New("环境变量默认值不能超过 512 个字符")
				}
				value := *item.Default
				field.Default = &value
			}
			if item.Options != nil {
				if len(*item.Options) < 1 || len(*item.Options) > 20 {
					return zero, errors.New("环境变量 options 须为 1–20 项")
				}
				options := make([]containers.AppOption, 0, len(*item.Options))
				for _, option := range *item.Options {
					label, ok := trimmedLengthOK(derefString(option.Label), 1, 40)
					if !ok {
						return zero, errors.New("环境变量选项 label 长度须为 1–40 个字符")
					}
					value := derefString(option.Value)
					if textLen(value) > 80 {
						return zero, errors.New("环境变量选项 value 不能超过 80 个字符")
					}
					options = append(options, containers.AppOption{Label: label, Value: value})
				}
				field.Options = options
			}
			if field.Type == "select" {
				if len(field.Options) == 0 {
					return zero, errors.New("环境变量 " + key + " 为 select 类型但未定义 options")
				}
				if field.Default != nil {
					found := false
					for _, option := range field.Options {
						if option.Value == *field.Default {
							found = true
							break
						}
					}
					if !found {
						return zero, errors.New("环境变量 " + key + " 的默认值不在 options 中")
					}
				}
			}
			if field.Type == "boolean" && field.Default != nil && *field.Default != "true" && *field.Default != "false" {
				return zero, errors.New("环境变量 " + key + " 的布尔默认值必须为 true/false")
			}
			if field.Type == "number" && field.Default != nil && !numberDefaultRe.MatchString(*field.Default) {
				return zero, errors.New("环境变量 " + key + " 的默认值必须是数字")
			}
			env = append(env, field)
		}
	}
	manifest.Env = env

	if raw.Web != nil {
		if raw.Web.Port == nil || !manifestIDRe.MatchString(*raw.Web.Port) {
			return zero, errors.New("web.port 无效")
		}
		web := &containers.AppWeb{Port: *raw.Web.Port}
		if raw.Web.Path != nil {
			path := *raw.Web.Path
			if textLen(path) > 80 || !manifestWebRe.MatchString(path) || strings.Contains(path, "..") {
				return zero, errors.New("web.path 无效")
			}
			web.Path = path
		}
		found := false
		for _, port := range manifest.Ports {
			if port.Name == web.Port && port.Protocol == "tcp" {
				found = true
				break
			}
		}
		if !found {
			return zero, errors.New("web.port 必须引用已声明的 TCP 端口")
		}
		manifest.Web = web
	}
	if raw.MinMemoryMB != nil {
		if *raw.MinMemoryMB < 16 || *raw.MinMemoryMB > 262144 {
			return zero, errors.New("minMemoryMB 必须在 16–262144 之间")
		}
		manifest.MinMemoryMB = raw.MinMemoryMB
	}
	if raw.Notes != nil {
		if len(*raw.Notes) > 8 {
			return zero, errors.New("notes 最多 8 项")
		}
		notes := make([]string, 0, len(*raw.Notes))
		for _, item := range *raw.Notes {
			note, ok := trimmedLengthOK(item, 1, 240)
			if !ok {
				return zero, errors.New("notes 每项长度须为 1–240 个字符")
			}
			notes = append(notes, note)
		}
		manifest.Notes = notes
	}
	return manifest, nil
}

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func containsDotDotSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == ".." {
			return true
		}
	}
	return false
}

type decodedFile struct {
	manifest containers.AppManifest
	file     string
}

func readManifestFile(name string, data []byte) (containers.AppManifest, error) {
	if len(data) > maxManifestBytes {
		return containers.AppManifest{}, errors.New("清单大小超过 256 KB 或不是普通文件")
	}
	manifest, err := parseAppManifest(data)
	if err != nil {
		message := err.Error()
		if textLen(message) > 180 {
			message = string([]rune(message)[:180])
		}
		return containers.AppManifest{}, errors.New(message)
	}
	return manifest, nil
}

// LoadCatalog reads the embedded builtin templates and then scans pluginDir for
// local *.vapp.json overrides/additions. Malformed or unsafe entries are skipped
// and reported, never executed.
func LoadCatalog(pluginDir string) CatalogLoadResult {
	result := CatalogLoadResult{Manifests: []LoadedManifest{}, Errors: []containers.PluginError{}}
	indexByID := map[string]int{}
	embeddedIDs := map[string]bool{}
	entries, err := embeddedTemplates.ReadDir("templates")
	if err == nil {
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".vapp.json") {
				continue
			}
			data, readErr := embeddedTemplates.ReadFile("templates/" + entry.Name())
			if readErr != nil {
				result.Errors = append(result.Errors, containers.PluginError{File: entry.Name(), Message: "无法读取内置清单。"})
				continue
			}
			manifest, parseErr := readManifestFile(entry.Name(), data)
			if parseErr != nil {
				result.Errors = append(result.Errors, containers.PluginError{File: entry.Name(), Message: parseErr.Error()})
				continue
			}
			if _, exists := indexByID[manifest.ID]; exists {
				result.Errors = append(result.Errors, containers.PluginError{File: entry.Name(), Message: "插件标识 " + manifest.ID + " 与已有清单冲突"})
				continue
			}
			source := "local"
			if builtinIDs[manifest.ID] {
				source = "builtin"
			}
			indexByID[manifest.ID] = len(result.Manifests)
			embeddedIDs[manifest.ID] = true
			result.Manifests = append(result.Manifests, LoadedManifest{Manifest: manifest, Source: source, File: entry.Name()})
		}
	}
	if strings.TrimSpace(pluginDir) != "" {
		dirEntries, dirErr := os.ReadDir(pluginDir)
		if dirErr != nil {
			if !os.IsNotExist(dirErr) {
				result.Errors = append(result.Errors, containers.PluginError{File: filepath.Base(pluginDir), Message: "无法读取插件目录。"})
			}
			return result
		}
		names := make([]string, 0, len(dirEntries))
		for _, entry := range dirEntries {
			if entry.IsDir() || !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".vapp.json") {
				continue
			}
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			fullPath := filepath.Join(pluginDir, name)
			info, statErr := os.Stat(fullPath)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > maxManifestBytes {
				result.Errors = append(result.Errors, containers.PluginError{File: name, Message: "清单大小超过 256 KB 或不是普通文件"})
				continue
			}
			data, readErr := os.ReadFile(fullPath)
			if readErr != nil {
				result.Errors = append(result.Errors, containers.PluginError{File: name, Message: "无法读取清单文件。"})
				continue
			}
			manifest, parseErr := readManifestFile(name, data)
			if parseErr != nil {
				result.Errors = append(result.Errors, containers.PluginError{File: name, Message: parseErr.Error()})
				continue
			}
			source := "local"
			if builtinIDs[manifest.ID] {
				source = "builtin"
			}
			if existingIndex, exists := indexByID[manifest.ID]; exists {
				if embeddedIDs[manifest.ID] {
					// A plugin directory copy overrides the embedded builtin template.
					result.Manifests[existingIndex] = LoadedManifest{Manifest: manifest, Source: source, File: name}
					delete(embeddedIDs, manifest.ID)
					continue
				}
				result.Errors = append(result.Errors, containers.PluginError{File: name, Message: "插件标识 " + manifest.ID + " 与已有清单冲突"})
				continue
			}
			indexByID[manifest.ID] = len(result.Manifests)
			result.Manifests = append(result.Manifests, LoadedManifest{Manifest: manifest, Source: source, File: name})
		}
	}
	return result
}
