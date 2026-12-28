package containers

import (
	"regexp"
	"strings"
	"unicode"

	"vantage/internal/model"
)

// RedactedValue replaces credential values in display strings.
const RedactedValue = "••••••••"

var sensitiveNameRe = regexp.MustCompile(`(?i)password|passwd|passphrase|requirepass|(?:^|[_-])pass(?:$|[_-])|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|authkey|credential|(?:^|[_-])key$`)

func normalizeName(value string) string {
	return strings.ReplaceAll(strings.ToLower(value), "_", "-")
}

func sensitiveName(name string) bool {
	return sensitiveNameRe.MatchString(normalizeName(name))
}

func sensitiveFlag(flag string) bool {
	return sensitiveName(strings.TrimLeft(flag, "-"))
}

type commandToken struct {
	ws   string
	text string
}

func isCommandSpace(r rune) bool {
	return unicode.IsSpace(r)
}

// splitCommandTokens splits a display command on whitespace while keeping quoted arguments together.
func splitCommandTokens(command string) []commandToken {
	runes := []rune(command)
	tokens := []commandToken{}
	index := 0
	for index < len(runes) {
		wsStart := index
		for index < len(runes) && isCommandSpace(runes[index]) {
			index++
		}
		ws := string(runes[wsStart:index])
		if index >= len(runes) {
			if ws != "" {
				tokens = append(tokens, commandToken{ws: ws, text: ""})
			}
			break
		}
		start := index
		var quote rune
		for index < len(runes) {
			ch := runes[index]
			if quote != 0 {
				if ch == '\\' && index+1 < len(runes) {
					index += 2
					continue
				}
				if ch == quote {
					quote = 0
				}
				index++
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				index++
				continue
			}
			if isCommandSpace(ch) {
				break
			}
			index++
		}
		tokens = append(tokens, commandToken{ws: ws, text: string(runes[start:index])})
	}
	return tokens
}

var uriCredentialsRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@'"]+:)([^/\s@'"]+)(@)`)
var envAssignmentRe = regexp.MustCompile(`(?s)^([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)

func redactUriCredentials(text string) string {
	return uriCredentialsRe.ReplaceAllString(text, "${1}"+RedactedValue+"${3}")
}

func redactEnvAssignment(token string) string {
	var quote string
	body := token
	if len(token) >= 2 && (token[0] == '"' || token[0] == '\'') && token[len(token)-1] == token[0] {
		quote = token[:1]
		body = token[1 : len(token)-1]
	}
	match := envAssignmentRe.FindStringSubmatch(body)
	if match == nil || !sensitiveName(match[1]) {
		return token
	}
	return quote + match[1] + "=" + RedactedValue + quote
}

// RedactCommand masks credential values in a container's CLI command display
// string. Flag names and benign arguments stay readable.
func RedactCommand(command string) string {
	if command == "" {
		return command
	}
	var output strings.Builder
	expectSecretValue := false
	for _, token := range splitCommandTokens(command) {
		text := token.text
		if text == "" {
			output.WriteString(token.ws)
			continue
		}
		if expectSecretValue {
			if text == "=" {
				output.WriteString(token.ws + text)
				continue
			}
			output.WriteString(token.ws + RedactedValue)
			expectSecretValue = false
			continue
		}
		if isFlag(text) {
			if eq := strings.Index(text, "="); eq > 0 {
				flag := text[:eq]
				value := text[eq+1:]
				if sensitiveFlag(flag) {
					output.WriteString(token.ws + flag + "=" + RedactedValue)
					continue
				}
				normalizedFlag := strings.ToLower(strings.TrimLeft(flag, "-"))
				if normalizedFlag == "env" || normalizedFlag == "e" {
					value = redactEnvAssignment(value)
				}
				output.WriteString(token.ws + flag + "=" + redactUriCredentials(value))
				continue
			}
			if sensitiveFlag(text) {
				expectSecretValue = true
			}
			output.WriteString(token.ws + text)
			continue
		}
		output.WriteString(token.ws + redactUriCredentials(redactEnvAssignment(text)))
	}
	return output.String()
}

// isFlag reports whether text matches /^--?[A-Za-z]/.
func isFlag(text string) bool {
	if len(text) < 2 || text[0] != '-' {
		return false
	}
	i := 1
	if text[i] == '-' {
		i++
	}
	return i < len(text) && ((text[i] >= 'A' && text[i] <= 'Z') || (text[i] >= 'a' && text[i] <= 'z'))
}

func hasPermission(user *model.SessionUser, permission model.Permission) bool {
	return model.HasPermission(user, permission)
}

func isAdmin(user *model.SessionUser) bool {
	return user != nil && user.Role == model.RoleAdmin
}

// Container capability names used by CanUseContainer.
const (
	CapabilityLogs    = "logs"
	CapabilityOperate = "operate"
	CapabilityDelete  = "delete"
)

// IsManagedContainer reports whether the container is owned by Vantage (App Center or Compose).
func IsManagedContainer(labels map[string]string) bool {
	if labels == nil {
		return false
	}
	return labels["vantage.managed"] == "true" || labels["vantage.compose"] == "true"
}

// FindContainer locates a container by exact id or exact name.
func FindContainer(containers []DockerContainer, reference string) *DockerContainer {
	for i := range containers {
		if containers[i].ID == reference {
			c := containers[i]
			return &c
		}
	}
	for i := range containers {
		if containers[i].Name == reference {
			c := containers[i]
			return &c
		}
	}
	return nil
}

// CanUseContainer is the central container authorization matrix: managed
// containers require containers.managed.operate for logs and lifecycle actions,
// unmanaged ones require the matching unmanaged grant. Only admins may delete
// managed containers through the raw container endpoint.
func CanUseContainer(user *model.SessionUser, container *DockerContainer, capability string) bool {
	if user == nil {
		return false
	}
	if isAdmin(user) {
		return true
	}
	if capability == CapabilityDelete {
		if !hasPermission(user, model.PermContainersUnmanagedAdmin) {
			return false
		}
		return container == nil || !IsManagedContainer(container.Labels)
	}
	if container == nil {
		if capability == CapabilityLogs {
			return hasPermission(user, model.PermContainersManagedOperate) || hasPermission(user, model.PermContainersUnmanagedLogs)
		}
		return hasPermission(user, model.PermContainersManagedOperate) || hasPermission(user, model.PermContainersUnmanagedOperate)
	}
	if IsManagedContainer(container.Labels) {
		return hasPermission(user, model.PermContainersManagedOperate)
	}
	if capability == CapabilityLogs {
		return hasPermission(user, model.PermContainersUnmanagedLogs)
	}
	return hasPermission(user, model.PermContainersUnmanagedOperate)
}

func clonePorts(ports []InstalledAppPort) []InstalledAppPort {
	out := make([]InstalledAppPort, len(ports))
	for i, port := range ports {
		if port.HostIP != nil {
			ip := *port.HostIP
			port.HostIP = &ip
		}
		out[i] = port
	}
	return out
}

func cloneLabels(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[k] = v
	}
	return out
}

func cloneStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// DockerDataForUser produces the container-engine view for the caller: unmanaged
// containers are only listed with containers.unmanaged.read, commands are
// credential-redacted, and host paths are hidden from non-admins.
func DockerDataForUser(data DockerData, user *model.SessionUser) DockerData {
	if isAdmin(user) {
		return data
	}
	includeUnmanaged := hasPermission(user, model.PermContainersUnmanagedRead)
	containers := make([]DockerContainer, 0, len(data.Containers))
	for _, container := range data.Containers {
		if !includeUnmanaged && !IsManagedContainer(container.Labels) {
			continue
		}
		copied := container
		copied.Command = RedactCommand(container.Command)
		copied.Ports = clonePorts(container.Ports)
		copied.Labels = cloneLabels(container.Labels)
		containers = append(containers, copied)
	}
	visibleRefs := make(map[string]struct{}, len(containers)*2)
	for _, container := range containers {
		visibleRefs[container.ID] = struct{}{}
		visibleRefs[container.Name] = struct{}{}
	}
	networks := make([]DockerNetwork, 0, len(data.Networks))
	for _, network := range data.Networks {
		copied := network
		if includeUnmanaged {
			copied.Containers = cloneStrings(network.Containers)
		} else {
			filtered := make([]string, 0, len(network.Containers))
			for _, reference := range network.Containers {
				if _, ok := visibleRefs[reference]; ok {
					filtered = append(filtered, reference)
				}
			}
			copied.Containers = filtered
		}
		networks = append(networks, copied)
	}
	volumes := make([]DockerVolume, 0, len(data.Volumes))
	for _, volume := range data.Volumes {
		copied := volume
		copied.Mountpoint = nil
		copied.Labels = cloneLabels(volume.Labels)
		volumes = append(volumes, copied)
	}
	engine := data.Engine
	engine.Endpoint = ""
	return DockerData{
		Mode:       data.Mode,
		Engine:     engine,
		Containers: containers,
		Images:     nonNilImages(data.Images),
		Networks:   networks,
		Volumes:    volumes,
		Usage:      data.Usage,
	}
}

// ContainerForUser hides credential-bearing command arguments from non-admins.
func ContainerForUser(container DockerContainer, user *model.SessionUser) DockerContainer {
	if isAdmin(user) {
		return container
	}
	copied := container
	copied.Command = RedactCommand(container.Command)
	copied.Ports = clonePorts(container.Ports)
	copied.Labels = cloneLabels(container.Labels)
	return copied
}

// CanReadComposeYAML reports whether raw Compose YAML (which may hold secrets) is visible.
func CanReadComposeYAML(user *model.SessionUser) bool {
	return isAdmin(user) || hasPermission(user, model.PermComposeYAMLRead)
}

// SanitizeStackForUser strips the raw YAML when the caller lacks compose.yaml.read.
func SanitizeStackForUser(stack ComposeStack, user *model.SessionUser) ComposeStack {
	if CanReadComposeYAML(user) {
		return stack
	}
	stack.ComposeYAML = nil
	return stack
}

// SanitizeStackDataForUser strips raw YAML and the engine endpoint for non-admins.
func SanitizeStackDataForUser(data ComposeStackData, user *model.SessionUser) ComposeStackData {
	if isAdmin(user) {
		return data
	}
	stacks := make([]ComposeStack, 0, len(data.Stacks))
	for _, stack := range data.Stacks {
		stacks = append(stacks, SanitizeStackForUser(stack, user))
	}
	engine := data.Engine
	engine.Endpoint = ""
	return ComposeStackData{Mode: data.Mode, Engine: engine, Stacks: stacks}
}
