// Package containers implements the container-engine domain: shared DTOs, the
// simulated demo backend, the Podman/Docker-compatible live backend, image pull
// jobs and the container view/authorization helpers.
package containers

// ── Container engine ────────────────────────────────────────────────────────

const (
	StateRunning    = "running"
	StateStopped    = "stopped"
	StateRestarting = "restarting"
	StateCreated    = "created"
	StateExited     = "exited"
	StatePaused     = "paused"
	StateDead       = "dead"
	StateRemoving   = "removing"
	StateUnknown    = "unknown"
)

const (
	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"
	HealthStarting  = "starting"
	HealthNone      = "none"
	HealthUnknown   = "unknown"
)

type DockerEngineInfo struct {
	Available         bool    `json:"available"`
	Simulated         bool    `json:"simulated"`
	Engine            string  `json:"engine"`
	Endpoint          string  `json:"endpoint"`
	Version           *string `json:"version"`
	APIVersion        *string `json:"apiVersion"`
	OS                *string `json:"os"`
	Architecture      *string `json:"architecture"`
	CPUs              *int64  `json:"cpus"`
	MemoryBytes       *int64  `json:"memoryBytes"`
	StorageDriver     *string `json:"storageDriver"`
	ContainersRunning *int64  `json:"containersRunning"`
	ContainersStopped *int64  `json:"containersStopped"`
	Images            *int64  `json:"images"`
	Error             *string `json:"error"`
}

type InstalledAppPort struct {
	Name          string  `json:"name"`
	HostPort      int     `json:"hostPort"`
	ContainerPort int     `json:"containerPort"`
	Protocol      string  `json:"protocol"`
	HostIP        *string `json:"hostIp"`
}

type DockerContainer struct {
	ID               string             `json:"id"`
	Name             string             `json:"name"`
	Image            string             `json:"image"`
	imageID          string             `json:"-"`
	Command          string             `json:"command"`
	State            string             `json:"state"`
	Health           string             `json:"health"`
	StatusText       string             `json:"statusText"`
	CreatedAt        int64              `json:"createdAt"`
	StartedAt        *int64             `json:"startedAt"`
	WritableBytes    *int64             `json:"writableBytes"`
	Ports            []InstalledAppPort `json:"ports"`
	Labels           map[string]string  `json:"labels"`
	AppID            *string            `json:"appId"`
	CPUPercent       *float64           `json:"cpuPercent"`
	MemoryBytes      *int64             `json:"memoryBytes"`
	MemoryLimitBytes *int64             `json:"memoryLimitBytes"`
	RestartCount     *int64             `json:"restartCount"`
}

type DockerImage struct {
	ID         string   `json:"id"`
	RepoTags   []string `json:"repoTags"`
	SizeBytes  int64    `json:"sizeBytes"`
	CreatedAt  int64    `json:"createdAt"`
	Containers int      `json:"containers"`
	Dangling   bool     `json:"dangling"`
}

type DockerNetwork struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Driver     string   `json:"driver"`
	Scope      string   `json:"scope"`
	Subnet     *string  `json:"subnet"`
	Gateway    *string  `json:"gateway"`
	Internal   bool     `json:"internal"`
	Containers []string `json:"containers"`
	CreatedAt  int64    `json:"createdAt"`
	Builtin    bool     `json:"builtin"`
}

type DockerVolume struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Mountpoint *string           `json:"mountpoint"`
	CreatedAt  int64             `json:"createdAt"`
	Labels     map[string]string `json:"labels"`
	InUse      bool              `json:"inUse"`
	SizeBytes  *int64            `json:"sizeBytes"`
}

type DockerUsage struct {
	ImagesBytes             int64 `json:"imagesBytes"`
	VolumesBytes            int64 `json:"volumesBytes"`
	ContainersWritableBytes int64 `json:"containersWritableBytes"`
	TotalBytes              int64 `json:"totalBytes"`
	ReclaimableImagesBytes  int64 `json:"reclaimableImagesBytes"`
	ReclaimableVolumesBytes int64 `json:"reclaimableVolumesBytes"`
	VolumesSizeKnown        bool  `json:"volumesSizeKnown"`
	ContainersWritableKnown bool  `json:"containersWritableKnown"`
}

type DockerData struct {
	Mode       string            `json:"mode"`
	Engine     DockerEngineInfo  `json:"engine"`
	Containers []DockerContainer `json:"containers"`
	Images     []DockerImage     `json:"images"`
	Networks   []DockerNetwork   `json:"networks"`
	Volumes    []DockerVolume    `json:"volumes"`
	Usage      DockerUsage       `json:"usage"`
}

type ContainerLogs struct {
	ContainerID string   `json:"containerId"`
	Name        string   `json:"name"`
	Lines       []string `json:"lines"`
	Tail        int      `json:"tail"`
	Truncated   bool     `json:"truncated"`
	Simulated   bool     `json:"simulated"`
}

// ── Image pulls ─────────────────────────────────────────────────────────────

type ImagePullProgress struct {
	Status  string `json:"status"`
	Current *int64 `json:"current"`
	Total   *int64 `json:"total"`
	Percent *int64 `json:"percent"`
}

type ImagePullJob struct {
	ID         string            `json:"id"`
	Reference  string            `json:"reference"`
	Status     string            `json:"status"`
	Progress   ImagePullProgress `json:"progress"`
	Error      *string           `json:"error"`
	StartedAt  int64             `json:"startedAt"`
	FinishedAt *int64            `json:"finishedAt"`
	Simulated  bool              `json:"simulated"`
	ImageID    *string           `json:"imageId"`
	SizeBytes  *int64            `json:"sizeBytes"`
}

// ── App Center / declarative manifests ──────────────────────────────────────

type AppOption struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type AppEnvField struct {
	Key         string      `json:"key"`
	Label       string      `json:"label"`
	Description string      `json:"description,omitempty"`
	Type        string      `json:"type"`
	Required    *bool       `json:"required,omitempty"`
	Default     *string     `json:"default,omitempty"`
	Options     []AppOption `json:"options,omitempty"`
}

type AppPortSpec struct {
	Name          string `json:"name"`
	Label         string `json:"label"`
	ContainerPort int    `json:"containerPort"`
	Protocol      string `json:"protocol"`
	HostPort      int    `json:"hostPort"`
}

type AppVolumeSpec struct {
	Name          string `json:"name"`
	Label         string `json:"label"`
	ContainerPath string `json:"containerPath"`
	Description   string `json:"description,omitempty"`
}

type AppWeb struct {
	Port string `json:"port"`
	Path string `json:"path,omitempty"`
}

// AppManifest is the Vantage App Manifest v1 (declarative container apps only).
type AppManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Version       string          `json:"version"`
	Description   string          `json:"description"`
	Category      string          `json:"category"`
	Icon          string          `json:"icon"`
	Image         string          `json:"image"`
	Command       []string        `json:"command,omitempty"`
	Website       string          `json:"website,omitempty"`
	Tags          []string        `json:"tags"`
	Ports         []AppPortSpec   `json:"ports"`
	Volumes       []AppVolumeSpec `json:"volumes"`
	Env           []AppEnvField   `json:"env"`
	Web           *AppWeb         `json:"web,omitempty"`
	MinMemoryMB   *int            `json:"minMemoryMB,omitempty"`
	Notes         []string        `json:"notes,omitempty"`
}

type AppTemplateStatus struct {
	AppManifest
	Source         string   `json:"source"`
	InstalledCount int      `json:"installedCount"`
	InstalledIDs   []string `json:"installedIds"`
	ImagePresent   bool     `json:"imagePresent"`
	ImageSizeBytes *int64   `json:"imageSizeBytes"`
}

type InstalledAppSetting struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Value  string `json:"value"`
	Secret bool   `json:"secret"`
}

type InstalledAppVolume struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
}

type InstalledApp struct {
	ID            string                `json:"id"`
	TemplateID    string                `json:"templateId"`
	Name          string                `json:"name"`
	Version       string                `json:"version"`
	Icon          string                `json:"icon"`
	Category      string                `json:"category"`
	Description   string                `json:"description"`
	ContainerID   string                `json:"containerId"`
	ContainerName string                `json:"containerName"`
	Status        string                `json:"status"`
	Health        string                `json:"health"`
	StatusText    string                `json:"statusText"`
	Image         string                `json:"image"`
	CreatedAt     int64                 `json:"createdAt"`
	Ports         []InstalledAppPort    `json:"ports"`
	Volumes       []InstalledAppVolume  `json:"volumes"`
	Settings      []InstalledAppSetting `json:"settings"`
	WebURL        *string               `json:"webUrl"`
	CPUPercent    *float64              `json:"cpuPercent"`
	MemoryBytes   *int64                `json:"memoryBytes"`
	Simulated     bool                  `json:"simulated"`
}

type PluginError struct {
	File    string `json:"file"`
	Message string `json:"message"`
}

type AppCenterData struct {
	Mode          string              `json:"mode"`
	Engine        DockerEngineInfo    `json:"engine"`
	Catalog       []AppTemplateStatus `json:"catalog"`
	Installed     []InstalledApp      `json:"installed"`
	PluginErrors  []PluginError       `json:"pluginErrors"`
	PublicHost    *string             `json:"publicHost"`
	DefaultBindIP string              `json:"defaultBindIp"`
}

// ── Compose stacks ──────────────────────────────────────────────────────────

type ComposeServiceSummary struct {
	Name           string   `json:"name"`
	Image          string   `json:"image"`
	Ports          int      `json:"ports"`
	DependsOn      []string `json:"dependsOn"`
	HasHealthcheck bool     `json:"hasHealthcheck"`
}

type ComposeValidationResult struct {
	Valid      bool                    `json:"valid"`
	Name       *string                 `json:"name"`
	Services   []ComposeServiceSummary `json:"services"`
	Networks   []string                `json:"networks"`
	Volumes    []string                `json:"volumes"`
	Warnings   []string                `json:"warnings"`
	SecretRefs []string                `json:"secretRefs"`
	Error      *string                 `json:"error"`
}

type ComposeServiceStatus struct {
	Name          string             `json:"name"`
	ContainerName string             `json:"containerName"`
	ContainerID   *string            `json:"containerId"`
	Image         string             `json:"image"`
	State         string             `json:"state"`
	StatusText    string             `json:"statusText"`
	Health        string             `json:"health"`
	Ports         []InstalledAppPort `json:"ports"`
	DependsOn     []string           `json:"dependsOn"`
	CPUPercent    *float64           `json:"cpuPercent"`
	MemoryBytes   *int64             `json:"memoryBytes"`
}

type ComposeStack struct {
	Name         string                 `json:"name"`
	Description  string                 `json:"description"`
	Status       string                 `json:"status"`
	Services     []ComposeServiceStatus `json:"services"`
	RunningCount int                    `json:"runningCount"`
	TotalCount   int                    `json:"totalCount"`
	Networks     []string               `json:"networks"`
	Volumes      []string               `json:"volumes"`
	CreatedAt    int64                  `json:"createdAt"`
	UpdatedAt    int64                  `json:"updatedAt"`
	ComposeYAML  *string                `json:"composeYaml"`
	Simulated    bool                   `json:"simulated"`
	LastError    *string                `json:"lastError"`
}

type ComposeStackData struct {
	Mode   string           `json:"mode"`
	Engine DockerEngineInfo `json:"engine"`
	Stacks []ComposeStack   `json:"stacks"`
}

type ComposeExample struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	ComposeYAML string   `json:"composeYaml"`
}
