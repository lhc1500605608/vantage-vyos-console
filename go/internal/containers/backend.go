package containers

import "context"

// Healthcheck mirrors the engine healthcheck probe accepted from Compose services.
type Healthcheck struct {
	Test          []string `json:"test"`
	IntervalMs    int64    `json:"intervalMs"`
	TimeoutMs     int64    `json:"timeoutMs"`
	StartPeriodMs *int64   `json:"startPeriodMs,omitempty"`
	Retries       int      `json:"retries"`
}

// VolumeMount is a named-volume binding (host binds are never accepted).
type VolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
}

// ContainerSpec is the only container shape the backends accept: no privileged
// mode, host networking or arbitrary host paths.
type ContainerSpec struct {
	Name          string
	Image         string
	Env           map[string]string
	Ports         []InstalledAppPort
	Volumes       []VolumeMount
	Labels        map[string]string
	Command       []string
	Entrypoint    []string
	Networks      []string
	RestartPolicy string
	Healthcheck   *Healthcheck
}

type ImagePullResult struct {
	Reference string
	ImageID   *string
	Tags      []string
	SizeBytes *int64
}

type DockerSnapshot struct {
	Engine     DockerEngineInfo
	Containers []DockerContainer
	Images     []DockerImage
	Networks   []DockerNetwork
	Volumes    []DockerVolume
}

type NetworkSpec struct {
	Name     string
	Subnet   string
	Gateway  string
	Internal bool
}

type RemovedContainer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type RemovedImage struct {
	ID   string   `json:"id"`
	Tags []string `json:"tags"`
}

type PruneResult struct {
	Removed        int   `json:"removed"`
	ReclaimedBytes int64 `json:"reclaimedBytes"`
}

type RemovedNetwork struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type RemovedVolume struct {
	Name string `json:"name"`
}

// Backend is the container engine boundary. The demo backend is an in-process
// simulator; the live backend speaks the Docker-compatible HTTP API exposed by
// Podman (preferred) or Docker.
type Backend interface {
	Simulated() bool
	Snapshot(ctx context.Context) (DockerSnapshot, error)
	Logs(ctx context.Context, reference string, tail int) (ContainerLogs, error)
	CreateAndStart(ctx context.Context, spec ContainerSpec) (DockerContainer, error)
	PullImage(ctx context.Context, reference string, onProgress func(ImagePullProgress)) (ImagePullResult, error)
	Start(ctx context.Context, reference string) (DockerContainer, error)
	Stop(ctx context.Context, reference string) (DockerContainer, error)
	Restart(ctx context.Context, reference string) (DockerContainer, error)
	RemoveContainer(ctx context.Context, reference string, removeVolumes bool) (RemovedContainer, error)
	RemoveImage(ctx context.Context, reference string) (RemovedImage, error)
	PruneImages(ctx context.Context) (PruneResult, error)
	CreateNetwork(ctx context.Context, spec NetworkSpec) (DockerNetwork, error)
	RemoveNetwork(ctx context.Context, reference string) (RemovedNetwork, error)
	CreateVolume(ctx context.Context, name string) (DockerVolume, error)
	RemoveVolume(ctx context.Context, name string) (RemovedVolume, error)
}

// ComputeDockerUsage derives the storage breakdown shown by the console. Unknown
// sizes stay unknown (never presented as zero usage).
func ComputeDockerUsage(snapshot DockerSnapshot) DockerUsage {
	var imagesBytes, volumesBytes, containersWritableBytes int64
	volumesSizeKnown := true
	containersWritableKnown := true
	for _, image := range snapshot.Images {
		imagesBytes += image.SizeBytes
	}
	for _, volume := range snapshot.Volumes {
		if volume.SizeBytes == nil {
			volumesSizeKnown = false
			continue
		}
		volumesBytes += *volume.SizeBytes
	}
	for _, container := range snapshot.Containers {
		if container.WritableBytes == nil {
			containersWritableKnown = false
			continue
		}
		containersWritableBytes += *container.WritableBytes
	}
	volumesSizeKnown = snapshot.Engine.Available && volumesSizeKnown
	containersWritableKnown = snapshot.Engine.Available && containersWritableKnown
	usage := DockerUsage{
		ImagesBytes:             imagesBytes,
		VolumesBytes:            volumesBytes,
		ContainersWritableBytes: containersWritableBytes,
		TotalBytes:              imagesBytes + volumesBytes + containersWritableBytes,
		VolumesSizeKnown:        volumesSizeKnown,
		ContainersWritableKnown: containersWritableKnown,
	}
	for _, image := range snapshot.Images {
		if image.Containers == 0 {
			usage.ReclaimableImagesBytes += image.SizeBytes
		}
	}
	for _, volume := range snapshot.Volumes {
		if !volume.InUse && volume.SizeBytes != nil {
			usage.ReclaimableVolumesBytes += *volume.SizeBytes
		}
	}
	return usage
}

// ToDockerData wraps a snapshot into the GET /api/containers DTO.
func ToDockerData(mode string, snapshot DockerSnapshot) DockerData {
	return DockerData{
		Mode:       mode,
		Engine:     snapshot.Engine,
		Containers: nonNilContainers(snapshot.Containers),
		Images:     nonNilImages(snapshot.Images),
		Networks:   nonNilNetworks(snapshot.Networks),
		Volumes:    nonNilVolumes(snapshot.Volumes),
		Usage:      ComputeDockerUsage(snapshot),
	}
}

func nonNilContainers(in []DockerContainer) []DockerContainer {
	if in == nil {
		return []DockerContainer{}
	}
	return in
}

func nonNilImages(in []DockerImage) []DockerImage {
	if in == nil {
		return []DockerImage{}
	}
	return in
}

func nonNilNetworks(in []DockerNetwork) []DockerNetwork {
	if in == nil {
		return []DockerNetwork{}
	}
	return in
}

func nonNilVolumes(in []DockerVolume) []DockerVolume {
	if in == nil {
		return []DockerVolume{}
	}
	return in
}
