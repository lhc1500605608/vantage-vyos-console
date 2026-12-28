package containers

import (
	"context"

	"vantage/internal/model"
)

// DisabledMessage explains that container management is an explicit opt-in on a router.
const DisabledMessage = "本机未启用容器管理；核心路由管理不依赖 Podman。需要时请为独立服务账户配置专用 Podman socket，并显式设置 PODMAN_HOST。"

// DisabledBackend keeps the optional container routes well-formed while making no
// filesystem, socket or engine calls. A live router installation defaults to this mode.
type DisabledBackend struct{}

var _ Backend = (*DisabledBackend)(nil)

func NewDisabledBackend() Backend { return &DisabledBackend{} }

func (*DisabledBackend) Simulated() bool { return false }

func disabledError() *model.AppError {
	return model.NewAppError(503, "CONTAINER_ENGINE_DISABLED", DisabledMessage)
}

func (*DisabledBackend) Snapshot(context.Context) (DockerSnapshot, error) {
	reason := DisabledMessage
	return DockerSnapshot{
		Engine:     DockerEngineInfo{Available: false, Simulated: false, Engine: "disabled", Endpoint: "disabled", Error: &reason},
		Containers: []DockerContainer{}, Images: []DockerImage{}, Networks: []DockerNetwork{}, Volumes: []DockerVolume{},
	}, nil
}

func (*DisabledBackend) Logs(context.Context, string, int) (ContainerLogs, error) {
	return ContainerLogs{}, disabledError()
}

func (*DisabledBackend) CreateAndStart(context.Context, ContainerSpec) (DockerContainer, error) {
	return DockerContainer{}, disabledError()
}

func (*DisabledBackend) PullImage(context.Context, string, func(ImagePullProgress)) (ImagePullResult, error) {
	return ImagePullResult{}, disabledError()
}

func (*DisabledBackend) Start(context.Context, string) (DockerContainer, error) {
	return DockerContainer{}, disabledError()
}

func (*DisabledBackend) Stop(context.Context, string) (DockerContainer, error) {
	return DockerContainer{}, disabledError()
}

func (*DisabledBackend) Restart(context.Context, string) (DockerContainer, error) {
	return DockerContainer{}, disabledError()
}

func (*DisabledBackend) RemoveContainer(context.Context, string, bool) (RemovedContainer, error) {
	return RemovedContainer{}, disabledError()
}

func (*DisabledBackend) RemoveImage(context.Context, string) (RemovedImage, error) {
	return RemovedImage{}, disabledError()
}

func (*DisabledBackend) PruneImages(context.Context) (PruneResult, error) {
	return PruneResult{}, disabledError()
}

func (*DisabledBackend) CreateNetwork(context.Context, NetworkSpec) (DockerNetwork, error) {
	return DockerNetwork{}, disabledError()
}

func (*DisabledBackend) RemoveNetwork(context.Context, string) (RemovedNetwork, error) {
	return RemovedNetwork{}, disabledError()
}

func (*DisabledBackend) CreateVolume(context.Context, string) (DockerVolume, error) {
	return DockerVolume{}, disabledError()
}

func (*DisabledBackend) RemoveVolume(context.Context, string) (RemovedVolume, error) {
	return RemovedVolume{}, disabledError()
}
