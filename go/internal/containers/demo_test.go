package containers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"vantage/internal/model"
)

func appErr(t *testing.T, err error) *model.AppError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	var appErr *model.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *model.AppError, got %T: %v", err, err)
	}
	return appErr
}

func newTestDemo(t *testing.T) *DemoBackend {
	t.Helper()
	b := NewDemoBackend()
	b.pullDelay = 0
	return b
}

func snapshotByName(t *testing.T, snap DockerSnapshot, name string) DockerContainer {
	t.Helper()
	for _, c := range snap.Containers {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("container %s not found", name)
	return DockerContainer{}
}

func TestDemoSeedMatchesNodeShowcase(t *testing.T) {
	ctx := context.Background()
	b := newTestDemo(t)
	snap, err := b.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !snap.Engine.Available || !snap.Engine.Simulated || snap.Engine.Engine != "simulated" {
		t.Fatalf("unexpected engine: %+v", snap.Engine)
	}
	if snap.Engine.Endpoint != "demo://simulated-podman" || derefString(snap.Engine.Version) != "5.4.2-simulated" || derefString(snap.Engine.APIVersion) != "1.41" {
		t.Fatalf("unexpected engine metadata: %+v", snap.Engine)
	}
	if *snap.Engine.ContainersRunning != 2 || *snap.Engine.ContainersStopped != 1 || *snap.Engine.Images != 13 {
		t.Fatalf("unexpected counts: %+v", snap.Engine)
	}
	if len(snap.Containers) != 3 || len(snap.Images) != 13 || len(snap.Networks) != 4 || len(snap.Volumes) != 6 {
		t.Fatalf("unexpected seed sizes: c=%d i=%d n=%d v=%d", len(snap.Containers), len(snap.Images), len(snap.Networks), len(snap.Volumes))
	}
	adguard := snapshotByName(t, snap, "vantage-adguard")
	if adguard.State != "running" || adguard.Health != "healthy" || adguard.AppID == nil || *adguard.AppID != "adguard" {
		t.Fatalf("unexpected adguard: %+v", adguard)
	}
	if len(adguard.Ports) != 3 || adguard.Ports[0].HostPort != 8081 || adguard.Ports[0].ContainerPort != 3000 || *adguard.Ports[0].HostIP != "0.0.0.0" {
		t.Fatalf("unexpected adguard ports: %+v", adguard.Ports)
	}
	if adguard.CPUPercent == nil || *adguard.CPUPercent != 1.84 || *adguard.MemoryBytes != 96*mib || *adguard.MemoryLimitBytes != 2*gib {
		t.Fatalf("unexpected adguard stats: %+v", adguard)
	}
	if adguard.Labels["vantage.volume.work"] != "vantage-adguard-work" || adguard.Labels["vantage.setting.TZ"] != "Asia%2FShanghai" || adguard.Labels["vantage.managed"] != "true" {
		t.Fatalf("unexpected labels: %+v", adguard.Labels)
	}
	nginx := snapshotByName(t, snap, "vantage-nginx-proxy")
	if nginx.State != "exited" || nginx.Health != "none" || nginx.CPUPercent != nil || nginx.MemoryBytes != nil || nginx.StatusText != "已停止" {
		t.Fatalf("unexpected nginx proxy: %+v", nginx)
	}
	if nginx.RestartCount == nil || *nginx.RestartCount != 1 {
		t.Fatalf("unexpected restartCount: %+v", nginx.RestartCount)
	}
	uptime := snapshotByName(t, snap, "vantage-uptime")
	if uptime.State != "running" || uptime.Health != "healthy" {
		t.Fatalf("unexpected uptime: %+v", uptime)
	}

	imageTags := map[string]DockerImage{}
	for _, image := range snap.Images {
		for _, tag := range image.RepoTags {
			imageTags[tag] = image
		}
	}
	for _, tag := range []string{"adguard/adguardhome:latest", "jc21/nginx-proxy-manager:latest", "louislam/uptime-kuma:1", "ghcr.io/home-assistant/home-assistant:stable", "filebrowser/filebrowser:latest", "syncthing/syncthing:latest", "ghcr.io/tailscale/tailscale:stable"} {
		if _, ok := imageTags[tag]; !ok {
			t.Fatalf("missing seeded image %s", tag)
		}
	}
	if !strings.HasPrefix(imageTags["adguard/adguardhome:latest"].ID, "sha256:") || len(imageTags["adguard/adguardhome:latest"].ID) != len("sha256:")+64 {
		t.Fatalf("unexpected image id: %s", imageTags["adguard/adguardhome:latest"].ID)
	}
	if imageTags["adguard/adguardhome:latest"].Containers != 1 || imageTags["ghcr.io/tailscale/tailscale:stable"].Containers != 0 {
		t.Fatalf("unexpected image container ref counts: %+v", imageTags)
	}

	var appsNet, bridgeNet *DockerNetwork
	for i := range snap.Networks {
		switch snap.Networks[i].Name {
		case "vantage-apps":
			appsNet = &snap.Networks[i]
		case "bridge":
			bridgeNet = &snap.Networks[i]
		}
	}
	if appsNet == nil || bridgeNet == nil || !bridgeNet.Builtin || appsNet.Builtin {
		t.Fatalf("unexpected networks: %+v", snap.Networks)
	}
	if len(appsNet.Containers) != 3 || *appsNet.Subnet != "172.28.0.0/16" || *appsNet.Gateway != "172.28.0.1" {
		t.Fatalf("unexpected vantage-apps network: %+v", appsNet)
	}
	volumeByName := map[string]DockerVolume{}
	for _, volume := range snap.Volumes {
		volumeByName[volume.Name] = volume
	}
	if !volumeByName["vantage-adguard-work"].InUse || !volumeByName["vantage-npm-data"].InUse || volumeByName["old-config-backup"].InUse {
		t.Fatalf("unexpected volume usage: %+v", snap.Volumes)
	}
	if *volumeByName["old-config-backup"].SizeBytes != 12*mib {
		t.Fatalf("unexpected volume size: %+v", volumeByName["old-config-backup"])
	}

	usage := ComputeDockerUsage(snap)
	var expectedImages int64
	for _, image := range snap.Images {
		expectedImages += image.SizeBytes
	}
	if usage.ImagesBytes != expectedImages || usage.ReclaimableVolumesBytes != 12*mib {
		t.Fatalf("unexpected usage: %+v", usage)
	}
	if !usage.VolumesSizeKnown || !usage.ContainersWritableKnown || usage.TotalBytes != usage.ImagesBytes+usage.VolumesBytes+usage.ContainersWritableBytes {
		t.Fatalf("unexpected usage totals: %+v", usage)
	}
	// No container uses ggcr tailscale or syncthing, so those images are reclaimable.
	var reclaimable int64
	for _, image := range snap.Images {
		if image.Containers == 0 {
			reclaimable += image.SizeBytes
		}
	}
	if usage.ReclaimableImagesBytes != reclaimable {
		t.Fatalf("unexpected reclaimable images: got %d want %d", usage.ReclaimableImagesBytes, reclaimable)
	}
}

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func TestDemoLifecycleAndLogs(t *testing.T) {
	ctx := context.Background()
	b := newTestDemo(t)
	stopped, err := b.Stop(ctx, "vantage-adguard")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if stopped.State != "exited" || stopped.Health != "none" || stopped.CPUPercent != nil || stopped.StatusText != "已停止" {
		t.Fatalf("unexpected stopped container: %+v", stopped)
	}
	logs, err := b.Logs(ctx, "vantage-adguard", 50)
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	if !logs.Simulated || logs.Name != "vantage-adguard" || logs.Tail != 50 {
		t.Fatalf("unexpected logs: %+v", logs)
	}
	joined := strings.Join(logs.Lines, "\n")
	if !strings.Contains(joined, "[vantage-demo] simulated container vantage-adguard") || !strings.Contains(joined, "graceful stop requested") {
		t.Fatalf("unexpected log lines: %s", joined)
	}
	started, err := b.Start(ctx, "vantage-adguard")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if started.State != "running" || started.Health != "healthy" || started.StatusText != "运行 18 天" {
		t.Fatalf("unexpected started container: %+v", started)
	}
	restarted, err := b.Restart(ctx, "vantage-adguard")
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if restarted.RestartCount == nil || *restarted.RestartCount != 1 {
		t.Fatalf("expected restart count increment: %+v", restarted.RestartCount)
	}
	short, err := b.Logs(ctx, "vantage-adguard", 3)
	if err != nil {
		t.Fatalf("logs short: %v", err)
	}
	if len(short.Lines) != 3 || !short.Truncated {
		t.Fatalf("expected truncated tail: %+v", short)
	}
	if _, err := b.Logs(ctx, "missing", 10); err == nil {
		t.Fatalf("expected 404 for missing container logs")
	} else if appErr(t, err).Code != "DOCKER_NOT_FOUND" {
		t.Fatalf("unexpected code: %v", err)
	}
}

func TestDemoCreateConflictsAndRemoveVolumes(t *testing.T) {
	ctx := context.Background()
	b := newTestDemo(t)
	spec := ContainerSpec{
		Name:  "vantage-files-demo",
		Image: "filebrowser/filebrowser:latest",
		Env:   map[string]string{"SECRET_TOKEN": "not-persisted"},
		Ports: []InstalledAppPort{{Name: "web", HostPort: 8082, ContainerPort: 8080, Protocol: "tcp", HostIP: Ptr("127.0.0.1")}},
		Volumes: []VolumeMount{
			{Name: "vantage-files-demo-data", MountPath: "/srv"},
			{Name: "vantage-files-demo-database", MountPath: "/database"},
		},
		Labels: map[string]string{"vantage.managed": "true", "vantage.app": "filebrowser", "vantage.instance": "files-demo", "vantage.volumes": "vantage-files-demo-data,vantage-files-demo-database"},
	}
	created, err := b.CreateAndStart(ctx, spec)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Name != "vantage-files-demo" || created.State != "running" || created.Health != "none" || created.StatusText != "运行中" || *created.RestartCount != 0 {
		t.Fatalf("unexpected created container: %+v", created)
	}
	if created.Command != "/init · filebrowser" {
		t.Fatalf("unexpected command: %q", created.Command)
	}
	if created.Ports[0].HostIP == nil || *created.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("expected preserved bind ip: %+v", created.Ports[0])
	}
	snap, _ := b.Snapshot(ctx)
	if snapshotByName(t, snap, "vantage-files-demo").State != "running" {
		t.Fatalf("created container missing from snapshot")
	}
	var dataVolume, dbVolume *DockerVolume
	for i := range snap.Volumes {
		if snap.Volumes[i].Name == "vantage-files-demo-data" {
			dataVolume = &snap.Volumes[i]
		}
		if snap.Volumes[i].Name == "vantage-files-demo-database" {
			dbVolume = &snap.Volumes[i]
		}
	}
	if dataVolume == nil || dbVolume == nil || !dataVolume.InUse || dataVolume.Labels["vantage.managed"] != "true" {
		t.Fatalf("expected auto-created volumes: %+v", snap.Volumes)
	}
	for _, network := range snap.Networks {
		if network.Name == "vantage-apps" && !containsString(network.Containers, "vantage-files-demo") {
			t.Fatalf("new container not attached to vantage-apps: %+v", network.Containers)
		}
	}
	// Name conflict.
	_, err = b.CreateAndStart(ctx, spec)
	if e := appErr(t, err); e.Status != 409 || e.Code != "DOCKER_CONFLICT" {
		t.Fatalf("unexpected name conflict error: %+v", e)
	}
	// Port conflict against a running container.
	portSpec := spec
	portSpec.Name = "vantage-port-clash"
	portSpec.Ports = []InstalledAppPort{{Name: "web", HostPort: 8081, ContainerPort: 3000, Protocol: "tcp"}}
	_, err = b.CreateAndStart(ctx, portSpec)
	if e := appErr(t, err); e.Status != 409 || e.Code != "DOCKER_PORT_CONFLICT" {
		t.Fatalf("unexpected port conflict error: %+v", e)
	}

	// Removing without volumes keeps the named volumes; removing with volumes deletes them.
	if _, err := b.RemoveContainer(ctx, created.ID[:12], false); err != nil {
		t.Fatalf("remove: %v", err)
	}
	snap, _ = b.Snapshot(ctx)
	for _, volume := range snap.Volumes {
		if volume.Name == "vantage-files-demo-data" && volume.InUse {
			t.Fatalf("volume should be unused after container removal")
		}
	}
	if _, err := b.RemoveContainer(ctx, "vantage-adguard", true); err != nil {
		t.Fatalf("remove adguard: %v", err)
	}
	snap, _ = b.Snapshot(ctx)
	for _, volume := range snap.Volumes {
		if volume.Name == "vantage-adguard-work" || volume.Name == "vantage-adguard-conf" {
			t.Fatalf("expected adguard volumes removed, still have %s", volume.Name)
		}
	}
	for _, network := range snap.Networks {
		if containsString(network.Containers, "vantage-adguard") {
			t.Fatalf("removed container still attached to network %s", network.Name)
		}
	}
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func TestDemoImagesNetworksVolumes(t *testing.T) {
	ctx := context.Background()
	b := newTestDemo(t)

	// Image in use cannot be removed; unused can.
	_, err := b.RemoveImage(ctx, "adguard/adguardhome:latest")
	if e := appErr(t, err); e.Status != 409 || e.Code != "DOCKER_IMAGE_IN_USE" {
		t.Fatalf("expected image in use: %+v", e)
	}
	removed, err := b.RemoveImage(ctx, "syncthing/syncthing:latest")
	if err != nil || removed.ID == "" || len(removed.Tags) != 1 || removed.Tags[0] != "syncthing/syncthing:latest" {
		t.Fatalf("unexpected removed image: %+v err=%v", removed, err)
	}
	// Dangling unused image is pruned.
	b.mu.Lock()
	b.state.images = append(b.state.images, DockerImage{ID: "sha256:dangling", RepoTags: []string{}, SizeBytes: 777, Dangling: true})
	b.mu.Unlock()
	pruned, err := b.PruneImages(ctx)
	if err != nil || pruned.Removed != 1 || pruned.ReclaimedBytes != 777 {
		t.Fatalf("unexpected prune: %+v err=%v", pruned, err)
	}
	// Pull simulation.
	var progress []ImagePullProgress
	result, err := b.PullImage(ctx, "redis:7-alpine", func(p ImagePullProgress) { progress = append(progress, p) })
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if result.Reference != "redis:7-alpine" || result.ImageID == nil || !strings.HasPrefix(*result.ImageID, "sha256:") || result.SizeBytes == nil {
		t.Fatalf("unexpected pull result: %+v", result)
	}
	if len(progress) != 5 || progress[0].Percent == nil || *progress[0].Percent != 8 || progress[4].Status != "镜像已就绪（模拟）" || *progress[4].Percent != 100 {
		t.Fatalf("unexpected progress: %+v", progress)
	}
	if len(result.Tags) != 1 || result.Tags[0] != "redis:7-alpine" {
		t.Fatalf("unexpected tags: %+v", result.Tags)
	}
	snap, _ := b.Snapshot(ctx)
	foundRedis := false
	for _, image := range snap.Images {
		if containsString(image.RepoTags, "redis:7-alpine") {
			foundRedis = true
		}
	}
	if !foundRedis {
		t.Fatalf("pulled image not present in snapshot")
	}
	// Pulling again reuses the existing image and reports the checking statuses.
	progress = nil
	if _, err := b.PullImage(ctx, "redis:7-alpine", func(p ImagePullProgress) { progress = append(progress, p) }); err != nil {
		t.Fatalf("second pull: %v", err)
	}
	if len(progress) == 0 || !strings.Contains(progress[0].Status, "检查镜像层") {
		t.Fatalf("expected existing-image progress, got %+v", progress)
	}

	// Networks.
	net, err := b.CreateNetwork(ctx, NetworkSpec{Name: "e2e-app-net", Subnet: "172.31.0.0/24", Gateway: "172.31.0.1"})
	if err != nil {
		t.Fatalf("create network: %v", err)
	}
	if *net.Subnet != "172.31.0.0/24" || *net.Gateway != "172.31.0.1" || net.Builtin {
		t.Fatalf("unexpected network: %+v", net)
	}
	if _, err := b.CreateNetwork(ctx, NetworkSpec{Name: "e2e-app-net"}); appErr(t, err).Code != "DOCKER_CONFLICT" {
		t.Fatalf("expected network conflict: %v", err)
	}
	if _, err := b.RemoveNetwork(ctx, "bridge"); appErr(t, err).Code != "DOCKER_NETWORK_BUILTIN" {
		t.Fatalf("expected builtin network rejection: %v", err)
	}
	if _, err := b.RemoveNetwork(ctx, "vantage-apps"); appErr(t, err).Code != "DOCKER_NETWORK_IN_USE" {
		t.Fatalf("expected in-use network rejection: %v", err)
	}
	if _, err := b.RemoveNetwork(ctx, "e2e-app-net"); err != nil {
		t.Fatalf("remove network: %v", err)
	}

	// Volumes.
	volume, err := b.CreateVolume(ctx, "e2e-volume-test")
	if err != nil || volume.Name != "e2e-volume-test" || volume.InUse || volume.SizeBytes == nil || *volume.SizeBytes < 2*mib {
		t.Fatalf("unexpected volume: %+v err=%v", volume, err)
	}
	if _, err := b.CreateVolume(ctx, "e2e-volume-test"); appErr(t, err).Code != "DOCKER_CONFLICT" {
		t.Fatalf("expected volume conflict: %v", err)
	}
	if _, err := b.RemoveVolume(ctx, "vantage-adguard-work"); appErr(t, err).Code != "DOCKER_VOLUME_IN_USE" {
		t.Fatalf("expected volume in use: %v", err)
	}
	if _, err := b.RemoveVolume(ctx, "e2e-volume-test"); err != nil {
		t.Fatalf("remove volume: %v", err)
	}
	if _, err := b.RemoveVolume(ctx, "e2e-volume-test"); appErr(t, err).Code != "DOCKER_NOT_FOUND" {
		t.Fatalf("expected missing volume: %v", err)
	}
}
