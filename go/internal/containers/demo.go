package containers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	mib = int64(1024 * 1024)
	gib = int64(1024 * 1024 * 1024)
)

type storedContainer struct {
	DockerContainer
	logs                  []string
	healthcheckConfigured bool
}

type demoState struct {
	containers []*storedContainer
	images     []DockerImage
	networks   []DockerNetwork
	volumes    []DockerVolume
}

// DemoBackend is a stateful in-process Docker/Podman simulator seeded per process.
// It never contacts a real daemon, publishes ports or persists environment secrets.
type DemoBackend struct {
	mu        sync.Mutex
	state     *demoState
	pullDelay time.Duration
}

var _ Backend = (*DemoBackend)(nil)

// NewDemoBackend creates a simulator seeded with the same deterministic showcase
// state as the Node demo backend (adguard running/healthy, uptime running, nginx-proxy stopped).
func NewDemoBackend() *DemoBackend {
	now := time.Now().UnixMilli()
	return &DemoBackend{state: seedDemoState(now), pullDelay: 65 * time.Millisecond}
}

func (b *DemoBackend) Simulated() bool { return true }

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failure is not recoverable in practice; fall back to a time-derived value.
		now := time.Now().UnixNano()
		for i := range buf {
			buf[i] = byte(now >> (uint(i%8) * 8))
		}
	}
	return hex.EncodeToString(buf)
}

func isoNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func demoLogLines(name, app, state, image string) []string {
	lines := []string{
		fmt.Sprintf("[vantage-demo] simulated container %s (%s)", name, image),
		fmt.Sprintf("[vantage-demo] app=%s · 此容器运行于演示 Docker 引擎，不占用真实端口或磁盘", app),
		"[info] configuration loaded · timezone=Asia/Shanghai",
		"[info] network attached: vantage-apps (172.28.0.0/16)",
		"[info] volume mounts ready",
	}
	if state == StateRunning {
		lines = append(lines, "[info] health probe passed", "[info] http service listening", "[info] background worker started", "[info] metrics snapshot refreshed")
	} else {
		lines = append(lines, "[warn] service stopped by administrator", "[info] waiting for start signal")
	}
	return lines
}

func seedDemoState(now int64) *demoState {
	baseImages := []struct {
		tag  string
		size float64
	}{
		{"adguard/adguardhome:latest", 180 * float64(mib)},
		{"jc21/nginx-proxy-manager:latest", 1.1 * float64(gib)},
		{"louislam/uptime-kuma:1", 460 * float64(mib)},
		{"ghcr.io/home-assistant/home-assistant:stable", 1.45 * float64(gib)},
		{"filebrowser/filebrowser:latest", 96 * float64(mib)},
		{"syncthing/syncthing:latest", 88 * float64(mib)},
		{"ghcr.io/tailscale/tailscale:stable", 92 * float64(mib)},
		{"henrygd/beszel:latest", 48 * float64(mib)},
		{"cloudflare/cloudflared:latest", 64 * float64(mib)},
		{"jeessy/ddns-go:latest", 36 * float64(mib)},
		{"gdy666/lucky:latest", 42 * float64(mib)},
		{"openspeedtest/latest:latest", 58 * float64(mib)},
		{"vaultwarden/server:latest", 240 * float64(mib)},
	}
	images := make([]DockerImage, 0, len(baseImages))
	for index, item := range baseImages {
		images = append(images, DockerImage{
			ID:         "sha256:" + idFor("image:"+item.tag),
			RepoTags:   []string{item.tag},
			SizeBytes:  int64(math.Round(item.size)),
			CreatedAt:  now - int64(18-index)*86_400_000,
			Containers: 0,
			Dangling:   false,
		})
	}

	type portSeed struct {
		name          string
		hostPort      int
		containerPort int
		protocol      string
	}
	type appSeed struct {
		key       string
		name      string
		app       string
		instance  string
		image     string
		state     string
		ports     []portSeed
		cpu       *float64
		memoryMiB *int64
		created   int64
		ageLabel  string
	}
	i64p := func(v int64) *int64 { return &v }
	f64p := func(v float64) *float64 { return &v }
	appSeeds := []appSeed{
		{
			key: "vantage-adguard", name: "vantage-adguard", app: "adguard-home", instance: "adguard", image: "adguard/adguardhome:latest", state: StateRunning,
			ports: []portSeed{{"web", 8081, 3000, "tcp"}, {"dns-udp", 5353, 53, "udp"}, {"dns-tcp", 5354, 53, "tcp"}},
			cpu:   f64p(1.84), memoryMiB: i64p(96), created: now - 18*86_400_000, ageLabel: "运行 18 天",
		},
		{
			key: "vantage-uptime", name: "vantage-uptime", app: "uptime-kuma", instance: "uptime", image: "louislam/uptime-kuma:1", state: StateRunning,
			ports: []portSeed{{"web", 3001, 3001, "tcp"}},
			cpu:   f64p(0.42), memoryMiB: i64p(142), created: now - 9*86_400_000, ageLabel: "运行 9 天",
		},
		{
			key: "vantage-npm", name: "vantage-nginx-proxy", app: "nginx-proxy-manager", instance: "nginx-proxy", image: "jc21/nginx-proxy-manager:latest", state: StateExited,
			ports:   []portSeed{{"web", 8181, 81, "tcp"}, {"http", 8088, 80, "tcp"}, {"https", 8443, 443, "tcp"}},
			created: now - 4*86_400_000, ageLabel: "已停止",
		},
	}
	seedLabels := func(app, instance string, extra map[string]string) map[string]string {
		labels := map[string]string{
			"vantage.managed":  "true",
			"vantage.app":      app,
			"vantage.instance": instance,
			"vantage.version":  "1.0.0",
		}
		for k, v := range extra {
			labels[k] = v
		}
		return labels
	}
	containers := make([]*storedContainer, 0, len(appSeeds))
	names := make([]string, 0, len(appSeeds))
	for _, item := range appSeeds {
		names = append(names, item.name)
		ports := make([]InstalledAppPort, 0, len(item.ports))
		for _, port := range item.ports {
			ports = append(ports, InstalledAppPort{Name: port.name, HostPort: port.hostPort, ContainerPort: port.containerPort, Protocol: port.protocol, HostIP: Ptr("0.0.0.0")})
		}
		extra := map[string]string{"vantage.setting.TZ": "Asia%2FShanghai"}
		switch item.app {
		case "adguard-home":
			extra["vantage.volume.work"] = "vantage-adguard-work"
			extra["vantage.volume.conf"] = "vantage-adguard-conf"
			extra["vantage.volumes"] = "vantage-adguard-work,vantage-adguard-conf"
		case "uptime-kuma":
			extra["vantage.volume.data"] = "vantage-uptime-data"
			extra["vantage.volumes"] = "vantage-uptime-data"
		case "nginx-proxy-manager":
			extra["vantage.volume.data"] = "vantage-npm-data"
			extra["vantage.volume.letsencrypt"] = "vantage-npm-letsencrypt"
			extra["vantage.volumes"] = "vantage-npm-data,vantage-npm-letsencrypt"
		}
		labels := seedLabels(item.app, item.instance, extra)
		health := HealthNone
		if item.state == StateRunning {
			health = HealthHealthy
		}
		var writable int64
		if item.state == StateRunning {
			writable = int64(3+hashText(item.name)%48) * mib
		}
		var startedAt *int64
		if item.state == StateRunning {
			startedAt = Ptr(item.created)
		}
		var memoryBytes *int64
		if item.memoryMiB != nil {
			memoryBytes = Ptr(*item.memoryMiB * mib)
		}
		var restartCount int64
		if item.state != StateRunning {
			restartCount = 1
		}
		container := &storedContainer{
			DockerContainer: DockerContainer{
				ID:               idFor(item.key),
				Name:             item.name,
				Image:            item.image,
				Command:          "/init · " + item.app,
				State:            item.state,
				Health:           health,
				StatusText:       item.ageLabel,
				CreatedAt:        item.created,
				StartedAt:        startedAt,
				WritableBytes:    Ptr(writable),
				Ports:            ports,
				Labels:           labels,
				AppID:            Ptr(item.instance),
				CPUPercent:       item.cpu,
				MemoryBytes:      memoryBytes,
				MemoryLimitBytes: Ptr(2 * gib),
				RestartCount:     Ptr(restartCount),
			},
			logs:                  demoLogLines(item.name, item.app, item.state, item.image),
			healthcheckConfigured: true,
		}
		containers = append(containers, container)
	}

	volumes := []DockerVolume{}
	volumeSeeds := []struct {
		name string
		size float64
	}{
		{"vantage-adguard-work", 260 * float64(mib)},
		{"vantage-adguard-conf", 1.4 * float64(mib)},
		{"vantage-uptime-data", 18 * float64(mib)},
		{"vantage-npm-data", 42 * float64(mib)},
		{"vantage-npm-letsencrypt", 0.3 * float64(mib)},
		{"old-config-backup", 12 * float64(mib)},
	}
	for index, item := range volumeSeeds {
		volumes = append(volumes, DockerVolume{
			Name:       item.name,
			Driver:     "local",
			Mountpoint: Ptr("/var/lib/docker/volumes/" + item.name + "/_data"),
			CreatedAt:  now - int64(index+2)*3_600_000,
			Labels:     map[string]string{},
			InUse:      false,
			SizeBytes:  Ptr(int64(math.Round(item.size))),
		})
	}

	networks := []DockerNetwork{
		{ID: "bridge", Name: "bridge", Driver: "bridge", Scope: "local", Subnet: Ptr("172.17.0.0/16"), Gateway: Ptr("172.17.0.1"), Internal: false, Containers: []string{}, CreatedAt: 0, Builtin: true},
		{ID: "host", Name: "host", Driver: "host", Scope: "local", Subnet: nil, Gateway: nil, Internal: false, Containers: []string{}, CreatedAt: 0, Builtin: true},
		{ID: "none", Name: "none", Driver: "null", Scope: "local", Subnet: nil, Gateway: nil, Internal: true, Containers: []string{}, CreatedAt: 0, Builtin: true},
		{ID: idFor("network:vantage-apps"), Name: "vantage-apps", Driver: "bridge", Scope: "local", Subnet: Ptr("172.28.0.0/16"), Gateway: Ptr("172.28.0.1"), Internal: false, Containers: names, CreatedAt: now - 18*86_400_000, Builtin: false},
	}
	return &demoState{containers: containers, images: images, networks: networks, volumes: volumes}
}

func (b *DemoBackend) engineLocked() DockerEngineInfo {
	running := int64(0)
	for _, c := range b.state.containers {
		if c.State == StateRunning {
			running++
		}
	}
	total := int64(len(b.state.containers))
	arch := "amd64"
	if runtime.GOARCH == "arm64" {
		arch = "arm64"
	}
	images := int64(len(b.state.images))
	return DockerEngineInfo{
		Available:         true,
		Simulated:         true,
		Engine:            "simulated",
		Endpoint:          "demo://simulated-podman",
		Version:           Ptr("5.4.2-simulated"),
		APIVersion:        Ptr("1.41"),
		OS:                Ptr("linux"),
		Architecture:      Ptr(arch),
		CPUs:              Ptr(int64(8)),
		MemoryBytes:       Ptr(8 * gib),
		StorageDriver:     Ptr("overlay2 (simulated)"),
		ContainersRunning: Ptr(running),
		ContainersStopped: Ptr(total - running),
		Images:            &images,
		Error:             nil,
	}
}

func (b *DemoBackend) volumeInUseLocked(name string) bool {
	for _, c := range b.state.containers {
		if c.State == StateDead {
			continue
		}
		listed, hasList := c.Labels["vantage.volumes"]
		if hasList && listed != "" {
			for _, item := range strings.Split(listed, ",") {
				if item == name {
					return true
				}
			}
			continue
		}
		appID := "app"
		if c.AppID != nil {
			appID = *c.AppID
		}
		if strings.HasPrefix(name, "vantage-"+appID+"-") {
			return true
		}
	}
	return false
}

func (b *DemoBackend) cleanContainer(c *storedContainer) DockerContainer {
	out := c.DockerContainer
	out.Ports = clonePorts(c.Ports)
	out.Labels = cloneLabels(c.Labels)
	return out
}

func (b *DemoBackend) Snapshot(_ context.Context) (DockerSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	containers := make([]DockerContainer, 0, len(b.state.containers))
	imageRefCounts := map[string]int{}
	for _, c := range b.state.containers {
		clean := b.cleanContainer(c)
		if instance, ok := c.Labels["vantage.instance"]; ok && instance != "" {
			clean.AppID = Ptr(instance)
		} else {
			clean.AppID = nil
		}
		imageRefCounts[c.Image]++
		containers = append(containers, clean)
	}
	images := make([]DockerImage, 0, len(b.state.images))
	for _, image := range b.state.images {
		copied := image
		copied.RepoTags = cloneStrings(image.RepoTags)
		copied.Containers = 0
		if len(image.RepoTags) > 0 {
			copied.Containers = imageRefCounts[image.RepoTags[0]]
		}
		images = append(images, copied)
	}
	networks := make([]DockerNetwork, 0, len(b.state.networks))
	for _, network := range b.state.networks {
		copied := network
		copied.Containers = cloneStrings(network.Containers)
		networks = append(networks, copied)
	}
	volumes := make([]DockerVolume, 0, len(b.state.volumes))
	for _, volume := range b.state.volumes {
		copied := volume
		copied.Labels = cloneLabels(volume.Labels)
		copied.InUse = b.volumeInUseLocked(volume.Name)
		volumes = append(volumes, copied)
	}
	return DockerSnapshot{Engine: b.engineLocked(), Containers: containers, Images: images, Networks: networks, Volumes: volumes}, nil
}

func (b *DemoBackend) findLocked(reference string) (*storedContainer, error) {
	for _, c := range b.state.containers {
		if c.ID == reference || c.Name == reference {
			return c, nil
		}
	}
	if len(reference) >= 4 {
		for _, c := range b.state.containers {
			if strings.HasPrefix(c.ID, reference) {
				return c, nil
			}
		}
	}
	return nil, newErr(404, "DOCKER_NOT_FOUND", "找不到指定的 Docker 容器。")
}

func (b *DemoBackend) refreshStateLocked(c *storedContainer) {
	delay := time.Now().UnixMilli() - c.CreatedAt
	hours := delay / 3_600_000
	if c.State == StateRunning {
		if c.healthcheckConfigured {
			c.Health = HealthHealthy
		} else {
			c.Health = HealthNone
		}
		switch {
		case hours >= 24:
			c.StatusText = fmt.Sprintf("运行 %d 天", hours/24)
		case hours >= 1:
			c.StatusText = fmt.Sprintf("运行 %d 小时", hours)
		default:
			c.StatusText = "运行中"
		}
		if c.CPUPercent == nil || *c.CPUPercent <= 0 {
			c.CPUPercent = Ptr(math.Round((0.15+float64(hashText(c.Name)%180)/100)*100) / 100)
		}
		if c.MemoryBytes == nil || *c.MemoryBytes <= 0 {
			c.MemoryBytes = Ptr(int64(48+hashText(c.ID)%120) * mib)
		}
		return
	}
	c.CPUPercent = nil
	c.MemoryBytes = nil
	c.Health = HealthNone
	if c.WritableBytes == nil {
		c.WritableBytes = Ptr(int64(0))
	}
	if c.State == StatePaused {
		c.StatusText = "已暂停"
	} else {
		c.StatusText = "已停止"
	}
}

func splitRepoTag(reference string) (repo, tag, fullTag string) {
	if strings.Contains(reference, "@") {
		return reference, "digest", reference
	}
	idx := strings.LastIndex(reference, ":")
	slash := strings.LastIndex(reference, "/")
	if idx > slash {
		repo = reference[:idx]
		tag = reference[idx+1:]
	} else {
		repo = reference
		tag = "latest"
	}
	if tag == "" {
		tag = "latest"
	}
	if tag == "latest" && !strings.HasPrefix(reference[len(repo):], ":") {
		fullTag = repo + ":latest"
	} else {
		fullTag = reference
	}
	return repo, tag, fullTag
}

func (b *DemoBackend) PullImage(ctx context.Context, reference string, onProgress func(ImagePullProgress)) (ImagePullResult, error) {
	b.mu.Lock()
	_, _, fullTag := splitRepoTag(reference)
	var existing *DockerImage
	for i := range b.state.images {
		for _, tag := range b.state.images[i].RepoTags {
			if tag == reference || tag == fullTag {
				copied := b.state.images[i]
				existing = &copied
				break
			}
		}
		if existing != nil {
			break
		}
	}
	var total int64
	if existing != nil {
		total = existing.SizeBytes
	} else {
		total = int64(math.Round((128 + float64(hashText(reference)%780)) * float64(mib)))
	}
	b.mu.Unlock()

	layers := []float64{0.08, 0.31, 0.57, 0.83, 1}
	for _, ratio := range layers {
		status := "下载镜像层（模拟）"
		if existing != nil {
			status = "检查镜像层（模拟）"
		}
		if ratio >= 1 {
			status = "镜像已就绪（模拟）"
		}
		if onProgress != nil {
			onProgress(ImagePullProgress{
				Status:  status,
				Current: Ptr(int64(math.Round(float64(total) * ratio))),
				Total:   Ptr(total),
				Percent: Ptr(int64(math.Round(ratio * 100))),
			})
		}
		if b.pullDelay > 0 {
			timer := time.NewTimer(b.pullDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ImagePullResult{}, ctx.Err()
			case <-timer.C:
			}
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	var image *DockerImage
	for i := range b.state.images {
		for _, tag := range b.state.images[i].RepoTags {
			if tag == reference || tag == fullTag {
				image = &b.state.images[i]
				break
			}
		}
		if image != nil {
			break
		}
	}
	if image == nil {
		b.state.images = append(b.state.images, DockerImage{
			ID:         "sha256:" + idFor("image:"+reference),
			RepoTags:   []string{fullTag},
			SizeBytes:  total,
			CreatedAt:  time.Now().UnixMilli(),
			Containers: 0,
			Dangling:   false,
		})
		image = &b.state.images[len(b.state.images)-1]
	}
	return ImagePullResult{
		Reference: fullTag,
		ImageID:   Ptr(image.ID),
		Tags:      cloneStrings(image.RepoTags),
		SizeBytes: Ptr(image.SizeBytes),
	}, nil
}

func (b *DemoBackend) Logs(_ context.Context, reference string, tail int) (ContainerLogs, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.findLocked(reference)
	if err != nil {
		return ContainerLogs{}, err
	}
	all := c.logs
	if len(all) == 0 {
		all = demoLogLines(c.Name, c.Labels["vantage.app"], c.State, c.Image)
	}
	start := len(all) - tail
	if tail <= 0 || start < 0 {
		start = 0
		if tail <= 0 {
			start = len(all)
		}
	}
	lines := append([]string{}, all[start:]...)
	return ContainerLogs{ContainerID: c.ID, Name: c.Name, Lines: lines, Tail: tail, Truncated: len(all) > tail, Simulated: true}, nil
}

func (b *DemoBackend) CreateAndStart(_ context.Context, spec ContainerSpec) (DockerContainer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, existing := range b.state.containers {
		if existing.Name == spec.Name {
			return DockerContainer{}, newErr(409, "DOCKER_CONFLICT", fmt.Sprintf("容器名称 %s 已存在。", spec.Name))
		}
	}
	for _, port := range spec.Ports {
		for _, existing := range b.state.containers {
			if existing.State != StateRunning {
				continue
			}
			for _, bound := range existing.Ports {
				if bound.HostPort == port.HostPort && bound.Protocol == port.Protocol {
					return DockerContainer{}, newErr(409, "DOCKER_PORT_CONFLICT", fmt.Sprintf("主机端口 %d/%s 已被容器 %s 使用。", port.HostPort, port.Protocol, existing.Name))
				}
			}
		}
	}
	now := time.Now().UnixMilli()
	imageKnown := false
	for _, image := range b.state.images {
		for _, tag := range image.RepoTags {
			if tag == spec.Image {
				imageKnown = true
				break
			}
		}
		if imageKnown {
			break
		}
	}
	if !imageKnown {
		b.state.images = append(b.state.images, DockerImage{
			ID:         "sha256:" + idFor("image:"+spec.Image),
			RepoTags:   []string{spec.Image},
			SizeBytes:  320 * mib,
			CreatedAt:  now,
			Containers: 0,
			Dangling:   false,
		})
	}
	id := randomHex(32)
	app := spec.Labels["vantage.app"]
	if app == "" {
		app = "app"
	}
	command := strings.Join(spec.Command, " ")
	if command == "" {
		command = strings.Join(spec.Entrypoint, " ")
	}
	if command == "" {
		command = "/init · " + app
	}
	ports := make([]InstalledAppPort, 0, len(spec.Ports))
	for _, port := range spec.Ports {
		if port.HostIP == nil || strings.TrimSpace(*port.HostIP) == "" {
			port.HostIP = Ptr("0.0.0.0")
		} else {
			hostIP := *port.HostIP
			port.HostIP = &hostIP
		}
		ports = append(ports, port)
	}
	labels := cloneLabels(spec.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	health := HealthNone
	if spec.Healthcheck != nil {
		health = HealthHealthy
	}
	container := &storedContainer{
		DockerContainer: DockerContainer{
			ID:               id,
			Name:             spec.Name,
			Image:            spec.Image,
			Command:          command,
			State:            StateRunning,
			Health:           health,
			StatusText:       "运行中",
			CreatedAt:        now,
			StartedAt:        Ptr(now),
			WritableBytes:    Ptr(int64(2+hashText(spec.Name)%30) * mib),
			Ports:            ports,
			Labels:           labels,
			CPUPercent:       Ptr(math.Round((0.2+float64(hashText(spec.Name)%160)/100)*100) / 100),
			MemoryBytes:      Ptr(int64(52+hashText(id)%110) * mib),
			MemoryLimitBytes: Ptr(2 * gib),
			RestartCount:     Ptr(int64(0)),
		},
		logs:                  demoLogLines(spec.Name, app, StateRunning, spec.Image),
		healthcheckConfigured: spec.Healthcheck != nil,
	}
	if instance, ok := labels["vantage.instance"]; ok && instance != "" {
		container.AppID = Ptr(instance)
	}
	for _, volume := range spec.Volumes {
		found := false
		for _, existing := range b.state.volumes {
			if existing.Name == volume.Name {
				found = true
				break
			}
		}
		if !found {
			b.state.volumes = append(b.state.volumes, DockerVolume{
				Name:       volume.Name,
				Driver:     "local",
				Mountpoint: Ptr("/var/lib/docker/volumes/" + volume.Name + "/_data"),
				CreatedAt:  now,
				Labels:     map[string]string{"vantage.managed": "true"},
				InUse:      true,
				SizeBytes:  Ptr(24 * mib),
			})
		}
	}
	b.state.containers = append(b.state.containers, container)
	networkNames := spec.Networks
	if len(networkNames) == 0 {
		networkNames = []string{"vantage-apps"}
	}
	for _, networkName := range networkNames {
		for i := range b.state.networks {
			if b.state.networks[i].Name != networkName {
				continue
			}
			present := false
			for _, name := range b.state.networks[i].Containers {
				if name == spec.Name {
					present = true
					break
				}
			}
			if !present {
				b.state.networks[i].Containers = append(b.state.networks[i].Containers, spec.Name)
			}
			break
		}
	}
	return b.cleanContainer(container), nil
}

func (b *DemoBackend) Start(_ context.Context, reference string) (DockerContainer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.findLocked(reference)
	if err != nil {
		return DockerContainer{}, err
	}
	if c.State == StateRunning {
		return b.cleanContainer(c), nil
	}
	c.State = StateRunning
	c.StartedAt = Ptr(time.Now().UnixMilli())
	if c.healthcheckConfigured {
		c.Health = HealthHealthy
	} else {
		c.Health = HealthNone
	}
	c.logs = append(c.logs, fmt.Sprintf("[info] container started at %s", isoNow()), "[info] http service listening")
	b.refreshStateLocked(c)
	return b.cleanContainer(c), nil
}

func (b *DemoBackend) Stop(_ context.Context, reference string) (DockerContainer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.findLocked(reference)
	if err != nil {
		return DockerContainer{}, err
	}
	if c.State != StateRunning {
		return b.cleanContainer(c), nil
	}
	c.State = StateExited
	c.logs = append(c.logs, "[info] graceful stop requested", "[info] service stopped")
	b.refreshStateLocked(c)
	return b.cleanContainer(c), nil
}

func (b *DemoBackend) Restart(_ context.Context, reference string) (DockerContainer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.findLocked(reference)
	if err != nil {
		return DockerContainer{}, err
	}
	c.State = StateRunning
	c.StartedAt = Ptr(time.Now().UnixMilli())
	count := int64(0)
	if c.RestartCount != nil {
		count = *c.RestartCount
	}
	c.RestartCount = Ptr(count + 1)
	if c.healthcheckConfigured {
		c.Health = HealthHealthy
	} else {
		c.Health = HealthNone
	}
	c.logs = append(c.logs, fmt.Sprintf("[info] container restarted at %s", isoNow()), "[info] http service listening")
	b.refreshStateLocked(c)
	return b.cleanContainer(c), nil
}

func (b *DemoBackend) RemoveContainer(_ context.Context, reference string, removeVolumes bool) (RemovedContainer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.findLocked(reference)
	if err != nil {
		return RemovedContainer{}, err
	}
	remaining := b.state.containers[:0]
	for _, item := range b.state.containers {
		if item.ID != c.ID {
			remaining = append(remaining, item)
		}
	}
	b.state.containers = remaining
	for i := range b.state.networks {
		filtered := make([]string, 0, len(b.state.networks[i].Containers))
		for _, name := range b.state.networks[i].Containers {
			if name != c.Name {
				filtered = append(filtered, name)
			}
		}
		b.state.networks[i].Containers = filtered
	}
	if removeVolumes {
		prefixes := map[string]struct{}{"vantage-" + strings.TrimPrefix(c.Name, "vantage-") + "-": {}}
		for _, volume := range strings.Split(c.Labels["vantage.volumes"], ",") {
			if volume != "" {
				prefixes[volume] = struct{}{}
			}
		}
		kept := make([]DockerVolume, 0, len(b.state.volumes))
		for _, volume := range b.state.volumes {
			remove := false
			for prefix := range prefixes {
				if prefix == "" {
					continue
				}
				if strings.HasSuffix(prefix, "-") {
					if strings.HasPrefix(volume.Name, prefix) {
						remove = true
					}
				} else if volume.Name == prefix {
					remove = true
				}
			}
			if !remove {
				kept = append(kept, volume)
			}
		}
		b.state.volumes = kept
	}
	return RemovedContainer{ID: c.ID, Name: c.Name}, nil
}

func (b *DemoBackend) RemoveImage(_ context.Context, reference string) (RemovedImage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	index := -1
	for i := range b.state.images {
		image := b.state.images[i]
		if image.ID == reference {
			index = i
			break
		}
		for _, tag := range image.RepoTags {
			if tag == reference {
				index = i
				break
			}
		}
		if index >= 0 {
			break
		}
	}
	if index < 0 {
		return RemovedImage{}, newErr(404, "DOCKER_NOT_FOUND", "找不到指定的 Docker 镜像。")
	}
	image := b.state.images[index]
	if len(image.RepoTags) > 0 {
		for _, c := range b.state.containers {
			if c.Image == image.RepoTags[0] {
				return RemovedImage{}, newErr(409, "DOCKER_IMAGE_IN_USE", "镜像仍被容器使用，无法删除。")
			}
		}
	}
	b.state.images = append(b.state.images[:index], b.state.images[index+1:]...)
	return RemovedImage{ID: image.ID, Tags: cloneStrings(image.RepoTags)}, nil
}

func (b *DemoBackend) PruneImages(_ context.Context) (PruneResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	result := PruneResult{}
	kept := make([]DockerImage, 0, len(b.state.images))
	for _, image := range b.state.images {
		unused := image.Dangling
		if unused && len(image.RepoTags) > 0 {
			for _, c := range b.state.containers {
				if c.Image == image.RepoTags[0] {
					unused = false
					break
				}
			}
		}
		if unused {
			result.Removed++
			result.ReclaimedBytes += image.SizeBytes
			continue
		}
		kept = append(kept, image)
	}
	b.state.images = kept
	return result, nil
}

func (b *DemoBackend) CreateNetwork(_ context.Context, spec NetworkSpec) (DockerNetwork, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, network := range b.state.networks {
		if network.Name == spec.Name {
			return DockerNetwork{}, newErr(409, "DOCKER_CONFLICT", fmt.Sprintf("网络名称 %s 已存在。", spec.Name))
		}
	}
	nonBuiltin := 0
	for _, network := range b.state.networks {
		if !network.Builtin {
			nonBuiltin++
		}
	}
	number := 30 + nonBuiltin
	if number > 254 {
		return DockerNetwork{}, newErr(409, "DOCKER_LIMIT", "演示网络地址池已用尽。")
	}
	subnet := spec.Subnet
	if subnet == "" {
		subnet = fmt.Sprintf("172.%d.0.0/24", number)
	}
	gateway := spec.Gateway
	if gateway == "" {
		gateway = fmt.Sprintf("172.%d.0.1", number)
	}
	network := DockerNetwork{
		ID:         randomHex(16),
		Name:       spec.Name,
		Driver:     "bridge",
		Scope:      "local",
		Subnet:     Ptr(subnet),
		Gateway:    Ptr(gateway),
		Internal:   spec.Internal,
		Containers: []string{},
		CreatedAt:  time.Now().UnixMilli(),
		Builtin:    false,
	}
	b.state.networks = append(b.state.networks, network)
	return network, nil
}

func (b *DemoBackend) RemoveNetwork(_ context.Context, reference string) (RemovedNetwork, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	index := -1
	for i := range b.state.networks {
		network := b.state.networks[i]
		if network.ID == reference || network.Name == reference {
			index = i
			break
		}
	}
	if index < 0 {
		return RemovedNetwork{}, newErr(404, "DOCKER_NOT_FOUND", "找不到指定的 Docker 网络。")
	}
	network := b.state.networks[index]
	if network.Builtin {
		return RemovedNetwork{}, newErr(409, "DOCKER_NETWORK_BUILTIN", "Docker 内置网络不能删除。")
	}
	if len(network.Containers) > 0 {
		return RemovedNetwork{}, newErr(409, "DOCKER_NETWORK_IN_USE", "仍有容器连接到该网络，不能删除。")
	}
	b.state.networks = append(b.state.networks[:index], b.state.networks[index+1:]...)
	return RemovedNetwork{ID: network.ID, Name: network.Name}, nil
}

func (b *DemoBackend) CreateVolume(_ context.Context, name string) (DockerVolume, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, volume := range b.state.volumes {
		if volume.Name == name {
			return DockerVolume{}, newErr(409, "DOCKER_CONFLICT", fmt.Sprintf("存储卷 %s 已存在。", name))
		}
	}
	volume := DockerVolume{
		Name:       name,
		Driver:     "local",
		Mountpoint: Ptr("/var/lib/docker/volumes/" + name + "/_data"),
		CreatedAt:  time.Now().UnixMilli(),
		Labels:     map[string]string{},
		InUse:      false,
		SizeBytes:  Ptr(int64(2+hashText(name)%18) * mib),
	}
	b.state.volumes = append(b.state.volumes, volume)
	return volume, nil
}

func (b *DemoBackend) RemoveVolume(_ context.Context, name string) (RemovedVolume, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	index := -1
	for i := range b.state.volumes {
		if b.state.volumes[i].Name == name {
			index = i
			break
		}
	}
	if index < 0 {
		return RemovedVolume{}, newErr(404, "DOCKER_NOT_FOUND", "找不到指定的 Docker 存储卷。")
	}
	if b.volumeInUseLocked(name) {
		return RemovedVolume{}, newErr(409, "DOCKER_VOLUME_IN_USE", "存储卷正在被容器使用，不能删除。")
	}
	b.state.volumes = append(b.state.volumes[:index], b.state.volumes[index+1:]...)
	return RemovedVolume{Name: name}, nil
}
