package apps

import (
	"context"
	"errors"
	"strings"
	"testing"

	"vantage/internal/containers"
	"vantage/internal/model"
)

func appErr(t *testing.T, err error) *model.AppError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	var target *model.AppError
	if !errors.As(err, &target) {
		t.Fatalf("expected *model.AppError, got %T: %v", err, err)
	}
	return target
}

func newTestCenter(t *testing.T) (*AppCenter, *containers.DemoBackend) {
	t.Helper()
	backend := containers.NewDemoBackend()
	center := NewAppCenter(backend, CenterConfig{Mode: "demo", PluginDir: t.TempDir() + "/missing", DefaultBindIP: "127.0.0.1"})
	return center, backend
}

func appByID(t *testing.T, center *AppCenter, id string) containers.InstalledApp {
	t.Helper()
	data, err := center.GetCenter(context.Background())
	if err != nil {
		t.Fatalf("get center: %v", err)
	}
	for _, app := range data.Installed {
		if app.ID == id {
			return app
		}
	}
	t.Fatalf("installed app %s not found", id)
	return containers.InstalledApp{}
}

func templateByID(t *testing.T, data containers.AppCenterData, id string) containers.AppTemplateStatus {
	t.Helper()
	for _, item := range data.Catalog {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("template %s not found", id)
	return containers.AppTemplateStatus{}
}

func snapshotVolumes(t *testing.T, backend *containers.DemoBackend) map[string]containers.DockerVolume {
	t.Helper()
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	out := map[string]containers.DockerVolume{}
	for _, volume := range snap.Volumes {
		out[volume.Name] = volume
	}
	return out
}

func TestAppCenterSeedDerivation(t *testing.T) {
	center, _ := newTestCenter(t)
	data, err := center.GetCenter(context.Background())
	if err != nil {
		t.Fatalf("get center: %v", err)
	}
	if data.Mode != "demo" || !data.Engine.Simulated || data.DefaultBindIP != "127.0.0.1" || data.PublicHost != nil {
		t.Fatalf("unexpected center metadata: mode=%s engine=%+v bind=%s host=%v", data.Mode, data.Engine, data.DefaultBindIP, data.PublicHost)
	}
	if len(data.Catalog) != 13 || len(data.PluginErrors) != 0 || len(data.Installed) != 3 {
		t.Fatalf("unexpected counts catalog=%d errors=%d installed=%d", len(data.Catalog), len(data.PluginErrors), len(data.Installed))
	}
	ids := []string{data.Installed[0].ID, data.Installed[1].ID, data.Installed[2].ID}
	if strings.Join(ids, ",") != "adguard,nginx-proxy,uptime" {
		t.Fatalf("unexpected installed order: %v", ids)
	}
	adguard := data.Installed[0]
	if adguard.Name != "AdGuard Home" || adguard.TemplateID != "adguard-home" || adguard.Version != "1.0.0" || adguard.Icon != "shield-check" || adguard.Category != "dns" {
		t.Fatalf("unexpected adguard metadata: %+v", adguard)
	}
	if adguard.Status != "running" || adguard.Health != "healthy" || adguard.StatusText != "运行 18 天" || adguard.Simulated != true {
		t.Fatalf("unexpected adguard status: %+v", adguard)
	}
	if adguard.WebURL == nil || *adguard.WebURL != "http://127.0.0.1:8081" {
		t.Fatalf("unexpected adguard webUrl: %v", adguard.WebURL)
	}
	if len(adguard.Ports) != 3 || adguard.Ports[0].Name != "web" || adguard.Ports[1].Name != "dns-udp" || adguard.Ports[1].Protocol != "udp" {
		t.Fatalf("unexpected adguard ports: %+v", adguard.Ports)
	}
	if len(adguard.Settings) != 1 || adguard.Settings[0].Key != "TZ" || adguard.Settings[0].Value != "Asia/Shanghai" || adguard.Settings[0].Secret {
		t.Fatalf("unexpected adguard settings: %+v", adguard.Settings)
	}
	if len(adguard.Volumes) != 2 || adguard.Volumes[0].Name != "vantage-adguard-work" || adguard.Volumes[0].MountPath != "/opt/adguardhome/work" || adguard.Volumes[1].Name != "vantage-adguard-conf" {
		t.Fatalf("unexpected adguard volumes: %+v", adguard.Volumes)
	}
	nginx := data.Installed[1]
	if nginx.ID != "nginx-proxy" || nginx.Status != "exited" || nginx.Health != "none" || nginx.StatusText != "已停止" || nginx.WebURL == nil || *nginx.WebURL != "http://127.0.0.1:8181" {
		t.Fatalf("unexpected nginx-proxy app: %+v", nginx)
	}
	if nginx.CPUPercent != nil || nginx.MemoryBytes != nil || nginx.Volumes[0].Name != "vantage-npm-data" || nginx.Volumes[1].Name != "vantage-npm-letsencrypt" {
		t.Fatalf("unexpected nginx-proxy derived fields: %+v", nginx)
	}
	uptime := data.Installed[2]
	if uptime.ID != "uptime" || uptime.Name != "Uptime Kuma" || uptime.WebURL == nil || *uptime.WebURL != "http://127.0.0.1:3001" {
		t.Fatalf("unexpected uptime app: %+v", uptime)
	}

	adguardTpl := templateByID(t, data, "adguard-home")
	if adguardTpl.Source != "builtin" || adguardTpl.InstalledCount != 1 || len(adguardTpl.InstalledIDs) != 1 || adguardTpl.InstalledIDs[0] != "adguard" || !adguardTpl.ImagePresent || adguardTpl.ImageSizeBytes == nil || *adguardTpl.ImageSizeBytes != 180*1024*1024 {
		t.Fatalf("unexpected adguard template status: %+v", adguardTpl)
	}
	ts := templateByID(t, data, "tailscale")
	if ts.InstalledCount != 0 || ts.InstalledIDs == nil || len(ts.InstalledIDs) != 0 || !ts.ImagePresent {
		t.Fatalf("unexpected tailscale template status: %+v", ts)
	}
}

func TestInstallFileBrowserLoopbackLifecycleAndVolumes(t *testing.T) {
	center, backend := newTestCenter(t)
	ctx := context.Background()
	installed, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "files-e2e"})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if installed.ID != "files-e2e" || installed.TemplateID != "filebrowser" || installed.Name != "File Browser" || installed.ContainerName != "vantage-files-e2e" || installed.Image != "filebrowser/filebrowser:latest" {
		t.Fatalf("unexpected installed app: %+v", installed)
	}
	if installed.Status != "running" || installed.Health != "none" || installed.StatusText != "运行中" || !installed.Simulated {
		t.Fatalf("unexpected installed status: %+v", installed)
	}
	if len(installed.Ports) != 1 || installed.Ports[0].Name != "web" || installed.Ports[0].HostPort != 8082 || installed.Ports[0].ContainerPort != 8080 || installed.Ports[0].HostIP == nil || *installed.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("expected default loopback publish on 127.0.0.1:8082, got %+v", installed.Ports)
	}
	if installed.WebURL == nil || *installed.WebURL != "http://127.0.0.1:8082" {
		t.Fatalf("unexpected webUrl: %v", installed.WebURL)
	}
	if len(installed.Volumes) != 2 || installed.Volumes[0].Name != "vantage-files-e2e-data" || installed.Volumes[0].MountPath != "/srv" || installed.Volumes[1].Name != "vantage-files-e2e-database" || installed.Volumes[1].MountPath != "/database" {
		t.Fatalf("unexpected installed volumes: %+v", installed.Volumes)
	}
	if len(installed.Settings) != 1 || installed.Settings[0].Key != "TZ" || installed.Settings[0].Value != "Asia/Shanghai" || installed.Settings[0].Secret {
		t.Fatalf("unexpected settings: %+v", installed.Settings)
	}
	docker, err := center.GetContainers(ctx)
	if err != nil {
		t.Fatalf("containers: %v", err)
	}
	var container *containers.DockerContainer
	for i := range docker.Containers {
		if docker.Containers[i].Name == "vantage-files-e2e" {
			container = &docker.Containers[i]
		}
	}
	if container == nil {
		t.Fatalf("installed container missing")
	}
	if container.Command != "-p 8080" || container.Labels["vantage.app"] != "filebrowser" || container.Labels["vantage.instance"] != "files-e2e" || container.Labels["vantage.managed"] != "true" {
		t.Fatalf("unexpected installed container: %+v", container)
	}
	volumes := snapshotVolumes(t, backend)
	for _, name := range []string{"vantage-files-e2e-data", "vantage-files-e2e-database"} {
		volume, ok := volumes[name]
		if !ok || !volume.InUse {
			t.Fatalf("expected in-use volume %s: %+v", name, volume)
		}
	}
	centerData, _ := center.GetCenter(ctx)
	if tpl := templateByID(t, centerData, "filebrowser"); tpl.InstalledCount != 1 || len(tpl.InstalledIDs) != 1 || tpl.InstalledIDs[0] != "files-e2e" {
		t.Fatalf("unexpected template installed tracking: %+v", tpl)
	}

	stopped, err := center.AppAction(ctx, "files-e2e", "stop")
	if err != nil || stopped.Status != "exited" || stopped.StatusText != "已停止" || stopped.Health != "none" {
		t.Fatalf("unexpected stopped app: %+v err=%v", stopped, err)
	}
	started, err := center.AppAction(ctx, "files-e2e", "start")
	if err != nil || started.Status != "running" || started.StatusText != "运行中" {
		t.Fatalf("unexpected started app: %+v err=%v", started, err)
	}
	restarted, err := center.AppAction(ctx, "files-e2e", "restart")
	if err != nil || restarted.Status != "running" {
		t.Fatalf("unexpected restarted app: %+v err=%v", restarted, err)
	}
	for _, c := range mustSnapshot(t, backend).Containers {
		if c.Name == "vantage-files-e2e" && (c.RestartCount == nil || *c.RestartCount != 1) {
			t.Fatalf("expected restart count 1: %+v", c)
		}
	}

	result, err := center.Uninstall(ctx, "files-e2e", false)
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if result.Removed.ID != "files-e2e" || result.VolumesRemoved {
		t.Fatalf("unexpected uninstall result: %+v", result)
	}
	for _, c := range mustSnapshot(t, backend).Containers {
		if c.Name == "vantage-files-e2e" {
			t.Fatalf("uninstalled container still present")
		}
	}
	volumes = snapshotVolumes(t, backend)
	if _, ok := volumes["vantage-files-e2e-data"]; !ok {
		t.Fatalf("uninstall without removeVolumes must preserve named volumes")
	}
	if _, err := center.AppAction(ctx, "files-e2e", "start"); appErr(t, err).Code != "APP_NOT_FOUND" {
		t.Fatalf("expected APP_NOT_FOUND after uninstall")
	}

	// Reinstall under a new instance and uninstall with explicit volume removal.
	if _, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "files-two", Ports: map[string]int{"web": 8090}}); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	two := appByID(t, center, "files-two")
	if two.Ports[0].HostPort != 8090 || *two.WebURL != "http://127.0.0.1:8090" {
		t.Fatalf("expected port override 8090: %+v", two.Ports)
	}
	removed, err := center.Uninstall(ctx, "files-two", true)
	if err != nil || !removed.VolumesRemoved {
		t.Fatalf("unexpected uninstall with volumes: %+v err=%v", removed, err)
	}
	volumes = snapshotVolumes(t, backend)
	if _, ok := volumes["vantage-files-two-data"]; ok {
		t.Fatalf("expected vantage-files-two-data to be removed")
	}
	if _, ok := volumes["vantage-files-two-database"]; ok {
		t.Fatalf("expected vantage-files-two-database to be removed")
	}
	if _, ok := volumes["vantage-files-e2e-data"]; !ok {
		t.Fatalf("earlier preserved volume must remain untouched")
	}
}

func mustSnapshot(t *testing.T, backend *containers.DemoBackend) containers.DockerSnapshot {
	t.Helper()
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return snap
}

func TestInstallValidationConflictsAndSecretMasking(t *testing.T) {
	center, backend := newTestCenter(t)
	ctx := context.Background()

	if _, err := center.Install(ctx, InstallInput{TemplateID: "nope", InstanceName: "valid-name"}); appErr(t, err).Code != "APP_TEMPLATE_NOT_FOUND" {
		t.Fatalf("expected APP_TEMPLATE_NOT_FOUND, got %v", err)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "Bad_Name"})
		return err
	}()); e.Status != 400 || e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid instance name rejection: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "adguard"})
		return err
	}()); e.Status != 409 || e.Code != "APP_INSTANCE_EXISTS" {
		t.Fatalf("expected duplicate instance rejection: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "port-clash", Ports: map[string]int{"web": 8081}})
		return err
	}()); e.Status != 409 || e.Code != "APP_PORT_CONFLICT" {
		t.Fatalf("expected running-container port conflict: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "nginx-proxy-manager", InstanceName: "npm-second"})
		return err
	}()); e.Status != 409 || e.Code != "APP_PORT_CONFLICT" || !strings.Contains(e.Message, "vantage-nginx-proxy") {
		t.Fatalf("expected stopped-container port conflict: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "env-clash", Settings: map[string]string{"FOO": "bar"}})
		return err
	}()); e.Status != 400 || !strings.Contains(e.Message, "模板未声明环境变量 FOO") {
		t.Fatalf("expected undeclared env rejection: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "port-unknown", Ports: map[string]int{"nope": 1234}})
		return err
	}()); e.Status != 400 || !strings.Contains(e.Message, "模板未声明端口 nope") {
		t.Fatalf("expected undeclared port rejection: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "tailscale", InstanceName: "ts-missing"})
		return err
	}()); e.Status != 400 || !strings.Contains(e.Message, "请填写必填项") || !strings.Contains(e.Message, "TS_AUTHKEY") {
		t.Fatalf("expected required env rejection: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "tailscale", InstanceName: "ts-bad-bool", Settings: map[string]string{"TS_AUTHKEY": "test-auth-value", "TS_USERSPACE": "maybe"}})
		return err
	}()); e.Status != 400 || !strings.Contains(e.Message, "必须为 true 或 false") {
		t.Fatalf("expected boolean validation: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "bad-bind", BindIP: containers.Ptr("::1")})
		return err
	}()); e.Status != 400 || e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid bind ip rejection: %+v", e)
	}
	if e := appErr(t, func() error {
		_, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "multicast-bind", BindIP: containers.Ptr("224.0.0.1")})
		return err
	}()); e.Status != 400 {
		t.Fatalf("expected multicast bind rejection: %+v", e)
	}

	authKeyValue := "test-auth-token-SECRETVALUE-123"
	installed, err := center.Install(ctx, InstallInput{
		TemplateID:   "tailscale",
		InstanceName: "ts-edge",
		Settings:     map[string]string{"TS_AUTHKEY": authKeyValue, "TS_HOSTNAME": "a b/c+d", "TS_USERSPACE": "true", "TS_ACCEPT_DNS": "false"},
	})
	if err != nil {
		t.Fatalf("install tailscale: %v", err)
	}
	if installed.ID != "ts-edge" || installed.WebURL != nil || len(installed.Ports) != 0 {
		t.Fatalf("unexpected tailscale app: %+v", installed)
	}
	if len(installed.Volumes) != 1 || installed.Volumes[0].Name != "vantage-ts-edge-state" || installed.Volumes[0].MountPath != "/var/lib/tailscale" {
		t.Fatalf("unexpected tailscale volumes: %+v", installed.Volumes)
	}
	settings := map[string]containers.InstalledAppSetting{}
	for _, setting := range installed.Settings {
		settings[setting.Key] = setting
		if strings.Contains(setting.Value, authKeyValue) {
			t.Fatalf("secret value leaked in settings: %+v", setting)
		}
	}
	if !settings["TS_AUTHKEY"].Secret || settings["TS_AUTHKEY"].Value != "••••••••" {
		t.Fatalf("expected masked secret setting: %+v", settings["TS_AUTHKEY"])
	}
	if settings["TS_HOSTNAME"].Value != "a b/c+d" || settings["TS_HOSTNAME"].Secret {
		t.Fatalf("expected decoded setting value: %+v", settings["TS_HOSTNAME"])
	}
	if settings["TS_USERSPACE"].Value != "true" || settings["TS_ACCEPT_DNS"].Value != "false" {
		t.Fatalf("unexpected boolean settings: %+v", installed.Settings)
	}
	// Secret material must never reach labels, logs or persisted demo state.
	for _, c := range mustSnapshot(t, backend).Containers {
		if c.Name != "vantage-ts-edge" {
			continue
		}
		if c.Labels["vantage.secretKeys"] != "TS_AUTHKEY" {
			t.Fatalf("unexpected secretKeys label: %+v", c.Labels)
		}
		if c.Labels["vantage.setting.TS_HOSTNAME"] != "a%20b%2Fc%2Bd" {
			t.Fatalf("expected encodeURIComponent label, got %q", c.Labels["vantage.setting.TS_HOSTNAME"])
		}
		for key, value := range c.Labels {
			if strings.Contains(value, authKeyValue) || strings.Contains(key, authKeyValue) {
				t.Fatalf("secret leaked into label %s", key)
			}
		}
	}
	logs, err := center.Logs(ctx, "vantage-ts-edge", 100)
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	if strings.Contains(strings.Join(logs.Lines, "\n"), authKeyValue) {
		t.Fatalf("secret leaked into logs")
	}

	// Explicit wildcard bind is honored and reported.
	wild, err := center.Install(ctx, InstallInput{TemplateID: "filebrowser", InstanceName: "files-wild", Ports: map[string]int{"web": 8099}, BindIP: containers.Ptr("0.0.0.0")})
	if err != nil {
		t.Fatalf("install wildcard: %v", err)
	}
	if wild.Ports[0].HostIP == nil || *wild.Ports[0].HostIP != "0.0.0.0" {
		t.Fatalf("expected explicit wildcard bind: %+v", wild.Ports)
	}
}

func TestCenterNetworkVolumeImageContainerOperations(t *testing.T) {
	center, backend := newTestCenter(t)
	ctx := context.Background()

	network, err := center.CreateNetwork(ctx, NetworkInput{Name: "e2e-app-net", Subnet: "172.31.0.0/24", Gateway: "172.31.0.1"})
	if err != nil {
		t.Fatalf("create network: %v", err)
	}
	if network.Name != "e2e-app-net" || *network.Subnet != "172.31.0.0/24" || *network.Gateway != "172.31.0.1" || network.Containers == nil || len(network.Containers) != 0 {
		t.Fatalf("unexpected created network: %+v", network)
	}
	for _, tc := range []struct {
		input NetworkInput
		want  string
	}{
		{NetworkInput{Name: "bad-cidr", Subnet: "172.31.0.1/24"}, "子网地址必须对齐"},
		{NetworkInput{Name: "bad-prefix", Subnet: "172.31.0.0/31"}, "网络前缀长度"},
		{NetworkInput{Name: "bad-gw", Subnet: "172.31.0.0/24", Gateway: "172.32.0.1"}, "网关必须位于所选子网内"},
		{NetworkInput{Name: "gw-only", Gateway: "172.31.0.1"}, "指定网关时必须同时指定子网"},
		{NetworkInput{Name: "bad name"}, "网络名称格式无效"},
		{NetworkInput{Name: "e2e-app-net"}, "已存在"},
	} {
		_, err := center.CreateNetwork(ctx, tc.input)
		if e := appErr(t, err); !strings.Contains(e.Message, tc.want) {
			t.Fatalf("CreateNetwork(%+v) error %q does not contain %q", tc.input, e.Message, tc.want)
		}
	}
	if _, err := center.RemoveNetwork(ctx, "e2e-app-net"); err != nil {
		t.Fatalf("remove network: %v", err)
	}
	if e := appErr(t, func() error { _, err := center.RemoveNetwork(ctx, "bridge"); return err }()); e.Code != "DOCKER_NETWORK_BUILTIN" {
		t.Fatalf("expected builtin rejection: %+v", e)
	}
	if e := appErr(t, func() error { _, err := center.RemoveNetwork(ctx, "bad ref!"); return err }()); e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid network reference: %+v", e)
	}

	volume, err := center.CreateVolume(ctx, VolumeInput{Name: "e2e-volume-test"})
	if err != nil || volume.Name != "e2e-volume-test" || volume.Mountpoint == nil {
		t.Fatalf("unexpected volume: %+v err=%v", volume, err)
	}
	if e := appErr(t, func() error { _, err := center.CreateVolume(ctx, VolumeInput{Name: "-bad"}); return err }()); e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid volume name: %+v", e)
	}
	if _, err := center.RemoveVolume(ctx, "e2e-volume-test"); err != nil {
		t.Fatalf("remove volume: %v", err)
	}
	if e := appErr(t, func() error { _, err := center.RemoveVolume(ctx, "vantage-adguard-work"); return err }()); e.Code != "DOCKER_VOLUME_IN_USE" {
		t.Fatalf("expected in-use volume rejection: %+v", e)
	}

	if e := appErr(t, func() error { _, err := center.RemoveImage(ctx, "adguard/adguardhome:latest"); return err }()); e.Code != "DOCKER_IMAGE_IN_USE" {
		t.Fatalf("expected image in use: %+v", e)
	}
	if e := appErr(t, func() error { _, err := center.RemoveImage(ctx, "bad ref"); return err }()); e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid image ref: %+v", e)
	}
	removedImage, err := center.RemoveImage(ctx, "syncthing/syncthing:latest")
	if err != nil || removedImage.ID == "" {
		t.Fatalf("remove unused image: %+v err=%v", removedImage, err)
	}
	pruned, err := center.PruneImages(ctx)
	if err != nil || pruned.Removed != 0 {
		t.Fatalf("unexpected prune: %+v err=%v", pruned, err)
	}

	logs, err := center.Logs(ctx, "vantage-adguard", 20)
	if err != nil || len(logs.Lines) != 9 || !strings.Contains(strings.Join(logs.Lines, "\n"), "vantage-demo") {
		t.Fatalf("unexpected logs: %+v err=%v", logs, err)
	}
	if e := appErr(t, func() error { _, err := center.Logs(ctx, "bad ref!", 5); return err }()); e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid log reference: %+v", e)
	}
	stopped, err := center.ContainerAction(ctx, "vantage-nginx-proxy", "start")
	if err != nil || stopped.State != "running" || stopped.StatusText != "运行 4 天" {
		t.Fatalf("unexpected started nginx-proxy: %+v err=%v", stopped, err)
	}
	restarted, err := center.ContainerAction(ctx, "vantage-adguard", "restart")
	if err != nil || restarted.RestartCount == nil || *restarted.RestartCount != 1 {
		t.Fatalf("unexpected restarted adguard: %+v err=%v", restarted, err)
	}
	if e := appErr(t, func() error { _, err := center.ContainerAction(ctx, "bad ref!", "stop"); return err }()); e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid container reference: %+v", e)
	}

	// Managed container removal without volumes keeps data; with volumes cleans only owned volumes.
	removed, err := center.RemoveContainer(ctx, "vantage-uptime", false)
	if err != nil || removed.Name != "vantage-uptime" {
		t.Fatalf("remove container: %+v err=%v", removed, err)
	}
	if _, ok := snapshotVolumes(t, backend)["vantage-uptime-data"]; !ok {
		t.Fatalf("volume should remain when removeVolumes=false")
	}
	// Remove adguard (running) with volumes: stops first then removes owned volumes.
	if _, err := center.RemoveContainer(ctx, "vantage-adguard", true); err != nil {
		t.Fatalf("remove adguard: %v", err)
	}
	volumes := snapshotVolumes(t, backend)
	if _, ok := volumes["vantage-adguard-work"]; ok {
		t.Fatalf("expected owned adguard volume removed")
	}
	if _, ok := volumes["old-config-backup"]; !ok {
		t.Fatalf("unrelated volume must remain")
	}
	// Unmanaged container: only removed with removeVolumes flag applying engine semantics.
	if _, err := backend.CreateAndStart(ctx, containers.ContainerSpec{Name: "host-demo", Image: "nginx:latest", Ports: []containers.InstalledAppPort{}, Volumes: []containers.VolumeMount{}, Labels: map[string]string{}}); err != nil {
		t.Fatalf("create unmanaged: %v", err)
	}
	if _, err := center.RemoveContainer(ctx, "host-demo", false); err != nil {
		t.Fatalf("remove unmanaged: %v", err)
	}
	if e := appErr(t, func() error { _, err := center.RemoveContainer(ctx, "bad ref!", false); return err }()); e.Code != "VALIDATION_ERROR" {
		t.Fatalf("expected invalid remove reference: %+v", e)
	}
}
