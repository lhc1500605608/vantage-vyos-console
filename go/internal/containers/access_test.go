package containers

import (
	"testing"

	"vantage/internal/model"
)

func TestRedactCommand(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"password flag", "--password secret --token=abc nginx", "--password " + RedactedValue + " --token=" + RedactedValue + " nginx"},
		{"requirepass", "--requirepass s3cretvalue -p 8080", "--requirepass " + RedactedValue + " -p 8080"},
		{"env assignment", "-e DB_PASSWORD=hunter2 -e TZ=Asia/Shanghai app", "-e DB_PASSWORD=" + RedactedValue + " -e TZ=Asia/Shanghai app"},
		{"env flag with equals", "--env=API_KEY=abc --env=DEBUG=1", "--env=API_KEY=" + RedactedValue + " --env=DEBUG=1"},
		{"uri credentials", "curl https://user:pass@example.com/x", "curl https://user:" + RedactedValue + "@example.com/x"},
		{"spaced equals", "--password = value rest", "--password = " + RedactedValue + " rest"},
		{"benign", "-p 8080 --name demo", "-p 8080 --name demo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactCommand(tc.in); got != tc.want {
				t.Fatalf("RedactCommand(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func user(role model.Role, perms ...model.Permission) *model.SessionUser {
	return &model.SessionUser{ID: 1, Username: string(role), DisplayName: string(role), Role: role, Enabled: true, Permissions: perms}
}

func TestCanUseContainerMatrix(t *testing.T) {
	managed := &DockerContainer{ID: "m", Name: "vantage-adguard", Labels: map[string]string{"vantage.managed": "true"}}
	compose := &DockerContainer{ID: "c", Name: "vantage-stack-x-web", Labels: map[string]string{"vantage.compose": "true"}}
	unmanaged := &DockerContainer{ID: "u", Name: "host-nginx", Labels: map[string]string{}}

	admin := user(model.RoleAdmin)
	operator := user(model.RoleOperator, model.PermContainersManagedOperate)
	viewerGranted := user(model.RoleViewer, model.PermContainersManagedOperate)
	operatorUnmanaged := user(model.RoleOperator, model.PermContainersManagedOperate, model.PermContainersUnmanagedLogs, model.PermContainersUnmanagedOperate)
	operatorAdmin := user(model.RoleOperator, model.PermContainersUnmanagedRead, model.PermContainersUnmanagedAdmin)
	viewer := user(model.RoleViewer)

	for _, c := range []*DockerContainer{managed, compose} {
		if !CanUseContainer(admin, c, CapabilityLogs) || !CanUseContainer(admin, c, CapabilityOperate) || !CanUseContainer(admin, c, CapabilityDelete) {
			t.Fatalf("admin should be allowed everything")
		}
		if !CanUseContainer(operator, c, CapabilityLogs) || !CanUseContainer(operator, c, CapabilityOperate) {
			t.Fatalf("operator with managed.operate should operate managed containers")
		}
		if CanUseContainer(operator, c, CapabilityDelete) {
			t.Fatalf("managed delete must remain admin-only")
		}
		if !CanUseContainer(viewerGranted, c, CapabilityLogs) || !CanUseContainer(viewerGranted, c, CapabilityOperate) {
			t.Fatalf("viewer explicitly granted managed.operate should operate managed containers")
		}
		if CanUseContainer(operatorAdmin, c, CapabilityDelete) {
			t.Fatalf("unmanaged.admin must not delete managed containers")
		}
		if CanUseContainer(viewer, c, CapabilityLogs) || CanUseContainer(viewer, c, CapabilityOperate) {
			t.Fatalf("ungranted viewer must not operate")
		}
	}
	if CanUseContainer(operator, unmanaged, CapabilityLogs) || CanUseContainer(operator, unmanaged, CapabilityOperate) {
		t.Fatalf("managed-only operator must not touch unmanaged containers")
	}
	if !CanUseContainer(operator, nil, CapabilityLogs) || !CanUseContainer(operator, nil, CapabilityOperate) {
		t.Fatalf("unknown targets should pass for users holding an applicable managed permission")
	}
	if CanUseContainer(viewer, nil, CapabilityLogs) || CanUseContainer(viewer, nil, CapabilityOperate) {
		t.Fatalf("viewers without any container permission must be rejected")
	}
	if !CanUseContainer(operatorUnmanaged, unmanaged, CapabilityLogs) || !CanUseContainer(operatorUnmanaged, unmanaged, CapabilityOperate) {
		t.Fatalf("unmanaged grants should allow logs/operate")
	}
	if CanUseContainer(operatorUnmanaged, unmanaged, CapabilityDelete) {
		t.Fatalf("unmanaged.admin required for deletion")
	}
	if !CanUseContainer(operatorAdmin, unmanaged, CapabilityDelete) || !CanUseContainer(operatorAdmin, nil, CapabilityDelete) {
		t.Fatalf("unmanaged.admin should allow deleting unmanaged or unknown targets")
	}
}

func TestDockerDataForUserFiltersAndRedacts(t *testing.T) {
	engine := DockerEngineInfo{Available: true, Engine: "simulated", Endpoint: "demo://simulated-podman", Simulated: true}
	data := DockerData{
		Mode:   "demo",
		Engine: engine,
		Containers: []DockerContainer{
			{ID: "m1", Name: "vantage-adguard", Command: "--password supersecret", State: "running", Ports: []InstalledAppPort{}, Labels: map[string]string{"vantage.managed": "true"}, Health: "healthy", StatusText: "运行中"},
			{ID: "u1", Name: "host-nginx", Command: "--token=unmanagedsecret", State: "running", Ports: []InstalledAppPort{}, Labels: map[string]string{}, Health: "none", StatusText: "运行中"},
		},
		Images: []DockerImage{{ID: "sha256:x", RepoTags: []string{"nginx:latest"}, SizeBytes: 100}},
		Networks: []DockerNetwork{
			{ID: "n1", Name: "vantage-apps", Containers: []string{"vantage-adguard", "host-nginx"}},
		},
		Volumes: []DockerVolume{{Name: "vantage-adguard-work", Mountpoint: Ptr("/var/lib/docker/volumes/x/_data"), Labels: map[string]string{}}},
		Usage:   DockerUsage{ImagesBytes: 100, TotalBytes: 100},
	}
	operator := user(model.RoleOperator, model.PermContainersManagedOperate)
	view := DockerDataForUser(data, operator)
	if len(view.Containers) != 1 || view.Containers[0].Name != "vantage-adguard" {
		t.Fatalf("expected only managed container, got %+v", view.Containers)
	}
	if view.Containers[0].Command != "--password "+RedactedValue {
		t.Fatalf("expected redacted command, got %q", view.Containers[0].Command)
	}
	if view.Engine.Endpoint != "" || view.Volumes[0].Mountpoint != nil {
		t.Fatalf("expected hidden endpoint/mountpoint: %+v %+v", view.Engine, view.Volumes[0])
	}
	if len(view.Networks[0].Containers) != 1 || view.Networks[0].Containers[0] != "vantage-adguard" {
		t.Fatalf("expected filtered network members, got %+v", view.Networks[0].Containers)
	}
	if view.Usage.TotalBytes != 100 || len(view.Images) != 1 {
		t.Fatalf("usage/images should be preserved")
	}
	// The source data must not be mutated.
	if data.Containers[0].Command != "--password supersecret" || data.Engine.Endpoint == "" || data.Volumes[0].Mountpoint == nil {
		t.Fatalf("source data was mutated")
	}

	reader := user(model.RoleOperator, model.PermContainersManagedOperate, model.PermContainersUnmanagedRead)
	wide := DockerDataForUser(data, reader)
	if len(wide.Containers) != 2 {
		t.Fatalf("unmanaged.read should list unmanaged containers: %+v", wide.Containers)
	}
	if wide.Containers[1].Command != "--token="+RedactedValue {
		t.Fatalf("unmanaged command should stay redacted, got %q", wide.Containers[1].Command)
	}
	if len(wide.Networks[0].Containers) != 2 || wide.Engine.Endpoint != "" || wide.Volumes[0].Mountpoint != nil {
		t.Fatalf("unmanaged.read still hides host paths and endpoint")
	}

	admin := DockerDataForUser(data, user(model.RoleAdmin))
	if admin.Containers[0].Command != "--password supersecret" || admin.Engine.Endpoint != "demo://simulated-podman" || admin.Volumes[0].Mountpoint == nil {
		t.Fatalf("admin should receive the untouched view")
	}
}

func TestSanitizeStackForUser(t *testing.T) {
	yaml := "services:\n  redis:\n    image: redis:7-alpine\n"
	stack := ComposeStack{Name: "demo", ComposeYAML: &yaml}
	data := ComposeStackData{Mode: "demo", Engine: DockerEngineInfo{Endpoint: "demo://x"}, Stacks: []ComposeStack{stack}}

	operator := user(model.RoleOperator, model.PermContainersManagedOperate)
	sanitized := SanitizeStackDataForUser(data, operator)
	if sanitized.Stacks[0].ComposeYAML != nil {
		t.Fatalf("operator without compose.yaml.read must not see raw YAML")
	}
	if sanitized.Engine.Endpoint != "" {
		t.Fatalf("non-admin must not see engine endpoint")
	}
	if data.Stacks[0].ComposeYAML == nil || data.Engine.Endpoint == "" {
		t.Fatalf("source data was mutated")
	}

	granted := SanitizeStackDataForUser(data, user(model.RoleOperator, model.PermContainersManagedOperate, model.PermComposeYAMLRead))
	if granted.Stacks[0].ComposeYAML == nil || *granted.Stacks[0].ComposeYAML != yaml {
		t.Fatalf("compose.yaml.read should reveal YAML")
	}
	if granted.Engine.Endpoint != "" {
		t.Fatalf("endpoint stays hidden for non-admin even with yaml read")
	}
	admin := SanitizeStackDataForUser(data, user(model.RoleAdmin))
	if admin.Stacks[0].ComposeYAML == nil || admin.Engine.Endpoint != "demo://x" {
		t.Fatalf("admin receives untouched data")
	}
}
