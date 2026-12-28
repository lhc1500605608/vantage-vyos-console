package apps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"vantage/internal/compose"
	"vantage/internal/containers"
	"vantage/internal/model"
)

const e2eStackYAML = `services:
  cache:
    image: redis:7-alpine
    restart: unless-stopped
    volumes:
      - cache_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 3s
      retries: 3
  web:
    image: nginx:1.27-alpine
    depends_on:
      - cache
    ports:
      - "18090:80"
volumes:
  cache_data: {}
`

func newTestStacks(t *testing.T, opts StackOptions) (*StacksService, *containers.DemoBackend) {
	t.Helper()
	backend := containers.NewDemoBackend()
	if opts.Mode == "" {
		opts.Mode = "demo"
	}
	svc, err := NewStacksService(backend, opts)
	if err != nil {
		t.Fatalf("new stacks service: %v", err)
	}
	return svc, backend
}

func snapForStacks(t *testing.T, backend containers.Backend) containers.DockerSnapshot {
	t.Helper()
	snap, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return snap
}

func findStackContainer(snap containers.DockerSnapshot, stack, service string) *containers.DockerContainer {
	for i := range snap.Containers {
		if snap.Containers[i].Labels["vantage.stack"] == stack && snap.Containers[i].Labels["vantage.service"] == service {
			return &snap.Containers[i]
		}
	}
	return nil
}

func findNetwork(snap containers.DockerSnapshot, name string) *containers.DockerNetwork {
	for i := range snap.Networks {
		if snap.Networks[i].Name == name {
			return &snap.Networks[i]
		}
	}
	return nil
}

func findVolume(snap containers.DockerSnapshot, name string) *containers.DockerVolume {
	for i := range snap.Volumes {
		if snap.Volumes[i].Name == name {
			return &snap.Volumes[i]
		}
	}
	return nil
}

func TestComposeExamplesValidateAndPlaceholders(t *testing.T) {
	examples := Examples()
	if len(examples) != 3 {
		t.Fatalf("expected 3 examples, got %d", len(examples))
	}
	wantIDs := []string{"n8n-postgres", "redis-stack", "uptime-kuma-compose"}
	svc, _ := newTestStacks(t, StackOptions{})
	ctx := context.Background()
	for i, example := range examples {
		if example.ID != wantIDs[i] || example.Title == "" || example.Description == "" || len(example.Tags) == 0 || example.ComposeYAML == "" {
			t.Fatalf("unexpected example %d: %+v", i, example)
		}
		result := svc.Validate(ValidateInput{Name: example.ID, ComposeYAML: example.ComposeYAML})
		if !result.Valid || result.Error != nil {
			t.Fatalf("example %s should validate: %+v", example.ID, result)
		}
		if len(result.Warnings) != 0 || len(result.SecretRefs) != 0 {
			t.Fatalf("example %s should have no warnings/secretRefs: %+v", example.ID, result)
		}
		parsed, err := compose.Parse(example.ComposeYAML, example.ID)
		if err != nil {
			t.Fatalf("parse example %s: %v", example.ID, err)
		}
		for _, service := range parsed.Services {
			for _, port := range service.Ports {
				if port.HostIP != "127.0.0.1" {
					t.Fatalf("example %s must bind loopback only, got %+v", example.ID, port)
				}
			}
		}
	}
	// n8n + postgres and redis templates must be rejected until placeholder passwords change.
	for _, id := range []string{"n8n-postgres", "redis-stack"} {
		var example containers.ComposeExample
		for _, item := range examples {
			if item.ID == id {
				example = item
			}
		}
		_, err := svc.Deploy(ctx, DeployInput{Name: id, ComposeYAML: example.ComposeYAML})
		e := appErr(t, err)
		if e.Status != 400 || e.Code != "VALIDATION_ERROR" || !strings.Contains(e.Message, "仍包含示例占位密码") {
			t.Fatalf("example %s should be rejected for placeholder passwords: %+v", id, e)
		}
	}
	// The uptime example collides with the seeded vantage-uptime host port 3001; the Redis example
	// deploys once its placeholder password is replaced with a strong value.
	if _, err := svc.Deploy(ctx, DeployInput{Name: "uptime-example", ComposeYAML: examples[2].ComposeYAML}); appErr(t, err).Code != "STACK_PORT_CONFLICT" {
		t.Fatalf("expected seeded port conflict for the uptime example, got %v", err)
	}
	redisYAML := strings.Replace(examples[1].ComposeYAML, "change-this-redis-password", "StrongRedisPass-123", 1)
	deployed, err := svc.Deploy(ctx, DeployInput{Name: "redis-example", ComposeYAML: redisYAML})
	if err != nil {
		t.Fatalf("deploy redis example: %v", err)
	}
	if deployed.Status != "running" || deployed.RunningCount != 1 || deployed.TotalCount != 1 || deployed.Services[0].Health != "healthy" {
		t.Fatalf("unexpected example deployment: %+v", deployed)
	}
}

func TestE2EComposeLifecycle(t *testing.T) {
	svc, backend := newTestStacks(t, StackOptions{})
	ctx := context.Background()

	secretValidate := svc.Validate(ValidateInput{
		Name:        "e2e-secret-ref",
		ComposeYAML: "services:\n  redis:\n    image: redis:7-alpine\n    environment:\n      DB_PASSWORD: ${SECRET:e2e_db_password}\n",
	})
	if !secretValidate.Valid || len(secretValidate.SecretRefs) != 1 || secretValidate.SecretRefs[0] != "e2e_db_password" {
		t.Fatalf("unexpected secret-ref validation: %+v", secretValidate)
	}
	if len(secretValidate.Warnings) != 1 || !strings.Contains(secretValidate.Warnings[0], "密钥库不可用") {
		t.Fatalf("expected vault-unavailable warning: %+v", secretValidate.Warnings)
	}

	validate := svc.Validate(ValidateInput{Name: "e2e-compose", ComposeYAML: e2eStackYAML})
	if !validate.Valid || validate.Name == nil || *validate.Name != "e2e-compose" || len(validate.Services) != 2 || len(validate.Volumes) != 1 || validate.Volumes[0] != "cache_data" {
		t.Fatalf("unexpected e2e validation: %+v", validate)
	}
	invalid := svc.Validate(ValidateInput{Name: "e2e-compose", ComposeYAML: "services: {}\n"})
	if invalid.Valid || invalid.Error == nil || invalid.Services == nil || invalid.SecretRefs == nil {
		t.Fatalf("unexpected invalid validation: %+v", invalid)
	}

	stack, err := svc.Deploy(ctx, DeployInput{Name: "e2e-compose", Description: "E2E 两服务编排", ComposeYAML: e2eStackYAML})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if stack.Name != "e2e-compose" || stack.Description != "E2E 两服务编排" || stack.Status != "running" || stack.RunningCount != 2 || stack.TotalCount != 2 || !stack.Simulated || stack.LastError != nil {
		t.Fatalf("unexpected deployed stack: %+v", stack)
	}
	if strings.Join(stack.Networks, ",") != "vantage-stack-e2e-compose-default" || strings.Join(stack.Volumes, ",") != "vantage-stack-e2e-compose-cache_data" {
		t.Fatalf("unexpected stack resources: %+v %+v", stack.Networks, stack.Volumes)
	}
	if stack.ComposeYAML == nil || *stack.ComposeYAML != e2eStackYAML || stack.CreatedAt == 0 || stack.UpdatedAt != stack.CreatedAt {
		t.Fatalf("unexpected stack metadata: %+v", stack)
	}
	if len(stack.Services) != 2 || stack.Services[0].Name != "cache" || stack.Services[1].Name != "web" {
		t.Fatalf("unexpected service order: %+v", stack.Services)
	}
	cache, web := stack.Services[0], stack.Services[1]
	if cache.ContainerName != "vantage-stack-e2e-compose-cache" || cache.ContainerID == nil || cache.Image != "redis:7-alpine" || cache.State != "running" || cache.Health != "healthy" || cache.StatusText != "运行中" {
		t.Fatalf("unexpected cache status: %+v", cache)
	}
	if web.ContainerName != "vantage-stack-e2e-compose-web" || web.ContainerID == nil || web.Image != "nginx:1.27-alpine" || web.State != "running" || web.Health != "none" {
		t.Fatalf("unexpected web status: %+v", web)
	}
	if len(web.Ports) != 1 || web.Ports[0].HostPort != 18090 || web.Ports[0].ContainerPort != 80 || web.Ports[0].Name != "port-1" || web.Ports[0].Protocol != "tcp" || web.Ports[0].HostIP == nil || *web.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("unexpected web ports: %+v", web.Ports)
	}
	if len(web.DependsOn) != 1 || web.DependsOn[0] != "cache" || len(cache.Ports) != 0 {
		t.Fatalf("unexpected service dependencies/ports: %+v", stack.Services)
	}

	snap := snapForStacks(t, backend)
	cacheC := findStackContainer(snap, "e2e-compose", "cache")
	webC := findStackContainer(snap, "e2e-compose", "web")
	if cacheC == nil || webC == nil {
		t.Fatalf("stack containers missing from snapshot")
	}
	if cacheC.Labels["vantage.compose"] != "true" || cacheC.Labels["vantage.restart"] != "unless-stopped" || cacheC.Labels["vantage.volumes"] != "vantage-stack-e2e-compose-cache_data" {
		t.Fatalf("unexpected cache labels: %+v", cacheC.Labels)
	}
	if webC.Labels["vantage.restart"] != "no" || webC.Labels["vantage.service"] != "web" {
		t.Fatalf("unexpected web labels: %+v", webC.Labels)
	}
	cacheIndex, webIndex := -1, -1
	for i, c := range snap.Containers {
		if c.Name == cacheC.Name {
			cacheIndex = i
		}
		if c.Name == webC.Name {
			webIndex = i
		}
	}
	if cacheIndex < 0 || webIndex < 0 || cacheIndex > webIndex {
		t.Fatalf("expected cache started before web: cache=%d web=%d", cacheIndex, webIndex)
	}
	net := findNetwork(snap, "vantage-stack-e2e-compose-default")
	if net == nil || len(net.Containers) != 2 {
		t.Fatalf("unexpected stack network: %+v", net)
	}
	volume := findVolume(snap, "vantage-stack-e2e-compose-cache_data")
	if volume == nil || !volume.InUse {
		t.Fatalf("unexpected stack volume: %+v", volume)
	}
	// Stack containers must not be counted as installed App Center apps.
	center := NewAppCenter(backend, CenterConfig{Mode: "demo"})
	centerData, _ := center.GetCenter(ctx)
	if len(centerData.Installed) != 3 {
		t.Fatalf("stack containers must not appear as installed apps: %d", len(centerData.Installed))
	}

	if _, err := svc.Deploy(ctx, DeployInput{Name: "e2e-compose", ComposeYAML: e2eStackYAML}); appErr(t, err).Code != "STACK_EXISTS" {
		t.Fatalf("expected STACK_EXISTS on duplicate deploy")
	}
	list, err := svc.List(ctx)
	if err != nil || len(list.Stacks) != 1 || list.Mode != "demo" || list.Stacks[0].Name != "e2e-compose" || !list.Engine.Simulated {
		t.Fatalf("unexpected list: %+v err=%v", list, err)
	}

	stopped, err := svc.Lifecycle(ctx, "e2e-compose", "stop")
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if stopped.Status != "stopped" || stopped.RunningCount != 0 || stopped.TotalCount != 2 || stopped.Services[0].State != "exited" || stopped.Services[1].State != "exited" {
		t.Fatalf("unexpected stopped stack: %+v", stopped)
	}
	started, err := svc.Lifecycle(ctx, "e2e-compose", "start")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if started.Status != "running" || started.RunningCount != 2 || started.Services[0].Health != "healthy" {
		t.Fatalf("unexpected started stack: %+v", started)
	}
	restarted, err := svc.Lifecycle(ctx, "e2e-compose", "restart")
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if restarted.Status != "running" || restarted.RunningCount != 2 {
		t.Fatalf("unexpected restarted stack: %+v", restarted)
	}
	snap = snapForStacks(t, backend)
	if c := findStackContainer(snap, "e2e-compose", "cache"); c == nil || c.RestartCount == nil || *c.RestartCount != 1 {
		t.Fatalf("expected restarted cache container: %+v", c)
	}
	oldCacheID, oldWebID := *cache.ContainerID, *web.ContainerID

	// Invalid redeploy must leave the running stack untouched.
	_, err = svc.Redeploy(ctx, "e2e-compose", RedeployInput{ComposeYAML: "services:\n  web:\n    image: nginx:1.27-alpine\n    privileged: true\n"})
	if e := appErr(t, err); e.Code != "COMPOSE_INVALID" {
		t.Fatalf("expected COMPOSE_INVALID for invalid redeploy: %+v", e)
	}
	unchanged, _ := svc.Get(ctx, "e2e-compose")
	if unchanged.Status != "running" || *unchanged.Services[0].ContainerID != oldCacheID || unchanged.LastError != nil {
		t.Fatalf("invalid redeploy must not touch running stack: %+v", unchanged)
	}

	// Redeploy onto a new host port.
	newYAML := strings.Replace(e2eStackYAML, "18090:80", "18091:80", 1)
	newDescription := "E2E 两服务编排 v2"
	redeployed, err := svc.Redeploy(ctx, "e2e-compose", RedeployInput{ComposeYAML: newYAML, Description: &newDescription})
	if err != nil {
		t.Fatalf("redeploy: %v", err)
	}
	if redeployed.Status != "running" || redeployed.RunningCount != 2 || redeployed.Description != newDescription || *redeployed.ComposeYAML != newYAML || redeployed.UpdatedAt < redeployed.CreatedAt {
		t.Fatalf("unexpected redeployed stack: %+v", redeployed)
	}
	if len(redeployed.Services[1].Ports) != 1 || redeployed.Services[1].Ports[0].HostPort != 18091 {
		t.Fatalf("expected port 18091 after redeploy: %+v", redeployed.Services[1].Ports)
	}
	if *redeployed.Services[0].ContainerID == oldCacheID || *redeployed.Services[1].ContainerID == oldWebID {
		t.Fatalf("redeploy should recreate containers")
	}
	snap = snapForStacks(t, backend)
	if old := findStackContainer(snap, "e2e-compose", "cache"); old == nil || old.ID == oldCacheID {
		t.Fatalf("old cache container should be replaced")
	}
	if vol := findVolume(snap, "vantage-stack-e2e-compose-cache_data"); vol == nil || !vol.InUse {
		t.Fatalf("named volume must be preserved across redeploy: %+v", vol)
	}

	// Redeploy that conflicts with an existing port records lastError and rolls back new containers.
	conflictYAML := strings.Replace(e2eStackYAML, "18090:80", "8081:80", 1)
	_, err = svc.Redeploy(ctx, "e2e-compose", RedeployInput{ComposeYAML: conflictYAML})
	if e := appErr(t, err); e.Code != "STACK_PORT_CONFLICT" {
		t.Fatalf("expected STACK_PORT_CONFLICT on redeploy: %+v", e)
	}
	failed, err := svc.Get(ctx, "e2e-compose")
	if err != nil {
		t.Fatalf("get failed stack: %v", err)
	}
	if failed.Status != "failed" || failed.LastError == nil || !strings.Contains(*failed.LastError, "8081") || failed.RunningCount != 0 {
		t.Fatalf("unexpected failed stack after redeploy conflict: %+v", failed)
	}
	snap = snapForStacks(t, backend)
	if c := findStackContainer(snap, "e2e-compose", "cache"); c != nil {
		t.Fatalf("failed redeploy must not leave containers behind: %+v", c)
	}
	// Recover by redeploying the valid YAML again.
	recovered, err := svc.Redeploy(ctx, "e2e-compose", RedeployInput{ComposeYAML: newYAML})
	if err != nil || recovered.Status != "running" || recovered.RunningCount != 2 || recovered.LastError != nil {
		t.Fatalf("unexpected recovered stack: %+v err=%v", recovered, err)
	}

	// Down keeps named volumes by default.
	down, err := svc.Down(ctx, "e2e-compose", DownInput{})
	if err != nil {
		t.Fatalf("down: %v", err)
	}
	if !down.Removed || down.Name != "e2e-compose" || down.VolumesRemoved == nil || len(down.VolumesRemoved) != 0 {
		t.Fatalf("unexpected down result: %+v", down)
	}
	if _, err := svc.Get(ctx, "e2e-compose"); appErr(t, err).Code != "STACK_NOT_FOUND" {
		t.Fatalf("expected STACK_NOT_FOUND after down")
	}
	snap = snapForStacks(t, backend)
	for _, c := range snap.Containers {
		if c.Labels["vantage.stack"] == "e2e-compose" {
			t.Fatalf("stack container survived down: %+v", c)
		}
	}
	if findNetwork(snap, "vantage-stack-e2e-compose-default") != nil {
		t.Fatalf("stack network should be removed on down")
	}
	kept := findVolume(snap, "vantage-stack-e2e-compose-cache_data")
	if kept == nil || kept.InUse {
		t.Fatalf("named volume should remain unused after down: %+v", kept)
	}

	// Deploy again on the same volumes and down with removeVolumes=true.
	again, err := svc.Deploy(ctx, DeployInput{Name: "e2e-compose", ComposeYAML: newYAML})
	if err != nil || again.Status != "running" {
		t.Fatalf("redeploy after down: %+v err=%v", again, err)
	}
	downAll, err := svc.Down(ctx, "e2e-compose", DownInput{RemoveVolumes: true})
	if err != nil {
		t.Fatalf("down removing volumes: %v", err)
	}
	if len(downAll.VolumesRemoved) != 1 || downAll.VolumesRemoved[0] != "vantage-stack-e2e-compose-cache_data" {
		t.Fatalf("unexpected volumesRemoved: %+v", downAll.VolumesRemoved)
	}
	snap = snapForStacks(t, backend)
	if findVolume(snap, "vantage-stack-e2e-compose-cache_data") != nil {
		t.Fatalf("volume should be deleted with removeVolumes=true")
	}
}

// failingBackend wraps the demo backend and fails a specific operation.
type failingBackend struct {
	*containers.DemoBackend
	failContainer string
	failErr       error
	failVolume    string
}

func (f *failingBackend) CreateAndStart(ctx context.Context, spec containers.ContainerSpec) (containers.DockerContainer, error) {
	if f.failContainer != "" && spec.Name == f.failContainer {
		return containers.DockerContainer{}, f.failErr
	}
	return f.DemoBackend.CreateAndStart(ctx, spec)
}

func (f *failingBackend) CreateVolume(ctx context.Context, name string) (containers.DockerVolume, error) {
	if f.failVolume != "" && name == f.failVolume {
		return containers.DockerVolume{}, f.failErr
	}
	return f.DemoBackend.CreateVolume(ctx, name)
}

type mapSecrets struct {
	values    map[string]string
	available bool
}

func (m *mapSecrets) Available() bool { return m.available }
func (m *mapSecrets) Has(name string) (bool, error) {
	if !m.available {
		return false, nil
	}
	_, ok := m.values[name]
	return ok, nil
}
func (m *mapSecrets) ExtractReferences(template string) ([]string, error) {
	return ExtractSecretReferences(template)
}
func (m *mapSecrets) ResolveReferences(template string) (string, error) {
	if !m.available {
		return "", model.NewAppError(503, "SECRET_VAULT_UNAVAILABLE", secretVaultUnavailable)
	}
	refs, err := ExtractSecretReferences(template)
	if err != nil {
		return "", err
	}
	out := template
	for _, name := range refs {
		value, ok := m.values[name]
		if !ok {
			return "", model.NewAppError(400, "SECRET_NOT_FOUND", fmt.Sprintf("密钥库中不存在引用的密钥 %s。", name))
		}
		out = strings.ReplaceAll(out, "${SECRET:"+name+"}", value)
	}
	return out, nil
}

func TestDeployRollbackScrubsSecretsAndKeepsFailedDefinition(t *testing.T) {
	backend := &failingBackend{DemoBackend: containers.NewDemoBackend()}
	secret := "SuperSecretValue-123!"
	secrets := &mapSecrets{available: true, values: map[string]string{"db_password": secret, "redis_pass": "another-secret"}}
	svc, err := NewStacksService(backend, StackOptions{Mode: "demo", Secrets: secrets})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()
	yaml := `services:
  cache:
    image: redis:7-alpine
    environment:
      DB_PASSWORD: ${SECRET:db_password}
    volumes:
      - cache_data:/data
  web:
    image: nginx:1.27-alpine
    environment:
      REDIS_PASSWORD: ${SECRET:redis_pass}
    depends_on:
      - cache
    ports:
      - "18100:80"
volumes:
  cache_data: {}
`
	validate := svc.Validate(ValidateInput{Name: "rollback-stack", ComposeYAML: yaml})
	if !validate.Valid || strings.Join(validate.SecretRefs, ",") != "db_password,redis_pass" || len(validate.Warnings) != 0 {
		t.Fatalf("unexpected validation with vault: %+v", validate)
	}
	backend.failContainer = "vantage-stack-rollback-stack-web"
	backend.failErr = errors.New("engine exploded while handling " + secret)
	_, err = svc.Deploy(ctx, DeployInput{Name: "rollback-stack", ComposeYAML: yaml})
	e := appErr(t, err)
	if e.Status != 502 || e.Code != "STACK_DEPLOY_FAILED" || strings.Contains(e.Message, secret) || !strings.Contains(e.Message, "<redacted-secret>") || !strings.Contains(e.Message, "已回滚本次创建的容器与资源") {
		t.Fatalf("unexpected rolled-back error: %+v", e)
	}
	snap := snapForStacks(t, backend)
	if c := findStackContainer(snap, "rollback-stack", "cache"); c != nil {
		t.Fatalf("rolled-back cache container should be removed: %+v", c)
	}
	if findNetwork(snap, "vantage-stack-rollback-stack-default") != nil {
		t.Fatalf("rolled-back network should be removed")
	}
	if findVolume(snap, "vantage-stack-rollback-stack-cache_data") != nil {
		t.Fatalf("rolled-back volume should be removed")
	}
	list, _ := svc.List(ctx)
	if len(list.Stacks) != 1 || list.Stacks[0].Name != "rollback-stack" || list.Stacks[0].Status != "failed" || list.Stacks[0].LastError == nil {
		t.Fatalf("failed definition should be kept: %+v", list.Stacks)
	}
	if strings.Contains(*list.Stacks[0].LastError, secret) || !strings.Contains(*list.Stacks[0].LastError, "<redacted-secret>") {
		t.Fatalf("stored lastError must be scrubbed: %q", *list.Stacks[0].LastError)
	}
	if strings.Contains(strings.Join(svc.SecretReferences()["db_password"], ","), "rollback-stack") == false {
		t.Fatalf("secret references should still report the stored definition")
	}
	// AppError from the engine keeps its status/code with scrubbed message.
	backend.failContainer = "vantage-stack-rollback-apperr-web"
	backend.failErr = model.NewAppError(409, "DOCKER_CONFLICT", "冲突值="+secret)
	_, err = svc.Deploy(ctx, DeployInput{Name: "rollback-apperr", ComposeYAML: strings.Replace(yaml, "18100", "18101", 1)})
	e = appErr(t, err)
	if e.Status != 409 || e.Code != "DOCKER_CONFLICT" || strings.Contains(e.Message, secret) || !strings.Contains(e.Message, "<redacted-secret>") {
		t.Fatalf("unexpected app error scrubbing: %+v", e)
	}
	if findStackContainer(snapForStacks(t, backend), "rollback-apperr", "cache") != nil {
		t.Fatalf("app-error rollback left cache container")
	}
	// Volume failures roll back the already-created network and record the failed stack.
	backend.failContainer = ""
	backend.failErr = errors.New("volume backend down")
	backend.failVolume = "vantage-stack-rollback-vol-cache_data"
	_, err = svc.Deploy(ctx, DeployInput{Name: "rollback-vol", ComposeYAML: strings.Replace(strings.Replace(yaml, "18100", "18102", 1), "rollback-stack", "rollback-vol", 1)})
	// YAML still declares cache_data; only the volume name matters for this test.
	e = appErr(t, err)
	if e.Code != "STACK_DEPLOY_FAILED" {
		t.Fatalf("expected STACK_DEPLOY_FAILED for volume failure: %+v", e)
	}
	if findNetwork(snapForStacks(t, backend), "vantage-stack-rollback-vol-default") != nil {
		t.Fatalf("network should be rolled back after volume failure")
	}
	// Down cleans up a failed definition.
	down, err := svc.Down(ctx, "rollback-stack", DownInput{})
	if err != nil || !down.Removed {
		t.Fatalf("down failed stack: %+v err=%v", down, err)
	}
}

func TestSecretsResolutionEncryptionAndVaultUsage(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cipher, err := NewComposeCipher(key)
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	kv := NewMemoryKV()
	secretValue := "S3cret-Password-Value!"
	secrets := &mapSecrets{available: true, values: map[string]string{"db_password": secretValue, "redis_pass": "Redis-Secret-42"}}
	backend := containers.NewDemoBackend()
	svc, err := NewStacksService(backend, StackOptions{Mode: "demo", Store: kv, Cipher: cipher, Secrets: secrets})
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	ctx := context.Background()
	yaml := `services:
  redis:
    image: redis:7-alpine
    ports:
      - "16379:6379"
    environment:
      REDIS_PASSWORD: ${SECRET:redis_pass}
      TZ: Asia/Shanghai
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 3s
      retries: 3
volumes:
  redis_data: {}
`
	validate := svc.Validate(ValidateInput{Name: "secret-stack", ComposeYAML: yaml})
	if !validate.Valid || strings.Join(validate.SecretRefs, ",") != "redis_pass" || len(validate.Warnings) != 0 {
		t.Fatalf("unexpected validation: %+v", validate)
	}
	if names := svc.NamesUsingSecret("redis_pass"); len(names) != 0 {
		t.Fatalf("secret should not be referenced before deploy: %+v", names)
	}
	deployed, err := svc.Deploy(ctx, DeployInput{Name: "secret-stack", ComposeYAML: yaml})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if deployed.Status != "running" || deployed.RunningCount != 1 || deployed.Services[0].Health != "healthy" || deployed.Services[0].Ports[0].HostPort != 16379 {
		t.Fatalf("unexpected deployed secret stack: %+v", deployed)
	}
	if names := svc.NamesUsingSecret("redis_pass"); strings.Join(names, ",") != "secret-stack" {
		t.Fatalf("unexpected secret usage: %+v", names)
	}
	if names := svc.NamesUsingSecret("db_password"); len(names) != 0 {
		t.Fatalf("unused secret should have no stack references: %+v", names)
	}
	if names := svc.NamesUsingSecret("Bad-Name"); len(names) != 0 {
		t.Fatalf("invalid secret names must return empty usage")
	}
	refs := svc.SecretReferences()
	if strings.Join(refs["redis_pass"], ",") != "secret-stack" || len(refs) != 1 {
		t.Fatalf("unexpected secretReferences: %+v", refs)
	}

	rawKV, ok, _ := kv.Get(stacksKVKey)
	if !ok || !strings.Contains(rawKV, `"composeYaml":"enc:v1:`) || !strings.Contains(rawKV, `"name":"secret-stack"`) {
		t.Fatalf("expected encrypted definition at rest, got: %s", rawKV)
	}
	for _, leaked := range []string{secretValue, "Redis-Secret-42", "redis:7-alpine", "REDIS_PASSWORD", "Asia/Shanghai"} {
		if strings.Contains(rawKV, leaked) {
			t.Fatalf("persisted KV leaked plaintext %q: %s", leaked, rawKV)
		}
	}
	var persisted []struct {
		Name        string `json:"name"`
		ComposeYAML string `json:"composeYaml"`
	}
	if err := json.Unmarshal([]byte(rawKV), &persisted); err != nil || len(persisted) != 1 {
		t.Fatalf("unexpected persisted JSON: %v", err)
	}
	decrypted, err := cipher.Decrypt(persisted[0].ComposeYAML)
	if err != nil || decrypted != yaml {
		t.Fatalf("cipher round-trip failed: %v", err)
	}

	// Reload from the same KV with the correct key.
	reloaded, err := NewStacksService(backend, StackOptions{Mode: "demo", Store: kv, Cipher: cipher, Secrets: secrets})
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	loadedStack, err := reloaded.Get(ctx, "secret-stack")
	if err != nil || loadedStack.Status != "running" || loadedStack.ComposeYAML == nil || *loadedStack.ComposeYAML != yaml || strings.Join(reloaded.NamesUsingSecret("redis_pass"), ",") != "secret-stack" {
		t.Fatalf("unexpected reloaded stack: %+v err=%v", loadedStack, err)
	}

	// Wrong key and missing key must fail loudly at construction.
	wrongKey := make([]byte, 32)
	wrongCipher, _ := NewComposeCipher(wrongKey)
	if _, err := NewStacksService(backend, StackOptions{Mode: "demo", Store: kv, Cipher: wrongCipher}); err == nil || !strings.Contains(err.Error(), "无法解密") {
		t.Fatalf("expected decryption failure with wrong key, got %v", err)
	}
	if _, err := NewStacksService(backend, StackOptions{Mode: "demo", Store: kv}); err == nil || !strings.Contains(err.Error(), "未配置 VANTAGE_DATA_KEY") {
		t.Fatalf("expected missing-key failure, got %v", err)
	}

	// Resolved placeholder passwords are rejected without echoing the value.
	placeholderSecrets := &mapSecrets{available: true, values: map[string]string{"redis_pass": "change-this-redis-password"}}
	placeholderSvc, _ := NewStacksService(containers.NewDemoBackend(), StackOptions{Mode: "demo", Secrets: placeholderSecrets})
	_, err = placeholderSvc.Deploy(ctx, DeployInput{Name: "placeholder-stack", ComposeYAML: yaml})
	e := appErr(t, err)
	if e.Status != 400 || e.Code != "VALIDATION_ERROR" || !strings.Contains(e.Message, "经密钥库解析后仍包含示例占位密码") || strings.Contains(e.Message, "change-this-redis-password") {
		t.Fatalf("unexpected resolved-placeholder error: %+v", e)
	}
	if list, _ := placeholderSvc.List(ctx); len(list.Stacks) != 0 {
		t.Fatalf("placeholder stack must not be stored")
	}

	// Missing vault entries fail before any resource is created.
	missing := &mapSecrets{available: true, values: map[string]string{}}
	missingSvc, _ := NewStacksService(containers.NewDemoBackend(), StackOptions{Mode: "demo", Secrets: missing})
	v := missingSvc.Validate(ValidateInput{Name: "secret-stack", ComposeYAML: yaml})
	if !v.Valid || len(v.Warnings) != 1 || !strings.Contains(v.Warnings[0], "尚未在密钥库中定义") {
		t.Fatalf("expected undefined-secret warning: %+v", v)
	}
	_, err = missingSvc.Deploy(ctx, DeployInput{Name: "secret-stack", ComposeYAML: yaml})
	if e := appErr(t, err); e.Code != "SECRET_NOT_FOUND" {
		t.Fatalf("expected SECRET_NOT_FOUND: %+v", e)
	}
	if list, _ := missingSvc.List(ctx); len(list.Stacks) != 0 {
		t.Fatalf("failed secret resolution must not store the stack")
	}

	// No resolver configured behaves like an unavailable vault.
	noVaultSvc, _ := NewStacksService(containers.NewDemoBackend(), StackOptions{Mode: "demo"})
	if _, err := noVaultSvc.Deploy(ctx, DeployInput{Name: "secret-stack", ComposeYAML: yaml}); appErr(t, err).Status != 503 {
		t.Fatalf("expected 503 vault-unavailable on deploy, got %v", err)
	}
}

func TestPersistencePlaintextCompatAndConcurrency(t *testing.T) {
	kv := NewMemoryKV()
	legacy := `[{"name":"legacy","description":"legacy stack","composeYaml":"services:\n  cache:\n    image: redis:7-alpine\n    ports:\n      - \"18200:6379\"\n","createdAt":1,"updatedAt":2,"lastError":null},{"name":"Bad","composeYaml":"x"},{"name":"missing-fields","composeYaml":"x","createdAt":1}]`
	_ = kv.Set(stacksKVKey, legacy)
	backend := containers.NewDemoBackend()
	svc, err := NewStacksService(backend, StackOptions{Mode: "demo", Store: kv})
	if err != nil {
		t.Fatalf("load legacy: %v", err)
	}
	ctx := context.Background()
	list, _ := svc.List(ctx)
	if len(list.Stacks) != 1 || list.Stacks[0].Name != "legacy" || list.Stacks[0].Description != "legacy stack" || list.Stacks[0].CreatedAt != 1 || list.Stacks[0].UpdatedAt != 2 {
		t.Fatalf("unexpected legacy stack list: %+v", list.Stacks)
	}
	if list.Stacks[0].Status != "failed" || len(list.Stacks[0].Services) != 1 || list.Stacks[0].Services[0].State != "missing" || list.Stacks[0].Services[0].StatusText != "容器不存在" {
		t.Fatalf("missing containers should derive failed/missing status: %+v", list.Stacks[0])
	}
	if len(list.Stacks[0].Services[0].Ports) != 1 || list.Stacks[0].Services[0].Ports[0].HostPort != 18200 || *list.Stacks[0].Services[0].Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("missing container ports should come from YAML: %+v", list.Stacks[0].Services[0].Ports)
	}
	// Plaintext KV (no cipher) stores YAML as-is on save, like the Node backend without a key.
	if err := kv.Set(stacksKVKey, `[]`); err != nil {
		t.Fatalf("reset kv: %v", err)
	}
	fresh, _ := NewStacksService(backend, StackOptions{Mode: "demo", Store: kv})
	concurrentYAML := strings.Replace(e2eStackYAML, "18090:80", "18210:80", 1)
	var wg sync.WaitGroup
	results := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			_, err := fresh.Deploy(ctx, DeployInput{Name: "race-stack", ComposeYAML: concurrentYAML})
			results[index] = err
		}(i)
	}
	wg.Wait()
	successes, conflicts := 0, 0
	for _, err := range results {
		if err == nil {
			successes++
			continue
		}
		var appErrValue *model.AppError
		if errors.As(err, &appErrValue) && appErrValue.Code == "STACK_EXISTS" {
			conflicts++
			continue
		}
		t.Fatalf("unexpected concurrent deploy error: %v", err)
	}
	if successes != 1 || conflicts != 3 {
		t.Fatalf("expected exactly one successful concurrent deploy, got success=%d conflict=%d", successes, conflicts)
	}
	rawKV, _, _ := kv.Get(stacksKVKey)
	if !strings.Contains(rawKV, "redis:7-alpine") {
		t.Fatalf("plaintext KV without cipher should contain YAML: %s", rawKV)
	}
	race, err := fresh.Get(ctx, "race-stack")
	if err != nil || race.Status != "running" || race.RunningCount != 2 {
		t.Fatalf("unexpected race stack: %+v err=%v", race, err)
	}
}

func TestStackLifecycleErrorsAndGuards(t *testing.T) {
	svc, backend := newTestStacks(t, StackOptions{})
	ctx := context.Background()
	if _, err := svc.Get(ctx, "missing"); appErr(t, err).Code != "STACK_NOT_FOUND" {
		t.Fatalf("expected STACK_NOT_FOUND")
	}
	if _, err := svc.Lifecycle(ctx, "missing", "start"); appErr(t, err).Status != 404 {
		t.Fatalf("expected 404 lifecycle on missing stack")
	}
	if _, err := svc.Down(ctx, "missing", DownInput{}); appErr(t, err).Status != 404 {
		t.Fatalf("expected 404 down on missing stack")
	}
	if _, err := svc.Deploy(ctx, DeployInput{Name: "x", ComposeYAML: e2eStackYAML}); appErr(t, err).Code != "COMPOSE_INVALID" {
		t.Fatalf("expected COMPOSE_INVALID for short stack name")
	}
	if _, err := svc.Deploy(ctx, DeployInput{Name: "long-desc", Description: strings.Repeat("长", 161), ComposeYAML: e2eStackYAML}); appErr(t, err).Code != "VALIDATION_ERROR" {
		t.Fatalf("expected description length validation")
	}
	yaml := strings.Replace(e2eStackYAML, "18090:80", "18220:80", 1)
	stack, err := svc.Deploy(ctx, DeployInput{Name: "guard-stack", ComposeYAML: yaml})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if _, err := svc.Lifecycle(ctx, "guard-stack", "bogus"); appErr(t, err).Code != "VALIDATION_ERROR" {
		t.Fatalf("expected unsupported lifecycle action error")
	}
	// Port conflict against an existing container (including stopped ones).
	conflictYAML := strings.Replace(e2eStackYAML, "18090:80", "8181:80", 1)
	_, err = svc.Deploy(ctx, DeployInput{Name: "conflict-stack", ComposeYAML: conflictYAML})
	if e := appErr(t, err); e.Code != "STACK_PORT_CONFLICT" || !strings.Contains(e.Message, "vantage-nginx-proxy") {
		t.Fatalf("expected port conflict against stopped container: %+v", e)
	}
	// Container name conflict.
	if _, err := backend.CreateAndStart(ctx, containers.ContainerSpec{Name: "vantage-stack-conflict-name-web", Image: "nginx:1.27-alpine", Ports: []containers.InstalledAppPort{}, Volumes: []containers.VolumeMount{}, Labels: map[string]string{}}); err != nil {
		t.Fatalf("seed conflicting container: %v", err)
	}
	_, err = svc.Deploy(ctx, DeployInput{Name: "conflict-name", ComposeYAML: strings.Replace(e2eStackYAML, "18090:80", "18221:80", 1)})
	if e := appErr(t, err); e.Code != "STACK_CONFLICT" {
		t.Fatalf("expected STACK_CONFLICT for container name: %+v", e)
	}
	// Remove one service container behind the orchestrator's back -> STACK_SERVICE_MISSING.
	if _, err := backend.RemoveContainer(ctx, *stack.Services[1].ContainerID, false); err != nil {
		t.Fatalf("remove web container: %v", err)
	}
	if _, err := svc.Lifecycle(ctx, "guard-stack", "start"); appErr(t, err).Code != "STACK_SERVICE_MISSING" {
		t.Fatalf("expected STACK_SERVICE_MISSING")
	}
	// Derived status shows degraded when only one of two services runs.
	degraded, err := svc.Get(ctx, "guard-stack")
	if err != nil || degraded.Status != "degraded" || degraded.RunningCount != 1 || degraded.TotalCount != 2 || degraded.Services[1].State != "missing" {
		t.Fatalf("unexpected degraded stack: %+v err=%v", degraded, err)
	}
	// Redeploy placeholder rejection leaves running stack untouched and does not remove containers.
	beforeIDs := []string{*stack.Services[0].ContainerID}
	_, err = svc.Redeploy(ctx, "guard-stack", RedeployInput{ComposeYAML: strings.Replace(yaml, "image: redis:7-alpine", "image: redis:7-alpine\n    environment:\n      REDIS_ARGS: --requirepass change-this-redis-password", 1)})
	if e := appErr(t, err); e.Code != "VALIDATION_ERROR" || !strings.Contains(e.Message, "占位密码") {
		t.Fatalf("expected redeploy placeholder rejection: %+v", e)
	}
	after, _ := svc.Get(ctx, "guard-stack")
	if *after.Services[0].ContainerID != beforeIDs[0] {
		t.Fatalf("placeholder rejection must not recreate containers")
	}
	// Cleanup.
	if _, err := svc.Down(ctx, "guard-stack", DownInput{RemoveVolumes: true}); err != nil {
		t.Fatalf("down guard-stack: %v", err)
	}
	conflictStack, err := svc.Get(ctx, "conflict-stack")
	if err != nil || conflictStack.Status != "failed" || conflictStack.LastError == nil || conflictStack.RunningCount != 0 {
		t.Fatalf("failed deploy should keep a failed definition: %+v err=%v", conflictStack, err)
	}
	if _, err := svc.Down(ctx, "conflict-stack", DownInput{}); err != nil {
		t.Fatalf("down should clean the failed definition: %v", err)
	}
	if _, err := svc.Get(ctx, "conflict-stack"); appErr(t, err).Code != "STACK_NOT_FOUND" {
		t.Fatalf("failed definition should be removed by down")
	}

	// Time-bounded check that Store errors surface from save.
	broken := &errorKV{err: errors.New("disk full")}
	_, err = NewStacksService(containers.NewDemoBackend(), StackOptions{Mode: "demo", Store: broken})
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("expected store read error, got %v", err)
	}
}

type errorKV struct{ err error }

func (e *errorKV) Get(key string) (string, bool, error) { return "", false, e.err }
func (e *errorKV) Set(key, value string) error          { return e.err }

func TestEncryptedPersistenceCipherFormat(t *testing.T) {
	key := make([]byte, 32)
	cipher, err := NewComposeCipher(key)
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	encrypted, err := cipher.Encrypt("services:\n  cache:\n    image: redis:7-alpine\n")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	parts := strings.Split(strings.TrimPrefix(encrypted, "enc:v1:"), ":")
	if !strings.HasPrefix(encrypted, "enc:v1:") || len(parts) != 3 {
		t.Fatalf("unexpected ciphertext envelope: %s", encrypted)
	}
	for _, part := range parts {
		if strings.ContainsAny(part, "+/=") {
			t.Fatalf("expected unpadded base64url components: %s", encrypted)
		}
	}
	plain, err := cipher.Decrypt(encrypted)
	if err != nil || plain != "services:\n  cache:\n    image: redis:7-alpine\n" {
		t.Fatalf("decrypt failed: %q err=%v", plain, err)
	}
	// Tampered ciphertext must fail authentication.
	tampered := encrypted[:len(encrypted)-2] + "AA"
	if tampered == encrypted {
		tampered = encrypted[:len(encrypted)-2] + "BB"
	}
	if _, err := cipher.Decrypt(tampered); err == nil {
		t.Fatalf("tampered ciphertext should fail")
	}
	if _, err := NewComposeCipher(make([]byte, 16)); err == nil {
		t.Fatalf("short keys must be rejected")
	}
	var nilCipher *ComposeCipher
	if _, err := nilCipher.Decrypt(encrypted); err == nil || !strings.Contains(err.Error(), "未配置 VANTAGE_DATA_KEY") {
		t.Fatalf("nil cipher should report missing key, got %v", err)
	}
	if !IsEncryptedValue(encrypted) || IsEncryptedValue("plain") {
		t.Fatalf("IsEncryptedValue mismatch")
	}
}
