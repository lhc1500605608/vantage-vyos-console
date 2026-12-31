package apps

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vantage/internal/containers"
)

func findManifest(t *testing.T, manifests []LoadedManifest, id string) LoadedManifest {
	t.Helper()
	for _, item := range manifests {
		if item.Manifest.ID == id {
			return item
		}
	}
	t.Fatalf("manifest %s not found", id)
	return LoadedManifest{}
}

func TestEmbeddedCatalogLoadsSevenTemplates(t *testing.T) {
	result := LoadCatalog(filepath.Join(t.TempDir(), "does-not-exist"))
	if len(result.Errors) != 0 {
		t.Fatalf("unexpected embedded catalog errors: %+v", result.Errors)
	}
	if len(result.Manifests) != 13 {
		t.Fatalf("expected 13 embedded templates, got %d", len(result.Manifests))
	}
	wantOrder := []string{"adguard-home", "beszel", "cloudflared", "ddns-go", "filebrowser", "home-assistant", "lucky", "nginx-proxy-manager", "openspeedtest", "syncthing", "tailscale", "uptime-kuma", "vaultwarden"}
	for i, want := range wantOrder {
		if result.Manifests[i].Manifest.ID != want || result.Manifests[i].Source != "builtin" {
			t.Fatalf("manifest[%d] = %s/%s, want %s/builtin", i, result.Manifests[i].Manifest.ID, result.Manifests[i].Source, want)
		}
	}
	fb := findManifest(t, result.Manifests, "filebrowser").Manifest
	if fb.Name != "File Browser" || fb.Image != "filebrowser/filebrowser:latest" || fb.Category != "storage" || fb.Icon != "folder" {
		t.Fatalf("unexpected filebrowser manifest: %+v", fb)
	}
	if strings.Join(fb.Command, " ") != "-p 8080" {
		t.Fatalf("unexpected filebrowser command: %+v", fb.Command)
	}
	if len(fb.Ports) != 1 || fb.Ports[0].Name != "web" || fb.Ports[0].HostPort != 8082 || fb.Ports[0].ContainerPort != 8080 || fb.Ports[0].Protocol != "tcp" {
		t.Fatalf("unexpected filebrowser ports: %+v", fb.Ports)
	}
	if len(fb.Volumes) != 2 || fb.Volumes[0].Name != "data" || fb.Volumes[0].ContainerPath != "/srv" || fb.Volumes[1].Name != "database" {
		t.Fatalf("unexpected filebrowser volumes: %+v", fb.Volumes)
	}
	if len(fb.Env) != 1 || fb.Env[0].Key != "TZ" || fb.Env[0].Default == nil || *fb.Env[0].Default != "Asia/Shanghai" {
		t.Fatalf("unexpected filebrowser env: %+v", fb.Env)
	}
	if fb.Web == nil || fb.Web.Port != "web" || fb.MinMemoryMB == nil || *fb.MinMemoryMB != 64 || len(fb.Notes) != 3 {
		t.Fatalf("unexpected filebrowser web/memory/notes: %+v", fb)
	}
	ts := findManifest(t, result.Manifests, "tailscale").Manifest
	if len(ts.Ports) != 0 || ts.Web != nil || len(ts.Env) != 5 {
		t.Fatalf("unexpected tailscale manifest shape: %+v", ts)
	}
	var authKey *containers.AppEnvField
	for i := range ts.Env {
		if ts.Env[i].Key == "TS_AUTHKEY" {
			authKey = &ts.Env[i]
		}
	}
	if authKey == nil || authKey.Type != "password" || authKey.Required == nil || !*authKey.Required {
		t.Fatalf("tailscale TS_AUTHKEY must be required password: %+v", authKey)
	}
	// Round-trip JSON: optional fields stay omitted, required arrays stay arrays.
	raw, err := json.Marshal(ts)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), `"command"`) || strings.Contains(string(raw), `"web"`) {
		t.Fatalf("unexpected optional fields in tailscale JSON: %s", raw)
	}
	if !strings.Contains(string(raw), `"ports":[]`) || !strings.Contains(string(raw), `"volumes":[`) {
		t.Fatalf("expected non-null arrays in manifest JSON: %s", raw)
	}
}

const validLocalManifest = `{
  "schemaVersion": 1,
  "id": "demo-app",
  "name": "Demo App",
  "version": "1.2.3",
  "description": "Local demo manifest",
  "category": "utility",
  "icon": "box",
  "image": "nginx:1.27-alpine",
  "website": "https://example.com/app",
  "tags": ["demo", "local"],
  "ports": [
    { "name": "web", "label": "Web UI", "containerPort": 80, "protocol": "tcp", "hostPort": 9080 }
  ],
  "volumes": [
    { "name": "data", "label": "Data", "containerPath": "/data", "description": "persistent data" }
  ],
  "env": [
    { "key": "MODE", "label": "Mode", "type": "select", "default": "fast", "options": [{"label": "Fast", "value": "fast"}, {"label": "Slow", "value": "slow"}] },
    { "key": "API_TOKEN", "label": "API Token", "type": "password", "required": true },
    { "key": "COUNT", "label": "Count", "type": "number", "default": "3" },
    { "key": "DEBUG", "label": "Debug", "type": "boolean", "default": "false" }
  ],
  "web": { "port": "web", "path": "/ui" },
  "minMemoryMB": 32,
  "notes": ["local test manifest"]
}`

func writePlugin(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write plugin %s: %v", name, err)
	}
}

func TestLocalCatalogScanOverridesAndErrors(t *testing.T) {
	dir := t.TempDir()
	writePlugin(t, dir, "demo-app.vapp.json", validLocalManifest)
	writePlugin(t, dir, "broken.vapp.json", "{ not json")
	writePlugin(t, dir, "evil.vapp.json", strings.Replace(validLocalManifest, `"id": "demo-app"`, `"id": "evil-app", "privileged": true`, 1))
	writePlugin(t, dir, "zz-duplicate.vapp.json", strings.Replace(validLocalManifest, `"id": "demo-app"`, `"id": "demo-app"`, 1))
	override := strings.Replace(validLocalManifest, `"id": "demo-app"`, `"id": "uptime-kuma"`, 1)
	override = strings.Replace(override, `"name": "Demo App"`, `"name": "Uptime Kuma Custom"`, 1)
	override = strings.Replace(override, `"image": "nginx:1.27-alpine"`, `"image": "louislam/uptime-kuma:1"`, 1)
	writePlugin(t, dir, "uptime-kuma.vapp.json", override)
	writePlugin(t, dir, "ignored.txt", "not a manifest")

	result := LoadCatalog(dir)
	if len(result.Manifests) != 14 {
		t.Fatalf("expected 14 manifests (13 embedded + 1 local), got %d", len(result.Manifests))
	}
	demo := findManifest(t, result.Manifests, "demo-app")
	if demo.Source != "local" || demo.File != "demo-app.vapp.json" {
		t.Fatalf("unexpected local manifest provenance: %+v", demo)
	}
	if demo.Manifest.Web == nil || demo.Manifest.Web.Path != "/ui" || len(demo.Manifest.Env) != 4 || demo.Manifest.Env[0].Options[1].Value != "slow" {
		t.Fatalf("unexpected parsed local manifest: %+v", demo.Manifest)
	}
	if demo.Manifest.MinMemoryMB == nil || *demo.Manifest.MinMemoryMB != 32 || demo.Manifest.Volumes[0].Description != "persistent data" {
		t.Fatalf("unexpected optional fields: %+v", demo.Manifest)
	}
	overrideManifest := findManifest(t, result.Manifests, "uptime-kuma")
	if overrideManifest.Manifest.Name != "Uptime Kuma Custom" || overrideManifest.Source != "builtin" || overrideManifest.File != "uptime-kuma.vapp.json" {
		t.Fatalf("disk copy should override embedded builtin: %+v", overrideManifest)
	}
	if result.Manifests[4].Manifest.ID != "filebrowser" || len(result.Manifests[4].Manifest.Volumes) != 2 {
		t.Fatalf("embedded catalog order should be preserved on override: %s", result.Manifests[4].Manifest.ID)
	}
	errorFiles := map[string]string{}
	for _, item := range result.Errors {
		errorFiles[item.File] = item.Message
	}
	if len(result.Errors) != 3 {
		t.Fatalf("expected 3 plugin errors, got %+v", result.Errors)
	}
	if _, ok := errorFiles["broken.vapp.json"]; !ok {
		t.Fatalf("expected broken json error: %+v", errorFiles)
	}
	if message, ok := errorFiles["evil.vapp.json"]; !ok || !strings.Contains(message, "不支持的字段") {
		t.Fatalf("expected unknown-field rejection: %+v", errorFiles)
	}
	if message, ok := errorFiles["zz-duplicate.vapp.json"]; !ok || !strings.Contains(message, "冲突") {
		t.Fatalf("expected duplicate id error: %+v", errorFiles)
	}
}

func TestManifestSchemaStrictness(t *testing.T) {
	base := map[string]any{}
	if err := json.Unmarshal([]byte(validLocalManifest), &base); err != nil {
		t.Fatalf("unmarshal base: %v", err)
	}
	clone := func() map[string]any {
		raw, _ := json.Marshal(base)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	marshal := func(value map[string]any) string {
		raw, _ := json.Marshal(value)
		return string(raw)
	}
	cases := []struct {
		name     string
		mutate   func(m map[string]any)
		contains string
	}{
		{"schema version", func(m map[string]any) { m["schemaVersion"] = 2 }, "schemaVersion"},
		{"unknown top-level", func(m map[string]any) { m["privileged"] = true }, "不支持的字段"},
		{"bad id", func(m map[string]any) { m["id"] = "Bad_ID" }, "id"},
		{"unknown icon", func(m map[string]any) { m["icon"] = "rocket" }, "icon"},
		{"bad category", func(m map[string]any) { m["category"] = "games" }, "category"},
		{"shell image", func(m map[string]any) { m["image"] = "nginx:latest; rm -rf /" }, "镜像引用格式无效"},
		{"empty command", func(m map[string]any) { m["command"] = []any{} }, "command"},
		{"http website", func(m map[string]any) { m["website"] = "http://example.com" }, "https://"},
		{"too many tags", func(m map[string]any) {
			tags := make([]any, 11)
			for i := range tags {
				tags[i] = "t"
			}
			m["tags"] = tags
		}, "tags"},
		{"port name duplicate", func(m map[string]any) {
			m["ports"] = []any{
				map[string]any{"name": "web", "label": "a", "containerPort": 80, "protocol": "tcp", "hostPort": 9080},
				map[string]any{"name": "web", "label": "b", "containerPort": 81, "protocol": "tcp", "hostPort": 9081},
			}
		}, "端口名重复"},
		{"port overflow", func(m map[string]any) {
			m["ports"] = []any{map[string]any{"name": "web", "label": "a", "containerPort": 70000, "protocol": "tcp", "hostPort": 9080}}
		}, "端口号"},
		{"unknown port field", func(m map[string]any) {
			m["ports"] = []any{map[string]any{"name": "web", "label": "a", "containerPort": 80, "protocol": "tcp", "hostPort": 9080, "hostIp": "0.0.0.0"}}
		}, "不支持的字段"},
		{"path traversal", func(m map[string]any) {
			m["volumes"] = []any{map[string]any{"name": "data", "label": "Data", "containerPath": "/data/../etc"}}
		}, "挂载路径"},
		{"relative path", func(m map[string]any) {
			m["volumes"] = []any{map[string]any{"name": "data", "label": "Data", "containerPath": "data"}}
		}, "挂载路径"},
		{"env key lowercase", func(m map[string]any) {
			m["env"] = []any{map[string]any{"key": "lower", "label": "x", "type": "text"}}
		}, "环境变量名"},
		{"env type unknown", func(m map[string]any) {
			m["env"] = []any{map[string]any{"key": "GOOD", "label": "x", "type": "file"}}
		}, "type 无效"},
		{"select without options", func(m map[string]any) {
			m["env"] = []any{map[string]any{"key": "MODE", "label": "Mode", "type": "select"}}
		}, "未定义 options"},
		{"select default outside options", func(m map[string]any) {
			m["env"] = []any{map[string]any{"key": "MODE", "label": "Mode", "type": "select", "default": "x", "options": []any{map[string]any{"label": "Fast", "value": "fast"}}}}
		}, "默认值不在 options 中"},
		{"boolean default", func(m map[string]any) {
			m["env"] = []any{map[string]any{"key": "DEBUG", "label": "Debug", "type": "boolean", "default": "yes"}}
		}, "布尔默认值"},
		{"number default", func(m map[string]any) {
			m["env"] = []any{map[string]any{"key": "COUNT", "label": "Count", "type": "number", "default": "abc"}}
		}, "默认值必须是数字"},
		{"duplicate env key", func(m map[string]any) {
			m["env"] = []any{
				map[string]any{"key": "MODE", "label": "a", "type": "text"},
				map[string]any{"key": "MODE", "label": "b", "type": "text"},
			}
		}, "环境变量重复"},
		{"web port missing", func(m map[string]any) { m["web"] = map[string]any{"port": "admin"} }, "web.port 必须引用"},
		{"web path traversal", func(m map[string]any) { m["web"] = map[string]any{"port": "web", "path": "/ui/../secret"} }, "web.path"},
		{"min memory", func(m map[string]any) { m["minMemoryMB"] = 8 }, "minMemoryMB"},
		{"too many notes", func(m map[string]any) {
			notes := make([]any, 9)
			for i := range notes {
				notes[i] = "note"
			}
			m["notes"] = notes
		}, "notes"},
		{"missing tags", func(m map[string]any) { delete(m, "tags") }, "缺少必填字段 tags"},
		{"null ports", func(m map[string]any) { m["ports"] = nil }, "缺少必填字段 ports"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value := clone()
			tc.mutate(value)
			_, err := parseAppManifest([]byte(marshal(value)))
			if err == nil {
				t.Fatalf("expected manifest to be rejected (%s)", tc.contains)
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.contains)
			}
		})
	}
	if manifest, err := parseAppManifest([]byte(validLocalManifest)); err != nil || manifest.ID != "demo-app" {
		t.Fatalf("valid manifest should parse: %+v err=%v", manifest, err)
	}
}
