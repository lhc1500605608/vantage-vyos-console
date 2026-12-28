package compose

import (
	"errors"
	"strings"
	"testing"

	"vantage/internal/model"
)

func mustFail(t *testing.T, yamlText, name string, contains string) {
	t.Helper()
	_, err := Parse(yamlText, name)
	if err == nil {
		t.Fatalf("expected parse to fail (want %q)", contains)
	}
	var appErr *model.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *model.AppError, got %T", err)
	}
	if appErr.Status != 400 || appErr.Code != "COMPOSE_INVALID" {
		t.Fatalf("unexpected error shape: %+v", appErr)
	}
	if contains != "" && !strings.Contains(appErr.Message, contains) {
		t.Fatalf("error %q does not contain %q", appErr.Message, contains)
	}
}

const e2eCompose = `services:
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

func TestParseE2ECompose(t *testing.T) {
	parsed, err := Parse(e2eCompose, "e2e-compose")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.Name != "e2e-compose" || len(parsed.Services) != 2 {
		t.Fatalf("unexpected parsed stack: %+v", parsed)
	}
	cache, web := parsed.Services[0], parsed.Services[1]
	if cache.Name != "cache" || cache.Image != "redis:7-alpine" || cache.Restart != "unless-stopped" {
		t.Fatalf("unexpected cache service: %+v", cache)
	}
	if cache.Healthcheck == nil || len(cache.Healthcheck.Test) != 3 || cache.Healthcheck.Test[0] != "CMD" || cache.Healthcheck.IntervalMs != 10000 || cache.Healthcheck.TimeoutMs != 3000 || cache.Healthcheck.Retries != 3 {
		t.Fatalf("unexpected cache healthcheck: %+v", cache.Healthcheck)
	}
	if cache.Healthcheck.StartPeriodMs == nil || *cache.Healthcheck.StartPeriodMs != 0 {
		t.Fatalf("expected default start period 0: %+v", cache.Healthcheck.StartPeriodMs)
	}
	if len(cache.Volumes) != 1 || cache.Volumes[0].Source != "cache_data" || cache.Volumes[0].Target != "/data" {
		t.Fatalf("unexpected cache volumes: %+v", cache.Volumes)
	}
	if len(cache.Networks) != 1 || cache.Networks[0] != "default" {
		t.Fatalf("unexpected cache networks: %+v", cache.Networks)
	}
	if web.Name != "web" || web.Image != "nginx:1.27-alpine" || len(web.DependsOn) != 1 || web.DependsOn[0] != "cache" {
		t.Fatalf("unexpected web service: %+v", web)
	}
	if len(web.Ports) != 1 || web.Ports[0].HostIP != "127.0.0.1" || web.Ports[0].HostPort != 18090 || web.Ports[0].ContainerPort != 80 || web.Ports[0].Protocol != "tcp" {
		t.Fatalf("expected implicit loopback binding, got %+v", web.Ports)
	}
	if len(parsed.Networks) != 1 || parsed.Networks[0].Name != "default" || parsed.Networks[0].Internal {
		t.Fatalf("unexpected networks: %+v", parsed.Networks)
	}
	if len(parsed.Volumes) != 1 || parsed.Volumes[0] != "cache_data" {
		t.Fatalf("unexpected volumes: %+v", parsed.Volumes)
	}
	if len(parsed.Warnings) != 0 {
		t.Fatalf("expected no warnings, got %+v", parsed.Warnings)
	}
	summary := Summary(parsed, nil)
	if !summary.Valid || summary.Name == nil || *summary.Name != "e2e-compose" || summary.Error != nil {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.Services) != 2 || summary.Services[0].Name != "cache" || !summary.Services[0].HasHealthcheck || summary.Services[1].Ports != 1 || summary.Services[1].HasHealthcheck {
		t.Fatalf("unexpected service summary: %+v", summary.Services)
	}
	if len(summary.Networks) != 1 || summary.Networks[0] != "default" || len(summary.Volumes) != 1 || summary.SecretRefs == nil || len(summary.SecretRefs) != 0 {
		t.Fatalf("unexpected summary lists: %+v", summary)
	}
}

func TestWarningsAndOrdering(t *testing.T) {
	yamlText := `version: "3.9"
name: ignored-name
services:
  web:
    image: nginx:1.27-alpine
    depends_on:
      - api
    ports:
      - "0.0.0.0:8080:80"
    networks:
      - front
    environment:
      TZ: Asia/Shanghai
  api:
    image: redis:7-alpine
    restart: always
    command: redis-server --appendonly yes
    entrypoint: ["/bin/sh", "-c"]
    volumes:
      - api_data:/data
    networks:
      front: {}
      back:
    labels:
      - com.example.role=api
      - com.example.flag=true
networks:
  front:
    driver: bridge
  back:
    internal: true
`
	parsed, err := Parse(yamlText, "ordered-stack")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.Services) != 2 || parsed.Services[0].Name != "api" || parsed.Services[1].Name != "web" {
		t.Fatalf("expected topological order api,web; got %+v", []string{parsed.Services[0].Name, parsed.Services[1].Name})
	}
	apiSvc := parsed.Services[0]
	if apiSvc.Restart != "always" || len(apiSvc.Command) != 3 || apiSvc.Command[0] != "/bin/sh" || apiSvc.Command[1] != "-c" {
		t.Fatalf("unexpected api command/restart: %+v", apiSvc)
	}
	if len(apiSvc.Entrypoint) != 2 || apiSvc.Entrypoint[0] != "/bin/sh" {
		t.Fatalf("unexpected entrypoint: %+v", apiSvc.Entrypoint)
	}
	if apiSvc.Labels["com.example.role"] != "api" || apiSvc.Labels["com.example.flag"] != "true" {
		t.Fatalf("unexpected labels: %+v", apiSvc.Labels)
	}
	if strings.Join(apiSvc.Networks, ",") != "front,back" {
		t.Fatalf("unexpected networks: %+v", apiSvc.Networks)
	}
	if len(parsed.Networks) != 2 || parsed.Networks[0].Name != "front" || parsed.Networks[0].Internal || parsed.Networks[1].Name != "back" || !parsed.Networks[1].Internal {
		t.Fatalf("unexpected network specs: %+v", parsed.Networks)
	}
	if parsed.Volumes[0] != "api_data" {
		t.Fatalf("unexpected auto-declared volume order: %+v", parsed.Volumes)
	}
	// Warnings: version, name, auto-declared volume, 0.0.0.0 binding.
	joined := strings.Join(parsed.Warnings, "\n")
	if len(parsed.Warnings) != 4 || !strings.Contains(joined, "version 字段") || !strings.Contains(joined, "Compose 内的 name 已忽略") || !strings.Contains(joined, "命名卷 api_data 已在顶层自动声明") || !strings.Contains(joined, "PREROUTING DNAT") || !strings.Contains(joined, "服务 web 的端口 8080/tcp") {
		t.Fatalf("unexpected warnings: %+v", parsed.Warnings)
	}
}

func TestRejectedComposeDocuments(t *testing.T) {
	base := func(serviceExtra string) string {
		return "services:\n  app:\n    image: nginx:1.27-alpine\n" + serviceExtra
	}
	cases := []struct {
		name     string
		yaml     string
		contains string
	}{
		{"privileged", base("    privileged: true\n"), "高权限"},
		{"network_mode host", base("    network_mode: host\n"), "高权限"},
		{"cap_add", base("    cap_add:\n      - NET_ADMIN\n"), "高权限"},
		{"build", base("    build: .\n"), "高权限"},
		{"unknown service key", base("    hostname: evil\n"), "不支持字段 hostname"},
		{"unknown top-level", "services:\n  app:\n    image: nginx:1.27-alpine\nconfigs:\n  x: {}\n", "顶层不支持字段 configs"},
		{"no services", "services: {}\n", "至少需要定义一个 services 服务"},
		{"missing image", "services:\n  app:\n    restart: always\n", "image 必填"},
		{"invalid image", "services:\n  app:\n    image: Upper/Case\n", "image 无效"},
		{"missing image value", "services:\n  app:\n    restart: always\n", "image 必填"},
		{"int port", base("    ports:\n      - 8080\n"), "请写成"},
		{"port range variable", base("    ports:\n      - \"${PORT}:80\"\n"), "仅支持固定数字端口"},
		{"port protocol", base("    ports:\n      - \"8080:80/sctp\"\n"), "协议仅支持 tcp 或 udp"},
		{"port duplicate", base("    ports:\n      - \"8080:80\"\n      - \"8080:81\"\n"), "重复绑定主机端口 8080/tcp"},
		{"long port mode", base("    ports:\n      - target: 80\n        published: 8080\n        mode: bridge\n"), "仅支持 mode: host"},
		{"long port invalid", base("    ports:\n      - target: 70000\n        published: 8080\n"), "必须是 1–65535 的整数端口"},
		{"bind mount", base("    volumes:\n      - /etc:/data\n"), "宿主目录 bind 被禁止"},
		{"tmpfs", base("    volumes:\n      - type: tmpfs\n        target: /tmp\n"), "仅支持 type: volume"},
		{"read only", base("    volumes:\n      - type: volume\n        source: data\n        target: /data\n        read_only: true\n"), "暂不支持只读挂载"},
		{"volume target traversal", base("    volumes:\n      - data:/data/../etc\n"), "容器路径必须是安全的绝对 POSIX 路径"},
		{"external volume", "services:\n  app:\n    image: nginx:1.27-alpine\nvolumes:\n  data:\n    external: true\n", "不支持外部卷"},
		{"driver_opts", "services:\n  app:\n    image: nginx:1.27-alpine\nvolumes:\n  data:\n    driver_opts:\n      type: nfs\n", "禁止 driver_opts"},
		{"non-local volume driver", "services:\n  app:\n    image: nginx:1.27-alpine\nvolumes:\n  data:\n    driver: nfs\n", "只支持 local 驱动"},
		{"host network driver", "services:\n  app:\n    image: nginx:1.27-alpine\nnetworks:\n  net:\n    driver: host\n", "只支持 bridge 驱动"},
		{"network advanced options", base("    networks:\n      net:\n        aliases:\n          - x\n"), "暂不支持 aliases"},
		{"missing dependency", base("    depends_on:\n      - ghost\n"), "引用了不存在的服务 ghost"},
		{"self dependency", base("    depends_on:\n      - app\n"), "含重复或自依赖"},
		{"cycle", "services:\n  a:\n    image: redis:7-alpine\n    depends_on: [b]\n  b:\n    image: redis:7-alpine\n    depends_on: [a]\n", "循环依赖"},
		{"env list passthrough", base("    environment:\n      - FOO\n"), "需要 KEY=VALUE"},
		{"env invalid name", base("    environment:\n      BAD-NAME: x\n"), "变量名 BAD-NAME 无效"},
		{"reserved label", base("    labels:\n      vantage.stack: evil\n"), "不能使用保留前缀 vantage"},
		{"healthcheck duration", base("    healthcheck:\n      test: [\"CMD\", \"true\"]\n      interval: 10x\n"), "不是有效的 Compose 时长"},
		{"healthcheck retries", base("    healthcheck:\n      test: \"true\"\n      retries: 0\n"), "retries 必须是 1–100 的整数"},
		{"healthcheck test prefix", base("    healthcheck:\n      test: [\"SHELL\", \"true\"]\n"), "必须以 CMD、CMD-SHELL 或 NONE 开头"},
		{"duplicate yaml key", "services:\n  app:\n    image: nginx:1.27-alpine\n    image: redis:7-alpine\n", "Compose YAML 解析失败"},
		{"multi document", "services:\n  app:\n    image: nginx:1.27-alpine\n---\nservices:\n  b:\n    image: redis:7-alpine\n", "Compose YAML 解析失败"},
		{"top-level list", "- a\n- b\n", "顶层必须是键值映射"},
		{"invalid service name", "services:\n  Bad_Name:\n    image: redis:7-alpine\n", "服务名称 Bad_Name 无效"},
		{"restart policy", base("    restart: sometimes\n"), "restart 仅支持"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mustFail(t, tc.yaml, "test-stack", tc.contains)
		})
	}
	if _, err := Parse("services:\n  app:\n    image: nginx:1.27-alpine\n", "Bad"); err == nil || !strings.Contains(err.Error(), "栈名称") {
		t.Fatalf("expected invalid stack name error, got %v", err)
	}
	if _, err := Parse("services:\n  app:\n    image: nginx:1.27-alpine\n", "ab-"); err == nil || !strings.Contains(err.Error(), "不能以短横线结尾") {
		t.Fatalf("expected trailing dash error, got %v", err)
	}
	if _, err := Parse("   \n", "valid-name"); err == nil || !strings.Contains(err.Error(), "不能为空") {
		t.Fatalf("expected empty yaml error, got %v", err)
	}
	if _, err := Parse(strings.Repeat("#", 1), "valid-name"); err == nil || !strings.Contains(err.Error(), "顶层必须是键值映射") {
		t.Fatalf("expected comment-only yaml error, got %v", err)
	}
}

func TestEnvironmentPortsAndHealthcheckVariants(t *testing.T) {
	yamlText := `services:
  app:
    image: redis:7-alpine
    environment:
      PORT_NUM: 5432
      RATIO: 1.5
      ENABLED: true
      NAME: value
      EMPTY: ""
    ports:
      - "8080:80"
      - target: 443
        published: 8443
        protocol: tcp
        host_ip: 10.0.0.5
      - "127.0.0.1:5353:53/udp"
    healthcheck:
      test: "hello --check"
      interval: 1m30s
      timeout: 1s
      start_period: 15s
      retries: 5
`
	parsed, err := Parse(yamlText, "variants-stack")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	svc := parsed.Services[0]
	wantEnv := map[string]string{"PORT_NUM": "5432", "RATIO": "1.5", "ENABLED": "true", "NAME": "value", "EMPTY": ""}
	for key, want := range wantEnv {
		if svc.Environment[key] != want {
			t.Fatalf("env %s = %q, want %q", key, svc.Environment[key], want)
		}
	}
	if len(svc.Ports) != 3 {
		t.Fatalf("expected 3 ports, got %+v", svc.Ports)
	}
	if svc.Ports[0].HostIP != "127.0.0.1" || svc.Ports[0].HostPort != 8080 || svc.Ports[0].ContainerPort != 80 || svc.Ports[0].Protocol != "tcp" {
		t.Fatalf("unexpected port 0: %+v", svc.Ports[0])
	}
	if svc.Ports[1].HostIP != "10.0.0.5" || svc.Ports[1].HostPort != 8443 || svc.Ports[1].ContainerPort != 443 {
		t.Fatalf("unexpected port 1: %+v", svc.Ports[1])
	}
	if svc.Ports[2].Protocol != "udp" || svc.Ports[2].ContainerPort != 53 || svc.Ports[2].HostPort != 5353 {
		t.Fatalf("unexpected port 2: %+v", svc.Ports[2])
	}
	hc := svc.Healthcheck
	if hc == nil || len(hc.Test) != 2 || hc.Test[0] != "CMD-SHELL" || hc.Test[1] != "hello --check" {
		t.Fatalf("unexpected healthcheck test: %+v", hc)
	}
	if hc.IntervalMs != 90000 || hc.TimeoutMs != 1000 || *hc.StartPeriodMs != 15000 || hc.Retries != 5 {
		t.Fatalf("unexpected healthcheck timings: %+v", hc)
	}

	disabled, err := Parse("services:\n  app:\n    image: nginx:1.27-alpine\n    healthcheck:\n      disable: true\n", "disabled-hc")
	if err != nil || disabled.Services[0].Healthcheck != nil {
		t.Fatalf("expected disable:true to drop healthcheck, got %+v err=%v", disabled, err)
	}
	none, err := Parse("services:\n  app:\n    image: nginx:1.27-alpine\n    healthcheck:\n      test: [\"NONE\"]\n", "none-hc")
	if err != nil || none.Services[0].Healthcheck != nil {
		t.Fatalf("expected NONE test to drop healthcheck, got %+v err=%v", none, err)
	}
	stringCommand, err := Parse("services:\n  app:\n    image: nginx:1.27-alpine\n    command: echo hello\n    entrypoint:\n      - /bin/sh\n      - -c\n", "cmd-stack")
	if err != nil {
		t.Fatalf("parse command stack: %v", err)
	}
	if got := strings.Join(stringCommand.Services[0].Command, "|"); got != "/bin/sh|-c|echo hello" {
		t.Fatalf("unexpected string command: %q", got)
	}
	if got := strings.Join(stringCommand.Services[0].Entrypoint, "|"); got != "/bin/sh|--c" && got != "/bin/sh|-c" {
		t.Fatalf("unexpected entrypoint: %q", got)
	}
}

func TestAliasesAndDurations(t *testing.T) {
	aliased := `services:
  cache:
    image: redis:7-alpine
    environment: &env
      TZ: Asia/Shanghai
  web:
    image: nginx:1.27-alpine
    environment: *env
`
	parsed, err := Parse(aliased, "alias-stack")
	if err != nil {
		t.Fatalf("alias parse: %v", err)
	}
	for _, svc := range parsed.Services {
		if svc.Environment["TZ"] != "Asia/Shanghai" {
			t.Fatalf("expected aliased env on %s: %+v", svc.Name, svc.Environment)
		}
	}
	cyclic := "a: &a [*a]\n"
	if _, err := parseYAMLDocument(cyclic); err == nil || !strings.Contains(err.Error(), "别名或结构过于复杂") {
		t.Fatalf("expected cyclic alias rejection, got %v", err)
	}
	explosive := `a: &a [x, x]
b: &b [*a, *a]
c: &c [*b, *b]
d: &d [*c, *c]
e: &e [*d, *d]
f: &f [*e, *e]
g: &g [*f, *f]
h: [*g, *g]
`
	if _, err := parseYAMLDocument(explosive); err == nil || !strings.Contains(err.Error(), "别名或结构过于复杂") {
		t.Fatalf("expected alias expansion limit, got %v", err)
	}
	merge := "services:\n  app:\n    <<: {image: redis:7-alpine}\n"
	if _, err := Parse(merge, "merge-stack"); err == nil || !strings.Contains(err.Error(), "合并键") {
		t.Fatalf("expected merge key rejection, got %v", err)
	}

	cases := []struct {
		raw  any
		want int64
	}{
		{"30s", 30000},
		{"1m30s", 90000},
		{"500ms", 500},
		{"1.5s", 1500},
		{"1h", 3600000},
		{int64(10), 10000},
	}
	for _, tc := range cases {
		got, err := ParseDuration(tc.raw, "test", 1234)
		if err != nil || got != tc.want {
			t.Fatalf("ParseDuration(%v) = %d, %v; want %d", tc.raw, got, err, tc.want)
		}
	}
	if got, err := ParseDuration(nil, "test", 1234); err != nil || got != 1234 {
		t.Fatalf("nil duration should use fallback: %d %v", got, err)
	}
	if _, err := ParseDuration("10x", "test", 0); err == nil {
		t.Fatalf("expected invalid duration error")
	}
	if _, err := ParseDuration(true, "test", 0); err == nil {
		t.Fatalf("expected boolean duration error")
	}
}

func TestValidateResultShape(t *testing.T) {
	ok := Validate(e2eCompose, "e2e-compose")
	if !ok.Valid || ok.Error != nil || ok.Name == nil || *ok.Name != "e2e-compose" {
		t.Fatalf("unexpected valid result: %+v", ok)
	}
	bad := Validate("services: {}\n", "e2e-compose")
	if bad.Valid || bad.Error == nil || bad.Name != nil {
		t.Fatalf("unexpected invalid result: %+v", bad)
	}
	if bad.Services == nil || bad.Networks == nil || bad.Volumes == nil || bad.Warnings == nil || bad.SecretRefs == nil {
		t.Fatalf("invalid result lists must be non-nil: %+v", bad)
	}
	if bad.Error == nil || !strings.Contains(*bad.Error, "至少需要定义一个 services") {
		t.Fatalf("unexpected error text: %+v", bad.Error)
	}
}
