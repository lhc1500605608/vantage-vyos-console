package apps

import (
	"context"
	"net/http"
	"testing"
	"time"

	"vantage/internal/containers"
)

func TestContainerInsightsEndpointIsViewerReadable(t *testing.T) {
	ts, _ := startDemoAPI(t, nil)
	base := ts.URL
	admin := loginClient(t, base, "admin", "admin")
	viewer := loginClient(t, base, "viewer", "view-demo")
	anonymous := &http.Client{Timeout: 10 * time.Second}

	if status, raw := callAPI(t, anonymous, http.MethodGet, base+"/api/containers/insights", nil, false); status != http.StatusUnauthorized {
		t.Fatalf("anonymous insights should be rejected: %d %s", status, raw)
	}

	stackYAML := "services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - \"127.0.0.1:18191:80\"\n"
	status, raw := callAPI(t, admin, http.MethodPost, base+"/api/stacks", map[string]any{
		"name":        "insight-stack",
		"description": "insights test stack",
		"composeYaml": stackYAML,
	}, true)
	if status != http.StatusCreated {
		t.Fatalf("deploy insight stack: %d %s", status, raw)
	}

	status, raw = callAPI(t, viewer, http.MethodGet, base+"/api/containers/insights", nil, false)
	if status != http.StatusOK {
		t.Fatalf("viewer insights: %d %s", status, raw)
	}
	var data containers.ContainerInsightsData
	decodeBody(t, raw, &data)
	if !data.Engine.Available || !data.Simulated || !data.Engine.Simulated {
		t.Fatalf("unexpected demo insights engine: %+v simulated=%v", data.Engine, data.Simulated)
	}
	if data.Engine.Endpoint != "" {
		t.Fatalf("viewer insights must redact the engine endpoint: %q", data.Engine.Endpoint)
	}
	wantContainers := containers.ContainerInsightCounts{Total: 4, Running: 3, Stopped: 1}
	if data.Report.Containers != wantContainers {
		t.Fatalf("containers report = %+v, want %+v", data.Report.Containers, wantContainers)
	}
	if data.Report.Images.Total == 0 || data.Report.Images.Used == 0 || data.Report.Images.Used+data.Report.Images.Unused != data.Report.Images.Total {
		t.Fatalf("unexpected images report: %+v", data.Report.Images)
	}
	wantCompose := containers.ComposeInsightCounts{Available: true, Running: 1}
	if data.Report.Compose != wantCompose {
		t.Fatalf("compose report = %+v, want %+v", data.Report.Compose, wantCompose)
	}
	if len(data.Series) != 1 || data.Series[0].NetworkRxBytes == nil || data.Series[0].NetworkTxBytes == nil {
		t.Fatalf("demo insights should include one flagged network sample: %+v", data.Series)
	}
	if data.SampleIntervalMs != 10000 || data.RetentionMs != 6*60*60*1000 {
		t.Fatalf("unexpected interval/retention: %d/%d", data.SampleIntervalMs, data.RetentionMs)
	}

	status, raw = callAPI(t, admin, http.MethodGet, base+"/api/containers/insights", nil, false)
	if status != http.StatusOK {
		t.Fatalf("admin insights: %d %s", status, raw)
	}
	var adminData containers.ContainerInsightsData
	decodeBody(t, raw, &adminData)
	if adminData.Engine.Endpoint != "demo://simulated-podman" {
		t.Fatalf("admin should receive the engine endpoint: %+v", adminData.Engine)
	}
}

func TestStackInsightsProviderCountsRunningAndAbnormal(t *testing.T) {
	backend := containers.NewDemoBackend()
	svc, err := NewStacksService(backend, StackOptions{Mode: "demo"})
	if err != nil {
		t.Fatalf("new stacks service: %v", err)
	}
	stackYAML := `services:
  cache:
    image: redis:7-alpine
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      timeout: 3s
      retries: 3
  web:
    image: nginx:1.27-alpine
    ports:
      - "127.0.0.1:18192:80"
`
	stack, err := svc.Deploy(context.Background(), DeployInput{Name: "insight-health", ComposeYAML: stackYAML})
	if err != nil {
		t.Fatalf("deploy stack: %v", err)
	}
	provider := stackInsightsProvider{stacks: svc}
	counts, err := provider.ComposeInsights(context.Background())
	if err != nil {
		t.Fatalf("compose insights: %v", err)
	}
	if counts != (containers.ComposeInsightCounts{Available: true, Running: 1}) {
		t.Fatalf("running stack counts = %+v", counts)
	}

	var webID string
	for _, service := range stack.Services {
		if service.Name == "web" && service.ContainerID != nil {
			webID = *service.ContainerID
		}
	}
	if webID == "" {
		t.Fatalf("web service container id missing: %+v", stack.Services)
	}
	if _, err := backend.Stop(context.Background(), webID); err != nil {
		t.Fatalf("stop web container: %v", err)
	}
	counts, err = provider.ComposeInsights(context.Background())
	if err != nil {
		t.Fatalf("compose insights after stop: %v", err)
	}
	if counts != (containers.ComposeInsightCounts{Available: true, Abnormal: 1}) {
		t.Fatalf("degraded stack counts = %+v", counts)
	}

	emptyProvider := stackInsightsProvider{}
	empty, err := emptyProvider.ComposeInsights(context.Background())
	if err != nil || empty.Available {
		t.Fatalf("nil stacks service should report compose unavailable: %+v err=%v", empty, err)
	}
}
