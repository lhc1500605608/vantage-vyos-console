package containers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubPullBackend struct {
	*DemoBackend
	mu    sync.Mutex
	gate  chan struct{}
	delay time.Duration
	fail  error
	calls int
}

func (s *stubPullBackend) Simulated() bool { return false }

func (s *stubPullBackend) PullImage(ctx context.Context, reference string, onProgress func(ImagePullProgress)) (ImagePullResult, error) {
	s.mu.Lock()
	s.calls++
	gate := s.gate
	delay := s.delay
	fail := s.fail
	s.mu.Unlock()
	if gate != nil {
		<-gate
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	if fail != nil {
		return ImagePullResult{}, fail
	}
	size := int64(1024)
	id := "sha256:" + strings.Repeat("ab", 32)
	if onProgress != nil {
		onProgress(ImagePullProgress{Status: "下载中", Current: Ptr(int64(512)), Total: Ptr(size), Percent: Ptr(int64(50))})
	}
	return ImagePullResult{Reference: reference, ImageID: &id, Tags: []string{reference}, SizeBytes: &size}, nil
}

func (s *stubPullBackend) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func waitJobStatus(t *testing.T, svc *PullService, id string, want string) ImagePullJob {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		job, err := svc.Get(id)
		if err != nil {
			t.Fatalf("get job %s: %v", id, err)
		}
		if job.Status == want {
			return job
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s did not reach %s (currently %s)", id, want, job.Status)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestPullServiceValidationAndCoalescing(t *testing.T) {
	backend := &stubPullBackend{DemoBackend: newTestDemo(t), gate: make(chan struct{})}
	svc := NewPullService(backend)
	ctx := context.Background()

	if _, err := svc.Start(ctx, PullInput{Reference: "   "}); appErr(t, err).Code != "VALIDATION_ERROR" {
		t.Fatalf("expected empty-reference validation error")
	}
	if _, err := svc.Start(ctx, PullInput{Reference: "Redis:7"}); appErr(t, err).Status != 400 {
		t.Fatalf("expected invalid-reference validation error")
	}
	if _, err := svc.Start(ctx, PullInput{Reference: strings.Repeat("a", 301)}); appErr(t, err).Code != "VALIDATION_ERROR" {
		t.Fatalf("expected overlong-reference validation error")
	}

	first, err := svc.Start(ctx, PullInput{Reference: "redis:7-alpine"})
	if err != nil {
		t.Fatalf("start pull: %v", err)
	}
	if first.Reference != "redis:7-alpine" || !strings.HasPrefix(first.ID, "pull-") || first.Simulated {
		t.Fatalf("unexpected job: %+v", first)
	}
	if first.Status != "queued" && first.Status != "pulling" {
		t.Fatalf("unexpected initial status: %s", first.Status)
	}
	second, err := svc.Start(ctx, PullInput{Reference: "  redis:7-alpine  "})
	if err != nil {
		t.Fatalf("start duplicate pull: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("expected active pull to be coalesced: %s != %s", second.ID, first.ID)
	}
	queuedList := svc.List()
	if len(queuedList) != 1 {
		t.Fatalf("expected one job, got %d", len(queuedList))
	}

	other, err := svc.Start(ctx, PullInput{Reference: "nginx:1.27"})
	if err != nil {
		t.Fatalf("start other pull: %v", err)
	}
	if other.ID == first.ID || other.Reference != "nginx:1.27" {
		t.Fatalf("unexpected second job: %+v", other)
	}
	deadline := time.Now().Add(2 * time.Second)
	for backend.callCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)
	if backend.callCount() != 2 {
		t.Fatalf("expected two backend pulls (dedup), got %d", backend.callCount())
	}
	list := svc.List()
	if len(list) != 2 || list[0].ID != other.ID || list[1].ID != first.ID {
		t.Fatalf("expected newest-first ordering, got %+v", list)
	}

	close(backend.gate)
	done := waitJobStatus(t, svc, first.ID, "done")
	if done.FinishedAt == nil || done.Error != nil || done.ImageID == nil || done.SizeBytes == nil || *done.SizeBytes != 1024 {
		t.Fatalf("unexpected finished job: %+v", done)
	}
	if done.Progress.Status != "镜像已就绪" || done.Progress.Percent == nil || *done.Progress.Percent != 100 || done.Progress.Current == nil || *done.Progress.Current != 1024 {
		t.Fatalf("unexpected final progress: %+v", done.Progress)
	}
	waitJobStatus(t, svc, other.ID, "done")
}

func TestPullServiceErrorAndUnavailable(t *testing.T) {
	backend := &stubPullBackend{DemoBackend: newTestDemo(t), fail: errors.New(strings.Repeat("失", 300)), delay: 5 * time.Millisecond}
	svc := NewPullService(backend)
	job, err := svc.Start(context.Background(), PullInput{Reference: "broken:tag"})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	failed := waitJobStatus(t, svc, job.ID, "error")
	if failed.Error == nil || len([]rune(*failed.Error)) > 240 || failed.FinishedAt == nil {
		t.Fatalf("unexpected error job: %+v", failed)
	}
	if failed.Progress.Status != "拉取失败" || failed.ImageID != nil {
		t.Fatalf("unexpected error progress: %+v", failed.Progress)
	}

	unavailableBackend := &stubPullBackend{DemoBackend: newTestDemo(t)}
	unavailableSvc := NewPullService(&unavailableSnapshotBackend{stubPullBackend: unavailableBackend})
	_, err = unavailableSvc.Start(context.Background(), PullInput{Reference: "redis:7-alpine"})
	e := appErr(t, err)
	if e.Status != 503 || e.Code != "CONTAINER_ENGINE_UNAVAILABLE" {
		t.Fatalf("unexpected unavailable error: %+v", e)
	}
}

type unavailableSnapshotBackend struct {
	*stubPullBackend
}

func (u *unavailableSnapshotBackend) Snapshot(ctx context.Context) (DockerSnapshot, error) {
	return DockerSnapshot{Engine: DockerEngineInfo{Available: false}}, nil
}

func TestPullServiceTrimAndGet(t *testing.T) {
	backend := &stubPullBackend{DemoBackend: newTestDemo(t), delay: 2 * time.Millisecond}
	svc := NewPullService(backend)
	ids := make([]string, 0, 55)
	refs := make([]string, 0, 55)
	for i := 0; i < 55; i++ {
		ref := fmt.Sprintf("registry.example/app-%d:latest", i)
		job, err := svc.Start(context.Background(), PullInput{Reference: ref})
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		ids = append(ids, job.ID)
		refs = append(refs, ref)
		waitJobStatus(t, svc, job.ID, "done")
	}
	list := svc.List()
	if len(list) != 50 {
		t.Fatalf("expected bounded job list of 50, got %d", len(list))
	}
	if list[0].Reference != refs[54] || list[len(list)-1].Reference != refs[5] {
		t.Fatalf("unexpected trimmed list ends: first=%s last=%s", list[0].Reference, list[len(list)-1].Reference)
	}
	if _, err := svc.Get(ids[0]); appErr(t, err).Code != "PULL_JOB_NOT_FOUND" {
		t.Fatalf("expected oldest job to be trimmed")
	}
	if _, err := svc.Get(ids[54]); err != nil {
		t.Fatalf("expected newest job to remain: %v", err)
	}
	if _, err := svc.Get("pull-missing"); appErr(t, err).Status != 404 {
		t.Fatalf("expected missing job 404")
	}
}
