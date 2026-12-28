package containers

import (
	"context"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// PullInput is the POST /api/images/pull body.
type PullInput struct {
	Reference string `json:"reference"`
}

// PullService keeps bounded in-memory image pull jobs. Progress is polled;
// registry credentials are never accepted or logged.
type PullService struct {
	backend Backend
	mu      sync.Mutex
	jobs    []*ImagePullJob

	now   func() int64
	newID func() string
}

// NewPullService creates an empty pull-job registry bound to backend.
func NewPullService(backend Backend) *PullService {
	return &PullService{
		backend: backend,
		jobs:    []*ImagePullJob{},
		now:     func() int64 { return time.Now().UnixMilli() },
		newID:   func() string { return "pull-" + randomHex(16) },
	}
}

func (s *PullService) copyJobLocked(job *ImagePullJob) ImagePullJob {
	return *job
}

// Start validates the reference, coalesces with an active job for the same
// reference, or queues a new asynchronous pull.
func (s *PullService) Start(ctx context.Context, input PullInput) (ImagePullJob, error) {
	raw := strings.TrimSpace(input.Reference)
	if raw == "" {
		return ImagePullJob{}, validationErr("请输入镜像名称")
	}
	if utf8.RuneCountInString(raw) > 300 {
		return ImagePullJob{}, validationErr("镜像名称不能超过 300 个字符。")
	}
	reference, err := NormalizeImageReference(raw)
	if err != nil {
		return ImagePullJob{}, err
	}
	snapshot, err := s.backend.Snapshot(ctx)
	if err != nil {
		return ImagePullJob{}, err
	}
	if !snapshot.Engine.Available {
		return ImagePullJob{}, newErr(503, "CONTAINER_ENGINE_UNAVAILABLE", "容器引擎当前不可用，无法拉取镜像。")
	}
	s.mu.Lock()
	for _, job := range s.jobs {
		if job.Reference == reference && (job.Status == "queued" || job.Status == "pulling") {
			copied := s.copyJobLocked(job)
			s.mu.Unlock()
			return copied, nil
		}
	}
	job := &ImagePullJob{
		ID:         s.newID(),
		Reference:  reference,
		Status:     "queued",
		Progress:   ImagePullProgress{Status: "等待拉取"},
		StartedAt:  s.now(),
		FinishedAt: nil,
		Error:      nil,
		Simulated:  s.backend.Simulated(),
		ImageID:    nil,
		SizeBytes:  nil,
	}
	s.jobs = append([]*ImagePullJob{job}, s.jobs...)
	s.trimLocked()
	copied := s.copyJobLocked(job)
	s.mu.Unlock()
	go s.run(job)
	return copied, nil
}

func (s *PullService) trimLocked() {
	for len(s.jobs) > 50 {
		index := -1
		for i := len(s.jobs) - 1; i >= 0; i-- {
			if s.jobs[i].Status == "done" || s.jobs[i].Status == "error" {
				index = i
				break
			}
		}
		if index < 0 {
			break
		}
		s.jobs = append(s.jobs[:index], s.jobs[index+1:]...)
	}
}

func clampProgressValue(value *int64, minValue, maxValue int64) *int64 {
	if value == nil {
		return nil
	}
	v := *value
	if v < minValue {
		v = minValue
	}
	if maxValue >= minValue && v > maxValue {
		v = maxValue
	}
	return &v
}

func (s *PullService) run(job *ImagePullJob) {
	s.mu.Lock()
	job.Status = "pulling"
	job.Progress = ImagePullProgress{Status: "正在连接镜像仓库…"}
	s.mu.Unlock()
	var lastEmit int64
	result, err := s.backend.PullImage(context.Background(), job.Reference, func(progress ImagePullProgress) {
		now := s.now()
		isHundred := progress.Percent != nil && *progress.Percent == 100
		if now-lastEmit < 55 && !isHundred {
			return
		}
		lastEmit = now
		next := ImagePullProgress{
			Status:  TruncateRunes(progress.Status, 100),
			Current: clampProgressValue(progress.Current, 0, -1),
			Total:   clampProgressValue(progress.Total, 0, -1),
			Percent: clampProgressValue(progress.Percent, 0, 100),
		}
		s.mu.Lock()
		job.Progress = next
		s.mu.Unlock()
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		job.Status = "error"
		message := TruncateRunes(err.Error(), 240)
		job.Error = &message
		job.Progress.Status = "拉取失败"
		job.FinishedAt = Ptr(s.now())
		return
	}
	job.Status = "done"
	job.ImageID = result.ImageID
	job.SizeBytes = result.SizeBytes
	job.Progress = ImagePullProgress{Status: "镜像已就绪", Current: result.SizeBytes, Total: result.SizeBytes, Percent: Ptr(int64(100))}
	job.FinishedAt = Ptr(s.now())
}

// List returns copies of the most recent jobs, newest first.
func (s *PullService) List() []ImagePullJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ImagePullJob, 0, len(s.jobs))
	for _, job := range s.jobs {
		out = append(out, s.copyJobLocked(job))
	}
	return out
}

// Get returns one job copy or 404 PULL_JOB_NOT_FOUND.
func (s *PullService) Get(id string) (ImagePullJob, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, job := range s.jobs {
		if job.ID == id {
			return s.copyJobLocked(job), nil
		}
	}
	return ImagePullJob{}, newErr(404, "PULL_JOB_NOT_FOUND", "镜像拉取任务不存在或已过期。")
}
