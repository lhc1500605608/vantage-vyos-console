package containers

import (
	"context"
	"errors"
	"testing"

	"vantage/internal/model"
)

func TestDisabledBackendIsOfflineAndWellFormed(t *testing.T) {
	backend := NewDisabledBackend()
	if backend.Simulated() {
		t.Fatal("disabled engine must not claim to be a simulator")
	}
	snapshot, err := backend.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot should be a normal unavailable state: %v", err)
	}
	if snapshot.Engine.Available || snapshot.Engine.Engine != "disabled" || snapshot.Engine.Error == nil {
		t.Fatalf("unexpected disabled engine metadata: %+v", snapshot.Engine)
	}
	if snapshot.Containers == nil || snapshot.Images == nil || snapshot.Networks == nil || snapshot.Volumes == nil {
		t.Fatal("disabled snapshot collections must be empty arrays, not null")
	}
	actions := []func() error{
		func() error { _, err := backend.Logs(context.Background(), "x", 10); return err },
		func() error {
			_, err := backend.PullImage(context.Background(), "x", func(ImagePullProgress) {})
			return err
		},
		func() error { _, err := backend.Start(context.Background(), "x"); return err },
		func() error { _, err := backend.RemoveContainer(context.Background(), "x", true); return err },
		func() error { _, err := backend.RemoveImage(context.Background(), "x"); return err },
		func() error { _, err := backend.PruneImages(context.Background()); return err },
		func() error { _, err := backend.CreateNetwork(context.Background(), NetworkSpec{}); return err },
		func() error { _, err := backend.RemoveNetwork(context.Background(), "x"); return err },
		func() error { _, err := backend.CreateVolume(context.Background(), "x"); return err },
		func() error { _, err := backend.RemoveVolume(context.Background(), "x"); return err },
	}
	for i, action := range actions {
		var appErr *model.AppError
		if err := action(); !errors.As(err, &appErr) || appErr.Status != 503 || appErr.Code != "CONTAINER_ENGINE_DISABLED" {
			t.Fatalf("action %d must report disabled without touching an engine: %v", i, err)
		}
	}
}
