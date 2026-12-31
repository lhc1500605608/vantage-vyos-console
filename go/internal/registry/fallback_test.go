package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDomesticCatalogFallbackForSearchDetailAndTags(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "blocked", http.StatusServiceUnavailable)
	}))
	defer primary.Close()
	var sawSearch, sawDetail, sawTags bool
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/registry/search":
			sawSearch = true
			if r.URL.Query().Get("query") != "nginx" || r.URL.Query().Get("page") != "2" || r.URL.Query().Get("page_size") != "5" {
				t.Errorf("unexpected fallback search query: %v", r.URL.Query())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"total": 10, "list": []map[string]any{
				{"name": "nginx", "namespace": "library", "registry": "docker.io", "repository_name": "library/nginx", "description": "Official Nginx", "pull_count": 123, "star_count": 45, "is_official": true},
				{"name": "tool", "namespace": "owner", "registry": "docker.io", "repository_name": "owner/tool", "description": "Other", "is_official": false},
				{"name": "skip", "namespace": "owner", "registry": "ghcr.io", "repository_name": "owner/skip"},
			}}})
		case "/api/v1/registry/get_detail":
			sawDetail = true
			if r.URL.Query().Get("registry") != "docker.io" || r.URL.Query().Get("repositories") != "library/nginx" {
				t.Errorf("unexpected detail query: %v", r.URL.Query())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"description": "Official Nginx", "is_official": true, "pull_count": 999, "star_count": 88, "last_updated": "2026-12-24T15:52:19+08:00"}})
		case "/api/v1/registry/get_tags":
			sawTags = true
			if r.URL.Query().Get("repositories") != "library/nginx" || r.URL.Query().Get("page_size") != "2" {
				t.Errorf("unexpected tags query: %v", r.URL.Query())
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"total": 2, "list": []map[string]any{
				{"tag_name": "latest", "images": []map[string]any{
					{"digest": "sha256:arm", "architecture": "arm64", "os": "linux", "size": 80, "last_pushed": "2026-12-19T07:51:43Z"},
					{"digest": "sha256:amd", "architecture": "amd64", "os": "linux", "size": 90, "last_pushed": "2026-12-19T07:51:44Z"},
				}},
				{"tag_name": "bad tag!", "images": []map[string]any{}},
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer fallback.Close()
	client, err := New(primary.URL, 3*time.Second, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client.fallbackBaseURL = fallback.URL
	search, err := client.Search(context.Background(), "nginx", 2, 5)
	if err != nil {
		t.Fatalf("fallback search: %v", err)
	}
	if !sawSearch || search.Total != 10 || len(search.Items) != 2 || !search.Items[0].Official || search.Items[0].Repository != "library/nginx" || search.Items[0].Name != "nginx" || search.Items[0].Pulls != 123 || search.Items[1].Name != "owner/tool" {
		t.Fatalf("unexpected fallback search: %+v", search)
	}
	repo, err := client.Repository(context.Background(), "library", "nginx", 2)
	if err != nil {
		t.Fatalf("fallback repository: %v", err)
	}
	if !sawDetail || !sawTags || !repo.Official || repo.Pulls != 999 || repo.Stars != 88 || len(repo.Tags) != 1 {
		t.Fatalf("unexpected fallback repository: %+v", repo)
	}
	tag := repo.Tags[0]
	if tag.Name != "latest" || tag.SizeBytes != 90 || tag.Digest != "sha256:amd" || tag.LastUpdated != "2026-12-19T07:51:44Z" || len(tag.Architectures) != 2 {
		t.Fatalf("unexpected fallback tag: %+v", tag)
	}
}
