package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSearchNormalizesOfficialAndCommunityResults(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v2/search/repositories/" || r.URL.Query().Get("query") != "redis cache" || r.URL.Query().Get("page_size") != "2" {
			t.Errorf("unexpected upstream request: %s", r.URL.String())
		}
		if r.Header.Get("User-Agent") == "" || r.Header.Get("Accept") != "application/json" {
			t.Error("missing identification headers")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"count":5,"results":[
			{"repo_name":"redis","short_description":"  Fast\n cache  ","star_count":13652,"pull_count":12063491264,"is_official":true,"is_automated":false},
			{"repo_name":"mcp/redis","short_description":"Community <b>plugin</b>","star_count":14,"pull_count":206466,"is_official":false},
			{"repo_name":"../evil","short_description":"must be dropped","is_official":true}]}`)
	}))
	defer server.Close()
	client, err := New(server.URL, time.Second, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Search(context.Background(), " redis cache ", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 5 || !got.HasMore || len(got.Items) != 2 {
		t.Fatalf("unexpected envelope: %+v", got)
	}
	if first := got.Items[0]; first.Repository != "library/redis" || first.Name != "redis" || !first.Official || first.Description != "Fast cache" || first.Pulls != 12063491264 {
		t.Fatalf("unexpected official item: %+v", first)
	}
	if second := got.Items[1]; second.Repository != "mcp/redis" || second.Name != "mcp/redis" || second.Official || second.Description != "Community <b>plugin</b>" {
		t.Fatalf("unexpected community item: %+v", second)
	}
	if _, err := client.Search(context.Background(), "redis cache", 1, 2); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("identical search should be cached in-process, hits=%d", hits.Load())
	}
	for _, invalid := range []string{"", strings.Repeat("x", 101), "bad\nquery", "bad\x00query"} {
		if _, err := client.Search(context.Background(), invalid, 1, 2); err == nil {
			t.Fatalf("invalid query %q accepted", invalid)
		}
	}
}

func TestRepositoryDetailAndTagsAreNormalized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/repositories/library/redis/":
			fmt.Fprint(w, `{"name":"redis","namespace":"library","description":"Redis data platform","star_count":13652,"pull_count":12073509457,"is_official":true,"last_updated":"2026-12-28T07:00:00.123456Z"}`)
		case "/v2/repositories/library/redis/tags/":
			if r.URL.Query().Get("page_size") != "3" {
				t.Errorf("tag limit not propagated: %s", r.URL.RawQuery)
			}
			fmt.Fprint(w, `{"count":1296,"results":[
				{"name":"8.8-alpine","full_size":54661930,"last_updated":"12/26/2026 21:06:13","digest":"sha256:abc","images":[{"architecture":"amd64","os":"linux"},{"architecture":"arm64","os":"linux"},{"architecture":"amd64","os":"linux"},{"architecture":"unknown","os":"unknown"}]},
				{"name":"latest","full_size":0,"last_updated":"bogus","digest":"not-a-digest","images":[]},
				{"name":"Bad Tag!","full_size":1,"images":[]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, _ := New(server.URL, time.Second, time.Minute)
	got, err := client.Repository(context.Background(), "library", "redis", 3)
	if err != nil {
		t.Fatal(err)
	}
	if got.Repository != "library/redis" || got.Name != "redis" || !got.Official || got.LastUpdated != "2026-12-28T07:00:00Z" {
		t.Fatalf("unexpected detail: %+v", got)
	}
	if len(got.Tags) != 2 || got.Tags[0].Name != "8.8-alpine" || got.Tags[0].SizeBytes != 54661930 || got.Tags[0].LastUpdated != "2026-12-26T21:06:13Z" {
		t.Fatalf("unexpected tags: %+v", got.Tags)
	}
	if strings.Join(got.Tags[0].Architectures, ",") != "linux/amd64,linux/arm64" || got.Tags[1].Digest != "" || got.Tags[1].LastUpdated != "" {
		t.Fatalf("unexpected tag normalization: %+v", got.Tags)
	}
	for _, parts := range [][2]string{{"../library", "redis"}, {"library", "x/y"}, {"Library", "redis"}, {"", "redis"}} {
		if _, err := client.Repository(context.Background(), parts[0], parts[1], 3); err == nil {
			t.Fatalf("invalid repository parts accepted: %v", parts)
		}
	}
}

func TestUpstreamFailuresAreBoundedAndSanitized(t *testing.T) {
	mode := "rate"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "rate":
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, "secret upstream throttling details")
		case "large":
			w.Write([]byte(`{"count":1,"results":[],"padding":"` + strings.Repeat("x", maxDetailBody+1024) + `"}`))
		default:
			fmt.Fprint(w, `{not json`)
		}
	}))
	defer server.Close()
	client, _ := New(server.URL, time.Second, time.Minute)
	_, err := client.Search(context.Background(), "redis", 1, 10)
	var upstream *UpstreamError
	if !errors.As(err, &upstream) || upstream.Status != 429 || strings.Contains(err.Error(), "secret") {
		t.Fatalf("expected sanitized rate-limit error, got %v", err)
	}
	if _, err := client.Repository(context.Background(), "library", "redis", 2); !errors.As(err, &upstream) || upstream.Status != 429 {
		t.Fatalf("repository should propagate status, got %v", err)
	}
	client.cache = map[string]cacheEntry{}
	mode = "large"
	if _, err := client.Repository(context.Background(), "library", "redis", 2); err == nil {
		t.Fatal("oversized upstream body accepted")
	}
	mode = "malformed"
	if _, err := client.Search(context.Background(), "other", 1, 10); err == nil {
		t.Fatal("malformed JSON accepted")
	}
	if _, err := New("http://upstream.example", time.Second, time.Minute); err == nil {
		t.Fatal("non-loopback plain HTTP registry URL accepted")
	}
}
