package router

import (
	"context"
	"path/filepath"
	"testing"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

func TestRegisterExposesClientDirectory(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":           "demo",
		"DATA_DIR":            dir,
		"CSRF_REQUIRE_HEADER": "false",
		"DEMO_SIMULATION":     "false",
		"DEMO_SEED_FLOWS":     "false",
		"VANTAGE_WEB_DIR":     filepath.Join(dir, "web"),
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	if err := Register(srv); err != nil {
		_ = srv.Close()
		t.Fatalf("Register: %v", err)
	}
	defer srv.Close()

	if srv.ClientDirectory == nil {
		t.Fatal("Register did not install the client directory hook")
	}
	clients, err := srv.ClientDirectory(context.Background())
	if err != nil {
		t.Fatalf("ClientDirectory: %v", err)
	}
	if len(clients) == 0 {
		t.Fatal("demo client directory is empty")
	}
	found := false
	for _, client := range clients {
		if client.ID == "" || client.MAC == "" || client.Name == "" {
			t.Fatalf("client identity missing id/name/mac: %#v", client)
		}
		if client.ID == "dev-lin-mbp" {
			found = true
			if client.Name != "林晓的 MacBook Pro" || client.MAC != "A8:60:B6:1C:4E:21" || client.IP != "10.10.10.36" {
				t.Fatalf("demo client identity mismatch: %#v", client)
			}
		}
	}
	if !found {
		t.Fatalf("demo client dev-lin-mbp missing from directory: %#v", clients)
	}
}
