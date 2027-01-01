// Command vantage-api is the Go HTTP API for Vantage: REST /api, SQLite and static dist hosting.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"vantage/internal/alerts"
	"vantage/internal/appearance"
	"vantage/internal/apps"
	"vantage/internal/backupweb"
	"vantage/internal/config"
	"vantage/internal/httpapi"
	"vantage/internal/ops"
	"vantage/internal/router"
	"vantage/internal/settings"
	"vantage/internal/store"
	"vantage/internal/upgrade"
	"vantage/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("vantage-api"))
		return
	}
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("[vantage] configuration error: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		log.Fatalf("[vantage] startup failed: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Domain modules share the core store, auth middleware and audit trail.
	if err := router.Register(srv); err != nil {
		log.Fatalf("[vantage] router/telemetry registration failed: %v", err)
	}
	if err := apps.Register(srv); err != nil {
		log.Fatalf("[vantage] container/app registration failed: %v", err)
	}
	if err := ops.Register(srv); err != nil {
		log.Fatalf("[vantage] diagnostics/WoL/Tailscale registration failed: %v", err)
	}
	if err := appearance.Register(srv); err != nil {
		log.Fatalf("[vantage] appearance registration failed: %v", err)
	}
	if err := settings.Register(srv); err != nil {
		log.Fatalf("[vantage] system settings registration failed: %v", err)
	}
	if err := upgrade.Register(srv); err != nil {
		log.Fatalf("[vantage] upgrade module registration failed: %v", err)
	}
	// Admin-only encrypted backup management: guardd owns the passphrase and
	// backup files; the API reaches it only through the restricted API socket.
	backupModule, err := backupweb.NewModuleWithConfig(cfg.BackupSocket, srv.Store.DB(), cfg.VantageDataKey)
	if err != nil {
		log.Fatalf("[vantage] encrypted backup configuration failed: %v", err)
	}
	if err := backupModule.Register(srv); err != nil {
		log.Fatalf("[vantage] encrypted backup registration failed: %v", err)
	}
	defer backupModule.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Outbound alerts: persistent webhook delivery, host thresholds and
	// change/rollback signals. The worker stops with ctx and Close waits for it.
	alertsModule, err := alerts.NewModule(ctx, srv)
	if err != nil {
		log.Fatalf("[vantage] alert registration failed: %v", err)
	}
	defer alertsModule.Close()

	// Periodic maintenance: bound audit retention, drop expired MFA/WebAuthn state, re-tighten DB files.
	maintenanceDone := make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now().UnixMilli()
				_, _ = srv.MFA.CleanupExpired(now)
				_ = srv.WebAuthn.Cleanup(now)
				if cfg.AuditRetentionDays > 0 && cfg.AuditMaxRows > 0 {
					_, _ = store.PruneAuditLog(srv.Store.DB(), cfg.AuditRetentionDays, cfg.AuditMaxRows)
				}
				store.SecureDatabaseFiles(cfg.DBPath)
			}
		}
	}()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Printf("[vantage] API listening on http://%s (mode=%s, web=%s)", addr, cfg.Mode, cfg.WebDir)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case <-ctx.Done():
		log.Printf("[vantage] shutting down")
	case err := <-errCh:
		log.Printf("[vantage] server error: %v", err)
		_ = httpServer.Close()
		_ = srv.Close()
		stop()
		alertsModule.Close()
		<-maintenanceDone
		os.Exit(1)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	<-maintenanceDone
}
