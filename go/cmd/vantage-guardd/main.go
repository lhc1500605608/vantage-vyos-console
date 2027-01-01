package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vantage/internal/guard"
	"vantage/internal/ipc"
	"vantage/internal/version"
	"vantage/internal/vyos"
)

func run(args []string, stderr io.Writer) int {
	cfg := guard.DefaultConfig()
	if err := cfg.ApplyEnv(os.Getenv); err != nil {
		fmt.Fprintf(stderr, "vantage-guardd: configuration error: %v\n", err)
		return 2
	}
	fs := flag.NewFlagSet("vantage-guardd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print version and exit")
	stateDir := fs.String("state-dir", cfg.StateDir, "persistent guard state directory")
	adminSock := fs.String("admin-sock", cfg.AdminSocket, "admin Unix socket path")
	apiSock := fs.String("api-sock", cfg.APISocket, "API Unix socket path")
	runtimeDir := fs.String("runtime-dir", cfg.RuntimeDir, "runtime socket directory")
	apiRuntimeDir := fs.String("api-runtime-dir", "", "alias for --runtime-dir")
	iface := fs.String("interface", cfg.Interface, "management interface")
	mgmtIPs := fs.String("management-ips", strings.Join(cfg.ManagementIPs, ","), "CSV of required management IPs (empty adopts current addresses)")
	portsText := make([]string, len(cfg.ManagementPorts))
	for i, p := range cfg.ManagementPorts {
		portsText[i] = strconv.Itoa(p)
	}
	mgmtPorts := fs.String("management-ports", strings.Join(portsText, ","), "CSV of management listening ports")
	gateway := fs.String("gateway", cfg.Gateway, "optional management gateway IP to probe")
	confirmMinutes := fs.Int("confirm-minutes", cfg.ConfirmMinutes, "native VyOS commit-confirm minutes")
	probation := fs.Duration("probation", cfg.Probation, "local probation window (must end at least 10s before native timeout)")
	probeInterval := fs.Duration("probe-interval", cfg.ProbeInterval, "health probe interval")
	failThreshold := fs.Int("fail-threshold", cfg.FailThreshold, "consecutive probe failures before rollback")
	probeTimeout := fs.Duration("probe-timeout", cfg.ProbeTimeout, "per-probe timeout")
	vbash := fs.String("vbash", "/usr/bin/vbash", "fixed vbash binary used for VyOS commands")
	adminGroup := fs.String("admin-group", "vyos", "Unix group for the admin socket")
	apiGroup := fs.String("api-group", "vantage-api", "Unix group for the API socket")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(os.Stdout, version.String("vantage-guardd"))
		return 0
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "vantage-guardd: unexpected positional arguments")
		return 2
	}
	cfg.StateDir = *stateDir
	cfg.AdminSocket = *adminSock
	cfg.APISocket = *apiSock
	cfg.RuntimeDir = *runtimeDir
	if *apiRuntimeDir != "" {
		cfg.RuntimeDir = *apiRuntimeDir
	}
	if cfg.RuntimeDir != guard.DefaultRuntimeDir {
		if cfg.AdminSocket == guard.DefaultAdminSocket {
			cfg.AdminSocket = filepath.Join(cfg.RuntimeDir, "guardd-admin.sock")
		}
		if cfg.APISocket == guard.DefaultAPISocket {
			cfg.APISocket = filepath.Join(cfg.RuntimeDir, "guardd-api.sock")
		}
	}
	cfg.Interface = *iface
	ips, err := guard.ParseIPList(*mgmtIPs)
	if err != nil {
		fmt.Fprintf(stderr, "vantage-guardd: %v\n", err)
		return 2
	}
	cfg.ManagementIPs = ips
	ports, err := guard.ParsePortList(*mgmtPorts)
	if err != nil {
		fmt.Fprintf(stderr, "vantage-guardd: %v\n", err)
		return 2
	}
	cfg.ManagementPorts = ports
	cfg.Gateway = strings.TrimSpace(*gateway)
	cfg.ConfirmMinutes = *confirmMinutes
	cfg.Probation = *probation
	cfg.ProbeInterval = *probeInterval
	cfg.FailThreshold = *failThreshold
	cfg.ProbeTimeout = *probeTimeout
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "vantage-guardd: configuration error: %v\n", err)
		return 2
	}

	logger := log.New(stderr, "vantage-guardd ", log.LstdFlags|log.LUTC)
	logf := func(format string, values ...any) { logger.Printf(format, values...) }
	started := time.Now()
	bootID, err := guard.ReadBootID()
	if err != nil {
		logf("event=fatal error=%q", err.Error())
		return 1
	}
	store, err := guard.OpenStore(cfg.StateDir)
	if err != nil {
		logf("event=fatal error=%q", err.Error())
		return 1
	}
	backend := vyos.NewLinuxBackend(*vbash)
	if linuxBackend, ok := backend.(*vyos.LinuxBackend); ok {
		linuxBackend.Timeout = cfg.CommandTimeout
	}
	engine, err := guard.NewEngine(cfg, backend, store, guard.NewSystemProbe(), guard.Options{BootID: bootID, Logf: logf})
	if err != nil {
		logf("event=fatal error=%q", err.Error())
		return 1
	}
	sigCtx, stopSignals := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stopSignals()
	runCtx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()
	if err := engine.Initialize(runCtx); err != nil {
		logf("event=startup_failed error=%q", err.Error())
		return 1
	}

	adminUIDs := map[uint32]bool{0: true}
	if uid, ok := ipc.LookupUID("vyos"); ok {
		adminUIDs[uid] = true
	}
	if raw := strings.TrimSpace(os.Getenv("VANTAGE_GUARD_ADMIN_UIDS")); raw != "" {
		extra, err := ipc.ParseUIDList(raw)
		if err != nil {
			logf("event=fatal error=%q", "invalid VANTAGE_GUARD_ADMIN_UIDS: "+err.Error())
			return 2
		}
		for _, uid := range extra {
			adminUIDs[uid] = true
		}
	}
	apiUIDs := map[uint32]bool{}
	if raw := strings.TrimSpace(os.Getenv("VANTAGE_GUARD_API_UIDS")); raw != "" {
		parsed, err := ipc.ParseUIDList(raw)
		if err != nil {
			logf("event=fatal error=%q", "invalid VANTAGE_GUARD_API_UIDS: "+err.Error())
			return 2
		}
		for _, uid := range parsed {
			apiUIDs[uid] = true
		}
	} else if uid, ok := ipc.LookupUID("vantage-api"); ok {
		apiUIDs[uid] = true
	} else {
		logf("event=api_identity_unresolved user=vantage-api note=%q", "set VANTAGE_GUARD_API_UIDS after creating the service user; API socket currently rejects all peers")
	}

	if err := ensureRuntimeDir(cfg.RuntimeDir); err != nil {
		logf("event=fatal error=%q", err.Error())
		return 1
	}
	euid := currentEUID()
	resolveOwnerGID := func(groupName string) int {
		if gid, ok := ipc.LookupGID(groupName); ok {
			return gid
		}
		if gid, ok := ipc.LookupUserPrimaryGID(groupName); ok {
			logf("event=socket_group_fallback group=%s primary_gid=%d", groupName, gid)
			return gid
		}
		logf("event=socket_group_missing group=%s", groupName)
		return -1
	}
	listenUID, listenAdminGID, listenAPIGID := -1, -1, -1
	if euid == 0 {
		listenUID = 0
		listenAdminGID = resolveOwnerGID(*adminGroup)
		listenAPIGID = resolveOwnerGID(*apiGroup)
		if listenAPIGID < 0 {
			for uid := range apiUIDs {
				if gid, ok := ipc.LookupPrimaryGIDByUID(uid); ok {
					listenAPIGID = gid
					logf("event=socket_group_uid_fallback group=%s uid=%d primary_gid=%d", *apiGroup, uid, gid)
					break
				}
			}
		}
	} else {
		logf("event=nonroot_warning euid=%d note=%q", euid, "development mode: sockets will not be chowned to service groups")
	}
	adminLn, err := ipc.ListenUnix(cfg.AdminSocket, 0o660, listenUID, listenAdminGID)
	if err != nil {
		logf("event=fatal socket=admin error=%q", err.Error())
		return 1
	}
	defer adminLn.Close()
	apiLn, err := ipc.ListenUnix(cfg.APISocket, 0o660, listenUID, listenAPIGID)
	if err != nil {
		logf("event=fatal socket=api error=%q", err.Error())
		return 1
	}
	defer apiLn.Close()

	backupSvc := loadGuardBackupService(store, os.Getenv)
	defer backupSvc.Close()
	if backupSvc.Code() == "READY" {
		logf("event=backup_service state=ready")
	} else {
		logf("event=backup_service state=disabled code=%s", backupSvc.Code())
	}
	svc := &service{engine: engine, backups: backupSvc, started: started, version: version.Version, pid: os.Getpid()}
	adminServer := &ipc.Server{AllowedUIDs: adminUIDs, PeerOf: ipc.PeerCredentials, Handler: svc.handleAdmin}
	apiServer := &ipc.Server{AllowedUIDs: apiUIDs, PeerOf: ipc.PeerCredentials, Handler: svc.handleAPI}
	serveErrors := make(chan error, 2)
	var serveWG sync.WaitGroup
	serveWG.Add(2)
	go func() {
		defer serveWG.Done()
		if err := adminServer.Serve(runCtx, adminLn); err != nil {
			serveErrors <- fmt.Errorf("admin socket server: %w", err)
		}
	}()
	go func() {
		defer serveWG.Done()
		if err := apiServer.Serve(runCtx, apiLn); err != nil {
			serveErrors <- fmt.Errorf("API socket server: %w", err)
		}
	}()

	notifier := guard.NewNotifierFromEnv()
	var heartbeat atomic.Int64
	heartbeat.Store(time.Now().UnixNano())
	var tickBusy atomic.Bool
	var tickStartedAt atomic.Int64
	maxTickStall := cfg.CommandTimeout * 2
	if maxTickStall < 60*time.Second {
		maxTickStall = 60 * time.Second
	}
	var tickWG sync.WaitGroup
	loopCtx, cancelLoop := context.WithCancel(runCtx)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				// Only refresh the watchdog heartbeat while the engine tick
				// loop is not wedged beyond maxTickStall, so systemd can
				// recover a genuinely deadlocked daemon.
				started := tickStartedAt.Load()
				if started == 0 || now.Sub(time.Unix(0, started)) <= maxTickStall {
					heartbeat.Store(now.UnixNano())
				}
				if tickBusy.CompareAndSwap(false, true) {
					tickStartedAt.Store(now.UnixNano())
					tickWG.Add(1)
					go func() {
						defer tickWG.Done()
						defer func() {
							tickStartedAt.Store(0)
							tickBusy.Store(false)
						}()
						engine.Tick(loopCtx)
					}()
				}
			}
		}
	}()
	var watchdogWG sync.WaitGroup
	watchdogWG.Add(1)
	go func() {
		defer watchdogWG.Done()
		notifier.RunWatchdog(loopCtx, func() time.Time { return time.Unix(0, heartbeat.Load()) }, 3*time.Second, logf)
	}()
	if err := notifier.Ready(fmt.Sprintf("Vantage guardd ready state=%s tx=%s", engine.Journal().State, engine.Journal().TxID)); err != nil {
		logf("event=sd_notify_ready_error error=%q", err.Error())
	}
	logf("event=started version=%s pid=%d state=%s admin=%s api=%s probation=%s confirm_minutes=%d", version.Version, os.Getpid(), engine.Journal().State, cfg.AdminSocket, cfg.APISocket, cfg.Probation, cfg.ConfirmMinutes)

	exitCode := 0
	select {
	case <-runCtx.Done():
	case serveErr := <-serveErrors:
		logf("event=server_error error=%q", serveErr.Error())
		exitCode = 1
		cancelRun()
	}
	// Never confirm an active probation on shutdown: leave the native VyOS
	// commit-confirm timer armed as the second fallback layer.
	_ = notifier.Stopping()
	logf("event=stopping state=%s tx=%s active=%t", engine.Journal().State, engine.Journal().TxID, engine.Journal().IsActive())
	cancelRun()
	cancelLoop()
	_ = adminLn.Close()
	_ = apiLn.Close()
	<-loopDone
	serveWG.Wait()
	watchdogWG.Wait()
	tickWG.Wait()
	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}
