//go:build windows

package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"landrive/server/internal/acl"
	"landrive/server/internal/admin"
	"landrive/server/internal/cert"
	"landrive/server/internal/config"
	"landrive/server/internal/db"
	"landrive/server/internal/handle"
	"landrive/server/internal/notify"
	"landrive/server/internal/rpc"
)

const serviceName = "LanDrive-Server"

type appRuntime struct {
	cfg         *config.Config
	store       *db.Store
	aclCache    *acl.Cache
	handleTable *handle.Table
	rpcSrv      *rpc.Server
	adminSrv    *admin.Server
}

func startRuntime(cfgPath string) (*appRuntime, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}

	dataDir := cfg.DataDir
	if !filepath.IsAbs(dataDir) {
		dataDir = filepath.Join(filepath.Dir(cfgPath), dataDir)
	}
	bundle, err := cert.LoadOrGenerate(dataDir)
	if err != nil {
		return nil, err
	}
	log.Printf("[INFO] Server TLS Certificate ready (Valid until %s)", bundle.NotAfter.Format("2006-01-02"))
	log.Printf("[INFO] Server SHA-256 Fingerprint: %s", bundle.FingerprintPretty)

	var store *db.Store
	for attempt := 1; attempt <= 8; attempt++ {
		attemptCtx, attemptCancel := context.WithTimeout(context.Background(), 5*time.Second)
		store, err = db.NewStore(attemptCtx, cfg.DatabaseURL)
		attemptCancel()
		if err == nil {
			break
		}
		log.Printf("[WARN] waiting for PostgreSQL (%d/8): %v", attempt, err)
		time.Sleep(1500 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	aclCache := acl.NewCache(store)
	if err := aclCache.Reload(ctx); err != nil {
		store.Close()
		return nil, err
	}

	ht := handle.NewTable(time.Duration(cfg.HeartbeatTimeoutSec) * time.Second)
	hub := notify.NewHub()
	rpcSrv := rpc.NewServer(cfg.RPCListen, bundle, store, aclCache, ht, hub)
	if err := rpcSrv.Start(); err != nil {
		ht.Stop()
		store.Close()
		return nil, err
	}

	adminSrv := admin.NewServer(cfg, bundle, store, aclCache, ht, hub)
	if err := adminSrv.Start(); err != nil {
		rpcSrv.Stop()
		ht.Stop()
		store.Close()
		return nil, err
	}

	return &appRuntime{
		cfg:         cfg,
		store:       store,
		aclCache:    aclCache,
		handleTable: ht,
		rpcSrv:      rpcSrv,
		adminSrv:    adminSrv,
	}, nil
}

func (rt *appRuntime) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rt.adminSrv.Stop(ctx)
	rt.rpcSrv.Stop()
	rt.handleTable.Stop()
	rt.store.Close()
}

type winService struct {
	cfgPath string
}

func (ws *winService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	rt, err := startRuntime(ws.cfgPath)
	if err != nil {
		log.Printf("[FATAL] LanDrive-Server failed to start: %v", err)
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			rt.stop()
			return false, 0
		}
	}
	rt.stop()
	return false, 0
}

func main() {
	exePath, _ := os.Executable()
	defaultCfg := filepath.Join(filepath.Dir(exePath), "config.yaml")

	cfgFlag := flag.String("config", defaultCfg, "path to config.yaml")
	flag.Parse()

	absCfg, err := filepath.Abs(*cfgFlag)
	if err == nil {
		*cfgFlag = absCfg
	}

	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		logFile, lErr := os.OpenFile(filepath.Join(filepath.Dir(*cfgFlag), "landrive-server.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if lErr == nil {
			log.SetOutput(logFile)
			defer logFile.Close()
		}
		if err := svc.Run(serviceName, &winService{cfgPath: *cfgFlag}); err != nil {
			log.Fatalf("[FATAL] service execution failed: %v", err)
		}
		return
	}

	rt, err := startRuntime(*cfgFlag)
	if err != nil {
		log.Fatalf("[FATAL] startup failed: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	log.Printf("[INFO] shutting down LanDrive-Server...")
	rt.stop()
}
