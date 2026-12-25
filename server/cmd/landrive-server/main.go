//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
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
	for attempt := 1; attempt <= 20; attempt++ {
		attemptCtx, attemptCancel := context.WithTimeout(context.Background(), 5*time.Second)
		store, err = db.NewStore(attemptCtx, cfg.DatabaseURL)
		attemptCancel()
		if err == nil {
			break
		}
		log.Printf("[WARN] waiting for PostgreSQL (%d/20): %v", attempt, err)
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
	changes <- svc.Status{State: svc.StartPending, WaitHint: 30000}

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

// rotatingLogWriter bounds landrive-server.log to maxBytes per file and keeps up to maxBackups rotated files.
type rotatingLogWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	f          *os.File
	curSize    int64
}

func newRotatingLogWriter(path string, maxBytes int64, maxBackups int) (*rotatingLogWriter, error) {
	w := &rotatingLogWriter{
		path:       path,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingLogWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	var sz int64
	if fi, err := f.Stat(); err == nil {
		sz = fi.Size()
	}
	w.f = f
	w.curSize = sz
	return nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.curSize+int64(len(p)) > w.maxBytes {
		_ = w.f.Close()
		w.f = nil
		for i := w.maxBackups; i >= 1; i-- {
			src := w.path
			if i > 1 {
				src = fmt.Sprintf("%s.%d", w.path, i-1)
			}
			dst := fmt.Sprintf("%s.%d", w.path, i)
			_ = os.Remove(dst)
			_ = os.Rename(src, dst)
		}
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.curSize += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		return err
	}
	return nil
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
		logWriter, lErr := newRotatingLogWriter(filepath.Join(filepath.Dir(*cfgFlag), "landrive-server.log"), 10*1024*1024, 5)
		if lErr == nil {
			log.SetOutput(logWriter)
			defer logWriter.Close()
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
