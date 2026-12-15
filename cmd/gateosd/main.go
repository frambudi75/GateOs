package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"gateos/internal/api"
	"gateos/internal/auth"
	"gateos/internal/config"
	"gateos/internal/discovery"
	"gateos/internal/executor"
	"gateos/internal/feeds"
	"gateos/internal/tlsutil"
)

func main() {
	configPath := flag.String("config", "/var/lib/gateos/config.json", "Path to GateOS config file")
	runtimeDir := flag.String("runtime", "/run/gateos", "Directory for rendered runtime configs")
	feedsDir := flag.String("feeds", "/var/lib/gateos/feeds", "Directory for threat intelligence feeds")
	tlsDir := flag.String("tls", "/var/lib/gateos/tls", "Directory for TLS certificate and key")
	sysfsPath := flag.String("sysfs", "/sys/class/net", "Path to sysfs net directory")
	listenAddr := flag.String("listen", ":8443", "HTTPS listen address for Web UI and API")
	tuiAddr := flag.String("tui-listen", "127.0.0.1:8080", "Loopback HTTP listen address for gateos-tui (empty to disable)")
	authEnabled := flag.Bool("auth", true, "Enable authentication middleware on API routes")
	rollbackDelay := flag.Duration("rollback", 60*time.Second, "Auto-rollback timeout if applied config is not confirmed")
	watchdog := flag.Bool("watchdog", false, "Check pending rollback transaction and restore snapshot if expired, then exit")
	recoverMode := flag.Bool("recover", false, "Reset to safe factory default configuration, clear pending transactions, and exit")
	flag.Parse()

	var srv *api.Server
	execMgr := executor.NewManager(*configPath, *runtimeDir, *rollbackDelay, func(restored *config.Config) {
		if srv != nil {
			srv.SetConfig(restored)
		}
	})

	if *recoverMode {
		safeCfg := config.DefaultConfig()
		if nics, err := discovery.ScanNICs(*sysfsPath); err == nil {
			discovery.MapNICsToConfig(safeCfg, nics)
		}
		if err := config.Save(*configPath, safeCfg); err != nil {
			log.Fatalf("recovery save config: %v", err)
		}
		_ = os.Remove(*configPath + ".rollback.json")
		_ = os.Remove(*configPath + ".staged.json")
		if err := execMgr.ApplyNow(safeCfg); err != nil {
			log.Printf("recovery apply warning: %v", err)
		}
		log.Printf("gateosd recovery complete: restored safe factory management config at %s", *configPath)
		return
	}

	if *watchdog {
		rolledBack, err := execMgr.WatchdogCheck()
		if err != nil {
			log.Fatalf("watchdog rollback error: %v", err)
		}
		if rolledBack {
			log.Printf("watchdog: expired unconfirmed transaction rolled back to last confirmed snapshot")
		}
		return
	}

	var cfg *config.Config
	recoveredCfg, recovered, err := execMgr.RecoverPending()
	if err != nil {
		log.Printf("pending recovery warning: %v", err)
	}
	if recovered && recoveredCfg != nil {
		cfg = recoveredCfg
		log.Printf("recovered unconfirmed configuration from persistent rollback snapshot")
	} else {
		cfg, err = loadOrInitConfig(*configPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
	}

	if nics, err := discovery.ScanNICs(*sysfsPath); err != nil {
		log.Printf("nic discovery skipped (%s): %v", *sysfsPath, err)
	} else {
		discovery.MapNICsToConfig(cfg, nics)
		if err := config.Save(*configPath, cfg); err != nil {
			log.Printf("save mapped nics: %v", err)
		}
	}

	if err := execMgr.ApplyNow(cfg); err != nil {
		log.Printf("initial config apply warning: %v", err)
	}

	feedUpdater := feeds.NewUpdater(*feedsDir, nil)
	authMgr := auth.NewManager(*authEnabled, os.Getenv("GATEOS_DEV_USER"), os.Getenv("GATEOS_DEV_PASS"))
	dataDir := filepath.Dir(*configPath)
	if err := authMgr.SetUsersFile(filepath.Join(dataDir, "users.json")); err != nil {
		log.Printf("load users warning: %v", err)
	}
	if err := authMgr.SetSessionsFile(filepath.Join(dataDir, "sessions.json")); err != nil {
		log.Printf("load sessions warning: %v", err)
	}
	srv = api.NewServer(cfg, *configPath, *sysfsPath, execMgr, feedUpdater, authMgr)

	certPath, keyPath, err := tlsutil.EnsureSelfSignedCert(*tlsDir, cfg.Hostname)
	if err != nil {
		log.Fatalf("tls setup: %v", err)
	}

	httpsServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var tuiServer *http.Server
	if *tuiAddr != "" {
		tuiServer = &http.Server{
			Addr:              *tuiAddr,
			Handler:           srv.Mux(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("gateosd loopback TUI API listening on http://%s", *tuiAddr)
			if err := tuiServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("loopback server error: %v", err)
			}
		}()
	}

	go func() {
		log.Printf("gateosd HTTPS listening on %s (auth=%v mode=%s)", *listenAddr, authMgr.Enabled(), authMgr.Mode())
		if err := httpsServer.ListenAndServeTLS(certPath, keyPath); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("https server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpsServer.Shutdown(ctx)
	if tuiServer != nil {
		_ = tuiServer.Shutdown(ctx)
	}
}

func loadOrInitConfig(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	cfg = config.DefaultConfig()
	if err := config.Save(path, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}
