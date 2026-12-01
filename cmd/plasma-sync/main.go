package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/plasma-media/plasma-sync/internal/config"
	"github.com/plasma-media/plasma-sync/internal/discovery"
	"github.com/plasma-media/plasma-sync/internal/logging"
	"github.com/plasma-media/plasma-sync/internal/server"
	"github.com/plasma-media/plasma-sync/internal/storage"
)

var version = "dev"

func main() {
	logger := logging.New(os.Stderr, os.Environ())
	if err := run(); err != nil {
		logger.Error("plasma-sync stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	c, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if len(os.Args) > 1 {
		if os.Args[1] == "devices" || os.Args[1] == "password" {
			return identityCommand(context.Background(), c.DataDir, os.Args[1:], os.Stdin, os.Stdout)
		}
		if len(os.Args) == 3 && os.Args[1] == "backup" {
			db, err := storage.Open(context.Background(), c.DataDir)
			if err != nil {
				return err
			}
			defer db.Close()
			return storage.Backup(context.Background(), db, os.Args[2])
		}
		if len(os.Args) != 2 || os.Args[1] != "healthcheck" {
			return fmt.Errorf("usage: plasma-sync [healthcheck | backup PATH]")
		}
		return healthcheck(c.Addr)
	}
	logger := logging.New(os.Stderr, os.Environ())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := storage.Open(ctx, c.DataDir)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	repo := storage.New(db)
	auth := &server.TokenAuthenticator{Repo: repo}
	admin, err := adminListen(c.DataDir, auth)
	if err != nil {
		return err
	}
	defer admin.Close()
	if c.Password != "" {
		if err := server.SetPassword(ctx, repo, c.Password, false); err != nil {
			return err
		}
	}
	if _, err := repo.CleanupStaging(ctx, time.Now()); err != nil {
		return err
	}
	handler := server.Handler(server.Dependencies{
		DB:         db,
		Repo:       repo,
		Auth:       auth,
		Version:    version,
		Limits:     server.DefaultLimits(c.MaxStorageBytes),
		Quota:      server.NewQuota(filepath.Join(c.DataDir, "plasma-sync.db"), c.MaxStorageBytes),
		Watch:      server.NewWatcher(),
		Logger:     logger,
		TrustProxy: c.TrustProxy,
		PublicURL:  c.PublicURL,
	})
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if _, err := repo.CleanupStaging(ctx, now); err != nil {
					logger.Error("staging cleanup failed", "error", err)
				}
			}
		}
	}()
	ln, err := net.Listen("tcp", c.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = ln.Close() }()
	if c.MDNS {
		id, err := repo.ServerID(ctx)
		if err != nil {
			return err
		}
		stop, err := discovery.Start(id, ln.Addr().(*net.TCPAddr))
		if err != nil {
			logger.Warn("mDNS unavailable")
		} else {
			defer stop()
		}
	}
	logger.Info("plasma-sync listening", "addr", ln.Addr().String(), "version", version)
	if err := server.Serve(ctx, server.New(c.Addr, handler, logger), ln); err != nil {
		return err
	}
	logger.Info("plasma-sync shutdown complete")
	return nil
}

func healthcheck(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	if host == "::" {
		host = "::1"
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return fmt.Errorf("healthcheck request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: HTTP %d", resp.StatusCode)
	}
	return nil
}
