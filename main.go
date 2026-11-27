package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nettrace-ai/internal/capture"
	"nettrace-ai/internal/config"
	"nettrace-ai/internal/detection"
	"nettrace-ai/internal/events"
	"nettrace-ai/internal/proxy"
	"nettrace-ai/internal/server"
	"nettrace-ai/internal/store"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	cfg := config.Load()
	allowedHosts, err := proxy.NewAllowlist(cfg.AllowedHosts)
	if err != nil {
		return err
	}
	monitor, err := capture.New(cfg.CaptureInterface)
	if err != nil {
		return err
	}
	database, err := store.Open(cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer func() {
		if err := database.Close(); err != nil {
			log.Printf("close SQLite database: %v", err)
		}
	}()

	hub := events.NewHub()
	detector := detection.New()
	proxyHandler := proxy.NewHandler(database, hub, detector, allowedHosts)
	defer proxyHandler.Close()

	apiServer := &http.Server{
		Addr:              cfg.APIAddress,
		Handler:           server.NewHandler(monitor, database, hub, len(allowedHosts)),
		ReadHeaderTimeout: 5 * time.Second,
	}
	proxyServer := &http.Server{
		Addr:              cfg.ProxyAddress,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		runRetentionCleanup(ctx, database)
	}()
	errorsChannel := make(chan error, 2)
	go func() { errorsChannel <- apiServer.ListenAndServe() }()
	go func() { errorsChannel <- proxyServer.ListenAndServe() }()

	log.Printf("NetTrace API: http://%s", cfg.APIAddress)
	log.Printf("NetTrace explicit proxy: http://%s (allowed hosts: %d)", cfg.ProxyAddress, len(allowedHosts))
	if len(allowedHosts) == 0 {
		log.Print("proxy forwarding is disabled until ALLOWED_PROXY_HOSTS is configured")
	}

	var serverErr error
	select {
	case <-ctx.Done():
	case err := <-errorsChannel:
		if !errors.Is(err, http.ErrServerClosed) {
			serverErr = err
		}
	}

	stop()
	shutdown(apiServer, proxyServer)
	<-cleanupDone
	return serverErr
}

func runRetentionCleanup(ctx context.Context, database *store.Store) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			cleanupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := database.PruneExpired(cleanupCtx, now.UTC()); err != nil {
				log.Printf("prune expired NetTrace data: %v", err)
			}
			cancel()
		}
	}
}

func shutdown(servers ...*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("server shutdown failed: %v", err)
		}
	}
}
