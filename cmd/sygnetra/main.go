package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/camguise/sygnetra/internal/config"
	httpapp "github.com/camguise/sygnetra/internal/http"
	"github.com/camguise/sygnetra/internal/storage"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("load configuration", "error", err)
		os.Exit(1)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(logger)
	if err := storage.Initialize(cfg.DataDir); err != nil {
		logger.Error("initialize data directory", "error", err)
		os.Exit(1)
	}
	settings, err := config.LoadSettings(cfg.DataDir)
	if err != nil {
		logger.Error("load application settings", "error", err)
		os.Exit(1)
	}

	handler, err := httpapp.NewHandlerWithConfig(logger, cfg, settings)
	if err != nil {
		logger.Error("configure application", "error", err)
		os.Exit(1)
	}
	server := &http.Server{Addr: cfg.ListenAddress, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("shutdown server", "error", err)
		}
	}()

	logger.Info("starting Sygnetra", "listen_address", cfg.ListenAddress, "data_dir", cfg.DataDir, "development_only", cfg.OIDCClientID == "")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server failed", "error", err)
		os.Exit(1)
	}
}
