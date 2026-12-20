package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata"

	"github.com/michibiki-io/attestation-gateway/internal/attestation"
	"github.com/michibiki-io/attestation-gateway/internal/audit/storage/bunrepo"
	"github.com/michibiki-io/attestation-gateway/internal/logging"
	"github.com/michibiki-io/attestation-gateway/internal/version"
)

func main() {
	if err := run(); err != nil {
		slog.Error("attestation gateway stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg, err := attestation.Load()
	if err != nil {
		return err
	}
	slog.SetDefault(logging.New(cfg.LogLevel))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	store, err := bunrepo.OpenDecisions(ctx, bunrepo.Config{StorageType: cfg.AuditDriver, SQLitePath: cfg.AuditPath, DSN: cfg.AuditDSN})
	if err != nil {
		return errors.New("audit database initialization failed")
	}
	defer store.Close()
	slog.Info("starting attestation gateway", "version", version.Value(), "commit", version.Commit())
	return attestation.Run(ctx, cfg, store, os.Stdout)
}
