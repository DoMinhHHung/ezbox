package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/bootstrap"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/httptransport"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/invocation"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("BeeBox Runtime startup failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	slog.Info("BeeBox Runtime starting")

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load Runtime configuration: %w", err)
	}
	validator, err := manifest.NewValidator()
	if err != nil {
		return fmt.Errorf("initialize canonical contract validation: %w", err)
	}
	canonicalManifest, err := manifest.Load(cfg.ManifestPath, validator)
	if err != nil {
		return err
	}

	executionPlan := plan.Build(canonicalManifest)
	slog.Info("Canonical Manifest loaded and validated", "functions", len(executionPlan.Functions))

	if cfg.HTTPAddr == "" {
		if cfg.RuntimeConfigPath != "" {
			resolved, runtimeConfig, err := buildRuntime(ctx, executionPlan, cfg.RuntimeConfigPath)
			if err != nil {
				return err
			}
			resolved.Close()
			slog.Info("Runtime provider resolution ready", "configVersion", runtimeConfig.ConfigVersion, "providers", len(runtimeConfig.Providers))
		}
		slog.Info("BeeBox Runtime definition plane ready", "functions", len(executionPlan.Functions))
		return nil
	}

	if cfg.RuntimeConfigPath == "" {
		return fmt.Errorf("%s is required when %s enables HTTP execution mode", config.RuntimeConfigPathEnv, config.RuntimeHTTPAddrEnv)
	}

	resolved, runtimeConfig, err := buildRuntime(ctx, executionPlan, cfg.RuntimeConfigPath)
	if err != nil {
		return err
	}
	defer resolved.Close()

	invocationHandler, err := invocation.NewHandler(executionPlan, resolved.Executor)
	if err != nil {
		return fmt.Errorf("initialize Invocation Protocol handler: %w", err)
	}
	transport, err := httptransport.New(invocationHandler)
	if err != nil {
		return fmt.Errorf("initialize HTTP transport: %w", err)
	}
	listener, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen on configured HTTP address %q: %w", cfg.HTTPAddr, err)
	}
	server := httptransport.NewServer(cfg.HTTPAddr, transport)
	slog.Info(
		"Runtime HTTP transport ready",
		"addr", listener.Addr().String(),
		"configVersion", runtimeConfig.ConfigVersion,
		"providers", len(runtimeConfig.Providers),
	)
	return httptransport.Serve(ctx, server, listener, transport)
}

func buildRuntime(ctx context.Context, executionPlan plan.Plan, runtimeConfigPath string) (*bootstrap.Runtime, config.RuntimeConfig, error) {
	runtimeConfig, err := config.LoadRuntime(runtimeConfigPath)
	if err != nil {
		return nil, config.RuntimeConfig{}, err
	}
	resolved, err := bootstrap.Build(ctx, executionPlan, runtimeConfig)
	if err != nil {
		return nil, config.RuntimeConfig{}, fmt.Errorf("resolve Runtime providers: %w", err)
	}
	return resolved, runtimeConfig, nil
}
