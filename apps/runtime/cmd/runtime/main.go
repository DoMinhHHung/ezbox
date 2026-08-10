package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/bootstrap"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
)

func main() {
	if err := run(); err != nil {
		slog.Error("BeeBox Runtime startup failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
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

	if cfg.RuntimeConfigPath != "" {
		runtimeConfig, err := config.LoadRuntime(cfg.RuntimeConfigPath)
		if err != nil {
			return err
		}
		resolved, err := bootstrap.Build(context.Background(), executionPlan, runtimeConfig)
		if err != nil {
			return fmt.Errorf("resolve Runtime providers: %w", err)
		}
		defer resolved.Close()
		slog.Info(
			"Runtime provider resolution ready",
			"configVersion", runtimeConfig.ConfigVersion,
			"providers", len(runtimeConfig.Providers),
		)
	}

	slog.Info("BeeBox Runtime definition plane ready", "functions", len(executionPlan.Functions))
	return nil
}
