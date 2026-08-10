package bootstrap

import (
	"context"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/execution"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/provider"
)

// Runtime is the smallest resolved execution bootstrap state needed by the
// next invocation-transport slice. It owns provider resources until Close.
type Runtime struct {
	Executor  *execution.Executor
	providers *provider.Set
}

func Build(ctx context.Context, runtimePlan plan.Plan, runtimeConfig config.RuntimeConfig) (*Runtime, error) {
	providers, err := provider.Bootstrap(ctx, runtimePlan, runtimeConfig)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		Executor:  execution.NewResolved(runtimePlan, providers.AuthDependencies()),
		providers: providers,
	}, nil
}

func (r *Runtime) Close() {
	if r == nil || r.providers == nil {
		return
	}
	r.providers.Close()
}
