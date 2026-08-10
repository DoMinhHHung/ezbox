package command

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/DoMinhHHung/beebox/adapters/postgres"
	"github.com/DoMinhHHung/beebox/internal/runtimeconfig"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Run executes the small BeeBox CLI surface and returns a process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "BeeBox CLI requires a command; supported command: migrate")
		return 2
	}

	var err error
	switch args[0] {
	case "migrate":
		err = runMigrate(ctx, args[1:], stdout)
	default:
		err = fmt.Errorf("unknown BeeBox command %q", args[0])
	}
	if err != nil {
		fmt.Fprintf(stderr, "BeeBox CLI failed: %v\n", err)
		return 1
	}
	return 0
}

func runMigrate(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("migrate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var runtimeConfigPath string
	var providerID string
	flags.StringVar(&runtimeConfigPath, "runtime-config", "", "path to beebox.runtime/v1 configuration")
	flags.StringVar(&providerID, "provider", "", "configured PostgreSQL provider ID")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("migrate flags are invalid")
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("migrate does not accept positional arguments")
	}
	runtimeConfigPath = strings.TrimSpace(runtimeConfigPath)
	providerID = strings.TrimSpace(providerID)
	if runtimeConfigPath == "" {
		return fmt.Errorf("migrate requires --runtime-config <path>")
	}

	config, err := runtimeconfig.LoadRuntime(runtimeConfigPath)
	if err != nil {
		return err
	}
	selectedID, provider, err := selectPostgresProvider(config, providerID)
	if err != nil {
		return err
	}

	dsn, err := selectedPostgresDSN(selectedID, provider.DSNEnv)
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return fmt.Errorf("provider %q: PostgreSQL connection configuration is invalid", selectedID)
	}
	defer pool.Close()

	result, err := postgres.Migrate(ctx, pool)
	if err != nil {
		return fmt.Errorf("provider %q: %w", selectedID, err)
	}
	if result.Applied == 0 {
		fmt.Fprintln(stdout, "BeeBox PostgreSQL schema is already up to date")
	} else {
		fmt.Fprintln(stdout, "BeeBox PostgreSQL migrations complete")
	}
	fmt.Fprintf(stdout, "provider: %s\n", selectedID)
	fmt.Fprintf(stdout, "namespace: %s\n", result.Namespace)
	fmt.Fprintf(stdout, "applied: %d\n", result.Applied)
	return nil
}

func selectPostgresProvider(
	config runtimeconfig.RuntimeConfig,
	explicitID string,
) (string, runtimeconfig.ProviderConfig, error) {
	if explicitID != "" {
		provider, ok := config.Providers[explicitID]
		if !ok {
			return "", runtimeconfig.ProviderConfig{}, fmt.Errorf("configured provider %q does not exist", explicitID)
		}
		if provider.Kind != "postgres" {
			return "", runtimeconfig.ProviderConfig{}, fmt.Errorf("configured provider %q has kind %q; migrate requires postgres", explicitID, provider.Kind)
		}
		return explicitID, provider, nil
	}

	ids := make([]string, 0)
	for id, provider := range config.Providers {
		if provider.Kind == "postgres" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	switch len(ids) {
	case 0:
		return "", runtimeconfig.ProviderConfig{}, fmt.Errorf("Runtime config contains no PostgreSQL provider")
	case 1:
		return ids[0], config.Providers[ids[0]], nil
	default:
		quoted := make([]string, len(ids))
		for i, id := range ids {
			quoted[i] = fmt.Sprintf("%q", id)
		}
		return "", runtimeconfig.ProviderConfig{}, fmt.Errorf(
			"PostgreSQL provider selection is ambiguous across %s; specify --provider",
			strings.Join(quoted, ", "),
		)
	}
}

func selectedPostgresDSN(providerID, environmentName string) (string, error) {
	value, ok := os.LookupEnv(environmentName)
	if !ok || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("provider %q: required environment variable %s is not set", providerID, environmentName)
	}
	return strings.TrimSpace(value), nil
}
