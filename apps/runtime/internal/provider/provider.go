package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/DoMinhHHung/beebox/adapters/gmail"
	"github.com/DoMinhHHung/beebox/adapters/postgres"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	capabilityIdentity     = "beebox.store.identity"
	capabilityCredential   = "beebox.store.credential"
	capabilityVerification = "beebox.store.verification"
	capabilityEmail        = "beebox.email.sender"
	capabilityTransaction  = "beebox.transaction"
)

var providerCapabilities = map[string]map[string]struct{}{
	"postgres": {
		capabilityIdentity:     {},
		capabilityCredential:   {},
		capabilityVerification: {},
		capabilityTransaction:  {},
	},
	"gmail-smtp": {
		capabilityEmail: {},
	},
}

// Resolution is Runtime WHERE state mapping each planned function capability
// to one configured provider instance. It is separate from the provider-neutral
// canonical Plan.
type Resolution struct {
	bindings map[string]map[string]string
}

// Set owns constructed provider instances and the function-specific maintained
// auth dependencies derived from a validated Resolution.
type Set struct {
	resolution       Resolution
	authDependencies map[string]auth.Dependencies
	closers          []func()
	closeOnce        sync.Once
}

type instance struct {
	identity      auth.IdentityStore
	transactions  auth.TransactionManager
	verifications auth.VerificationStore
	emails        auth.EmailSender
	close         func()
}

func Resolve(runtimePlan plan.Plan, runtimeConfig config.RuntimeConfig) (Resolution, error) {
	functions := make(map[string]plan.Function, len(runtimePlan.Functions))
	for _, function := range runtimePlan.Functions {
		functions[function.Name] = function
	}

	bindingFunctions := make([]string, 0, len(runtimeConfig.Bindings))
	for name := range runtimeConfig.Bindings {
		bindingFunctions = append(bindingFunctions, name)
	}
	sort.Strings(bindingFunctions)
	for _, functionName := range bindingFunctions {
		function, ok := functions[functionName]
		if !ok {
			return Resolution{}, fmt.Errorf("binding references unknown function %q", functionName)
		}
		required := stringSet(function.RequiredCapabilities)
		capabilities := sortedMapKeys(runtimeConfig.Bindings[functionName])
		for _, capability := range capabilities {
			if _, ok := required[capability]; !ok {
				return Resolution{}, fmt.Errorf("function %q: binding for capability %q is stale because the capability is not required", functionName, capability)
			}
			providerID := runtimeConfig.Bindings[functionName][capability]
			providerConfig, ok := runtimeConfig.Providers[providerID]
			if !ok {
				return Resolution{}, fmt.Errorf("function %q: binding for capability %q references unknown provider %q", functionName, capability, providerID)
			}
			if !supports(providerConfig.Kind, capability) {
				return Resolution{}, fmt.Errorf("function %q: binding for %q references provider %q, which does not satisfy that capability", functionName, capability, providerID)
			}
		}
	}

	bindings := make(map[string]map[string]string, len(runtimePlan.Functions))
	for _, function := range runtimePlan.Functions {
		resolved := make(map[string]string, len(function.RequiredCapabilities))
		for _, capability := range function.RequiredCapabilities {
			if explicit, ok := runtimeConfig.Bindings[function.Name][capability]; ok {
				resolved[capability] = explicit
				continue
			}

			candidates := candidateProviders(runtimeConfig.Providers, capability)
			switch len(candidates) {
			case 0:
				return Resolution{}, fmt.Errorf("function %q: no provider satisfies capability %q", function.Name, capability)
			case 1:
				resolved[capability] = candidates[0]
			default:
				return Resolution{}, fmt.Errorf(
					"function %q: capability %q is ambiguous across providers %s; add an explicit binding",
					function.Name,
					capability,
					quotedList(candidates),
				)
			}
		}
		if err := validateTransactionColocation(function, resolved); err != nil {
			return Resolution{}, err
		}
		bindings[function.Name] = resolved
	}
	return Resolution{bindings: bindings}, nil
}

func Bootstrap(ctx context.Context, runtimePlan plan.Plan, runtimeConfig config.RuntimeConfig) (*Set, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolution, err := Resolve(runtimePlan, runtimeConfig)
	if err != nil {
		return nil, err
	}

	verificationKey, err := loadVerificationKey(runtimePlan, runtimeConfig)
	if err != nil {
		return nil, err
	}

	instances := make(map[string]instance, len(runtimeConfig.Providers))
	providerIDs := sortedProviderIDs(runtimeConfig.Providers)
	closers := make([]func(), 0, len(providerIDs))
	cleanup := func() {
		for index := len(closers) - 1; index >= 0; index-- {
			closers[index]()
		}
	}
	for _, providerID := range providerIDs {
		if err := ctx.Err(); err != nil {
			cleanup()
			return nil, err
		}
		providerConfig := runtimeConfig.Providers[providerID]
		constructed, err := constructProvider(ctx, providerID, providerConfig)
		if err != nil {
			cleanup()
			return nil, err
		}
		instances[providerID] = constructed
		if constructed.close != nil {
			closers = append(closers, constructed.close)
		}
	}

	dependencies := make(map[string]auth.Dependencies, len(runtimePlan.Functions))
	for _, function := range runtimePlan.Functions {
		if function.Kind != "beebox.auth.signup" {
			continue
		}
		resolved := resolution.bindings[function.Name]
		dependency := auth.Dependencies{}
		if function.Verification != nil && function.Verification.Method == "email_otp" {
			dependency.VerificationKey = append([]byte(nil), verificationKey...)
		}
		for capability, providerID := range resolved {
			provider := instances[providerID]
			switch capability {
			case capabilityIdentity:
				dependency.Identities = provider.identity
			case capabilityVerification:
				dependency.Verifications = provider.verifications
			case capabilityEmail:
				dependency.Emails = provider.emails
			case capabilityTransaction:
				dependency.Transactions = provider.transactions
			case capabilityCredential:
				// Credential persistence is accessed through the transactional
				// store. Resolution still validates its provider identity and
				// transaction co-location explicitly.
			}
		}
		dependencies[function.Name] = dependency
	}

	return &Set{
		resolution:       resolution,
		authDependencies: dependencies,
		closers:          closers,
	}, nil
}

func (s *Set) AuthDependencies() map[string]auth.Dependencies {
	if s == nil {
		return nil
	}
	result := make(map[string]auth.Dependencies, len(s.authDependencies))
	for name, dependency := range s.authDependencies {
		clone := dependency
		clone.VerificationKey = append([]byte(nil), dependency.VerificationKey...)
		result[name] = clone
	}
	return result
}

func (s *Set) ProviderID(functionName, capability string) (string, bool) {
	if s == nil {
		return "", false
	}
	providerID, ok := s.resolution.bindings[functionName][capability]
	return providerID, ok
}

func (s *Set) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		for index := len(s.closers) - 1; index >= 0; index-- {
			s.closers[index]()
		}
	})
}

func constructProvider(ctx context.Context, providerID string, providerConfig config.ProviderConfig) (instance, error) {
	switch providerConfig.Kind {
	case "postgres":
		dsn, err := requiredEnvironment(providerConfig.DSNEnv)
		if err != nil {
			return instance{}, fmt.Errorf("provider %q: %w", providerID, err)
		}
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			return instance{}, fmt.Errorf("provider %q: postgres construction failed", providerID)
		}
		adapter, err := postgres.NewWithDomain(pool, providerID)
		if err != nil {
			pool.Close()
			return instance{}, fmt.Errorf("provider %q: postgres construction failed", providerID)
		}
		return instance{
			identity:      adapter,
			transactions:  adapter,
			verifications: adapter,
			close:         pool.Close,
		}, nil
	case "gmail-smtp":
		account, err := requiredEnvironment(providerConfig.AccountEnv)
		if err != nil {
			return instance{}, fmt.Errorf("provider %q: %w", providerID, err)
		}
		appPassword, err := requiredEnvironment(providerConfig.AppPasswordEnv)
		if err != nil {
			return instance{}, fmt.Errorf("provider %q: %w", providerID, err)
		}
		timeout, err := providerConfig.TimeoutDuration()
		if err != nil {
			return instance{}, fmt.Errorf("provider %q: gmail-smtp construction failed", providerID)
		}
		adapter, err := gmail.New(gmail.Config{
			Account:     account,
			AppPassword: appPassword,
			Timeout:     timeout,
		})
		if err != nil {
			return instance{}, fmt.Errorf("provider %q: gmail-smtp construction failed", providerID)
		}
		return instance{emails: adapter}, nil
	default:
		return instance{}, fmt.Errorf("provider %q uses unsupported kind %q", providerID, providerConfig.Kind)
	}
}

func loadVerificationKey(runtimePlan plan.Plan, runtimeConfig config.RuntimeConfig) ([]byte, error) {
	required := false
	for _, function := range runtimePlan.Functions {
		if function.Verification != nil && function.Verification.Method == "email_otp" {
			required = true
			break
		}
	}
	if !required {
		return nil, nil
	}

	envName := runtimeConfig.Runtime.VerificationKeyEnv
	if envName == "" {
		return nil, errors.New("runtime verification key environment reference is required for email_otp execution")
	}
	encoded, err := requiredEnvironment(envName)
	if err != nil {
		return nil, err
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("runtime verification key from environment variable %q is not valid base64", envName)
	}
	if len(decoded) < 32 {
		return nil, fmt.Errorf("runtime verification key from environment variable %q must decode to at least 32 bytes", envName)
	}
	return decoded, nil
}

func requiredEnvironment(name string) (string, error) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return "", fmt.Errorf("required environment variable %q is not set or empty", name)
	}
	return value, nil
}

func candidateProviders(providers map[string]config.ProviderConfig, capability string) []string {
	candidates := make([]string, 0)
	for providerID, providerConfig := range providers {
		if supports(providerConfig.Kind, capability) {
			candidates = append(candidates, providerID)
		}
	}
	sort.Strings(candidates)
	return candidates
}

func supports(kind, capability string) bool {
	capabilities, ok := providerCapabilities[kind]
	if !ok {
		return false
	}
	_, ok = capabilities[capability]
	return ok
}

func validateTransactionColocation(function plan.Function, resolved map[string]string) error {
	if function.Kind != "beebox.auth.signup" {
		return nil
	}
	transactionProvider, ok := resolved[capabilityTransaction]
	if !ok {
		return nil
	}
	for _, capability := range []string{capabilityIdentity, capabilityCredential, capabilityVerification} {
		providerID, required := resolved[capability]
		if !required {
			continue
		}
		if providerID != transactionProvider {
			return fmt.Errorf(
				"function %q: transactional capabilities resolve to different provider instances: %q uses %q while %q uses %q",
				function.Name,
				capability,
				providerID,
				capabilityTransaction,
				transactionProvider,
			)
		}
	}
	return nil
}

func sortedProviderIDs(providers map[string]config.ProviderConfig) []string {
	ids := make([]string, 0, len(providers))
	for id := range providers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func sortedMapKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func stringSet(values []string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		set[value] = struct{}{}
	}
	return set
}

func quotedList(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = fmt.Sprintf("%q", value)
	}
	return strings.Join(quoted, ", ")
}
