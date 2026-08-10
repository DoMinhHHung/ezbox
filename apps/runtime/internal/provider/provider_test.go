package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/config"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
)

func TestProviderCapabilityOwnershipIsCodeDefined(t *testing.T) {
	postgresCapabilities := []string{
		capabilityIdentity,
		capabilityCredential,
		capabilityVerification,
		capabilityTransaction,
	}
	for _, capability := range postgresCapabilities {
		if !supports("postgres", capability) {
			t.Fatalf("postgres does not satisfy %q", capability)
		}
	}
	for _, capability := range []string{capabilityEmail, "beebox.store.entity", "beebox.cache"} {
		if supports("postgres", capability) {
			t.Fatalf("postgres unexpectedly satisfies %q", capability)
		}
	}
	if !supports("gmail-smtp", capabilityEmail) {
		t.Fatal("gmail-smtp does not satisfy email sender")
	}
	for _, capability := range postgresCapabilities {
		if supports("gmail-smtp", capability) {
			t.Fatalf("gmail-smtp unexpectedly satisfies %q", capability)
		}
	}
	if supports("unknown", capabilityEmail) {
		t.Fatal("unknown provider kind became a capability candidate")
	}
}

func TestResolveAutoAmbiguousAndExplicitBindings(t *testing.T) {
	t.Run("zero candidate fails", func(t *testing.T) {
		_, err := Resolve(plan.Plan{Functions: []plan.Function{{
			Name:                 "article",
			Kind:                 "beebox.crud.entity",
			RequiredCapabilities: []string{"beebox.store.entity"},
		}}}, config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
		}})
		if err == nil || !strings.Contains(err.Error(), "no provider satisfies capability \"beebox.store.entity\"") {
			t.Fatalf("zero-candidate error = %v", err)
		}
	})

	t.Run("one candidate auto resolves", func(t *testing.T) {
		resolution, err := Resolve(passwordlessPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
		}})
		if err != nil {
			t.Fatalf("auto resolve: %v", err)
		}
		if got := resolution.bindings["signup"][capabilityIdentity]; got != "postgres-main" {
			t.Fatalf("auto-resolved provider = %q", got)
		}
	})

	t.Run("multiple candidates fail deterministically", func(t *testing.T) {
		_, err := Resolve(passwordlessPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-b": postgresConfig("BEEBOX_POSTGRES_B_DSN"),
			"postgres-a": postgresConfig("BEEBOX_POSTGRES_A_DSN"),
		}})
		if err == nil || !strings.Contains(err.Error(), `"postgres-a", "postgres-b"`) {
			t.Fatalf("ambiguity error = %v", err)
		}
	})

	t.Run("explicit binding resolves ambiguity", func(t *testing.T) {
		resolution, err := Resolve(passwordlessPlan("signup"), config.RuntimeConfig{
			Providers: map[string]config.ProviderConfig{
				"postgres-a": postgresConfig("BEEBOX_POSTGRES_A_DSN"),
				"postgres-b": postgresConfig("BEEBOX_POSTGRES_B_DSN"),
			},
			Bindings: map[string]map[string]string{
				"signup": {capabilityIdentity: "postgres-b"},
			},
		})
		if err != nil {
			t.Fatalf("explicit resolve: %v", err)
		}
		if got := resolution.bindings["signup"][capabilityIdentity]; got != "postgres-b" {
			t.Fatalf("explicit provider = %q", got)
		}
	})

	t.Run("explicit binding is valid when unambiguous", func(t *testing.T) {
		_, err := Resolve(passwordlessPlan("signup"), config.RuntimeConfig{
			Providers: map[string]config.ProviderConfig{
				"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
			},
			Bindings: map[string]map[string]string{
				"signup": {capabilityIdentity: "postgres-main"},
			},
		})
		if err != nil {
			t.Fatalf("unambiguous explicit binding rejected: %v", err)
		}
	})
}

func TestResolveRejectsInvalidBindings(t *testing.T) {
	tests := []struct {
		name     string
		plan     plan.Plan
		config   config.RuntimeConfig
		wantText string
	}{
		{
			name: "unknown provider",
			plan: passwordlessPlan("signup"),
			config: config.RuntimeConfig{
				Providers: map[string]config.ProviderConfig{"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN")},
				Bindings:  map[string]map[string]string{"signup": {capabilityIdentity: "missing"}},
			},
			wantText: "unknown provider",
		},
		{
			name: "provider lacks capability",
			plan: passwordlessPlan("signup"),
			config: config.RuntimeConfig{
				Providers: map[string]config.ProviderConfig{
					"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
					"gmail-main":    gmailConfig(),
				},
				Bindings: map[string]map[string]string{"signup": {capabilityIdentity: "gmail-main"}},
			},
			wantText: "does not satisfy",
		},
		{
			name: "unknown function",
			plan: passwordlessPlan("signup"),
			config: config.RuntimeConfig{
				Providers: map[string]config.ProviderConfig{"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN")},
				Bindings:  map[string]map[string]string{"missing": {capabilityIdentity: "postgres-main"}},
			},
			wantText: "unknown function",
		},
		{
			name: "capability not required",
			plan: passwordlessPlan("signup"),
			config: config.RuntimeConfig{
				Providers: map[string]config.ProviderConfig{
					"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
					"gmail-main":    gmailConfig(),
				},
				Bindings: map[string]map[string]string{"signup": {capabilityEmail: "gmail-main"}},
			},
			wantText: "not required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Resolve(tt.plan, tt.config)
			if err == nil || !strings.Contains(err.Error(), tt.wantText) {
				t.Fatalf("Resolve() error = %v, want %q", err, tt.wantText)
			}
		})
	}
}

func TestResolveEnforcesAuthTransactionColocation(t *testing.T) {
	t.Run("password signup same provider is valid", func(t *testing.T) {
		_, err := Resolve(passwordPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
		}})
		if err != nil {
			t.Fatalf("password transaction co-location: %v", err)
		}
	})

	t.Run("verified password signup same provider plus Gmail is valid", func(t *testing.T) {
		_, err := Resolve(verifiedPasswordPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
			"gmail-main":    gmailConfig(),
		}})
		if err != nil {
			t.Fatalf("verified password transaction co-location: %v", err)
		}
	})

	t.Run("verified passwordless signup same provider plus Gmail is valid", func(t *testing.T) {
		_, err := Resolve(verifiedPasswordlessPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
			"gmail-main":    gmailConfig(),
		}})
		if err != nil {
			t.Fatalf("verified passwordless transaction co-location: %v", err)
		}
	})

	for _, mismatch := range []struct {
		name       string
		plan       plan.Plan
		capability string
	}{
		{name: "identity differs from transaction", plan: passwordPlan("signup"), capability: capabilityIdentity},
		{name: "credential differs from transaction", plan: passwordPlan("signup"), capability: capabilityCredential},
		{name: "verification differs from transaction", plan: verifiedPasswordlessPlan("signup"), capability: capabilityVerification},
	} {
		t.Run(mismatch.name, func(t *testing.T) {
			bindings := map[string]string{}
			for _, capability := range mismatch.plan.Functions[0].RequiredCapabilities {
				switch capability {
				case capabilityEmail:
					bindings[capability] = "gmail-main"
				default:
					bindings[capability] = "postgres-a"
				}
			}
			bindings[mismatch.capability] = "postgres-b"
			_, err := Resolve(mismatch.plan, config.RuntimeConfig{
				Providers: map[string]config.ProviderConfig{
					"postgres-a": postgresConfig("BEEBOX_POSTGRES_A_DSN"),
					"postgres-b": postgresConfig("BEEBOX_POSTGRES_B_DSN"),
					"gmail-main": gmailConfig(),
				},
				Bindings: map[string]map[string]string{"signup": bindings},
			})
			if err == nil || !strings.Contains(err.Error(), "transactional capabilities resolve to different provider instances") {
				t.Fatalf("co-location mismatch error = %v", err)
			}
		})
	}
}

func TestBootstrapLoadsSecretsSafely(t *testing.T) {
	t.Run("missing postgres DSN env", func(t *testing.T) {
		config := config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_MISSING_POSTGRES_DSN"),
		}}
		_, err := Bootstrap(context.Background(), passwordlessPlan("signup"), config)
		if err == nil || !strings.Contains(err.Error(), "BEEBOX_MISSING_POSTGRES_DSN") {
			t.Fatalf("missing DSN error = %v", err)
		}
	})

	t.Run("missing Gmail account env", func(t *testing.T) {
		setVerifiedBootstrapEnv(t)
		t.Setenv("BEEBOX_GMAIL_ACCOUNT", "")
		_, err := Bootstrap(context.Background(), verifiedPasswordlessPlan("signup"), verifiedRuntimeConfig())
		if err == nil || !strings.Contains(err.Error(), "BEEBOX_GMAIL_ACCOUNT") {
			t.Fatalf("missing Gmail account error = %v", err)
		}
	})

	t.Run("missing Gmail App Password env", func(t *testing.T) {
		setVerifiedBootstrapEnv(t)
		t.Setenv("BEEBOX_GMAIL_APP_PASSWORD", "")
		_, err := Bootstrap(context.Background(), verifiedPasswordlessPlan("signup"), verifiedRuntimeConfig())
		if err == nil || !strings.Contains(err.Error(), "BEEBOX_GMAIL_APP_PASSWORD") {
			t.Fatalf("missing Gmail App Password error = %v", err)
		}
	})

	t.Run("secret values never enter construction errors", func(t *testing.T) {
		const dsnSecret = "SECRET-POSTGRES-DSN-SENTINEL"
		t.Setenv("BEEBOX_POSTGRES_DSN", "://"+dsnSecret)
		_, err := Bootstrap(context.Background(), passwordlessPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
		}})
		if err == nil || strings.Contains(err.Error(), dsnSecret) {
			t.Fatalf("postgres construction error leaked secret: %v", err)
		}
	})
}

func TestBootstrapVerificationKeyRules(t *testing.T) {
	t.Run("valid base64 key is injected", func(t *testing.T) {
		setVerifiedBootstrapEnv(t)
		set, err := Bootstrap(context.Background(), verifiedPasswordlessPlan("signup"), verifiedRuntimeConfig())
		if err != nil {
			t.Fatalf("bootstrap verified dependencies: %v", err)
		}
		defer set.Close()
		key := set.AuthDependencies()["signup"].VerificationKey
		if len(key) != 32 {
			t.Fatalf("decoded verification key length = %d", len(key))
		}
	})

	t.Run("invalid base64 fails", func(t *testing.T) {
		t.Setenv("BEEBOX_VERIFICATION_KEY", "not-base64!!!")
		_, err := Bootstrap(context.Background(), verifiedPasswordlessPlan("signup"), verifiedRuntimeConfig())
		if err == nil || !strings.Contains(err.Error(), "not valid base64") || strings.Contains(err.Error(), "not-base64!!!") {
			t.Fatalf("invalid base64 error = %v", err)
		}
	})

	t.Run("short decoded key fails", func(t *testing.T) {
		t.Setenv("BEEBOX_VERIFICATION_KEY", base64.StdEncoding.EncodeToString([]byte("short")))
		_, err := Bootstrap(context.Background(), verifiedPasswordlessPlan("signup"), verifiedRuntimeConfig())
		if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
			t.Fatalf("short verification key error = %v", err)
		}
	})

	t.Run("email otp requires key reference", func(t *testing.T) {
		config := verifiedRuntimeConfig()
		config.Runtime.VerificationKeyEnv = ""
		_, err := Bootstrap(context.Background(), verifiedPasswordlessPlan("signup"), config)
		if err == nil || !strings.Contains(err.Error(), "verification key environment reference is required") {
			t.Fatalf("missing verification key reference error = %v", err)
		}
	})

	t.Run("no verification does not require key", func(t *testing.T) {
		t.Setenv("BEEBOX_POSTGRES_DSN", "postgres://user:password@127.0.0.1:1/beebox")
		set, err := Bootstrap(context.Background(), passwordlessPlan("signup"), config.RuntimeConfig{Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
		}})
		if err != nil {
			t.Fatalf("no-verification bootstrap required key: %v", err)
		}
		set.Close()
	})
}

func TestBootstrapReusesInstancesPerProviderIDAcrossFunctions(t *testing.T) {
	setVerifiedBootstrapEnv(t)
	plan := plan.Plan{Functions: []plan.Function{
		verifiedPasswordlessPlan("signupCustomer").Functions[0],
		verifiedPasswordlessPlan("signupAdmin").Functions[0],
	}}
	config := config.RuntimeConfig{
		Runtime: config.RuntimeSettings{VerificationKeyEnv: "BEEBOX_VERIFICATION_KEY"},
		Providers: map[string]config.ProviderConfig{
			"postgres-customer": postgresConfig("BEEBOX_POSTGRES_CUSTOMER_DSN"),
			"postgres-admin":    postgresConfig("BEEBOX_POSTGRES_ADMIN_DSN"),
			"gmail-main":        gmailConfig(),
		},
		Bindings: map[string]map[string]string{
			"signupCustomer": verifiedBindings("postgres-customer", "gmail-main", false),
			"signupAdmin":    verifiedBindings("postgres-admin", "gmail-main", false),
		},
	}
	t.Setenv("BEEBOX_POSTGRES_CUSTOMER_DSN", "postgres://user:password@127.0.0.1:1/customer")
	t.Setenv("BEEBOX_POSTGRES_ADMIN_DSN", "postgres://user:password@127.0.0.1:1/admin")

	set, err := Bootstrap(context.Background(), plan, config)
	if err != nil {
		t.Fatalf("bootstrap per-function providers: %v", err)
	}
	defer set.Close()

	dependencies := set.AuthDependencies()
	customer := dependencies["signupCustomer"]
	admin := dependencies["signupAdmin"]
	if reflect.ValueOf(customer.Transactions).Pointer() == reflect.ValueOf(admin.Transactions).Pointer() {
		t.Fatal("different PostgreSQL provider IDs collapsed into one transaction domain")
	}
	if customer.Emails != admin.Emails {
		t.Fatal("shared Gmail provider ID was not reused as one EmailSender instance")
	}
	if reflect.ValueOf(customer.Identities).Pointer() != reflect.ValueOf(customer.Transactions).Pointer() {
		t.Fatal("customer identity and transaction capabilities did not share one PostgreSQL instance")
	}
	if reflect.ValueOf(admin.Identities).Pointer() != reflect.ValueOf(admin.Transactions).Pointer() {
		t.Fatal("admin identity and transaction capabilities did not share one PostgreSQL instance")
	}
}

func passwordlessPlan(name string) plan.Plan {
	return plan.Plan{Functions: []plan.Function{{
		Name:                 name,
		Kind:                 "beebox.auth.signup",
		RequiredCapabilities: []string{capabilityIdentity},
	}}}
}

func passwordPlan(name string) plan.Plan {
	return plan.Plan{Functions: []plan.Function{{
		Name: name,
		Kind: "beebox.auth.signup",
		RequiredCapabilities: []string{
			capabilityCredential,
			capabilityIdentity,
			capabilityTransaction,
		},
	}}}
}

func verifiedPasswordlessPlan(name string) plan.Plan {
	return plan.Plan{Functions: []plan.Function{{
		Name: name,
		Kind: "beebox.auth.signup",
		RequiredCapabilities: []string{
			capabilityEmail,
			capabilityIdentity,
			capabilityTransaction,
			capabilityVerification,
		},
		Verification: &manifest.Verification{Method: "email_otp"},
	}}}
}

func verifiedPasswordPlan(name string) plan.Plan {
	result := verifiedPasswordlessPlan(name)
	result.Functions[0].RequiredCapabilities = []string{
		capabilityCredential,
		capabilityEmail,
		capabilityIdentity,
		capabilityTransaction,
		capabilityVerification,
	}
	return result
}

func postgresConfig(env string) config.ProviderConfig {
	return config.ProviderConfig{Kind: "postgres", DSNEnv: env}
}

func gmailConfig() config.ProviderConfig {
	return config.ProviderConfig{
		Kind:           "gmail-smtp",
		AccountEnv:     "BEEBOX_GMAIL_ACCOUNT",
		AppPasswordEnv: "BEEBOX_GMAIL_APP_PASSWORD",
		Timeout:        "30s",
	}
}

func verifiedRuntimeConfig() config.RuntimeConfig {
	return config.RuntimeConfig{
		Runtime: config.RuntimeSettings{VerificationKeyEnv: "BEEBOX_VERIFICATION_KEY"},
		Providers: map[string]config.ProviderConfig{
			"postgres-main": postgresConfig("BEEBOX_POSTGRES_DSN"),
			"gmail-main":    gmailConfig(),
		},
	}
}

func setVerifiedBootstrapEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BEEBOX_POSTGRES_DSN", "postgres://user:password@127.0.0.1:1/beebox")
	t.Setenv("BEEBOX_GMAIL_ACCOUNT", "sender@example.com")
	t.Setenv("BEEBOX_GMAIL_APP_PASSWORD", "FAKE-APP-PASSWORD-SENTINEL")
	t.Setenv("BEEBOX_VERIFICATION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
}

func verifiedBindings(postgresID, gmailID string, includeCredential bool) map[string]string {
	bindings := map[string]string{
		capabilityIdentity:     postgresID,
		capabilityVerification: postgresID,
		capabilityTransaction:  postgresID,
		capabilityEmail:        gmailID,
	}
	if includeCredential {
		bindings[capabilityCredential] = postgresID
	}
	return bindings
}
