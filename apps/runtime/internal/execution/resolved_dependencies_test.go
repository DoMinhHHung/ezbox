package execution

import (
	"context"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	authfunction "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestNewResolvedUsesFunctionSpecificAuthDependencies(t *testing.T) {
	runtimePlan := plan.Plan{Functions: []plan.Function{
		{Name: "signupCustomer", Kind: "beebox.auth.signup", RequiredCapabilities: []string{"beebox.store.identity"}},
		{Name: "signupAdmin", Kind: "beebox.auth.signup", RequiredCapabilities: []string{"beebox.store.identity"}},
	}}
	customer := &recordingCapabilities{}
	admin := &recordingCapabilities{}
	executor := NewResolved(runtimePlan, map[string]authfunction.Dependencies{
		"signupCustomer": {Identities: customer},
		"signupAdmin":    {Identities: admin},
	})

	if _, err := executor.Execute(context.Background(), "signupCustomer", nil); err != nil {
		t.Fatalf("execute customer signup: %v", err)
	}
	if len(customer.identities) != 1 || len(admin.identities) != 0 {
		t.Fatalf("customer execution identity counts = customer:%d admin:%d", len(customer.identities), len(admin.identities))
	}

	if _, err := executor.Execute(context.Background(), "signupAdmin", nil); err != nil {
		t.Fatalf("execute admin signup: %v", err)
	}
	if len(customer.identities) != 1 || len(admin.identities) != 1 {
		t.Fatalf("admin execution identity counts = customer:%d admin:%d", len(customer.identities), len(admin.identities))
	}
}

func TestVerifyEmailOTPUsesFunctionSpecificResolvedDomain(t *testing.T) {
	verification := func() *manifest.Verification {
		return &manifest.Verification{
			Method:      "email_otp",
			Field:       "email",
			TTLSeconds:  manifest.CanonicalInteger("600"),
			MaxAttempts: manifest.CanonicalInteger("5"),
		}
	}
	runtimePlan := plan.Plan{Functions: []plan.Function{
		{Name: "signupCustomer", Kind: "beebox.auth.signup", Verification: verification()},
		{Name: "signupAdmin", Kind: "beebox.auth.signup", Verification: verification()},
	}}
	customer := &recordingResolvedVerificationStore{}
	admin := &recordingResolvedVerificationStore{}
	key := []byte("0123456789abcdef0123456789abcdef")
	executor := NewResolved(runtimePlan, map[string]authfunction.Dependencies{
		"signupCustomer": {Verifications: customer, VerificationKey: key},
		"signupAdmin":    {Verifications: admin, VerificationKey: key},
	})

	_, _ = executor.VerifyEmailOTP(context.Background(), "signupCustomer", "customer-challenge", "123456")
	if customer.calls != 1 || admin.calls != 0 {
		t.Fatalf("customer verification calls = customer:%d admin:%d", customer.calls, admin.calls)
	}

	_, _ = executor.VerifyEmailOTP(context.Background(), "signupAdmin", "admin-challenge", "123456")
	if customer.calls != 1 || admin.calls != 1 {
		t.Fatalf("admin verification calls = customer:%d admin:%d", customer.calls, admin.calls)
	}
}

type recordingResolvedVerificationStore struct {
	calls int
}

func (s *recordingResolvedVerificationStore) ApplyVerificationAttempt(
	ctx context.Context,
	attempt authfunction.VerificationAttempt,
) (authfunction.VerificationAttemptResult, error) {
	if err := ctx.Err(); err != nil {
		return authfunction.VerificationAttemptResult{}, err
	}
	s.calls++
	return authfunction.VerificationAttemptResult{Outcome: authfunction.VerificationAttemptNotFound}, nil
}
