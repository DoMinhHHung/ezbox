package execution

import (
	"context"
	"fmt"
	"math/big"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	authfunction "github.com/DoMinhHHung/beebox/functions/auth"
)

// Executor is the smallest in-process execution boundary over the validated
// Runtime plan. It intentionally does not define a public invocation protocol.
type Executor struct {
	functions map[string]plan.Function
	auth      map[string]authfunction.Dependencies
}

// Result is Runtime-internal execution output. No public network response
// contract is implied by this type.
type Result struct {
	Identity     map[string]any
	Verification *VerificationResult
}

// VerificationResult contains only opaque internal correlation for a verified
// signup issuance. It does not expose OTP or verifier material.
type VerificationResult struct {
	ChallengeID string
}

// VerificationConsumptionResult is Runtime-internal successful OTP consumption
// correlation. It deliberately does not define a public invocation response.
type VerificationConsumptionResult struct {
	ChallengeID string
}

// UnsupportedFunctionError reports a planned function whose maintained
// execution path is not implemented by this Runtime slice.
type UnsupportedFunctionError struct {
	Name string
	Kind string
}

func (e *UnsupportedFunctionError) Error() string {
	return fmt.Sprintf("function %q (%s): maintained execution is not implemented", e.Name, e.Kind)
}

func New(runtimePlan plan.Plan, authDependencies authfunction.Dependencies) *Executor {
	dependencies := make(map[string]authfunction.Dependencies, len(runtimePlan.Functions))
	for _, function := range runtimePlan.Functions {
		if function.Kind == "beebox.auth.signup" {
			dependencies[function.Name] = authDependencies
		}
	}
	return NewResolved(runtimePlan, dependencies)
}

// NewResolved constructs an Executor with dependencies resolved independently
// for each canonical logical function. Runtime provider bootstrap uses this path;
// the uniform New constructor remains only for existing direct in-process tests.
func NewResolved(runtimePlan plan.Plan, authDependencies map[string]authfunction.Dependencies) *Executor {
	functions := make(map[string]plan.Function, len(runtimePlan.Functions))
	for _, function := range runtimePlan.Functions {
		functions[function.Name] = function
	}
	dependencies := make(map[string]authfunction.Dependencies, len(authDependencies))
	for name, dependency := range authDependencies {
		clone := dependency
		clone.VerificationKey = append([]byte(nil), dependency.VerificationKey...)
		dependencies[name] = clone
	}
	return &Executor{functions: functions, auth: dependencies}
}

// Execute invokes one planned function by its canonical logical identity using
// internal in-process caller input.
func (e *Executor) Execute(ctx context.Context, name string, input map[string]any) (Result, error) {
	if e == nil {
		return Result{}, fmt.Errorf("Runtime executor is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	planned, ok := e.functions[name]
	if !ok {
		return Result{}, fmt.Errorf("planned function %q was not found", name)
	}

	switch planned.Kind {
	case "beebox.auth.signup":
		definition, err := compileSignup(planned)
		if err != nil {
			return Result{}, err
		}
		authResult, err := authfunction.ExecuteSignup(ctx, definition, e.auth[name], input)
		result := Result{Identity: authResult.Identity}
		if authResult.Verification != nil {
			result.Verification = &VerificationResult{ChallengeID: authResult.Verification.ChallengeID}
		}
		if err != nil {
			return result, err
		}
		return result, nil
	default:
		return Result{}, &UnsupportedFunctionError{Name: planned.Name, Kind: planned.Kind}
	}
}

// VerifyEmailOTP consumes one previously issued challenge for a planned
// auth.signup function. This is an in-process execution boundary only; no HTTP,
// gRPC, or SDK invocation contract is implied.
func (e *Executor) VerifyEmailOTP(
	ctx context.Context,
	name string,
	challengeID string,
	candidateOTP string,
) (VerificationConsumptionResult, error) {
	if e == nil {
		return VerificationConsumptionResult{}, fmt.Errorf("Runtime executor is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return VerificationConsumptionResult{}, err
	}

	planned, ok := e.functions[name]
	if !ok {
		return VerificationConsumptionResult{}, fmt.Errorf("planned function %q was not found", name)
	}
	if planned.Kind != "beebox.auth.signup" {
		return VerificationConsumptionResult{}, &UnsupportedFunctionError{Name: planned.Name, Kind: planned.Kind}
	}

	definition, err := compileSignup(planned)
	if err != nil {
		return VerificationConsumptionResult{}, err
	}
	if definition.Verification == nil || definition.Verification.Method != "email_otp" {
		return VerificationConsumptionResult{}, &authfunction.UnsupportedExecutionError{
			Function: definition.Name,
			Feature:  "email_otp verification is not declared",
		}
	}

	authResult, err := authfunction.VerifyEmailOTP(ctx, definition.Name, challengeID, candidateOTP, e.auth[name])
	result := VerificationConsumptionResult{ChallengeID: authResult.ChallengeID}
	if err != nil {
		return result, err
	}
	return result, nil
}

func compileSignup(planned plan.Function) (authfunction.SignupDefinition, error) {
	definition := authfunction.SignupDefinition{
		Name:          planned.Name,
		Fields:        make([]authfunction.FieldDefinition, 0, len(planned.Fields)),
		AtomicStorage: hasCapability(planned.RequiredCapabilities, "beebox.transaction"),
	}
	for _, field := range planned.Fields {
		converted, err := compileField(planned.Name, field)
		if err != nil {
			return authfunction.SignupDefinition{}, err
		}
		definition.Fields = append(definition.Fields, converted)
	}
	if planned.Verification != nil {
		verification, err := compileVerification(planned.Name, *planned.Verification)
		if err != nil {
			return authfunction.SignupDefinition{}, err
		}
		definition.Verification = verification
	}
	return definition, nil
}

func compileVerification(functionName string, verification manifest.Verification) (*authfunction.VerificationDefinition, error) {
	if verification.Method != "email_otp" {
		return nil, &authfunction.UnsupportedExecutionError{
			Function: functionName,
			Feature:  fmt.Sprintf("verification method %q", verification.Method),
		}
	}
	ttlSeconds, err := canonicalInteger(verification.TTLSeconds)
	if err != nil {
		return nil, fmt.Errorf("function %q: verification ttlSeconds: %w", functionName, err)
	}
	maxAttempts, err := canonicalInteger(verification.MaxAttempts)
	if err != nil {
		return nil, fmt.Errorf("function %q: verification maxAttempts: %w", functionName, err)
	}
	return &authfunction.VerificationDefinition{
		Method:      verification.Method,
		Field:       verification.Field,
		TTLSeconds:  ttlSeconds,
		MaxAttempts: maxAttempts,
	}, nil
}

func compileField(functionName string, field manifest.Field) (authfunction.FieldDefinition, error) {
	compiled := authfunction.FieldDefinition{
		Name:        field.Name,
		Type:        field.Type,
		Required:    field.Required,
		Unique:      field.Unique,
		GeneratedBy: field.Generated.Strategy,
	}

	if field.Default != nil {
		compiled.HasDefault = true
		value, err := executionValue(field.Default)
		if err != nil {
			return authfunction.FieldDefinition{}, fmt.Errorf("function %q: field %q default: %w", functionName, field.Name, err)
		}
		compiled.Default = value
	}
	if field.Enum != nil {
		compiled.EnumValues = append([]string(nil), field.Enum.Values...)
	}
	if field.Validation != nil {
		if field.Validation.MinLength != nil {
			value, err := canonicalInteger(*field.Validation.MinLength)
			if err != nil {
				return authfunction.FieldDefinition{}, fmt.Errorf("function %q: field %q minLength: %w", functionName, field.Name, err)
			}
			compiled.MinLength = value
		}
		if field.Validation.MaxLength != nil {
			value, err := canonicalInteger(*field.Validation.MaxLength)
			if err != nil {
				return authfunction.FieldDefinition{}, fmt.Errorf("function %q: field %q maxLength: %w", functionName, field.Name, err)
			}
			compiled.MaxLength = value
		}
	}
	if field.Security != nil {
		compiled.HashAlgorithm = field.Security.Hash.Algorithm
	}
	return compiled, nil
}

func executionValue(value any) (any, error) {
	if integer, ok := value.(manifest.CanonicalInteger); ok {
		return canonicalInteger(integer)
	}
	switch value.(type) {
	case string, bool:
		return value, nil
	default:
		return nil, fmt.Errorf("unsupported validated default representation %T", value)
	}
}

func canonicalInteger(value manifest.CanonicalInteger) (*big.Int, error) {
	integer, ok := new(big.Int).SetString(value.String(), 10)
	if !ok {
		return nil, fmt.Errorf("invalid canonical integer %q", value.String())
	}
	return integer, nil
}

func hasCapability(capabilities []string, target string) bool {
	for _, capability := range capabilities {
		if capability == target {
			return true
		}
	}
	return false
}
