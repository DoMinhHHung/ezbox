package auth

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"unicode/utf8"
)

// SignupDefinition is Runtime-derived implementation state for one maintained
// auth.signup function. It is not a canonical BeeBox protocol contract.
type SignupDefinition struct {
	Name          string
	Fields        []FieldDefinition
	Verification  *VerificationDefinition
	AtomicStorage bool
}

// FieldDefinition is the minimum validated field semantics needed by the
// maintained signup executor. Runtime derives it from the validated plan.
type FieldDefinition struct {
	Name          string
	Type          string
	Required      bool
	Unique        bool
	GeneratedBy   string
	HasDefault    bool
	Default       any
	EnumValues    []string
	MinLength     *big.Int
	MaxLength     *big.Int
	HashAlgorithm string
}

// Identity is the provider-neutral identity state produced by maintained
// signup behavior. Password fields are deliberately excluded.
type Identity struct {
	Fields       map[string]any
	UniqueFields []string
}

// IdentityRef is an opaque identity-store reference used to bind credentials
// and verification state to the identity created in the same semantic transaction.
type IdentityRef string

// Credential contains only derived credential material. Plaintext passwords
// never cross the CredentialStore boundary.
type Credential struct {
	Field     string
	Algorithm string
	Encoded   string
}

// IdentityStore is the minimum semantic identity persistence port needed by
// signup. It intentionally contains no SQL, table, query, or provider concepts.
type IdentityStore interface {
	CreateIdentity(context.Context, Identity) (IdentityRef, error)
}

// TransactionStore is the atomic storage scope used by maintained signup.
// Verification-capable signup additionally requires the transaction store to
// satisfy VerificationChallengeStore. These are initial execution boundaries,
// not frozen public adapter contracts.
type TransactionStore interface {
	IdentityStore
	StoreCredential(context.Context, IdentityRef, Credential) error
}

// TransactionManager provides the Capability Spec atomic storage guarantee for
// enrolled signup storage operations.
type TransactionManager interface {
	WithinTransaction(context.Context, func(context.Context, TransactionStore) error) error
}

// Dependencies are semantic execution dependencies supplied by Runtime wiring.
// They are not provider selection or a stable provider SDK.
type Dependencies struct {
	Identities      IdentityStore
	Transactions    TransactionManager
	Emails          EmailSender
	Verifications   VerificationStore
	VerificationKey []byte
}

// SignupResult is an internal execution result. It deliberately excludes
// plaintext passwords, credential material, OTPs, and verifier material and is
// not a public invocation response contract.
type SignupResult struct {
	Identity     map[string]any
	Verification *VerificationResult
}

// InputError reports invalid caller input without including the rejected value.
type InputError struct {
	Function string
	Field    string
	Reason   string
}

func (e *InputError) Error() string {
	if e.Field == "" {
		return fmt.Sprintf("function %q: invalid caller input: %s", e.Function, e.Reason)
	}
	return fmt.Sprintf("function %q: field %q: invalid caller input: %s", e.Function, e.Field, e.Reason)
}

// UnsupportedExecutionError reports valid definition semantics that the
// current maintained execution slice intentionally does not execute yet.
type UnsupportedExecutionError struct {
	Function string
	Feature  string
}

func (e *UnsupportedExecutionError) Error() string {
	return fmt.Sprintf("function %q: unsupported execution semantics: %s", e.Function, e.Feature)
}

// IdentityConflictError is the semantic identity-store conflict signal. It
// identifies only the conflicting field and never embeds its caller value.
type IdentityConflictError struct {
	Field string
}

func (e *IdentityConflictError) Error() string {
	if e.Field == "" {
		return "identity uniqueness conflict"
	}
	return fmt.Sprintf("identity uniqueness conflict on field %q", e.Field)
}

// DependencyError identifies an unavailable semantic execution dependency.
type DependencyError struct {
	Dependency string
}

func (e *DependencyError) Error() string {
	return fmt.Sprintf("required execution dependency %q is unavailable", e.Dependency)
}

// ExecuteSignup executes one already-compiled maintained auth.signup
// definition against an internal caller-input map.
func ExecuteSignup(
	ctx context.Context,
	definition SignupDefinition,
	dependencies Dependencies,
	input map[string]any,
) (SignupResult, error) {
	if err := ctx.Err(); err != nil {
		return SignupResult{}, err
	}
	if err := validateVerificationExecution(definition, dependencies); err != nil {
		return SignupResult{}, err
	}

	prepared, err := prepareSignup(ctx, definition, input)
	if err != nil {
		return SignupResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return SignupResult{}, err
	}

	var verification *preparedVerification
	if definition.Verification != nil {
		preparedOTP, err := prepareEmailOTP(
			definition,
			prepared.identity,
			append([]byte(nil), dependencies.VerificationKey...),
		)
		if err != nil {
			return SignupResult{}, err
		}
		verification = &preparedOTP
		if err := ctx.Err(); err != nil {
			return SignupResult{}, err
		}
	}

	if definition.AtomicStorage {
		if dependencies.Transactions == nil {
			return SignupResult{}, &DependencyError{Dependency: "atomic signup transaction"}
		}
		err := dependencies.Transactions.WithinTransaction(ctx, func(txCtx context.Context, store TransactionStore) error {
			if store == nil {
				return &DependencyError{Dependency: "transactional identity/credential store"}
			}
			if err := txCtx.Err(); err != nil {
				return err
			}

			identityRef, err := store.CreateIdentity(txCtx, cloneIdentity(prepared.identity))
			if err != nil {
				return sanitizeIdentityPersistenceError(err)
			}
			if err := txCtx.Err(); err != nil {
				return err
			}

			for _, credential := range prepared.credentials {
				if err := store.StoreCredential(txCtx, identityRef, credential); err != nil {
					return sanitizeCredentialPersistenceError(credential.Field, err)
				}
				if err := txCtx.Err(); err != nil {
					return err
				}
			}

			if verification != nil {
				verificationStore, ok := store.(VerificationChallengeStore)
				if !ok {
					return &DependencyError{Dependency: "transactional verification challenge store"}
				}
				challenge := cloneVerificationChallenge(verification.challenge)
				challenge.Identity = identityRef
				if err := verificationStore.CreateVerificationChallenge(txCtx, challenge); err != nil {
					return sanitizeVerificationChallengePersistenceError(err)
				}
				if err := txCtx.Err(); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return SignupResult{}, sanitizeSignupTransactionError(definition.Name, err)
		}
	} else {
		if len(prepared.credentials) != 0 {
			return SignupResult{}, fmt.Errorf("function %q: internal execution plan requires credential persistence without an atomic transaction", definition.Name)
		}
		if verification != nil {
			return SignupResult{}, fmt.Errorf("function %q: internal execution plan requires verification persistence without an atomic transaction", definition.Name)
		}
		if dependencies.Identities == nil {
			return SignupResult{}, &DependencyError{Dependency: "identity store"}
		}
		if _, err := dependencies.Identities.CreateIdentity(ctx, cloneIdentity(prepared.identity)); err != nil {
			return SignupResult{}, fmt.Errorf("function %q: %w", definition.Name, sanitizeIdentityPersistenceError(err))
		}
	}

	result := SignupResult{Identity: cloneValues(prepared.identity.Fields)}
	if verification == nil {
		return result, nil
	}

	result.Verification = &VerificationResult{ChallengeID: verification.challenge.ChallengeID}
	if err := ctx.Err(); err != nil {
		return result, &PostCommitVerificationDispatchError{
			Function:    definition.Name,
			ChallengeID: verification.challenge.ChallengeID,
		}
	}
	if err := dependencies.Emails.Submit(ctx, verification.message); err != nil {
		return result, &PostCommitVerificationDispatchError{
			Function:    definition.Name,
			ChallengeID: verification.challenge.ChallengeID,
		}
	}
	return result, nil
}

type preparedSignup struct {
	identity    Identity
	credentials []Credential
}

func prepareSignup(ctx context.Context, definition SignupDefinition, input map[string]any) (preparedSignup, error) {
	fields := make(map[string]FieldDefinition, len(definition.Fields))
	for _, field := range definition.Fields {
		fields[field.Name] = field
	}

	for name := range input {
		field, ok := fields[name]
		if !ok {
			return preparedSignup{}, &InputError{Function: definition.Name, Field: name, Reason: "field is not declared"}
		}
		if field.GeneratedBy != "" {
			return preparedSignup{}, &InputError{Function: definition.Name, Field: name, Reason: "BeeBox-generated fields cannot be supplied by the caller"}
		}
	}

	identity := Identity{
		Fields:       make(map[string]any, len(definition.Fields)),
		UniqueFields: make([]string, 0),
	}
	credentials := make([]Credential, 0)

	for _, field := range definition.Fields {
		if err := ctx.Err(); err != nil {
			return preparedSignup{}, err
		}

		if field.GeneratedBy != "" {
			generated, err := generateIdentifier(field.GeneratedBy)
			if err != nil {
				return preparedSignup{}, fmt.Errorf("function %q: field %q: generate %s identifier: %w", definition.Name, field.Name, field.GeneratedBy, err)
			}
			identity.Fields[field.Name] = generated
			if field.Unique {
				identity.UniqueFields = append(identity.UniqueFields, field.Name)
			}
			continue
		}

		value, supplied := input[field.Name]
		if !supplied {
			if field.HasDefault {
				value = cloneValue(field.Default)
				supplied = true
			} else if field.Required {
				return preparedSignup{}, &InputError{Function: definition.Name, Field: field.Name, Reason: "required field is missing"}
			}
		}
		if !supplied {
			continue
		}

		normalized, err := validateRuntimeValue(definition.Name, field, value)
		if err != nil {
			return preparedSignup{}, err
		}

		if field.Type == "password" {
			password, ok := normalized.(string)
			if !ok {
				return preparedSignup{}, fmt.Errorf("function %q: field %q: internal password representation is invalid", definition.Name, field.Name)
			}
			encoded, err := hashPassword(field.HashAlgorithm, password)
			if err != nil {
				var inputErr *InputError
				if errors.As(err, &inputErr) {
					inputErr.Function = definition.Name
					inputErr.Field = field.Name
					return preparedSignup{}, inputErr
				}
				return preparedSignup{}, fmt.Errorf("function %q: field %q: hash password using %s: %w", definition.Name, field.Name, field.HashAlgorithm, err)
			}
			credentials = append(credentials, Credential{Field: field.Name, Algorithm: field.HashAlgorithm, Encoded: encoded})
			continue
		}

		identity.Fields[field.Name] = normalized
		if field.Unique {
			identity.UniqueFields = append(identity.UniqueFields, field.Name)
		}
	}

	return preparedSignup{identity: identity, credentials: credentials}, nil
}

func validateRuntimeValue(functionName string, field FieldDefinition, value any) (any, error) {
	inputError := func(reason string) (any, error) {
		return nil, &InputError{Function: functionName, Field: field.Name, Reason: reason}
	}

	switch field.Type {
	case "id", "email", "phone", "password", "string", "enum", "timestamp":
		text, ok := value.(string)
		if !ok {
			return inputError("expected a string")
		}
		if field.Type == "enum" && !containsString(field.EnumValues, text) {
			return inputError("value is not a declared enum member")
		}
		if field.MinLength != nil || field.MaxLength != nil {
			length := big.NewInt(int64(utf8.RuneCountInString(text)))
			if field.MinLength != nil && length.Cmp(field.MinLength) < 0 {
				return inputError(fmt.Sprintf("length must be at least %s", field.MinLength.String()))
			}
			if field.MaxLength != nil && length.Cmp(field.MaxLength) > 0 {
				return inputError(fmt.Sprintf("length must be at most %s", field.MaxLength.String()))
			}
		}
		return text, nil

	case "boolean":
		boolean, ok := value.(bool)
		if !ok {
			return inputError("expected a boolean")
		}
		return boolean, nil

	case "integer":
		integer, ok := runtimeInteger(value)
		if !ok {
			return inputError("expected an exact integer value")
		}
		return integer, nil

	default:
		return inputError(fmt.Sprintf("unsupported semantic field type %q", field.Type))
	}
}

func runtimeInteger(value any) (*big.Int, bool) {
	switch value := value.(type) {
	case big.Int:
		return new(big.Int).Set(&value), true
	case *big.Int:
		if value == nil {
			return nil, false
		}
		return new(big.Int).Set(value), true
	case int:
		return big.NewInt(int64(value)), true
	case int8:
		return big.NewInt(int64(value)), true
	case int16:
		return big.NewInt(int64(value)), true
	case int32:
		return big.NewInt(int64(value)), true
	case int64:
		return big.NewInt(value), true
	case uint:
		return new(big.Int).SetUint64(uint64(value)), true
	case uint8:
		return new(big.Int).SetUint64(uint64(value)), true
	case uint16:
		return new(big.Int).SetUint64(uint64(value)), true
	case uint32:
		return new(big.Int).SetUint64(uint64(value)), true
	case uint64:
		return new(big.Int).SetUint64(value), true
	default:
		return nil, false
	}
}

func containsString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func cloneIdentity(source Identity) Identity {
	return Identity{
		Fields:       cloneValues(source.Fields),
		UniqueFields: append([]string(nil), source.UniqueFields...),
	}
}

func cloneValues(source map[string]any) map[string]any {
	clone := make(map[string]any, len(source))
	for key, value := range source {
		clone[key] = cloneValue(value)
	}
	return clone
}

func cloneValue(value any) any {
	if integer, ok := value.(*big.Int); ok {
		if integer == nil {
			return (*big.Int)(nil)
		}
		return new(big.Int).Set(integer)
	}
	if integer, ok := value.(big.Int); ok {
		return *new(big.Int).Set(&integer)
	}
	return value
}
