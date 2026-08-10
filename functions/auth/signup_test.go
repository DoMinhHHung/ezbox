package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/oklog/ulid/v2"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

const testPassword = "correct-horse-battery-staple"

func TestExecuteSignupPersistsCanonicalIdentityAndCredentialAtomically(t *testing.T) {
	backend := newFakeBackend()
	definition := referenceSignup("uuidv7", "argon2id")

	result, err := ExecuteSignup(context.Background(), definition, Dependencies{Transactions: backend}, map[string]any{
		"email":    "alice@example.com",
		"password": testPassword,
	})
	if err != nil {
		t.Fatalf("execute signup: %v", err)
	}

	if backend.commits != 1 {
		t.Fatalf("transaction commits = %d, want 1", backend.commits)
	}
	if len(backend.identities) != 1 || len(backend.credentials) != 1 {
		t.Fatalf("committed identity/credential counts = %d/%d, want 1/1", len(backend.identities), len(backend.credentials))
	}

	identity := backend.identities[0]
	if identity.Fields["email"] != "alice@example.com" {
		t.Fatal("identity email was not persisted")
	}
	if _, ok := identity.Fields["phoneNumber"]; ok {
		t.Fatal("omitted optional phoneNumber must remain absent")
	}
	if identity.Fields["status"] != "pending_verification" {
		t.Fatalf("explicit status default = %v", identity.Fields["status"])
	}
	if _, ok := identity.Fields["password"]; ok {
		t.Fatal("identity persistence must never receive plaintext password")
	}
	id, ok := identity.Fields["id"].(string)
	if !ok {
		t.Fatal("generated id is not a string")
	}
	assertUUIDVersion(t, id, 7)

	credential := backend.credentials[0].credential
	if credential.Algorithm != "argon2id" || credential.Field != "password" {
		t.Fatalf("credential metadata = algorithm %q field %q", credential.Algorithm, credential.Field)
	}
	assertCredentialMatches(t, credential, testPassword)
	if strings.Contains(credential.Encoded, testPassword) {
		t.Fatal("stored credential material contains plaintext password")
	}
	if _, ok := result.Identity["password"]; ok {
		t.Fatal("signup result must not contain plaintext password")
	}
	if fmt.Sprint(result.Identity) == testPassword || strings.Contains(fmt.Sprint(result.Identity), testPassword) {
		t.Fatal("signup result contains plaintext password")
	}
}

func TestExecuteSignupRunsEveryIDStrategyExactly(t *testing.T) {
	for _, strategy := range []string{"uuidv7", "uuidv4", "ulid"} {
		t.Run(strategy, func(t *testing.T) {
			backend := newFakeBackend()
			definition := SignupDefinition{
				Name: "signup-" + strategy,
				Fields: []FieldDefinition{
					{Name: "id", Type: "id", Unique: true, GeneratedBy: strategy},
					{Name: "email", Type: "email", Required: true, Unique: true},
				},
			}

			result, err := ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{
				"email": "id-strategy@example.com",
			})
			if err != nil {
				t.Fatalf("execute signup: %v", err)
			}
			id, ok := result.Identity["id"].(string)
			if !ok {
				t.Fatal("generated id is not a string")
			}

			switch strategy {
			case "uuidv7":
				assertUUIDVersion(t, id, 7)
			case "uuidv4":
				assertUUIDVersion(t, id, 4)
			case "ulid":
				if len(id) != 26 || id != strings.ToUpper(id) {
					t.Fatalf("ULID shape = %q", id)
				}
				if _, err := ulid.ParseStrict(id); err != nil {
					t.Fatalf("parse canonical ULID: %v", err)
				}
			}
		})
	}
}

func TestExecuteSignupRunsEveryPasswordHashStrategyExactly(t *testing.T) {
	for _, algorithm := range []string{"argon2id", "bcrypt", "scrypt"} {
		t.Run(algorithm, func(t *testing.T) {
			backend := newFakeBackend()
			definition := referenceSignup("uuidv4", algorithm)
			_, err := ExecuteSignup(context.Background(), definition, Dependencies{Transactions: backend}, map[string]any{
				"email":    algorithm + "@example.com",
				"password": testPassword,
			})
			if err != nil {
				t.Fatalf("execute signup: %v", err)
			}
			if len(backend.credentials) != 1 {
				t.Fatalf("credentials = %d, want 1", len(backend.credentials))
			}
			credential := backend.credentials[0].credential
			if credential.Algorithm != algorithm {
				t.Fatalf("credential algorithm = %q, want %q", credential.Algorithm, algorithm)
			}
			assertCredentialMatches(t, credential, testPassword)
		})
	}
}

func TestExecuteSignupRejectsInvalidCallerInputBeforePersistence(t *testing.T) {
	tests := []struct {
		name       string
		definition SignupDefinition
		input      map[string]any
		want       string
	}{
		{
			name:       "missing required",
			definition: referenceSignup("uuidv7", "argon2id"),
			input:      map[string]any{"password": testPassword},
			want:       `field "email"`,
		},
		{
			name:       "generated field supplied",
			definition: referenceSignup("uuidv7", "argon2id"),
			input:      map[string]any{"id": "caller-id", "email": "a@example.com", "password": testPassword},
			want:       "BeeBox-generated fields cannot be supplied",
		},
		{
			name:       "unknown field",
			definition: referenceSignup("uuidv7", "argon2id"),
			input:      map[string]any{"email": "a@example.com", "password": testPassword, "role": "admin"},
			want:       "field is not declared",
		},
		{
			name: "invalid enum",
			definition: SignupDefinition{Name: "signup-enum", Fields: []FieldDefinition{
				{Name: "email", Type: "email", Required: true},
				{Name: "status", Type: "enum", Required: true, EnumValues: []string{"active", "suspended"}},
			}},
			input: map[string]any{"email": "a@example.com", "status": "admin"},
			want:  "not a declared enum member",
		},
		{
			name: "too short password",
			definition: SignupDefinition{Name: "signup-short", AtomicStorage: true, Fields: []FieldDefinition{
				{Name: "email", Type: "email", Required: true},
				{Name: "password", Type: "password", Required: true, MinLength: big.NewInt(12), HashAlgorithm: "argon2id"},
			}},
			input: map[string]any{"email": "a@example.com", "password": "short"},
			want:  "length must be at least 12",
		},
		{
			name: "too long password",
			definition: SignupDefinition{Name: "signup-long", AtomicStorage: true, Fields: []FieldDefinition{
				{Name: "email", Type: "email", Required: true},
				{Name: "password", Type: "password", Required: true, MaxLength: big.NewInt(8), HashAlgorithm: "argon2id"},
			}},
			input: map[string]any{"email": "a@example.com", "password": "ninechars"},
			want:  "length must be at most 8",
		},
		{
			name: "bcrypt byte limit",
			definition: SignupDefinition{Name: "signup-bcrypt-limit", AtomicStorage: true, Fields: []FieldDefinition{
				{Name: "email", Type: "email", Required: true},
				{Name: "password", Type: "password", Required: true, HashAlgorithm: "bcrypt"},
			}},
			input: map[string]any{"email": "a@example.com", "password": strings.Repeat("x", 73)},
			want:  "must not exceed 72 bytes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newFakeBackend()
			_, err := ExecuteSignup(context.Background(), tt.definition, Dependencies{Identities: backend, Transactions: backend}, tt.input)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
			if len(backend.identities) != 0 || len(backend.credentials) != 0 || backend.commits != 0 {
				t.Fatal("invalid caller input must fail before persistence")
			}
		})
	}
}

func TestExecuteSignupValidatesBasicSemanticRuntimeTypes(t *testing.T) {
	definition := SignupDefinition{Name: "typed-signup", Fields: []FieldDefinition{
		{Name: "id", Type: "id", Required: true},
		{Name: "email", Type: "email", Required: true},
		{Name: "phone", Type: "phone", Required: true},
		{Name: "label", Type: "string", Required: true},
		{Name: "enabled", Type: "boolean", Required: true},
		{Name: "revision", Type: "integer", Required: true},
		{Name: "state", Type: "enum", Required: true, EnumValues: []string{"active"}},
		{Name: "createdAt", Type: "timestamp", Required: true},
	}}
	backend := newFakeBackend()
	result, err := ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{
		"id":        "external-id",
		"email":     "a@example.com",
		"phone":     "+10000000000",
		"label":     "Alice",
		"enabled":   true,
		"revision":  big.NewInt(9007199254740993),
		"state":     "active",
		"createdAt": "2026-08-10T00:00:00Z",
	})
	if err != nil {
		t.Fatalf("execute typed signup: %v", err)
	}
	got, ok := result.Identity["revision"].(*big.Int)
	if !ok || got.String() != "9007199254740993" {
		t.Fatalf("exact integer result = %T %v", result.Identity["revision"], result.Identity["revision"])
	}

	backend = newFakeBackend()
	_, err = ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{
		"id":        "external-id",
		"email":     "a@example.com",
		"phone":     "+10000000000",
		"label":     "Alice",
		"enabled":   "true",
		"revision":  1,
		"state":     "active",
		"createdAt": "2026-08-10T00:00:00Z",
	})
	if err == nil || !strings.Contains(err.Error(), `field "enabled"`) {
		t.Fatalf("wrong boolean type error = %v", err)
	}
}

func TestExecuteSignupAppliesOnlyExplicitDefaults(t *testing.T) {
	backend := newFakeBackend()
	definition := SignupDefinition{Name: "defaults", Fields: []FieldDefinition{
		{Name: "email", Type: "email", Required: true},
		{Name: "status", Type: "enum", EnumValues: []string{"first", "second"}},
		{Name: "enabled", Type: "boolean", HasDefault: true, Default: false},
		{Name: "revision", Type: "integer", HasDefault: true, Default: big.NewInt(0)},
	}}
	result, err := ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{"email": "a@example.com"})
	if err != nil {
		t.Fatalf("execute signup: %v", err)
	}
	if _, ok := result.Identity["status"]; ok {
		t.Fatal("first enum value must not become an implicit default")
	}
	if enabled, ok := result.Identity["enabled"].(bool); !ok || enabled {
		t.Fatalf("explicit false default = %#v", result.Identity["enabled"])
	}
	if revision, ok := result.Identity["revision"].(*big.Int); !ok || revision.Sign() != 0 {
		t.Fatalf("explicit integer zero default = %T %v", result.Identity["revision"], result.Identity["revision"])
	}
}

func TestExecuteSignupRollsBackIdentityWhenCredentialPersistenceFails(t *testing.T) {
	backend := newFakeBackend()
	backend.failCredential = errors.New("credential backend unavailable")
	_, err := ExecuteSignup(context.Background(), referenceSignup("uuidv7", "argon2id"), Dependencies{Transactions: backend}, map[string]any{
		"email":    "rollback@example.com",
		"password": testPassword,
	})
	if err == nil || !strings.Contains(err.Error(), "credential persistence failed") {
		t.Fatalf("credential failure error = %v", err)
	}
	if strings.Contains(err.Error(), "credential backend unavailable") {
		t.Fatalf("credential failure exposed backend error text: %v", err)
	}
	if len(backend.identities) != 0 || len(backend.credentials) != 0 || backend.commits != 0 {
		t.Fatal("credential failure committed partial signup state")
	}
}

func TestExecuteSignupSurfacesIdentityConflictWithoutOverwrite(t *testing.T) {
	backend := newFakeBackend()
	definition := SignupDefinition{Name: "signup", Fields: []FieldDefinition{{Name: "email", Type: "email", Required: true, Unique: true}}}
	if _, err := ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{"email": "duplicate@example.com"}); err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	before := len(backend.identities)

	_, err := ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{"email": "duplicate@example.com"})
	var conflict *IdentityConflictError
	if !errors.As(err, &conflict) || conflict.Field != "email" {
		t.Fatalf("conflict error = %v", err)
	}
	if len(backend.identities) != before {
		t.Fatal("identity conflict overwrote or appended identity state")
	}
}

func TestExecuteSignupCancellationRollsBackStagedIdentity(t *testing.T) {
	backend := newFakeBackend()
	ctx, cancel := context.WithCancel(context.Background())
	backend.cancelAfterIdentity = cancel

	_, err := ExecuteSignup(ctx, referenceSignup("uuidv7", "argon2id"), Dependencies{Transactions: backend}, map[string]any{
		"email":    "cancel@example.com",
		"password": testPassword,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation error = %v", err)
	}
	if len(backend.identities) != 0 || len(backend.credentials) != 0 || backend.commits != 0 {
		t.Fatal("canceled signup committed partial state")
	}
}

func TestExecuteSignupSupportsDefinitionWithoutPassword(t *testing.T) {
	backend := newFakeBackend()
	definition := SignupDefinition{Name: "passwordless", Fields: []FieldDefinition{
		{Name: "id", Type: "id", Unique: true, GeneratedBy: "ulid"},
		{Name: "email", Type: "email", Required: true, Unique: true},
	}}
	result, err := ExecuteSignup(context.Background(), definition, Dependencies{Identities: backend}, map[string]any{"email": "passwordless@example.com"})
	if err != nil {
		t.Fatalf("execute passwordless signup: %v", err)
	}
	if backend.transactionCalls != 0 || len(backend.credentials) != 0 {
		t.Fatal("passwordless signup must not invent credential or transaction behavior")
	}
	if _, ok := result.Identity["id"]; !ok {
		t.Fatal("passwordless signup did not generate declared ID")
	}
}

func TestExecuteSignupDoesNotLeakPlaintextOnDependencyFailure(t *testing.T) {
	const secret = "DO-NOT-LEAK-password-12345"
	backend := newFakeBackend()
	backend.failCredential = errors.New("credential storage failed")
	_, err := ExecuteSignup(context.Background(), referenceSignup("uuidv7", "scrypt"), Dependencies{Transactions: backend}, map[string]any{
		"email":    "secret@example.com",
		"password": secret,
	})
	if err == nil {
		t.Fatal("expected dependency failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("execution error leaked plaintext password")
	}
}

func TestExecuteSignupRejectsUnsupportedStrategiesWithoutFallback(t *testing.T) {
	backend := newFakeBackend()
	_, err := ExecuteSignup(context.Background(), SignupDefinition{Name: "bad-id", Fields: []FieldDefinition{
		{Name: "id", Type: "id", GeneratedBy: "custom"},
	}}, Dependencies{Identities: backend}, nil)
	if err == nil || !strings.Contains(err.Error(), "unsupported ID generation strategy") {
		t.Fatalf("unsupported ID error = %v", err)
	}

	backend = newFakeBackend()
	_, err = ExecuteSignup(context.Background(), SignupDefinition{Name: "bad-hash", AtomicStorage: true, Fields: []FieldDefinition{
		{Name: "password", Type: "password", Required: true, HashAlgorithm: "md5"},
	}}, Dependencies{Transactions: backend}, map[string]any{"password": testPassword})
	if err == nil || !strings.Contains(err.Error(), "unsupported password hash algorithm") {
		t.Fatalf("unsupported hash error = %v", err)
	}
	if len(backend.identities) != 0 || len(backend.credentials) != 0 {
		t.Fatal("unsupported strategy must fail before persistence")
	}
}

func referenceSignup(idStrategy, hashAlgorithm string) SignupDefinition {
	return SignupDefinition{
		Name:          "signup",
		AtomicStorage: true,
		Fields: []FieldDefinition{
			{Name: "id", Type: "id", Unique: true, GeneratedBy: idStrategy},
			{Name: "email", Type: "email", Required: true, Unique: true},
			{Name: "phoneNumber", Type: "phone", Unique: true},
			{Name: "password", Type: "password", Required: true, MinLength: big.NewInt(12), HashAlgorithm: hashAlgorithm},
			{Name: "status", Type: "enum", HasDefault: true, Default: "pending_verification", EnumValues: []string{"pending_verification", "active", "suspended"}},
		},
	}
}

func assertUUIDVersion(t *testing.T, text string, version byte) {
	t.Helper()
	parsed, err := uuid.Parse(text)
	if err != nil {
		t.Fatalf("parse UUID: %v", err)
	}
	if byte(parsed.Version()) != version {
		t.Fatalf("UUID version = %d, want %d", parsed.Version(), version)
	}
	if parsed.Variant() != uuid.RFC4122 {
		t.Fatalf("UUID variant = %v, want RFC4122", parsed.Variant())
	}
}

func assertCredentialMatches(t *testing.T, credential Credential, password string) {
	t.Helper()
	switch credential.Algorithm {
	case "bcrypt":
		if err := bcrypt.CompareHashAndPassword([]byte(credential.Encoded), []byte(password)); err != nil {
			t.Fatal("bcrypt credential does not verify")
		}
	case "argon2id":
		parts := strings.Split(credential.Encoded, "$")
		if len(parts) != 6 || parts[1] != "argon2id" {
			t.Fatal("invalid Argon2id credential encoding")
		}
		var version int
		if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
			t.Fatal("invalid Argon2id version encoding")
		}
		var memory, iterations uint32
		var threads uint8
		if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
			t.Fatal("invalid Argon2id parameter encoding")
		}
		salt := decodeRawBase64(t, parts[4])
		want := decodeRawBase64(t, parts[5])
		got := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(want)))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			t.Fatal("Argon2id credential does not verify")
		}
	case "scrypt":
		parts := strings.Split(credential.Encoded, "$")
		if len(parts) != 5 || parts[1] != "scrypt" {
			t.Fatal("invalid scrypt credential encoding")
		}
		var logN, r, p int
		if _, err := fmt.Sscanf(parts[2], "ln=%d,r=%d,p=%d", &logN, &r, &p); err != nil {
			t.Fatal("invalid scrypt parameter encoding")
		}
		salt := decodeRawBase64(t, parts[3])
		want := decodeRawBase64(t, parts[4])
		got, err := scrypt.Key([]byte(password), salt, 1<<logN, r, p, len(want))
		if err != nil {
			t.Fatalf("derive scrypt verification key: %v", err)
		}
		if subtle.ConstantTimeCompare(got, want) != 1 {
			t.Fatal("scrypt credential does not verify")
		}
	default:
		t.Fatalf("unexpected credential algorithm %q", credential.Algorithm)
	}
}

func decodeRawBase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal("decode credential component")
	}
	return decoded
}

type storedCredential struct {
	identity   IdentityRef
	credential Credential
}

type fakeBackend struct {
	mu                  sync.Mutex
	identities          []Identity
	credentials         []storedCredential
	unique              map[string]IdentityRef
	nextRef             int
	transactionCalls    int
	commits             int
	failCredential      error
	cancelAfterIdentity context.CancelFunc
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{unique: make(map[string]IdentityRef)}
}

func (b *fakeBackend) CreateIdentity(ctx context.Context, identity Identity) (IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	stage := newFakeTransactionStore(b)
	ref, err := stage.CreateIdentity(ctx, identity)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	stage.commit()
	return ref, nil
}

func (b *fakeBackend) WithinTransaction(ctx context.Context, fn func(context.Context, TransactionStore) error) error {
	b.mu.Lock()
	b.transactionCalls++
	b.mu.Unlock()

	stage := newFakeTransactionStore(b)
	if err := fn(ctx, stage); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	stage.commit()
	return nil
}

type fakeTransactionStore struct {
	backend     *fakeBackend
	identities  []Identity
	credentials []storedCredential
	unique      map[string]IdentityRef
}

func newFakeTransactionStore(backend *fakeBackend) *fakeTransactionStore {
	return &fakeTransactionStore{backend: backend, unique: make(map[string]IdentityRef)}
}

func (s *fakeTransactionStore) CreateIdentity(ctx context.Context, identity Identity) (IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	for _, field := range identity.UniqueFields {
		value, ok := identity.Fields[field]
		if !ok {
			continue
		}
		key := uniqueKey(field, value)
		if _, exists := s.backend.unique[key]; exists {
			return "", &IdentityConflictError{Field: field}
		}
		if _, exists := s.unique[key]; exists {
			return "", &IdentityConflictError{Field: field}
		}
	}

	s.backend.nextRef++
	ref := IdentityRef(fmt.Sprintf("identity-%d", s.backend.nextRef))
	copy := cloneIdentity(identity)
	s.identities = append(s.identities, copy)
	for _, field := range copy.UniqueFields {
		if value, ok := copy.Fields[field]; ok {
			s.unique[uniqueKey(field, value)] = ref
		}
	}
	if s.backend.cancelAfterIdentity != nil {
		s.backend.cancelAfterIdentity()
	}
	return ref, nil
}

func (s *fakeTransactionStore) StoreCredential(ctx context.Context, identity IdentityRef, credential Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.backend.failCredential != nil {
		return s.backend.failCredential
	}
	s.credentials = append(s.credentials, storedCredential{identity: identity, credential: credential})
	return nil
}

func (s *fakeTransactionStore) commit() {
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	for key, ref := range s.unique {
		s.backend.unique[key] = ref
	}
	for _, identity := range s.identities {
		s.backend.identities = append(s.backend.identities, cloneIdentity(identity))
	}
	s.backend.credentials = append(s.backend.credentials, s.credentials...)
	s.backend.commits++
}

// uniqueKey is only fake-backend test state; it does not define the canonical
// namespace/scope of Function Spec unique:true semantics.
func uniqueKey(field string, value any) string {
	if integer, ok := value.(*big.Int); ok && integer != nil {
		return field + "|integer|" + integer.String()
	}
	return fmt.Sprintf("%s|%T|%v", field, value, value)
}
