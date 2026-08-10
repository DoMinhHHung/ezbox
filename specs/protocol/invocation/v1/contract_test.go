package invocationv1_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestInvocationExamplesValidate(t *testing.T) {
	schema := compileInvocationSchema(t)
	paths, err := filepath.Glob("examples/*.json")
	if err != nil {
		t.Fatalf("glob Invocation examples: %v", err)
	}
	if len(paths) < 12 {
		t.Fatalf("Invocation examples = %d, want at least 12", len(paths))
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			if err := validateDocument(readFile(t, path), schema); err != nil {
				t.Fatalf("Invocation example must validate: %v", err)
			}
		})
	}
}

func TestInvocationRequestContractRejectsInvalidEnvelopes(t *testing.T) {
	schema := compileInvocationSchema(t)
	invoke := decodeObject(t, readFile(t, "examples/signup-email-otp.request.json"))
	verify := decodeObject(t, readFile(t, "examples/verify-email-otp.request.json"))

	tests := []struct {
		name string
		doc  func() map[string]any
	}{
		{
			name: "unsupported protocol version",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["protocolVersion"] = "beebox.invocation/v2"
				return doc
			},
		},
		{
			name: "latest alias",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["protocolVersion"] = "beebox.invocation/latest"
				return doc
			},
		},
		{
			name: "unknown operation",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["operation"] = "execute"
				return doc
			},
		},
		{
			name: "unknown top-level field",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["requestId"] = "transport-metadata-does-not-belong-here"
				return doc
			},
		},
		{
			name: "missing function",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				delete(doc, "function")
				return doc
			},
		},
		{
			name: "malformed logical function identity",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["function"] = "9 invalid function"
				return doc
			},
		},
		{
			name: "invoke with verification payload",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["verification"] = cloneObject(t, verify["verification"].(map[string]any))
				return doc
			},
		},
		{
			name: "verify with input payload",
			doc: func() map[string]any {
				doc := cloneObject(t, verify)
				doc["input"] = map[string]any{"email": "alice@example.com"}
				return doc
			},
		},
		{
			name: "provider selection",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["provider"] = "postgres-main"
				return doc
			},
		},
		{
			name: "manifest duplication",
			doc: func() map[string]any {
				doc := cloneObject(t, invoke)
				doc["functionDefinition"] = map[string]any{"kind": "beebox.auth.signup"}
				return doc
			},
		},
		{
			name: "verification provider data",
			doc: func() map[string]any {
				doc := cloneObject(t, verify)
				verification := cloneObject(t, doc["verification"].(map[string]any))
				verification["providerId"] = "postgres-main"
				doc["verification"] = verification
				return doc
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateDocument(marshalJSON(t, tt.doc()), schema); err == nil {
				t.Fatal("expected invalid Invocation document to be rejected")
			}
		})
	}
}

func TestInvocationEnvelopeLeavesFunctionInputToMaintainedExecution(t *testing.T) {
	schema := compileInvocationSchema(t)
	doc := decodeObject(t, readFile(t, "examples/signup-email-otp.request.json"))
	doc["input"] = map[string]any{
		"unknownField": map[string]any{"nested": []any{1.5, true, nil}},
		"largeInteger": json.Number("900719925474099312345678901234567890"),
	}
	if err := validateDocument(marshalJSON(t, doc), schema); err != nil {
		t.Fatalf("Invocation envelope must not duplicate Function field validation: %v", err)
	}
}

func TestVerificationCandidateShapeIsNotAFreeAttemptBypass(t *testing.T) {
	schema := compileInvocationSchema(t)
	doc := decodeObject(t, readFile(t, "examples/verify-email-otp.request.json"))
	verification := cloneObject(t, doc["verification"].(map[string]any))
	verification["candidate"] = "not-six-digits"
	doc["verification"] = verification
	if err := validateDocument(marshalJSON(t, doc), schema); err != nil {
		t.Fatalf("candidate strings must reach maintained verification attempt semantics: %v", err)
	}
}

func TestDispatchFailureIsTheOnlyFailureThatMayCarryResult(t *testing.T) {
	schema := compileInvocationSchema(t)
	dispatch := decodeObject(t, readFile(t, "examples/verification-dispatch-failed.response.json"))
	if err := validateDocument(marshalJSON(t, dispatch), schema); err != nil {
		t.Fatalf("dispatch partial-success example must validate: %v", err)
	}

	invalid := cloneObject(t, dispatch)
	errorObject := cloneObject(t, invalid["error"].(map[string]any))
	errorObject["code"] = "verification_invalid"
	invalid["error"] = errorObject
	if err := validateDocument(marshalJSON(t, invalid), schema); err == nil {
		t.Fatal("ordinary semantic failure must not carry durable signup result")
	}

	missingResult := cloneObject(t, dispatch)
	delete(missingResult, "result")
	if err := validateDocument(marshalJSON(t, missingResult), schema); err == nil {
		t.Fatal("verification_dispatch_failed must preserve durable signup result")
	}
}

func compileInvocationSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	schema, err := compiler.Compile("invocation.schema.json")
	if err != nil {
		t.Fatalf("compile Invocation Protocol v1 schema: %v", err)
	}
	return schema
}

func validateDocument(data []byte, schema *jsonschema.Schema) error {
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return schema.Validate(instance)
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode JSON object: %v", err)
	}
	return value
}

func cloneObject(t *testing.T, source map[string]any) map[string]any {
	t.Helper()
	return decodeObject(t, marshalJSON(t, source))
}

func marshalJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return data
}
