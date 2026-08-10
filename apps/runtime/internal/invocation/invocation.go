package invocation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/execution"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
	beeboxspecs "github.com/DoMinhHHung/beebox/specs"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	VersionV1 = "beebox.invocation/v1"

	OperationInvoke = "invoke"
	OperationVerify = "verify"
)

const (
	CodeInvalidRequest                 = "invalid_request"
	CodeFunctionNotFound               = "function_not_found"
	CodeUnsupportedFunction            = "unsupported_function"
	CodeUnsupportedOperation           = "unsupported_operation"
	CodeExecutionUnavailable           = "execution_unavailable"
	CodeIdentityConflict               = "identity_conflict"
	CodeVerificationInvalid            = "verification_invalid"
	CodeVerificationExpired            = "verification_expired"
	CodeVerificationExhausted          = "verification_exhausted"
	CodeVerificationConsumed           = "verification_consumed"
	CodeVerificationChallengeNotFound  = "verification_challenge_not_found"
	CodeVerificationDispatchFailed     = "verification_dispatch_failed"
	CodeInternalError                  = "internal_error"
)

const (
	invocationSchemaPath = "protocol/invocation/v1/invocation.schema.json"
	invocationSchemaID   = "urn:beebox:spec:protocol:invocation:v1"
)

type UnsupportedVersionError struct {
	Value string
}

func (e *UnsupportedVersionError) Error() string {
	return fmt.Sprintf("protocolVersion uses unsupported version %q; supported version is %q", e.Value, VersionV1)
}

type Request struct {
	ProtocolVersion string               `json:"protocolVersion"`
	Operation       string               `json:"operation"`
	Function        string               `json:"function"`
	Input           map[string]any       `json:"input,omitempty"`
	Verification    *VerificationRequest `json:"verification,omitempty"`
}

type VerificationRequest struct {
	Method      string `json:"method"`
	ChallengeID string `json:"challengeId"`
	Candidate   string `json:"candidate"`
}

type Response struct {
	ProtocolVersion string         `json:"protocolVersion"`
	OK              bool           `json:"ok"`
	Result          any            `json:"result,omitempty"`
	Error           *ProtocolError `json:"error,omitempty"`
}

type ProtocolError struct {
	Code    string            `json:"code"`
	Message string            `json:"message,omitempty"`
	Field   string            `json:"field,omitempty"`
	Issues  []ValidationIssue `json:"issues,omitempty"`
}

type ValidationIssue struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

type SignupResult struct {
	Identity     map[string]any          `json:"identity"`
	Verification *VerificationResult    `json:"verification,omitempty"`
}

type VerificationResult struct {
	ChallengeID string `json:"challengeId"`
}

type Codec struct {
	schema *jsonschema.Schema
}

func NewCodec() (*Codec, error) {
	data, err := beeboxspecs.Files.ReadFile(invocationSchemaPath)
	if err != nil {
		return nil, fmt.Errorf("read Invocation Protocol v1 schema: %w", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decode Invocation Protocol v1 schema: %w", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(invocationSchemaID, doc); err != nil {
		return nil, fmt.Errorf("register Invocation Protocol v1 schema: %w", err)
	}
	schema, err := compiler.Compile(invocationSchemaID)
	if err != nil {
		return nil, fmt.Errorf("compile Invocation Protocol v1 schema: %w", err)
	}
	return &Codec{schema: schema}, nil
}

func (c *Codec) ParseRequest(data []byte) (Request, error) {
	if c == nil || c.schema == nil {
		return Request{}, errors.New("Invocation Protocol codec is not initialized")
	}

	var raw map[string]any
	if err := decodeJSONPreservingNumbers(data, &raw); err != nil {
		return Request{}, fmt.Errorf("decode Invocation request JSON: %w", err)
	}
	if raw == nil {
		return Request{}, errors.New("decode Invocation request JSON: root must be an object")
	}
	if version, ok := raw["protocolVersion"].(string); ok && version != VersionV1 {
		return Request{}, &UnsupportedVersionError{Value: version}
	}

	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return Request{}, errors.New("decode Invocation request for schema validation failed")
	}
	if err := c.schema.Validate(instance); err != nil {
		return Request{}, errors.New("Invocation request violates beebox.invocation/v1")
	}

	var request Request
	if err := decodeJSONPreservingNumbers(data, &request); err != nil {
		return Request{}, errors.New("decode validated Invocation request failed")
	}
	if request.Operation != OperationInvoke && request.Operation != OperationVerify {
		return Request{}, errors.New("document is not an Invocation request")
	}
	for key, value := range request.Input {
		request.Input[key] = normalizeInputValue(value)
	}
	return request, nil
}

func (c *Codec) MarshalResponse(response Response) ([]byte, error) {
	if c == nil || c.schema == nil {
		return nil, errors.New("Invocation Protocol codec is not initialized")
	}
	data, err := json.Marshal(response)
	if err != nil {
		return nil, errors.New("encode Invocation response failed")
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("decode encoded Invocation response failed")
	}
	if err := c.schema.Validate(instance); err != nil {
		return nil, errors.New("Runtime produced an invalid beebox.invocation/v1 response")
	}
	return data, nil
}

func decodeJSONPreservingNumbers(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func normalizeInputValue(value any) any {
	switch value := value.(type) {
	case json.Number:
		rational, ok := new(big.Rat).SetString(value.String())
		if ok && rational.IsInt() {
			return new(big.Int).Set(rational.Num())
		}
		return value
	case []any:
		result := make([]any, len(value))
		for index := range value {
			result[index] = normalizeInputValue(value[index])
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, nested := range value {
			result[key] = normalizeInputValue(nested)
		}
		return result
	default:
		return value
	}
}

type Handler struct {
	codec     *Codec
	executor  *execution.Executor
	functions map[string]plan.Function
}

func NewHandler(runtimePlan plan.Plan, executor *execution.Executor) (*Handler, error) {
	if executor == nil {
		return nil, errors.New("Invocation handler requires Runtime executor")
	}
	codec, err := NewCodec()
	if err != nil {
		return nil, err
	}
	functions := make(map[string]plan.Function, len(runtimePlan.Functions))
	for _, function := range runtimePlan.Functions {
		functions[function.Name] = function
	}
	return &Handler{codec: codec, executor: executor, functions: functions}, nil
}

func (h *Handler) HandleJSON(ctx context.Context, data []byte) ([]byte, error) {
	if h == nil || h.codec == nil || h.executor == nil {
		return nil, errors.New("Invocation handler is not initialized")
	}
	request, err := h.codec.ParseRequest(data)
	if err != nil {
		return h.codec.MarshalResponse(failure(CodeInvalidRequest, "invocation request is invalid"))
	}
	return h.codec.MarshalResponse(h.Handle(ctx, request))
}

func (h *Handler) Handle(ctx context.Context, request Request) Response {
	planned, ok := h.functions[request.Function]
	if !ok {
		return failure(CodeFunctionNotFound, "logical function was not found")
	}

	switch request.Operation {
	case OperationInvoke:
		if planned.Kind != "beebox.auth.signup" {
			return failure(CodeUnsupportedFunction, "maintained execution is not available for this function")
		}
		result, err := h.executor.Execute(ctx, request.Function, request.Input)
		if err != nil {
			var dispatch *auth.PostCommitVerificationDispatchError
			if errors.As(err, &dispatch) {
				publicResult, resultErr := publicSignupResult(planned, result)
				if resultErr != nil || publicResult.Verification == nil {
					return failure(CodeInternalError, "runtime invocation failed")
				}
				response := failure(CodeVerificationDispatchFailed, "verification dispatch failed after durable signup commit")
				response.Result = publicResult
				return response
			}
			return mapExecutionError(request.Operation, err)
		}
		publicResult, err := publicSignupResult(planned, result)
		if err != nil {
			return failure(CodeInternalError, "runtime invocation failed")
		}
		return success(publicResult)

	case OperationVerify:
		if planned.Kind != "beebox.auth.signup" || planned.Verification == nil || planned.Verification.Method != "email_otp" {
			return failure(CodeUnsupportedOperation, "verification operation is not supported for this function")
		}
		if request.Verification == nil || request.Verification.Method != "email_otp" {
			return failure(CodeInvalidRequest, "invocation request is invalid")
		}
		result, err := h.executor.VerifyEmailOTP(
			ctx,
			request.Function,
			request.Verification.ChallengeID,
			request.Verification.Candidate,
		)
		if err != nil {
			return mapExecutionError(request.Operation, err)
		}
		if result.ChallengeID == "" {
			return failure(CodeInternalError, "runtime invocation failed")
		}
		return success(VerificationResult{ChallengeID: result.ChallengeID})

	default:
		return failure(CodeInvalidRequest, "invocation request is invalid")
	}
}

func success(result any) Response {
	return Response{ProtocolVersion: VersionV1, OK: true, Result: result}
}

func failure(code, message string) Response {
	return Response{
		ProtocolVersion: VersionV1,
		OK:              false,
		Error:           &ProtocolError{Code: code, Message: message},
	}
}

func mapExecutionError(operation string, err error) Response {
	if err == nil {
		return failure(CodeInternalError, "runtime invocation failed")
	}

	var input *auth.InputError
	if errors.As(err, &input) {
		response := failure(CodeInvalidRequest, "function input is invalid")
		if input.Field != "" {
			response.Error.Issues = []ValidationIssue{{Field: input.Field, Reason: classifyInputReason(input.Reason)}}
		}
		return response
	}

	var conflict *auth.IdentityConflictError
	if errors.As(err, &conflict) {
		if conflict.Field == "" {
			return failure(CodeInternalError, "runtime invocation failed")
		}
		response := failure(CodeIdentityConflict, "identity conflicts with an existing unique field")
		response.Error.Field = conflict.Field
		return response
	}

	var unsupportedFunction *execution.UnsupportedFunctionError
	if errors.As(err, &unsupportedFunction) {
		return failure(CodeUnsupportedFunction, "maintained execution is not available for this function")
	}
	var unsupportedExecution *auth.UnsupportedExecutionError
	if errors.As(err, &unsupportedExecution) {
		if operation == OperationVerify {
			return failure(CodeUnsupportedOperation, "verification operation is not supported for this function")
		}
		return failure(CodeUnsupportedFunction, "maintained execution is not available for this function")
	}

	var dependency *auth.DependencyError
	if errors.As(err, &dependency) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return failure(CodeExecutionUnavailable, "runtime execution is unavailable")
	}

	var invalid *auth.VerificationInvalidError
	if errors.As(err, &invalid) {
		return failure(CodeVerificationInvalid, "verification candidate is invalid")
	}
	var expired *auth.VerificationExpiredError
	if errors.As(err, &expired) {
		return failure(CodeVerificationExpired, "verification challenge is expired")
	}
	var exhausted *auth.VerificationExhaustedError
	if errors.As(err, &exhausted) {
		return failure(CodeVerificationExhausted, "verification challenge attempt budget is exhausted")
	}
	var consumed *auth.VerificationConsumedError
	if errors.As(err, &consumed) {
		return failure(CodeVerificationConsumed, "verification challenge was already consumed")
	}
	var notFound *auth.VerificationChallengeNotFoundError
	if errors.As(err, &notFound) {
		return failure(CodeVerificationChallengeNotFound, "verification challenge was not found")
	}

	return failure(CodeInternalError, "runtime invocation failed")
}

func classifyInputReason(reason string) string {
	switch reason {
	case "required field is missing":
		return "required"
	case "field is not declared":
		return "unknown_field"
	case "expected a string", "expected a boolean", "expected an exact integer value":
		return "invalid_type"
	default:
		if strings.HasPrefix(reason, "expected ") {
			return "invalid_type"
		}
		return "invalid_value"
	}
}

func publicSignupResult(planned plan.Function, result execution.Result) (SignupResult, error) {
	identity := make(map[string]any)
	for _, field := range planned.Fields {
		if field.Sensitive || field.Type == "password" {
			continue
		}
		value, ok := result.Identity[field.Name]
		if !ok {
			continue
		}
		public, err := publicIdentityValue(value)
		if err != nil {
			return SignupResult{}, err
		}
		identity[field.Name] = public
	}

	public := SignupResult{Identity: identity}
	if result.Verification != nil {
		if result.Verification.ChallengeID == "" {
			return SignupResult{}, errors.New("empty verification challenge identity")
		}
		public.Verification = &VerificationResult{ChallengeID: result.Verification.ChallengeID}
	}
	return public, nil
}

func publicIdentityValue(value any) (any, error) {
	switch value := value.(type) {
	case string, bool:
		return value, nil
	case *big.Int:
		if value == nil {
			return nil, errors.New("nil exact integer")
		}
		return json.Number(value.String()), nil
	case big.Int:
		return json.Number(value.String()), nil
	default:
		return nil, fmt.Errorf("unsupported public identity value %T", value)
	}
}
