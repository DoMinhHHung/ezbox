package httptransport

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestHTTPTransportErrorBodyIsValidJSON(t *testing.T) {
	transport := mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: newMemoryStore()})
	server := httptest.NewServer(transport)
	defer server.Close()

	response := doRequest(t, http.MethodGet, server.URL+"/missing", "", "")
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("transport error HTTP status = %d, want 404", response.StatusCode)
	}
	if response.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("transport error Content-Type = %q", response.Header.Get("Content-Type"))
	}
	body := readBody(t, response)
	var document map[string]string
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("transport error body is not valid JSON: %q: %v", body, err)
	}
	if document["error"] != "not_found" {
		t.Fatalf("transport error document = %#v", document)
	}
}

func TestHTTPHealthBodiesAreValidJSON(t *testing.T) {
	transport := mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: newMemoryStore()})
	server := httptest.NewServer(transport)
	defer server.Close()

	response := doRequest(t, http.MethodGet, server.URL+"/health/live", "", "")
	assertHealthJSON(t, response, http.StatusOK, "ok")

	transport.BeginShutdown()
	response = doRequest(t, http.MethodGet, server.URL+"/health/ready", "", "")
	assertHealthJSON(t, response, http.StatusServiceUnavailable, "not_ready")
}

func assertHealthJSON(t *testing.T, response *http.Response, wantStatus int, wantValue string) {
	t.Helper()
	if response.StatusCode != wantStatus {
		t.Fatalf("health HTTP status = %d, want %d", response.StatusCode, wantStatus)
	}
	if response.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("health Content-Type = %q", response.Header.Get("Content-Type"))
	}
	body := readBody(t, response)
	var document map[string]string
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("health body is not valid JSON: %q: %v", body, err)
	}
	if document["status"] != wantValue {
		t.Fatalf("health document = %#v, want status %q", document, wantValue)
	}
}
