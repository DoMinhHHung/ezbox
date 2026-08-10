package httptransport

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestHTTPRequestContextCancellationReachesMaintainedExecution(t *testing.T) {
	store := &blockingIdentityStore{started: make(chan struct{}), canceled: make(chan struct{})}
	function := basicSignupFunction("signup", []manifest.Field{generatedIDField()})
	transport := mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{function}}, auth.Dependencies{Identities: store})
	server := httptest.NewServer(transport)
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/invocations", strings.NewReader(`{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{}}`))
	if err != nil {
		t.Fatalf("construct cancellable HTTP request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	result := make(chan error, 1)
	go func() {
		response, err := http.DefaultClient.Do(request)
		if response != nil {
			_ = response.Body.Close()
		}
		result <- err
	}()

	select {
	case <-store.started:
	case <-time.After(2 * time.Second):
		t.Fatal("maintained execution did not start")
	}
	cancel()
	select {
	case <-store.canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("request cancellation did not reach maintained execution context")
	}
	select {
	case <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP client did not finish canceled request")
	}
}

func TestServeGracefulShutdownMarksTransportNotReady(t *testing.T) {
	transport := mustTransport(t, plan.Plan{ManifestVersion: manifest.ManifestVersionV1, Functions: []plan.Function{basicSignupFunction("signup", []manifest.Field{generatedIDField()})}}, auth.Dependencies{Identities: newMemoryStore()})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for graceful shutdown test: %v", err)
	}
	server := NewServer(listener.Addr().String(), transport)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, server, listener, transport) }()

	response := doRequest(t, http.MethodGet, "http://"+listener.Addr().String()+"/health/ready", "", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("pre-shutdown readiness status = %d", response.StatusCode)
	}
	_ = readBody(t, response)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful HTTP shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP server did not stop after context cancellation")
	}
	if transport.ready.Load() {
		t.Fatal("transport remained ready after graceful shutdown began")
	}
}

type blockingIdentityStore struct {
	started  chan struct{}
	canceled chan struct{}
}

func (s *blockingIdentityStore) CreateIdentity(ctx context.Context, _ auth.Identity) (auth.IdentityRef, error) {
	close(s.started)
	<-ctx.Done()
	close(s.canceled)
	return "", ctx.Err()
}
