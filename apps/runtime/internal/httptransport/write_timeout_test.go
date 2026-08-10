package httptransport

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/invocation"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
	"github.com/DoMinhHHung/beebox/apps/runtime/internal/plan"
	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestHTTPResponseWriteDeadlineStartsAfterInvocationExecution(t *testing.T) {
	store := newMemoryStore()
	delayed := &delayedIdentityStore{
		delay: 600 * time.Millisecond,
		inner: store,
	}
	function := basicSignupFunction("signup", []manifest.Field{generatedIDField()})
	transport := mustTransport(t, plan.Plan{
		ManifestVersion: manifest.ManifestVersionV1,
		Functions:       []plan.Function{function},
	}, auth.Dependencies{Identities: delayed})

	// The scaled response-write budget is intentionally shorter than maintained
	// execution. The request must still receive the semantic response because the
	// write deadline begins only after Invocation handling completes.
	transport.responseWriteTimeout = 250 * time.Millisecond

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for response-write timeout regression: %v", err)
	}
	server := NewServer(listener.Addr().String(), transport)
	if server.WriteTimeout != 0 {
		t.Fatalf("server WriteTimeout = %s, want disabled so execution cannot consume response-write budget", server.WriteTimeout)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, server, listener, transport) }()

	response := doRequest(t, http.MethodPost, "http://"+listener.Addr().String()+"/invocations", "application/json", `{"protocolVersion":"beebox.invocation/v1","operation":"invoke","function":"signup","input":{}}`)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("delayed invocation HTTP status = %d, want 200", response.StatusCode)
	}
	body := readBody(t, response)
	var semantic invocation.Response
	if err := json.Unmarshal(body, &semantic); err != nil {
		t.Fatalf("decode delayed invocation response: %v; body=%s", err, body)
	}
	if !semantic.OK {
		t.Fatalf("delayed invocation semantic response = %s", body)
	}
	if len(store.identities) != 1 {
		t.Fatalf("delayed invocation persisted identities = %d, want 1", len(store.identities))
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stop response-write timeout test server: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("response-write timeout test server did not stop")
	}
}

type delayedIdentityStore struct {
	delay time.Duration
	inner *memoryStore
}

func (s *delayedIdentityStore) CreateIdentity(ctx context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return s.inner.CreateIdentity(ctx, identity)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
