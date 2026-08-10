package gmail

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

func TestSubmitConnectionFailureIsSanitizedWithoutRetry(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve closed SMTP address: %v", err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close reserved SMTP listener: %v", err)
	}

	adapter, err := New(Config{
		Account:     testGmailAccount,
		AppPassword: testGmailAppPassword,
		Timeout:     time.Second,
	})
	if err != nil {
		t.Fatalf("construct Gmail adapter: %v", err)
	}
	adapter.transportAddress = address

	message := auth.EmailMessage{
		Recipient: "connection-failure-recipient@example.com",
		Subject:   "connection-failure-subject",
		Body:      "CONNECTION-FAILURE-MESSAGE-SENTINEL",
	}
	err = adapter.Submit(context.Background(), message)
	if err == nil || err.Error() != "gmail smtp connection failed" {
		t.Fatalf("connection failure error = %v", err)
	}
	for _, secret := range []string{
		testGmailAccount,
		testGmailAppPassword,
		message.Recipient,
		message.Subject,
		message.Body,
	} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("connection failure leaked sensitive value %q: %v", secret, err)
		}
	}
}

func TestSubmitLiveCancellationBeforeAcceptanceAbortsSessionWithoutRetry(t *testing.T) {
	stall := newSMTPPreAcceptanceStall()
	server := newSMTPTestServer(t, smtpTestOptions{commitVisible: stall.wait})
	adapter := newTestAdapter(t, server, Config{
		Account:     testGmailAccount,
		AppPassword: testGmailAppPassword,
		Timeout:     3 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() {
		result <- adapter.Submit(ctx, auth.EmailMessage{
			Recipient: "cancel-live@example.com",
			Subject:   "live cancellation",
			Body:      "body",
		})
	}()

	stall.awaitReached(t)
	cancel()

	var submitErr error
	select {
	case submitErr = <-result:
		// The server is still deliberately blocked before its AUTH response.
		// Returning here therefore requires the client-side live connection to
		// have been interrupted by context cancellation.
	case <-time.After(2 * time.Second):
		t.Fatal("live pre-acceptance cancellation did not abort blocked SMTP session")
	}
	if !errors.Is(submitErr, context.Canceled) {
		t.Fatalf("live pre-acceptance cancellation error = %T %v", submitErr, submitErr)
	}
	if snapshot := server.snapshot(); snapshot.connections != 1 {
		t.Fatalf("live cancelled submission opened %d SMTP connections, want exactly 1/no retry", snapshot.connections)
	}

	stall.release()
}

func TestSubmitLiveTimeoutBeforeAcceptanceAbortsSessionWithoutRetry(t *testing.T) {
	stall := newSMTPPreAcceptanceStall()
	server := newSMTPTestServer(t, smtpTestOptions{commitVisible: stall.wait})
	const submitTimeout = 750 * time.Millisecond
	adapter := newTestAdapter(t, server, Config{
		Account:     testGmailAccount,
		AppPassword: testGmailAppPassword,
		Timeout:     submitTimeout,
	})

	started := time.Now()
	result := make(chan error, 1)
	go func() {
		result <- adapter.Submit(context.Background(), auth.EmailMessage{
			Recipient: "timeout-live@example.com",
			Subject:   "live timeout",
			Body:      "body",
		})
	}()

	stall.awaitReached(t)

	var submitErr error
	select {
	case submitErr = <-result:
		// As in the cancellation regression, the server has not been released,
		// so completion proves the deadline interrupted the live blocked session.
	case <-time.After(2 * time.Second):
		t.Fatal("live pre-acceptance timeout did not abort blocked SMTP session")
	}
	if !errors.Is(submitErr, context.DeadlineExceeded) {
		t.Fatalf("live pre-acceptance timeout error = %T %v", submitErr, submitErr)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("live timeout completed after %s, want bounded completion within 2s", elapsed)
	}
	if snapshot := server.snapshot(); snapshot.connections != 1 {
		t.Fatalf("live timed-out submission opened %d SMTP connections, want exactly 1/no retry", snapshot.connections)
	}

	stall.release()
}

type smtpPreAcceptanceStall struct {
	reached     chan struct{}
	releaseWait chan struct{}
	reachedOnce sync.Once
	releaseOnce sync.Once
}

func newSMTPPreAcceptanceStall() *smtpPreAcceptanceStall {
	return &smtpPreAcceptanceStall{
		reached:     make(chan struct{}),
		releaseWait: make(chan struct{}),
	}
}

// wait is injected through the existing private test-server commitVisible hook.
// That hook runs after AUTH is received over TLS but before the AUTH success
// response, which makes it a deterministic pre-DATA-acceptance stall point.
func (s *smtpPreAcceptanceStall) wait() bool {
	s.reachedOnce.Do(func() { close(s.reached) })
	<-s.releaseWait
	return false
}

func (s *smtpPreAcceptanceStall) awaitReached(t *testing.T) {
	t.Helper()
	select {
	case <-s.reached:
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP test server did not reach pre-acceptance stall")
	}
}

func (s *smtpPreAcceptanceStall) release() {
	s.releaseOnce.Do(func() { close(s.releaseWait) })
}
