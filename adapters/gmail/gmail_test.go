package gmail

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

const (
	testGmailAccount     = "sender@example.com"
	testGmailAppPassword = "FAKE-APP-PASSWORD-SENTINEL"
)

var testVerificationKey = []byte("0123456789abcdef0123456789abcdef")

func TestNewValidatesGmailConfig(t *testing.T) {
	tests := []struct {
		name   string
		config Config
		want   string
	}{
		{
			name: "missing account",
			config: Config{
				AppPassword: testGmailAppPassword,
				Timeout:     time.Second,
			},
			want: "account",
		},
		{
			name: "account header injection",
			config: Config{
				Account:     "sender@example.com\r\nX-Injected: yes",
				AppPassword: testGmailAppPassword,
				Timeout:     time.Second,
			},
			want: "account",
		},
		{
			name: "missing App Password",
			config: Config{
				Account: testGmailAccount,
				Timeout: time.Second,
			},
			want: "App Password",
		},
		{
			name: "zero timeout",
			config: Config{
				Account:     testGmailAccount,
				AppPassword: testGmailAppPassword,
			},
			want: "timeout",
		},
		{
			name: "negative timeout",
			config: Config{
				Account:     testGmailAccount,
				AppPassword: testGmailAppPassword,
				Timeout:     -time.Second,
			},
			want: "timeout",
		},
		{
			name: "timeout above provider bound",
			config: Config{
				Account:     testGmailAccount,
				AppPassword: testGmailAppPassword,
				Timeout:     maxSubmitTimeout + time.Second,
			},
			want: "timeout",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.config)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("New() error = %v, want safe %q error", err, tt.want)
			}
			if strings.Contains(err.Error(), testGmailAppPassword) {
				t.Fatalf("configuration error leaked App Password: %v", err)
			}
		})
	}

	adapter, err := New(Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("construct valid Gmail adapter: %v", err)
	}
	if adapter.transportAddress != gmailSMTPAddress || adapter.rootCAs != nil || adapter.afterDataAccepted != nil {
		t.Fatalf("production transport defaults = address:%q roots:%v hook:%v", adapter.transportAddress, adapter.rootCAs != nil, adapter.afterDataAccepted != nil)
	}

	configType := reflect.TypeOf(Config{})
	if configType.NumField() != 3 {
		t.Fatalf("Gmail config field count = %d, want exactly Account/AppPassword/Timeout", configType.NumField())
	}
	for _, forbidden := range []string{"Host", "Port", "TLSMode", "AllowInsecureTLS", "InsecureSkipVerify"} {
		if _, ok := configType.FieldByName(forbidden); ok {
			t.Fatalf("production Gmail config unexpectedly exposes %s", forbidden)
		}
	}
}

func TestSubmitRequiresSTARTTLSAndCertificateVerification(t *testing.T) {
	t.Run("missing STARTTLS fails closed before authentication", func(t *testing.T) {
		server := newSMTPTestServer(t, smtpTestOptions{disableSTARTTLS: true})
		adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

		err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"})
		if err == nil || !strings.Contains(err.Error(), "STARTTLS is required") {
			t.Fatalf("missing STARTTLS error = %v", err)
		}
		snapshot := server.snapshot()
		if snapshot.authBeforeTLS || snapshot.authAccount != "" || snapshot.authPassword != "" {
			t.Fatalf("authentication occurred without TLS: %#v", snapshot)
		}
	})

	t.Run("untrusted certificate fails", func(t *testing.T) {
		server := newSMTPTestServer(t, smtpTestOptions{})
		adapter, err := New(Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatalf("construct Gmail adapter: %v", err)
		}
		adapter.transportAddress = server.listener.Addr().String()
		// Keep production platform roots instead of trusting the test certificate.

		err = adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"})
		if err == nil || !strings.Contains(err.Error(), "TLS negotiation failed") {
			t.Fatalf("untrusted certificate error = %v", err)
		}
		if strings.Contains(err.Error(), testGmailAppPassword) {
			t.Fatalf("TLS error leaked App Password: %v", err)
		}
		snapshot := server.snapshot()
		if snapshot.authAccount != "" || snapshot.authPassword != "" {
			t.Fatalf("authentication occurred after failed certificate verification: %#v", snapshot)
		}
	})
}

func TestSubmitAuthenticatesOnlyAfterTLS(t *testing.T) {
	server := newSMTPTestServer(t, smtpTestOptions{})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

	if err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"}); err != nil {
		t.Fatalf("submit through SMTP test server: %v", err)
	}
	snapshot := server.snapshot()
	if snapshot.authBeforeTLS {
		t.Fatal("SMTP authentication occurred before STARTTLS")
	}
	if snapshot.authAccount != testGmailAccount || snapshot.authPassword != testGmailAppPassword {
		t.Fatalf("SMTP AUTH account/password = %q/%q", snapshot.authAccount, snapshot.authPassword)
	}
	if snapshot.connections != 1 {
		t.Fatalf("SMTP connections = %d, want 1", snapshot.connections)
	}
}

func TestSubmitAuthenticationRejectionIsSanitized(t *testing.T) {
	server := newSMTPTestServer(t, smtpTestOptions{rejectAuth: true})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

	err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"})
	if err == nil || err.Error() != "gmail smtp authentication failed" {
		t.Fatalf("authentication rejection error = %v", err)
	}
	if strings.Contains(err.Error(), testGmailAppPassword) || strings.Contains(err.Error(), "SECRET-SMTP-AUTH-REJECTED") {
		t.Fatalf("authentication rejection leaked secret/provider detail: %v", err)
	}
	snapshot := server.snapshot()
	if snapshot.authBeforeTLS || snapshot.authAccount != testGmailAccount || snapshot.authPassword != testGmailAppPassword {
		t.Fatalf("SMTP AUTH state = %#v", snapshot)
	}
}

func TestSubmitSerializesMaintainedMessage(t *testing.T) {
	server := newSMTPTestServer(t, smtpTestOptions{})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
	message := auth.EmailMessage{
		Recipient: "recipient@example.com",
		Subject:   "BeeBox xác minh ✓",
		Body:      "Mã xác minh của bạn là 123456.\nDòng thứ hai.",
	}

	if err := adapter.Submit(context.Background(), message); err != nil {
		t.Fatalf("submit maintained UTF-8 message: %v", err)
	}
	snapshot := server.snapshot()
	if snapshot.envelopeSender != testGmailAccount || snapshot.envelopeRecipient != message.Recipient {
		t.Fatalf("SMTP envelope sender/recipient = %q/%q", snapshot.envelopeSender, snapshot.envelopeRecipient)
	}

	parsed, body := parseSMTPMessage(t, snapshot.message)
	if parsed.Header.Get("From") != testGmailAccount || parsed.Header.Get("To") != message.Recipient {
		t.Fatalf("From/To headers = %q/%q", parsed.Header.Get("From"), parsed.Header.Get("To"))
	}
	decodedSubject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("decode SMTP subject: %v", err)
	}
	if decodedSubject != message.Subject {
		t.Fatalf("decoded subject = %q, want %q", decodedSubject, message.Subject)
	}
	if !strings.HasPrefix(strings.ToLower(parsed.Header.Get("Content-Type")), "text/plain") || parsed.Header.Get("MIME-Version") != "1.0" {
		t.Fatalf("MIME headers = Content-Type:%q MIME-Version:%q", parsed.Header.Get("Content-Type"), parsed.Header.Get("MIME-Version"))
	}
	if parsed.Header.Get("Date") == "" {
		t.Fatal("SMTP message omitted Date header")
	}
	normalizedBody := strings.TrimSuffix(body, "\r\n")
	normalizedBody = strings.ReplaceAll(normalizedBody, "\r\n", "\n")
	if normalizedBody != message.Body {
		t.Fatalf("decoded body = %q, want %q", body, message.Body)
	}
}

func TestSubmitRejectsHeaderInjectionBeforeDial(t *testing.T) {
	server := newSMTPTestServer(t, smtpTestOptions{})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

	for _, message := range []auth.EmailMessage{
		{Recipient: "recipient@example.com\r\nBcc: attacker@example.com", Subject: "safe", Body: "body"},
		{Recipient: "recipient@example.com", Subject: "safe\r\nX-Injected: yes", Body: "body"},
	} {
		if err := adapter.Submit(context.Background(), message); err == nil {
			t.Fatalf("header injection message unexpectedly accepted: %#v", message)
		}
	}
	if snapshot := server.snapshot(); snapshot.connections != 0 {
		t.Fatalf("header injection reached SMTP network with %d connections", snapshot.connections)
	}
}

func TestSubmitProviderRejectionBeforeAcceptanceFailsSafely(t *testing.T) {
	t.Run("recipient rejected", func(t *testing.T) {
		server := newSMTPTestServer(t, smtpTestOptions{rejectRecipient: true})
		adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
		err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"})
		if err == nil || err.Error() != "gmail smtp recipient rejected" {
			t.Fatalf("recipient rejection error = %v", err)
		}
		if strings.Contains(err.Error(), "recipient@example.com") || strings.Contains(err.Error(), "SECRET-SMTP-RECIPIENT-REJECTED") || strings.Contains(err.Error(), testGmailAppPassword) {
			t.Fatalf("recipient rejection leaked provider/message secret detail: %v", err)
		}
	})

	t.Run("DATA command rejected", func(t *testing.T) {
		server := newSMTPTestServer(t, smtpTestOptions{rejectData: true})
		adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
		err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"})
		if err == nil || err.Error() != "gmail smtp submission failed" {
			t.Fatalf("DATA rejection error = %v", err)
		}
		if strings.Contains(err.Error(), "SECRET-SMTP-DATA-REJECTED") || strings.Contains(err.Error(), testGmailAppPassword) {
			t.Fatalf("DATA rejection leaked provider secret detail: %v", err)
		}
	})
}

func TestSubmitDataAcceptanceIsSticky(t *testing.T) {
	t.Run("QUIT failure after acceptance remains success", func(t *testing.T) {
		server := newSMTPTestServer(t, smtpTestOptions{closeAfterDataAcceptance: true})
		adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
		if err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"}); err != nil {
			t.Fatalf("post-acceptance connection close changed success: %v", err)
		}
	})

	t.Run("cancellation after confirmed acceptance remains success", func(t *testing.T) {
		server := newSMTPTestServer(t, smtpTestOptions{stallQuit: true})
		adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		adapter.afterDataAccepted = cancel

		if err := adapter.Submit(ctx, auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"}); err != nil {
			t.Fatalf("post-acceptance cancellation changed success: %v", err)
		}
	})
}

func TestSubmitUncertainDataOutcomeFailsWithoutRetry(t *testing.T) {
	server := newSMTPTestServer(t, smtpTestOptions{dropBeforeDataAcceptance: true})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

	err := adapter.Submit(context.Background(), auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"})
	if err == nil || err.Error() != "gmail smtp submission failed" {
		t.Fatalf("uncertain DATA outcome error = %v", err)
	}
	snapshot := server.snapshot()
	if len(snapshot.message) == 0 {
		t.Fatal("test server did not receive message bytes before uncertain disconnect")
	}
	if snapshot.connections != 1 {
		t.Fatalf("uncertain submission opened %d SMTP connections, want exactly 1/no retry", snapshot.connections)
	}
}

func TestSubmitRespectsCancellationBeforeAcceptance(t *testing.T) {
	server := newSMTPTestServer(t, smtpTestOptions{})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := adapter.Submit(ctx, auth.EmailMessage{Recipient: "recipient@example.com", Subject: "subject", Body: "body"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-acceptance cancellation error = %T %v", err, err)
	}
	if snapshot := server.snapshot(); snapshot.connections != 0 {
		t.Fatalf("already-cancelled submission opened %d SMTP connections", snapshot.connections)
	}
}

func TestExecuteSignupUsesGmailAdapterAfterStorageCommit(t *testing.T) {
	storage := &gmailSignupStorage{}
	server := newSMTPTestServer(t, smtpTestOptions{commitVisible: storage.committed.Load})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

	result, err := auth.ExecuteSignup(
		context.Background(),
		gmailVerifiedSignupDefinition("gmail-success"),
		auth.Dependencies{
			Transactions:    storage,
			Emails:          adapter,
			VerificationKey: append([]byte(nil), testVerificationKey...),
		},
		map[string]any{"email": "verified@example.com"},
	)
	if err != nil {
		t.Fatalf("ExecuteSignup with Gmail adapter: %v", err)
	}
	if result.Verification == nil || result.Verification.ChallengeID == "" {
		t.Fatal("verified signup lost challenge correlation")
	}
	identities, credentials, challenges := storage.counts()
	if identities != 1 || credentials != 0 || challenges != 1 {
		t.Fatalf("committed signup state = identities:%d credentials:%d challenges:%d", identities, credentials, challenges)
	}
	snapshot := server.snapshot()
	if !snapshot.storageCommittedBeforeAuth {
		t.Fatal("SMTP authentication began before signup storage commit")
	}
	_, body := parseSMTPMessage(t, snapshot.message)
	if !strings.Contains(body, "Your BeeBox verification code is ") {
		t.Fatalf("SMTP did not receive maintained OTP email body: %q", body)
	}
}

func TestExecuteSignupPreservesCommittedStateOnGmailSubmissionFailure(t *testing.T) {
	storage := &gmailSignupStorage{}
	server := newSMTPTestServer(t, smtpTestOptions{
		rejectAfterData: true,
		commitVisible:   storage.committed.Load,
	})
	adapter := newTestAdapter(t, server, Config{Account: testGmailAccount, AppPassword: testGmailAppPassword, Timeout: 3 * time.Second})

	result, err := auth.ExecuteSignup(
		context.Background(),
		gmailVerifiedSignupDefinition("gmail-failure"),
		auth.Dependencies{
			Transactions:    storage,
			Emails:          adapter,
			VerificationKey: append([]byte(nil), testVerificationKey...),
		},
		map[string]any{"email": "failure@example.com"},
	)
	var dispatch *auth.PostCommitVerificationDispatchError
	if !errors.As(err, &dispatch) {
		t.Fatalf("SMTP submission failure error = %T %v", err, err)
	}
	if result.Verification == nil || result.Verification.ChallengeID == "" {
		t.Fatal("post-commit dispatch failure lost durable challenge correlation")
	}
	identities, credentials, challenges := storage.counts()
	if identities != 1 || credentials != 0 || challenges != 1 || !storage.committed.Load() {
		t.Fatalf("post-commit failure durable state = committed:%v identities:%d credentials:%d challenges:%d", storage.committed.Load(), identities, credentials, challenges)
	}

	snapshot := server.snapshot()
	if !snapshot.storageCommittedBeforeAuth {
		t.Fatal("SMTP failure occurred before signup storage was committed")
	}
	_, body := parseSMTPMessage(t, snapshot.message)
	otp := extractMaintainedOTP(t, body)
	for _, secret := range []string{
		testGmailAppPassword,
		"SECRET-SMTP-AFTER-DATA-REJECTED",
		otp,
		"failure@example.com",
	} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("post-commit dispatch error leaked sensitive value %q: %v", secret, err)
		}
	}
}

func parseSMTPMessage(t *testing.T, raw []byte) (*mail.Message, string) {
	t.Helper()
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse SMTP message: %v", err)
	}
	reader := io.Reader(parsed.Body)
	if strings.EqualFold(parsed.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		reader = quotedprintable.NewReader(parsed.Body)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read SMTP message body: %v", err)
	}
	return parsed, string(body)
}

func extractMaintainedOTP(t *testing.T, body string) string {
	t.Helper()
	const prefix = "Your BeeBox verification code is "
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, prefix) || !strings.HasSuffix(body, ".") {
		t.Fatalf("unexpected maintained OTP body %q", body)
	}
	otp := strings.TrimSuffix(strings.TrimPrefix(body, prefix), ".")
	if len(otp) != 6 {
		t.Fatalf("maintained OTP length = %d, want 6", len(otp))
	}
	return otp
}

func gmailVerifiedSignupDefinition(name string) auth.SignupDefinition {
	return auth.SignupDefinition{
		Name:          name,
		AtomicStorage: true,
		Fields: []auth.FieldDefinition{
			{Name: "id", Type: "id", Unique: true, GeneratedBy: "uuidv7"},
			{Name: "email", Type: "email", Required: true, Unique: true},
		},
		Verification: &auth.VerificationDefinition{
			Method:      "email_otp",
			Field:       "email",
			TTLSeconds:  big.NewInt(600),
			MaxAttempts: big.NewInt(5),
		},
	}
}

type gmailSignupStorage struct {
	committed   atomic.Bool
	mu          sync.Mutex
	identities  int
	credentials int
	challenges  []auth.VerificationChallenge
}

func (s *gmailSignupStorage) WithinTransaction(ctx context.Context, fn func(context.Context, auth.TransactionStore) error) error {
	tx := &gmailSignupTransaction{}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.identities += tx.identities
	s.credentials += tx.credentials
	s.challenges = append(s.challenges, tx.challenges...)
	s.mu.Unlock()
	s.committed.Store(true)
	return nil
}

func (s *gmailSignupStorage) counts() (int, int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identities, s.credentials, len(s.challenges)
}

type gmailSignupTransaction struct {
	identities  int
	credentials int
	challenges  []auth.VerificationChallenge
}

func (s *gmailSignupTransaction) CreateIdentity(ctx context.Context, identity auth.Identity) (auth.IdentityRef, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.identities++
	return auth.IdentityRef("gmail-test-identity"), nil
}

func (s *gmailSignupTransaction) StoreCredential(ctx context.Context, identity auth.IdentityRef, credential auth.Credential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.credentials++
	return nil
}

func (s *gmailSignupTransaction) CreateVerificationChallenge(ctx context.Context, challenge auth.VerificationChallenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	copy := challenge
	copy.Verifier = append([]byte(nil), challenge.Verifier...)
	if challenge.TTLSeconds != nil {
		copy.TTLSeconds = new(big.Int).Set(challenge.TTLSeconds)
	}
	if challenge.MaxAttempts != nil {
		copy.MaxAttempts = new(big.Int).Set(challenge.MaxAttempts)
	}
	s.challenges = append(s.challenges, copy)
	return nil
}
