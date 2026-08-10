package gmail

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"sync"
	"time"

	auth "github.com/DoMinhHHung/beebox/functions/auth"
)

const (
	gmailSMTPServer   = "smtp.gmail.com"
	gmailSMTPAddress  = gmailSMTPServer + ":587"
	maxSubmitTimeout  = 2 * time.Minute
	cleanupTimeout    = 250 * time.Millisecond
	minimumTLSVersion = tls.VersionTLS12
)

// Config is the minimum internal Gmail SMTP provider configuration. It is
// infrastructure WHERE, not canonical BeeBox function or manifest state.
type Config struct {
	Account     string
	AppPassword string
	Timeout     time.Duration
}

// Adapter submits maintained BeeBox EmailMessage values through Gmail SMTP.
// Its Go shape is internal/unfrozen provider work, not a public provider SDK.
type Adapter struct {
	account     string
	appPassword string
	timeout     time.Duration

	// transportAddress, rootCAs, and afterDataAccepted are deliberately
	// unexported test seams. The production constructor always uses
	// smtp.gmail.com:587, platform trust, and no acceptance callback.
	transportAddress  string
	rootCAs           *x509.CertPool
	afterDataAccepted func()
}

var _ auth.EmailSender = (*Adapter)(nil)

// New constructs the initial Gmail SMTP provider. Host, port, TLS mode, sender
// aliases, and authentication mechanism are intentionally not configurable in
// this provider-specific slice.
func New(config Config) (*Adapter, error) {
	if err := validateMailbox(config.Account); err != nil {
		return nil, errors.New("gmail smtp account must be a complete email address")
	}
	if config.AppPassword == "" {
		return nil, errors.New("gmail smtp App Password is required")
	}
	if config.Timeout <= 0 || config.Timeout > maxSubmitTimeout {
		return nil, fmt.Errorf("gmail smtp timeout must be greater than zero and at most %s", maxSubmitTimeout)
	}

	return &Adapter{
		account:          config.Account,
		appPassword:      config.AppPassword,
		timeout:          config.Timeout,
		transportAddress: gmailSMTPAddress,
	}, nil
}

// Submit sends the maintained message and returns success once Gmail SMTP has
// accepted the completed DATA command. QUIT/cleanup failure after that point is
// deliberately unable to reinterpret an accepted submission as failure.
func (a *Adapter) Submit(ctx context.Context, message auth.EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a == nil || a.account == "" || a.appPassword == "" || a.timeout <= 0 {
		return errors.New("gmail smtp adapter is not initialized")
	}

	payload, err := serializeMessage(a.account, message)
	if err != nil {
		return err
	}

	sessionCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(sessionCtx, "tcp", a.transportAddress)
	if err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp connection failed")
	}

	stopCancellationWatch := watchCancellation(sessionCtx, conn)
	defer func() {
		stopCancellationWatch()
		_ = conn.Close()
	}()

	if deadline, ok := sessionCtx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return safeOperationError(ctx, sessionCtx, "gmail smtp connection failed")
		}
	}

	client, err := smtp.NewClient(conn, gmailSMTPServer)
	if err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp connection failed")
	}

	if ok, _ := client.Extension("STARTTLS"); !ok {
		return errors.New("gmail smtp STARTTLS is required")
	}
	if err := client.StartTLS(&tls.Config{
		ServerName: gmailSMTPServer,
		MinVersion: minimumTLSVersion,
		RootCAs:    a.rootCAs,
	}); err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp TLS negotiation failed")
	}

	// smtp.PlainAuth additionally refuses to send credentials over a non-TLS
	// session. The adapter also reaches this point only after mandatory STARTTLS.
	if err := client.Auth(smtp.PlainAuth("", a.account, a.appPassword, gmailSMTPServer)); err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp authentication failed")
	}
	if err := client.Mail(a.account); err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp sender rejected")
	}
	if err := client.Rcpt(message.Recipient); err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp recipient rejected")
	}

	data, err := client.Data()
	if err != nil {
		return safeOperationError(ctx, sessionCtx, "gmail smtp submission failed")
	}
	if _, err := data.Write(payload); err != nil {
		_ = data.Close()
		return safeOperationError(ctx, sessionCtx, "gmail smtp submission failed")
	}
	if err := data.Close(); err != nil {
		// Message bytes may already have crossed the network, but provider DATA
		// acceptance was not confirmed. Do not retry automatically.
		return safeOperationError(ctx, sessionCtx, "gmail smtp submission failed")
	}

	// DATA acceptance is the capability success boundary. Stop cancellation from
	// tearing down the accepted session before best-effort cleanup, and never
	// check ctx/sessionCtx again when deciding the result.
	if a.afterDataAccepted != nil {
		a.afterDataAccepted()
	}
	stopCancellationWatch()
	_ = conn.SetDeadline(time.Now().Add(cleanupTimeout))
	_ = client.Quit()
	return nil
}

func serializeMessage(account string, message auth.EmailMessage) ([]byte, error) {
	if err := validateMailbox(account); err != nil {
		return nil, errors.New("gmail smtp account header is invalid")
	}
	if err := validateMailbox(message.Recipient); err != nil {
		return nil, errors.New("gmail smtp recipient header is invalid")
	}
	if containsHeaderBreak(message.Subject) {
		return nil, errors.New("gmail smtp subject header is invalid")
	}

	var buffer bytes.Buffer
	writeHeader := func(name, value string) {
		_, _ = fmt.Fprintf(&buffer, "%s: %s\r\n", name, value)
	}
	writeHeader("From", account)
	writeHeader("To", message.Recipient)
	writeHeader("Subject", mime.QEncoding.Encode("UTF-8", message.Subject))
	writeHeader("Date", time.Now().UTC().Format(time.RFC1123Z))
	writeHeader("MIME-Version", "1.0")
	writeHeader("Content-Type", "text/plain; charset=UTF-8")
	writeHeader("Content-Transfer-Encoding", "quoted-printable")
	buffer.WriteString("\r\n")

	quoted := quotedprintable.NewWriter(&buffer)
	if _, err := io.WriteString(quoted, message.Body); err != nil {
		return nil, errors.New("gmail smtp message serialization failed")
	}
	if err := quoted.Close(); err != nil {
		return nil, errors.New("gmail smtp message serialization failed")
	}
	return buffer.Bytes(), nil
}

func validateMailbox(value string) error {
	if value == "" || strings.TrimSpace(value) != value || containsHeaderBreak(value) {
		return errors.New("invalid mailbox")
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Name != "" || parsed.Address != value {
		return errors.New("invalid mailbox")
	}
	return nil
}

func containsHeaderBreak(value string) bool {
	return strings.ContainsAny(value, "\r\n")
}

func safeOperationError(ctx, sessionCtx context.Context, fallback string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := sessionCtx.Err(); err != nil {
		return err
	}
	if deadline, ok := sessionCtx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return errors.New(fallback)
}

func watchCancellation(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() { close(done) })
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	return stop
}
