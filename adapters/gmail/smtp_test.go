package gmail

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type smtpTestOptions struct {
	disableSTARTTLS          bool
	rejectAuth               bool
	rejectRecipient          bool
	rejectData               bool
	rejectAfterData          bool
	dropBeforeDataAcceptance bool
	closeAfterDataAcceptance bool
	stallQuit                bool
	commitVisible            func() bool
}

type smtpTestServer struct {
	listener  net.Listener
	tlsConfig *tls.Config
	roots     *x509.CertPool
	options   smtpTestOptions

	mu                         sync.Mutex
	connections                int
	authBeforeTLS              bool
	storageCommittedBeforeAuth bool
	authAccount                string
	authPassword               string
	envelopeSender             string
	envelopeRecipient          string
	message                    []byte

	accepted     chan struct{}
	acceptedOnce sync.Once
}

func newSMTPTestServer(t *testing.T, options smtpTestOptions) *smtpTestServer {
	t.Helper()
	serverTLS, roots := newSMTPTestTLS(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SMTP test server: %v", err)
	}
	server := &smtpTestServer{
		listener:  listener,
		tlsConfig: serverTLS,
		roots:     roots,
		options:   options,
		accepted:  make(chan struct{}),
	}
	go server.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return server
}

func newTestAdapter(t *testing.T, server *smtpTestServer, config Config) *Adapter {
	t.Helper()
	adapter, err := New(config)
	if err != nil {
		t.Fatalf("construct Gmail test adapter: %v", err)
	}
	adapter.transportAddress = server.listener.Addr().String()
	adapter.rootCAs = server.roots
	return adapter
}

func (s *smtpTestServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.connections++
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func (s *smtpTestServer) handle(initial net.Conn) {
	conn := initial
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	tlsActive := false

	if !smtpReply(writer, "220 test.smtp ESMTP ready\r\n") {
		return
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(command)

		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			if tlsActive {
				if !smtpReply(writer, "250-test.smtp\r\n250 AUTH PLAIN\r\n") {
					return
				}
				continue
			}
			if s.options.disableSTARTTLS {
				if !smtpReply(writer, "250 test.smtp\r\n") {
					return
				}
				continue
			}
			if !smtpReply(writer, "250-test.smtp\r\n250 STARTTLS\r\n") {
				return
			}

		case upper == "STARTTLS":
			if s.options.disableSTARTTLS || tlsActive {
				if !smtpReply(writer, "454 TLS unavailable\r\n") {
					return
				}
				continue
			}
			if !smtpReply(writer, "220 Ready to start TLS\r\n") {
				return
			}
			tlsConn := tls.Server(conn, s.tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReader(conn)
			writer = bufio.NewWriter(conn)
			tlsActive = true

		case strings.HasPrefix(upper, "AUTH "):
			if !tlsActive {
				s.mu.Lock()
				s.authBeforeTLS = true
				s.mu.Unlock()
				if !smtpReply(writer, "530 Must issue STARTTLS first\r\n") {
					return
				}
				continue
			}
			account, password := decodePlainAuth(command)
			committed := false
			if s.options.commitVisible != nil {
				committed = s.options.commitVisible()
			}
			s.mu.Lock()
			s.storageCommittedBeforeAuth = committed
			s.authAccount = account
			s.authPassword = password
			s.mu.Unlock()
			if s.options.rejectAuth {
				if !smtpReply(writer, "535 5.7.8 SECRET-SMTP-AUTH-REJECTED\r\n") {
					return
				}
				continue
			}
			if !smtpReply(writer, "235 2.7.0 Authentication successful\r\n") {
				return
			}

		case strings.HasPrefix(upper, "MAIL FROM:"):
			s.mu.Lock()
			s.envelopeSender = smtpPath(command)
			s.mu.Unlock()
			if !smtpReply(writer, "250 2.1.0 Sender OK\r\n") {
				return
			}

		case strings.HasPrefix(upper, "RCPT TO:"):
			s.mu.Lock()
			s.envelopeRecipient = smtpPath(command)
			s.mu.Unlock()
			if s.options.rejectRecipient {
				if !smtpReply(writer, "550 5.1.1 SECRET-SMTP-RECIPIENT-REJECTED\r\n") {
					return
				}
				continue
			}
			if !smtpReply(writer, "250 2.1.5 Recipient OK\r\n") {
				return
			}

		case upper == "DATA":
			if s.options.rejectData {
				if !smtpReply(writer, "554 5.7.1 SECRET-SMTP-DATA-REJECTED\r\n") {
					return
				}
				continue
			}
			if !smtpReply(writer, "354 End data with <CR><LF>.<CR><LF>\r\n") {
				return
			}
			message, ok := readSMTPData(reader)
			if !ok {
				return
			}
			s.mu.Lock()
			s.message = append([]byte(nil), message...)
			s.mu.Unlock()
			if s.options.dropBeforeDataAcceptance {
				return
			}
			if s.options.rejectAfterData {
				_ = smtpReply(writer, "554 5.7.1 SECRET-SMTP-AFTER-DATA-REJECTED\r\n")
				return
			}
			if !smtpReply(writer, "250 2.0.0 Message accepted\r\n") {
				return
			}
			s.acceptedOnce.Do(func() { close(s.accepted) })
			if s.options.closeAfterDataAcceptance {
				return
			}

		case upper == "QUIT":
			if s.options.stallQuit {
				continue
			}
			_ = smtpReply(writer, "221 2.0.0 Bye\r\n")
			return

		default:
			if !smtpReply(writer, "500 5.5.1 Unsupported command\r\n") {
				return
			}
		}
	}
}

func smtpReply(writer *bufio.Writer, response string) bool {
	if _, err := writer.WriteString(response); err != nil {
		return false
	}
	return writer.Flush() == nil
}

func readSMTPData(reader *bufio.Reader) ([]byte, bool) {
	var buffer bytes.Buffer
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, false
		}
		if line == ".\r\n" || line == ".\n" {
			return buffer.Bytes(), true
		}
		if strings.HasPrefix(line, "..") {
			line = line[1:]
		}
		buffer.WriteString(line)
	}
}

func decodePlainAuth(command string) (string, string) {
	parts := strings.Fields(command)
	if len(parts) != 3 || !strings.EqualFold(parts[1], "PLAIN") {
		return "", ""
	}
	decoded, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", ""
	}
	values := bytes.Split(decoded, []byte{0})
	if len(values) != 3 {
		return "", ""
	}
	return string(values[1]), string(values[2])
}

func smtpPath(command string) string {
	start := strings.IndexByte(command, '<')
	end := strings.IndexByte(command, '>')
	if start < 0 || end <= start {
		return ""
	}
	return command[start+1 : end]
}

func (s *smtpTestServer) snapshot() smtpTestSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return smtpTestSnapshot{
		connections:                s.connections,
		authBeforeTLS:              s.authBeforeTLS,
		storageCommittedBeforeAuth: s.storageCommittedBeforeAuth,
		authAccount:                s.authAccount,
		authPassword:               s.authPassword,
		envelopeSender:             s.envelopeSender,
		envelopeRecipient:          s.envelopeRecipient,
		message:                    append([]byte(nil), s.message...),
	}
}

type smtpTestSnapshot struct {
	connections                int
	authBeforeTLS              bool
	storageCommittedBeforeAuth bool
	authAccount                string
	authPassword               string
	envelopeSender             string
	envelopeRecipient          string
	message                    []byte
}

func newSMTPTestTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate SMTP test private key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: gmailSMTPServer},
		DNSNames:              []string{gmailSMTPServer},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create SMTP test certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse SMTP test certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: privateKey}},
		MinVersion:   tls.VersionTLS12,
	}, roots
}
