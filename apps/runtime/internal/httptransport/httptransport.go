package httptransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/invocation"
)

const MaxInvocationBodyBytes int64 = 1 << 20

const (
	ReadHeaderTimeout    = 5 * time.Second
	ReadTimeout          = 30 * time.Second
	WriteTimeout         = time.Duration(0)
	ResponseWriteTimeout = 30 * time.Second
	IdleTimeout          = 2 * time.Minute
	ShutdownTimeout      = 30 * time.Second
	MaxHeaderBytes       = 1 << 20
)

type Transport struct {
	invocations          *invocation.Handler
	mux                  *http.ServeMux
	ready                atomic.Bool
	responseWriteTimeout time.Duration
}

func New(handler *invocation.Handler) (*Transport, error) {
	if handler == nil {
		return nil, errors.New("HTTP transport requires Invocation handler")
	}

	transport := &Transport{
		invocations:          handler,
		responseWriteTimeout: ResponseWriteTimeout,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/invocations", transport.handleInvocations)
	mux.HandleFunc("/health/live", transport.handleLive)
	mux.HandleFunc("/health/ready", transport.handleReady)
	mux.HandleFunc("/", transport.handleNotFound)
	transport.mux = mux
	transport.ready.Store(true)
	return transport, nil
}

func (t *Transport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if t == nil || t.mux == nil {
		writeTransportError(w, http.StatusInternalServerError, "transport_unavailable", ResponseWriteTimeout)
		return
	}
	t.mux.ServeHTTP(w, r)
}

func (t *Transport) BeginShutdown() {
	if t == nil {
		return
	}
	t.ready.Store(false)
}

func NewServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		WriteTimeout:      WriteTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
	}
}

func Serve(ctx context.Context, server *http.Server, listener net.Listener, transport *Transport) error {
	if server == nil || listener == nil || transport == nil {
		return errors.New("HTTP transport server is not initialized")
	}

	serveResult := make(chan error, 1)
	go func() {
		serveResult <- server.Serve(listener)
	}()

	select {
	case err := <-serveResult:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		transport.BeginShutdown()
		shutdownErr := shutdown(server)
		if shutdownErr != nil {
			return fmt.Errorf("HTTP server failed: %w; graceful shutdown failed: %v", err, shutdownErr)
		}
		return fmt.Errorf("HTTP server failed: %w", err)
	case <-ctx.Done():
		transport.BeginShutdown()
		if err := shutdown(server); err != nil {
			return err
		}
		err := <-serveResult
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("HTTP server failed during shutdown: %w", err)
		}
		return nil
	}
}

func shutdown(server *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
		return fmt.Errorf("graceful HTTP shutdown: %w", err)
	}
	return nil
}

func (t *Transport) handleInvocations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeTransportError(w, http.StatusMethodNotAllowed, "method_not_allowed", t.responseTimeout())
		return
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeTransportError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", t.responseTimeout())
		return
	}

	defer func() { _ = r.Body.Close() }()
	if r.ContentLength > MaxInvocationBodyBytes {
		writeTransportError(w, http.StatusRequestEntityTooLarge, "content_too_large", t.responseTimeout())
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxInvocationBodyBytes+1))
	if err != nil {
		writeTransportError(w, http.StatusInternalServerError, "body_read_failed", t.responseTimeout())
		return
	}
	if int64(len(body)) > MaxInvocationBodyBytes {
		writeTransportError(w, http.StatusRequestEntityTooLarge, "content_too_large", t.responseTimeout())
		return
	}

	response, err := t.invocations.HandleJSON(r.Context(), body)
	if err != nil {
		writeTransportError(w, http.StatusInternalServerError, "transport_internal_error", t.responseTimeout())
		return
	}
	setResponseWriteDeadline(w, t.responseTimeout())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func (t *Transport) handleLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeTransportError(w, http.StatusMethodNotAllowed, "method_not_allowed", t.responseTimeout())
		return
	}
	writeHealth(w, http.StatusOK, "ok", t.responseTimeout())
}

func (t *Transport) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeTransportError(w, http.StatusMethodNotAllowed, "method_not_allowed", t.responseTimeout())
		return
	}
	if !t.ready.Load() {
		writeHealth(w, http.StatusServiceUnavailable, "not_ready", t.responseTimeout())
		return
	}
	writeHealth(w, http.StatusOK, "ok", t.responseTimeout())
}

func (t *Transport) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	writeTransportError(w, http.StatusNotFound, "not_found", t.responseTimeout())
}

func (t *Transport) responseTimeout() time.Duration {
	if t == nil || t.responseWriteTimeout <= 0 {
		return ResponseWriteTimeout
	}
	return t.responseWriteTimeout
}

func setResponseWriteDeadline(w http.ResponseWriter, timeout time.Duration) {
	// Runtime passes net/http's original ResponseWriter directly, so the standard
	// server writer supports ResponseController write deadlines. The deadline is
	// deliberately established only when BeeBox is ready to write the response;
	// maintained execution does not consume this transport-write budget.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout))
}

func writeHealth(w http.ResponseWriter, status int, value string, timeout time.Duration) {
	setResponseWriteDeadline(w, timeout)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"status\":\""+value+"\"}")
}

func writeTransportError(w http.ResponseWriter, status int, code string, timeout time.Duration) {
	setResponseWriteDeadline(w, timeout)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"error\":\""+code+"\"}")
}
