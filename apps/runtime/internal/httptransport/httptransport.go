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
	ReadHeaderTimeout = 5 * time.Second
	ReadTimeout       = 30 * time.Second
	WriteTimeout      = 2 * time.Minute
	IdleTimeout       = 2 * time.Minute
	ShutdownTimeout   = 30 * time.Second
	MaxHeaderBytes    = 1 << 20
)

type Transport struct {
	invocations *invocation.Handler
	mux         *http.ServeMux
	ready       atomic.Bool
}

func New(handler *invocation.Handler) (*Transport, error) {
	if handler == nil {
		return nil, errors.New("HTTP transport requires Invocation handler")
	}

	transport := &Transport{invocations: handler}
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
		writeTransportError(w, http.StatusInternalServerError, "transport_unavailable")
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
		writeTransportError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeTransportError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}

	defer func() { _ = r.Body.Close() }()
	if r.ContentLength > MaxInvocationBodyBytes {
		writeTransportError(w, http.StatusRequestEntityTooLarge, "content_too_large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxInvocationBodyBytes+1))
	if err != nil {
		writeTransportError(w, http.StatusInternalServerError, "body_read_failed")
		return
	}
	if int64(len(body)) > MaxInvocationBodyBytes {
		writeTransportError(w, http.StatusRequestEntityTooLarge, "content_too_large")
		return
	}

	response, err := t.invocations.HandleJSON(r.Context(), body)
	if err != nil {
		writeTransportError(w, http.StatusInternalServerError, "transport_internal_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func (t *Transport) handleLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeTransportError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	writeHealth(w, http.StatusOK, "ok")
}

func (t *Transport) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeTransportError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !t.ready.Load() {
		writeHealth(w, http.StatusServiceUnavailable, "not_ready")
		return
	}
	writeHealth(w, http.StatusOK, "ok")
}

func (t *Transport) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	writeTransportError(w, http.StatusNotFound, "not_found")
}

func writeHealth(w http.ResponseWriter, status int, value string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"status\":\""+value+"\"}")
}

func writeTransportError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{\"error\":\""+code+"\"}")
}
