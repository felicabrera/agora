// Command agora-api is the ÁGORA election API server.
//
// At this stage it is the service skeleton and the first step of voting with the
// identity card: configuration, structured logging, a health endpoint, the card
// challenge (docs/cedula.md), timeouts and graceful shutdown. The election,
// ballot submission and tally endpoints are the work of the MVP phase and belong
// on top of this, not inside it.
//
// The pieces that are here rather than deferred are the ones that are painful to
// retrofit: a server without ReadHeaderTimeout is a slowloris target, and a
// server without graceful shutdown drops in-flight requests on every deploy.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path"
	"syscall"

	"github.com/felicabrera/agora/internal/cedula"
	"github.com/felicabrera/agora/internal/config"
	"github.com/felicabrera/agora/internal/version"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "agora-api: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	logger := newLogger(cfg.LogLevel)
	build := version.Read()
	logger.Info("starting agora-api", "addr", cfg.Addr, "build", build.String())

	// Shut down on SIGINT/SIGTERM, giving in-flight requests a bounded window to
	// finish rather than cutting them off.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	card, err := startCedula(ctx, cfg.Cedula, logger)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           routes(logger, card),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("listening: %w", err)
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutting down: %w", err)
		}
		return nil
	}
}

// component names this service in its health response. The frontend answers
// the same contract with "frontend" (docs/health.md).
const component = "backend"

// healthResponse is the health contract shared by every ÁGORA component, so
// production shows which version and commit each part runs. Its fields and
// their meaning are documented in docs/health.md; change both together.
type healthResponse struct {
	Status    string `json:"status"`
	Component string `json:"component"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
}

// routes serves the API. card is nil while authentication with the identity
// card is not configured, and then its routes do not exist.
func routes(logger *slog.Logger, card *cedula.Service) http.Handler {
	mux := http.NewServeMux()
	health := func(w http.ResponseWriter, _ *http.Request) {
		// Public, not String: the response leaves the host, and the Go version
		// would tell anyone which standard-library vulnerabilities apply.
		build := version.Read()
		writeJSON(w, logger, http.StatusOK, healthResponse{
			Status:    "ok",
			Component: component,
			Version:   build.Version,
			Commit:    build.Public(),
		})
	}
	// /v1/health is the versioned path, served publicly at /api/v1/health.
	// /health stays for /api/health and anything already polling it.
	mux.HandleFunc("GET /v1/health", health)
	mux.HandleFunc("GET /health", health)
	if card != nil {
		mux.HandleFunc("POST /v1/elections/{election}/cedula/challenge", challengeHandler(logger, card))
	}
	// Every other path and method is a 404, so a typo or a route that does not
	// exist yet is never mistaken for a working endpoint.
	notFound := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, logger, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
	mux.HandleFunc("/", notFound)
	// ServeMux answers an unclean path (//health, /v1/../x, /a/./b) with a
	// redirect to its clean form before any pattern is matched, so those paths
	// would get a 301 instead of the 404 and, followed, could reach /health. The
	// API has no such paths: reject them here.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path.Clean(r.URL.Path) {
			notFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// writeJSON writes v as the JSON response body with the given status.
func writeJSON(w http.ResponseWriter, logger *slog.Logger, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		logger.Error("encoding response", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Health answers must be read fresh: a cached one would show a commit that
	// is no longer running.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err := w.Write(append(body, '\n')); err != nil {
		logger.Error("writing response", "error", err)
	}
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}
