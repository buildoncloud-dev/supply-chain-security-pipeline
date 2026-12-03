// Command payments-api is a deliberately small HTTP service.
//
// It exists to give the supply-chain pipeline something real to build, scan,
// sign and attest: the interesting engineering is in the pipeline and the
// admission policies, not in the business logic here.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

// Injected at build time via -ldflags "-X main.version=...". Provenance
// attestations record the same values, so a running pod can be tied back to a
// build.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

type buildInfo struct {
	Service   string `json:"service"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"buildDate"`
}

type payment struct {
	ID       string `json:"id"`
	Amount   int    `json:"amountMinor"`
	Currency string `json:"currency"`
	Status   string `json:"status"`
}

var payments = []payment{
	{ID: "pay_01", Amount: 1250, Currency: "EUR", Status: "settled"},
	{ID: "pay_02", Amount: 999, Currency: "EUR", Status: "pending"},
}

func newRouter(ready *atomic.Bool) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "draining"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, buildInfo{
			Service:   "payments-api",
			Version:   version,
			Commit:    commit,
			BuildDate: buildDate,
		})
	})

	mux.HandleFunc("GET /payments", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"payments": payments})
	})

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"service": "payments-api"})
	})

	return securityHeaders(mux)
}

// securityHeaders keeps the service honest about the small things that scanners
// and reviewers both look for.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	var ready atomic.Bool
	ready.Store(true)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           newRouter(&ready),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		slog.Info("listening", "addr", srv.Addr, "version", version, "commit", commit)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server failed", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	// Stop reporting ready first so a rollout drains before the listener closes.
	ready.Store(false)
	slog.Info("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("graceful shutdown failed", "err", err)
	}
}
