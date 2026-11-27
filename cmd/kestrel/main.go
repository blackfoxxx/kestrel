// Command app runs the backend: the graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kestrel/agent"
	"kestrel/config"
	"kestrel/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
  ______ _ _                        __  __ _
 |  ____| (_)                      |  \/  | |
 | |__  | |_ _ __   ___ _ __ ______| \  / | |
 |  __| | | | '_ \ / _ \ '__|______| |\/| | |
 | |    | | | | | |  __/ |         | |  | | |
 |_|    |_|_|_| |_|\___|_|         |_|  |_|_|
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI autonomous penetration testing system")
	fmt.Printf("  version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main maps run's result onto the process exit code. The body lives in a
// function that can *return* rather than os.Exit, so its own defers still run.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	)
	// `kestrel doctor` deployment preflight: read-only checks, branched off before
	// flags are parsed or any subsystem starts.
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		return runDoctor(os.Args[2:])
	}
	flag.Parse()

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s", cfgPath)
	} else {
		log.Printf("[config] config file: %s (not found — will only try the environment variable KESTREL_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The root context is NOT cancelled by the signal: the signal starts the drain,
	// and only the end of the drain cancels the agents. Cancelling on the signal
	// (the previous behaviour) aborted every in-flight run before the wait began,
	// which made the drain a no-op that still logged success.
	ctx, shutdown := context.WithCancelCause(context.Background())
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	skillDir, err := config.SkillDir()
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	// JWT signing key directory: KESTREL_JWT_KEY_DIR (the Docker image points it at
	// the /app/keys volume) or the base dir. Never the browsable data dir.
	keyDir := strings.TrimSpace(os.Getenv("KESTREL_JWT_KEY_DIR"))
	if keyDir == "" {
		keyDir = config.BaseDir()
	}
	if abs, err := filepath.Abs(keyDir); err == nil {
		keyDir = abs
	}
	log.Printf("[config] JWT key directory: %s", keyDir)
	// Proxies whose X-Forwarded-For the login rate limit reads; empty trusts none.
	trusted, err := server.ParseTrustedProxies(os.Getenv("KESTREL_TRUSTED_PROXIES"))
	if err != nil {
		log.Printf("[config] KESTREL_TRUSTED_PROXIES: %v", err)
		return 1
	}
	if len(trusted) > 0 {
		log.Printf("[config] trusted proxies: %v", trusted)
	}
	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir, server.WithSecretScrub(), server.WithTrustedProxies(trusted))
	// KESTREL_CALLBACK_ADDR: reverse shells / tunnels reach back to the platform
	// with it; webshell footholds only store the setting.
	if cb := config.CallbackAddr(); cb != "" {
		log.Printf("[config] callback address (KESTREL_CALLBACK_ADDR): %s", cb)
	} else {
		log.Printf("[config] KESTREL_CALLBACK_ADDR not set: reverse shells / tunnels need a platform callback address; webshell footholds are unaffected")
	}
	// Anti-mapping disguise gate: on by default when bound off-loopback;
	// KESTREL_GATE=off disables.
	gate, err := server.NewGate(*addr, *dataDir, keyDir)
	if err != nil {
		log.Fatalf("gate: %v", err)
	}
	srv.SetGate(gate)
	// Managed staging download URLs reuse the main listen address.
	srv.SetStageBaseURL(*addr)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("CHIMERA %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Wait for a stop signal.
	<-sigCtx.Done()

	// Graceful drain: a redeploy must not cancel work that is already running.
	// Planners and workers stop claiming, new chat turns are refused, and the
	// runs in flight are given a bounded window to reach their persistence
	// points. Without this a container restart kills every agent mid-turn — a
	// 157-turn main-agent session was lost that way.
	if drain := shutdownDrainWindow(); drain > 0 {
		srv.BeginShutdownDrain()
		deadline := time.Now().Add(drain)
		busy := srv.DrainBusy()
		for busy && time.Now().Before(deadline) {
			time.Sleep(250 * time.Millisecond)
			busy = srv.DrainBusy()
		}
		if busy {
			log.Printf("shutdown drain: window (%s) expired with runs still in flight; cancelling them", drain)
		} else {
			log.Printf("shutdown drain: all runs finished within %s", drain)
		}
	}

	// Drain finished (or the window expired): now cancel the agents and exit.
	shutdown(agent.AbortShutdown)
	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return 0
}

// shutdownDrainWindow reads KESTREL_SHUTDOWN_DRAIN: how long a stop signal waits for
// the runs already in flight to finish before cancelling everything. Default 90s;
// 0 disables the wait (the pre-drain behaviour).
func shutdownDrainWindow() time.Duration {
	raw := strings.TrimSpace(os.Getenv("KESTREL_SHUTDOWN_DRAIN"))
	if raw == "" {
		return 90 * time.Second
	}
	if raw == "0" || strings.EqualFold(raw, "off") {
		return 0
	}
	if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	return 90 * time.Second
}
