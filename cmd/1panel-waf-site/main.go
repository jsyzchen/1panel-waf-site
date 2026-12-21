package main

import (
	"bufio"
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"1panel-waf-site/internal/api"
	"1panel-waf-site/internal/store"
)

// loadDotEnv loads key=value pairs from path into the process environment
// without overwriting variables that are already set.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func main() {
	loadDotEnv(".env")

	dbDir := flag.String("db", "", "1pwaf data/db directory (default: $WAF_DB_DIR, $WAF_DATA_DIR/db, or auto detect)")
	sitesDir := flag.String("sites", "", "OpenResty www/sites directory for access/error logs (default: $WAF_SITES_DIR or auto detect)")
	listen := flag.String("listen", ":8080", "HTTP listen address")
	readOnly := flag.Bool("readonly", false, "disable write actions such as clear/unblock/blacklist (or set WAF_READ_ONLY=true)")
	flag.Parse()

	// Respect TZ env var (from process env or .env); default to Asia/Shanghai (Beijing time).
	tzName := strings.TrimSpace(os.Getenv("TZ"))
	if _, err := store.SetTimezone(tzName); err != nil {
		log.Printf("1panel-waf-site: invalid TZ %q (%v), falling back to %s", tzName, err, store.DefaultTimezone)
		_, _ = store.SetTimezone(store.DefaultTimezone)
	}

	if *dbDir == "" {
		*dbDir = strings.TrimSpace(os.Getenv("WAF_DB_DIR"))
	}
	if *dbDir == "" {
		if dataDir := strings.TrimSpace(os.Getenv("WAF_DATA_DIR")); dataDir != "" {
			if candidate := filepath.Join(dataDir, "db"); store.IsWAFDir(candidate) {
				*dbDir = candidate
			} else if store.IsWAFDir(dataDir) {
				*dbDir = dataDir
			} else {
				*dbDir = candidate
			}
		}
	}
	ro := *readOnly || envBool("WAF_READ_ONLY")

	st := store.Open(*dbDir)
	if *sitesDir != "" {
		st.SitesDir = *sitesDir
	}
	st.ReadOnly = ro

	authUser := os.Getenv("WAF_AUTH_USER")
	authPass := os.Getenv("WAF_AUTH_PASS")
	sessionSecret := os.Getenv("WAF_SESSION_SECRET")
	authEnabled := authUser != "" && authPass != ""

	log.Printf("1panel-waf-site: listening on %s, db=%q (ready=%v, locations=%v), sites=%q (ready=%v), readonly=%v, auth=%v, tz=%s",
		*listen, st.Root, st.Ready(), st.HasLocations(), st.SitesDir, st.SitesReady(), st.ReadOnly, authEnabled, time.Local.String())

	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.New(st, api.Options{AuthUser: authUser, AuthPass: authPass, SessionSecret: sessionSecret}),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		log.Println("1panel-waf-site: shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("1panel-waf-site: shutdown error: %v", err)
		}
	}()

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
