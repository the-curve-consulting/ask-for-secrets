// asksecret-relay is the hosted half of asksecret: a static page plus a blind,
// memory-only mailbox for ciphertext. Run exactly one instance behind TLS.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"asksecret/internal/relay"
	"asksecret/internal/web"
)

// version is set at release time.
var version = "dev"

func main() {
	addr := flag.String("addr", envOr("ADDR", ":"+envOr("PORT", "8080")), "listen address")
	trustProxy := flag.Bool("trust-proxy", os.Getenv("TRUST_PROXY") == "1", "take client IP from X-Forwarded-For")
	perIP := flag.Int("per-ip-per-minute", 30, "session creations + submissions allowed per client IP per minute")
	maxSessions := flag.Int("max-sessions", 10000, "concurrent sessions")
	maxPerIP := flag.Int("max-per-ip", 20, "concurrent sessions per client IP (per /64 for IPv6)")
	maxMB := flag.Int("max-memory-mb", 32, "total size of stored ciphertext, in MiB")
	maxShare := flag.Duration("max-share-ttl", relay.MaxShareTTL, "longest a one-time share may wait to be opened (at most 168h)")
	brandDir := flag.String("brand", os.Getenv("BRAND_DIR"), "directory with your own brand.css, logo.svg, logo-dark.svg, favicon.svg (any subset)")
	flag.Parse()

	brand := map[string][]byte{}
	if *brandDir != "" {
		for _, name := range web.Brand {
			b, err := os.ReadFile(filepath.Join(*brandDir, name))
			if os.IsNotExist(err) {
				continue
			}
			if err != nil || len(b) > 256<<10 {
				log.Fatalf("brand file %s: unreadable or over 256 KiB (%v)", name, err)
			}
			brand[name] = b
		}
		log.Printf("brand: %d file(s) from %s", len(brand), *brandDir)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           relay.New(relay.Options{MaxSessions: *maxSessions, MaxPerIP: *maxPerIP, PerIPPerMinute: *perIP, TrustProxy: *trustProxy, Brand: brand, MaxBytes: *maxMB << 20, MaxShareTTL: *maxShare}),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	// Deliberately no access log: session ids and bodies are never written anywhere.
	log.Printf("asksecret-relay %s listening on %s", version, *addr)
	log.Fatal(srv.ListenAndServe())
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
