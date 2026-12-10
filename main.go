// Command keystone is a small OpenID Connect identity provider for applications.
// It manages organizations, cohorts (course offerings), their students and
// admins, and issues OAuth 2.0 / OIDC tokens describing them.
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// bootstrapSuperAdmin creates the first super admin when none exists yet.
func bootstrapSuperAdmin(store *Store, email, name, password string) (bool, error) {
	n, err := store.CountSuperAdmins()
	if err != nil || n > 0 || email == "" {
		return false, err
	}
	if name == "" {
		name = "Super Admin"
	}
	if _, err := store.CreateUser(email, name, password, true); err != nil {
		return false, err
	}
	return true, nil
}

func main() {
	addr := flag.String("addr", envOr("KEYSTONE_ADDR", ":9210"), "listen address")
	dbPath := flag.String("db", envOr("KEYSTONE_DB", "keystone.db"), "SQLite database path")
	issuer := flag.String("issuer", envOr("KEYSTONE_ISSUER", "https://id.zipcode.rocks"), "public issuer URL")
	flag.Parse()

	store, err := OpenStore(*dbPath)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer store.Close()
	if store.testGitHub, err = testGitHubFromEnv(os.Getenv); err != nil {
		log.Fatal(err)
	}
	if store.testGitHub.enabled() {
		log.Printf("WARNING: test GitHub identities are on: logins %s1, %s2, … count as connected GitHub accounts (KEYSTONE_FAKE_GH)",
			store.testGitHub.prefix, store.testGitHub.prefix)
	}

	if path := os.Getenv("KEYSTONE_SEED_FILE"); path != "" {
		seeded, err := seedFromFile(store, path, *issuer)
		if err != nil {
			log.Fatalf("seed: %v", err)
		}
		if seeded {
			log.Printf("seeded the empty database from %s", path)
		} else {
			log.Printf("seed file %s ignored: the database is not empty", path)
		}
	}

	created, err := bootstrapSuperAdmin(store, os.Getenv("KEYSTONE_ADMIN_EMAIL"), os.Getenv("KEYSTONE_ADMIN_NAME"), os.Getenv("KEYSTONE_ADMIN_PASSWORD"))
	if err != nil {
		log.Fatalf("bootstrap super admin: %v", err)
	}
	if created {
		log.Printf("created super admin %s", os.Getenv("KEYSTONE_ADMIN_EMAIL"))
	} else if n, _ := store.CountSuperAdmins(); n == 0 {
		log.Printf("warning: no super admin exists; set KEYSTONE_ADMIN_EMAIL and KEYSTONE_ADMIN_PASSWORD and restart")
	}

	srv, err := NewServer(store, *issuer)
	if err != nil {
		log.Fatalf("start: %v", err)
	}
	srv.startEmailDeliveryWorker()
	go func() {
		for range time.Tick(10 * time.Minute) {
			if err := store.PurgeExpired(); err != nil {
				log.Printf("purge expired: %v", err)
			}
		}
	}()

	hs := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("keystone listening on %s (issuer %s)", *addr, srv.issuer)
	log.Fatal(hs.ListenAndServe())
}
