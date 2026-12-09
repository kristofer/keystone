package main

import (
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestGrantIssuanceRollsBackOnFailure(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "grant@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`, client.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	code, err := store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: user.ID, RedirectURI: testRedirect,
		Scope: "openid offline_access", CodeChallenge: s256(testVerifier), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`CREATE TRIGGER reject_refresh BEFORE INSERT ON tokens
		WHEN NEW.kind = 'refresh' BEGIN SELECT RAISE(FAIL, 'reject refresh'); END`); err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: "POST", path: "/token", form: url.Values{
		"client_id": {client.ID}, "grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {testRedirect}, "code_verifier": {testVerifier},
	}})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("issue failure: %d %s", w.Code, w.Body)
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM tokens WHERE client_id = ?`, client.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial token issuance: %d %v", count, err)
	}
}

func TestRevokedGrantsDoNotSurviveReenable(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	user := mustUser(t, store, "member@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, user.Email)
	ac := AuthCode{ClientID: client.ID, UserID: user.ID, RedirectURI: testRedirect,
		Scope: "offline_access", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	for _, disable := range []string{"user", "client"} {
		code, err := store.CreateAuthCode(ac)
		if err != nil {
			t.Fatal(err)
		}
		refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: user.ID,
			Scope: "offline_access", ExpiresAt: time.Now().Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		if disable == "user" {
			if err := store.setUserDisabled(admin.ID, user.ID, true); err != nil {
				t.Fatal(err)
			}
			if err := store.setUserDisabled(admin.ID, user.ID, false); err != nil {
				t.Fatal(err)
			}
			if _, err := store.createAuthCode(ac, cookie); !errors.Is(err, ErrNotFound) {
				t.Fatalf("revoked session issued auth code: %v", err)
			}
		} else {
			if _, err := store.updateApp(admin.ID, client.ID, "App", testRedirect, "", "", true, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := store.updateApp(admin.ID, client.ID, "App", testRedirect, "", "", false, ""); err != nil {
				t.Fatal(err)
			}
		}
		for _, grant := range []struct{ kind, raw string }{{"authorization_code", code}, {"refresh_token", refresh}} {
			_, err := store.exchangeGrant(grant.kind, grant.raw, client.ID, testRedirect, "")
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s %s survived disable/re-enable: %v", disable, grant.kind, err)
			}
		}
	}
}

func TestInvalidPKCEConsumesGrant(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "member@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	code, err := store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: user.ID, RedirectURI: testRedirect,
		CodeChallenge: s256(testVerifier), ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"client_id": {client.ID}, "grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {testRedirect}, "code_verifier": {"incorrect"}}
	if w := do(t, srv, request{method: "POST", path: "/token", form: form}); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid verifier: %d %s", w.Code, w.Body)
	}
	form.Set("code_verifier", testVerifier)
	if w := do(t, srv, request{method: "POST", path: "/token", form: form}); w.Code != http.StatusBadRequest {
		t.Fatalf("replayed code: %d %s", w.Code, w.Body)
	}
}

func TestGrantExchangeSerializesWithDisable(t *testing.T) {
	for _, kind := range []string{"authorization_code", "refresh_token"} {
		for _, target := range []string{"user", "client"} {
			t.Run(kind+"/"+target, func(t *testing.T) {
				_, store, path := newTestServer(t)
				admin := mustUser(t, store, "admin@example.com", true)
				user := mustUser(t, store, "member@example.com", false)
				mustConnectTestGitHub(t, store, user)
				client, _, err := store.CreateClient("App", testRedirect, false)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`, client.ID, user.ID); err != nil {
					t.Fatal(err)
				}
				other, err := OpenStore(path)
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				var raw string
				if kind == "authorization_code" {
					raw, err = store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: user.ID, RedirectURI: testRedirect,
						Scope: "offline_access", ExpiresAt: time.Now().Add(time.Hour).Unix()})
				} else {
					raw, err = store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: user.ID,
						Scope: "offline_access", ExpiresAt: time.Now().Add(time.Hour).Unix()})
				}
				if err != nil {
					t.Fatal(err)
				}
				tx, err := store.db.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				grant, err := store.exchangeGrantTx(tx, kind, raw, client.ID, testRedirect, "")
				if err != nil {
					t.Fatal(err)
				}
				started, result := make(chan struct{}), make(chan error, 1)
				go func() {
					close(started)
					if target == "user" {
						result <- other.setUserDisabled(admin.ID, user.ID, true)
					} else {
						_, err := other.updateApp(admin.ID, client.ID, "App", testRedirect, "", "", true, "")
						result <- err
					}
				}()
				<-started
				select {
				case err := <-result:
					t.Fatalf("disable completed before grant commit: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if err := <-result; err != nil {
					t.Fatal(err)
				}
				if target == "user" {
					if err := other.setUserDisabled(admin.ID, user.ID, false); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err := other.updateApp(admin.ID, client.ID, "App", testRedirect, "", "", false, ""); err != nil {
						t.Fatal(err)
					}
				}
				for _, token := range []struct{ raw, kind string }{{grant.Access, "access"}, {grant.Refresh, "refresh"}} {
					if _, err := store.LookupToken(token.raw, token.kind); !errors.Is(err, ErrNotFound) {
						t.Errorf("%s survived disable/re-enable: %v", token.kind, err)
					}
				}
			})
		}
	}
}
