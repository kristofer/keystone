package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testIssuer = "http://keystone.test"

func TestMain(m *testing.M) {
	passwordIterations = 1000 // keep the suite fast; production uses 600k
	os.Exit(m.Run())
}

func newTestServer(t *testing.T) (*Server, *Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keystone.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	srv, err := NewServer(store, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return srv, store, path
}

func mustUser(t *testing.T, store *Store, email string, super bool) User {
	t.Helper()
	u, err := store.CreateUser(email, strings.Split(email, "@")[0], "password123", super)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

type request struct {
	method string
	path   string
	form   url.Values
	cookie string
	htmx   bool
	header map[string]string
}

func do(t *testing.T, h http.Handler, rq request) *httptest.ResponseRecorder {
	t.Helper()
	var body *strings.Reader
	if rq.form != nil {
		body = strings.NewReader(rq.form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(rq.method, rq.path, body)
	if rq.form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if rq.cookie != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: rq.cookie})
	}
	if rq.htmx {
		r.Header.Set("HX-Request", "true")
	}
	for k, v := range rq.header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// login signs in through the form and returns the session cookie and CSRF token.
func login(t *testing.T, srv *Server, store *Store, email string) (string, string) {
	t.Helper()
	w := do(t, srv, request{method: "POST", path: "/login", form: url.Values{"email": {email}, "password": {"password123"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login %s: status %d: %s", email, w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			sess, err := store.SessionByToken(c.Value)
			if err != nil {
				t.Fatal(err)
			}
			return c.Value, sess.CSRF
		}
	}
	t.Fatal("no session cookie set")
	return "", ""
}

// verifyJWT checks an RS256 token against the server's JWKS and returns its claims.
func verifyJWT(t *testing.T, srv *Server, token string) map[string]any {
	t.Helper()
	w := do(t, srv, request{method: "GET", path: "/jwks.json"})
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("bad jwks: %v %s", err, w.Body)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed jwt %q", token)
	}
	enc := base64.RawURLEncoding
	var header map[string]string
	hb, _ := enc.DecodeString(parts[0])
	json.Unmarshal(hb, &header)
	k := set.Keys[0]
	if header["alg"] != "RS256" || header["kid"] != k["kid"] {
		t.Fatalf("unexpected header %v", header)
	}
	n, _ := enc.DecodeString(k["n"])
	e, _ := enc.DecodeString(k["e"])
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	sig, _ := enc.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var claims map[string]any
	pb, _ := enc.DecodeString(parts[1])
	if err := json.Unmarshal(pb, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func decodeJSON(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %q: %v", w.Body, err)
	}
	return m
}
