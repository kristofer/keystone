package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	testRedirect = "http://localhost:3000/callback"
	testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-keystone-test"
)

func authHeader(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer" + " " + token}
}

func authorizeQuery(clientID string, extra url.Values) string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"openid profile email cohorts offline_access"},
		"state":                 {"xyz"},
		"nonce":                 {"n-0S6"},
		"code_challenge":        {s256(testVerifier)},
		"code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	return "/authorize?" + q.Encode()
}

// redirectParams asserts a redirect to the test client and returns its query.
func redirectParams(t *testing.T, w interface {
	Header() http.Header
}, code int, wantCode int) url.Values {
	t.Helper()
	if code != wantCode {
		t.Fatalf("status = %d, want %d", code, wantCode)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), testRedirect+"?") {
		t.Fatalf("unexpected redirect %q", w.Header().Get("Location"))
	}
	return loc.Query()
}

func TestDiscoveryAndJWKS(t *testing.T) {
	srv, _, _ := newTestServer(t)
	w := do(t, srv, request{method: "GET", path: "/.well-known/openid-configuration"})
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	d := decodeJSON(t, w)
	if d["issuer"] != testIssuer || d["token_endpoint"] != testIssuer+"/token" || d["jwks_uri"] != testIssuer+"/jwks.json" {
		t.Fatalf("bad discovery document: %v", d)
	}
	w = do(t, srv, request{method: "GET", path: "/jwks.json"})
	if !strings.Contains(w.Body.String(), `"kid":"`+srv.kid+`"`) {
		t.Fatalf("jwks missing kid: %s", w.Body)
	}
}

func TestAuthorizationCodeFlowWithPKCE(t *testing.T) {
	srv, store, _ := newTestServer(t)
	student := mustUser(t, store, "ada@example.com", false)
	mustConnectTestGitHub(t, store, student)
	org, _ := store.CreateOrg("codehavn", "CodeHavn")
	c1, _ := store.CreateCohort(org.ID, "java-2026", "Java 2026")
	c2, _ := store.CreateCohort(org.ID, "go-2026", "Go 2026")
	store.SetMember(c1.ID, student.ID, RoleStudent)
	store.SetMember(c2.ID, student.ID, RoleInstructor)
	if _, err := store.db.Exec(`INSERT INTO org_admins (org_id, user_id) VALUES (?, ?)`, org.ID, student.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = 100 WHERE id = ?`, c2.ID); err != nil {
		t.Fatal(err)
	}
	client, _, err := store.CreateClient("Grader", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'cohort', ?)`, client.ID, c1.ID); err != nil {
		t.Fatal(err)
	}

	// Anonymous users are sent to the login page, which returns them to /authorize.
	authz := authorizeQuery(client.ID, nil)
	w := do(t, srv, request{method: "GET", path: authz})
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "/login?next=") {
		t.Fatalf("expected login redirect, got %d %q", w.Code, w.Header().Get("Location"))
	}
	loginURL, _ := url.Parse(w.Header().Get("Location"))
	next := loginURL.Query().Get("next")
	w = do(t, srv, request{method: "POST", path: "/login", form: url.Values{
		"email": {"ada@example.com"}, "password": {"password123"}, "next": {next}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != next {
		t.Fatalf("login: %d %q", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0].Value

	w = do(t, srv, request{method: "GET", path: next, cookie: cookie})
	q := redirectParams(t, w, w.Code, http.StatusFound)
	if q.Get("state") != "xyz" || q.Get("code") == "" {
		t.Fatalf("bad callback params %v", q)
	}
	code := q.Get("code")

	tokenForm := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirect},
		"client_id": {client.ID}, "code_verifier": {testVerifier}}
	w = do(t, srv, request{method: "POST", path: "/token", form: tokenForm})
	if w.Code != http.StatusOK {
		t.Fatalf("token: %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("token response must not be cached")
	}
	tok := decodeJSON(t, w)
	claims := verifyJWT(t, srv, tok["id_token"].(string))
	if claims["iss"] != testIssuer || claims["aud"] != client.ID || claims["sub"] != "1" ||
		claims["nonce"] != "n-0S6" || claims["email"] != "ada@example.com" || claims["name"] != "ada" || claims["github"] != "user1" {
		t.Fatalf("unexpected id token claims %v", claims)
	}
	cohorts := claims["cohorts"].([]any)
	if len(cohorts) != 2 {
		t.Fatalf("cohorts claim = %v", cohorts)
	}
	first := cohorts[0].(map[string]any)
	if first["org"] != "codehavn" || first["cohort"] != "go-2026" || first["role"] != "instructor" || first["archived"] != true {
		t.Fatalf("cohort claim = %v", first)
	}
	if _, ok := cohorts[1].(map[string]any)["archived"]; ok {
		t.Fatalf("active cohort has archived flag: %v", cohorts[1])
	}
	orgs := claims["orgs"].([]any)
	if len(orgs) != 1 || orgs[0].(map[string]any)["org"] != "codehavn" ||
		orgs[0].(map[string]any)["name"] != "CodeHavn" || orgs[0].(map[string]any)["role"] != "instructor" {
		t.Fatalf("orgs claim = %v", orgs)
	}

	// Userinfo returns the same identity for the access token.
	w = do(t, srv, request{method: "GET", path: "/userinfo", header: authHeader(tok["access_token"].(string))})
	if w.Code != http.StatusOK {
		t.Fatalf("userinfo: %d %s", w.Code, w.Body)
	}
	if ui := decodeJSON(t, w); ui["sub"] != "1" || ui["email"] != "ada@example.com" || ui["super_admin"] != false ||
		ui["github"] != "user1" || ui["cohorts"].([]any)[0].(map[string]any)["archived"] != true ||
		len(ui["orgs"].([]any)) != 1 || ui["orgs"].([]any)[0].(map[string]any)["role"] != "instructor" {
		t.Fatalf("userinfo = %v", ui)
	}
	student, err = store.UserByID(student.ID)
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := srv.userClaims(student, "openid")
	if err != nil || filtered["orgs"] != nil || filtered["github"] != nil || filtered["cohorts"] != nil {
		t.Fatalf("scope filtering = %v, %v", filtered, err)
	}

	// Codes are single use.
	w = do(t, srv, request{method: "POST", path: "/token", form: tokenForm})
	if w.Code != http.StatusBadRequest || decodeJSON(t, w)["error"] != "invalid_grant" {
		t.Fatalf("code replay: %d %s", w.Code, w.Body)
	}

	// Refresh tokens rotate; the old one stops working.
	refresh := tok["refresh_token"].(string)
	rf := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client.ID}}
	w = do(t, srv, request{method: "POST", path: "/token", form: rf})
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body)
	}
	if nt := decodeJSON(t, w); nt["refresh_token"] == refresh || nt["id_token"] == nil {
		t.Fatalf("refresh response = %v", nt)
	}
	w = do(t, srv, request{method: "POST", path: "/token", form: rf})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("reused refresh token: %d", w.Code)
	}
}

func TestAuthorizeRejectsInvalidRequests(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "ada@example.com", false)
	public, _, _ := store.CreateClient("SPA", testRedirect, false)

	// Unknown clients and unregistered redirect URIs never redirect.
	for _, path := range []string{
		authorizeQuery("nope", nil),
		authorizeQuery(public.ID, url.Values{"redirect_uri": {"https://evil.example/cb"}}),
	} {
		w := do(t, srv, request{method: "GET", path: path})
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("%s: status %d location %q", path, w.Code, w.Header().Get("Location"))
		}
	}

	cases := []struct {
		name  string
		extra url.Values
		want  string
	}{
		{"missing PKCE for public client", url.Values{"code_challenge": {""}}, "invalid_request"},
		{"plain PKCE", url.Values{"code_challenge_method": {"plain"}}, "invalid_request"},
		{"implicit flow", url.Values{"response_type": {"token"}}, "unsupported_response_type"},
		{"prompt none while logged out", url.Values{"prompt": {"none"}}, "login_required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := do(t, srv, request{method: "GET", path: authorizeQuery(public.ID, tc.extra)})
			q := redirectParams(t, w, w.Code, http.StatusFound)
			if q.Get("error") != tc.want || q.Get("state") != "xyz" {
				t.Fatalf("got %v", q)
			}
		})
	}
}

func TestTokenEndpointRejectsBadRequests(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "ada@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, secret, _ := store.CreateClient("Portal", testRedirect, true)
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`, client.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, "ada@example.com")

	newCode := func() string {
		w := do(t, srv, request{method: "GET", path: authorizeQuery(client.ID, nil), cookie: cookie})
		return redirectParams(t, w, w.Code, http.StatusFound).Get("code")
	}
	base := func(code string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirect},
			"client_id": {client.ID}, "client_secret": {secret}, "code_verifier": {testVerifier}}
	}

	cases := []struct {
		name   string
		mutate func(url.Values)
		status int
		err    string
	}{
		{"wrong secret", func(f url.Values) { f.Set("client_secret", "wrong") }, http.StatusUnauthorized, "invalid_client"},
		{"wrong verifier", func(f url.Values) { f.Set("code_verifier", strings.Repeat("a", 43)) }, http.StatusBadRequest, "invalid_grant"},
		{"wrong redirect", func(f url.Values) { f.Set("redirect_uri", "http://localhost:3000/other") }, http.StatusBadRequest, "invalid_grant"},
		{"bogus code", func(f url.Values) { f.Set("code", "bogus") }, http.StatusBadRequest, "invalid_grant"},
		{"bad grant", func(f url.Values) { f.Set("grant_type", "password") }, http.StatusBadRequest, "unsupported_grant_type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base(newCode())
			tc.mutate(f)
			w := do(t, srv, request{method: "POST", path: "/token", form: f})
			if w.Code != tc.status || decodeJSON(t, w)["error"] != tc.err {
				t.Fatalf("got %d %s", w.Code, w.Body)
			}
		})
	}

	// HTTP Basic client authentication works for confidential clients.
	f := base(newCode())
	f.Del("client_secret")
	r := request{method: "POST", path: "/token", form: f, header: map[string]string{}}
	req, _ := http.NewRequest("POST", "/", nil)
	req.SetBasicAuth(client.ID, secret)
	r.header["Authorization"] = req.Header.Get("Authorization")
	if w := do(t, srv, r); w.Code != http.StatusOK {
		t.Fatalf("basic auth: %d %s", w.Code, w.Body)
	}
}

func TestClientCredentialsAndIntrospection(t *testing.T) {
	srv, store, _ := newTestServer(t)
	svc, secret, _ := store.CreateClient("Autograder service", "https://grader.example/cb", true)
	public, _, _ := store.CreateClient("SPA", testRedirect, false)

	w := do(t, srv, request{method: "POST", path: "/token", form: url.Values{
		"grant_type": {"client_credentials"}, "client_id": {public.ID}}})
	if w.Code != http.StatusBadRequest || decodeJSON(t, w)["error"] != "unauthorized_client" {
		t.Fatalf("public client_credentials: %d %s", w.Code, w.Body)
	}

	creds := url.Values{"client_id": {svc.ID}, "client_secret": {secret}}
	f := url.Values{"grant_type": {"client_credentials"}}
	for k, v := range creds {
		f[k] = v
	}
	w = do(t, srv, request{method: "POST", path: "/token", form: f})
	if w.Code != http.StatusOK {
		t.Fatalf("client_credentials: %d %s", w.Code, w.Body)
	}
	access := decodeJSON(t, w)["access_token"].(string)

	// Service tokens carry no user, so userinfo refuses them.
	if w := do(t, srv, request{method: "GET", path: "/userinfo", header: authHeader(access)}); w.Code != http.StatusForbidden {
		t.Fatalf("userinfo with service token: %d", w.Code)
	}

	f = url.Values{"token": {access}}
	for k, v := range creds {
		f[k] = v
	}
	w = do(t, srv, request{method: "POST", path: "/introspect", form: f})
	if got := decodeJSON(t, w); got["active"] != true || got["sub"] != svc.ID || got["client_id"] != svc.ID {
		t.Fatalf("introspect = %v", got)
	}
	f.Set("token", "garbage")
	w = do(t, srv, request{method: "POST", path: "/introspect", form: f})
	if got := decodeJSON(t, w); got["active"] != false {
		t.Fatalf("introspect garbage = %v", got)
	}
	w = do(t, srv, request{method: "POST", path: "/introspect", form: url.Values{"token": {access}, "client_id": {public.ID}}})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("public introspection: %d", w.Code)
	}
}

func TestUserinfoRequiresValidToken(t *testing.T) {
	srv, _, _ := newTestServer(t)
	w := do(t, srv, request{method: "GET", path: "/userinfo"})
	if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("no token: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	w = do(t, srv, request{method: "GET", path: "/userinfo", header: authHeader("nope")})
	if w.Code != http.StatusUnauthorized || decodeJSON(t, w)["error"] != "invalid_token" {
		t.Fatalf("bad token: %d %s", w.Code, w.Body)
	}
}

func TestValidRedirectURI(t *testing.T) {
	for uri, ok := range map[string]bool{
		"https://app.codehavn.dev/cb": true,
		"http://localhost:8080/cb":    true,
		"http://127.0.0.1/cb":         true,
		"http://app.codehavn.dev/cb":  false,
		"https://app.example/cb#frag": false,
		"/relative":                   false,
		"javascript:alert(1)":         false,
	} {
		if got := validRedirectURI(uri) == nil; got != ok {
			t.Errorf("validRedirectURI(%q) = %v, want %v", uri, got, ok)
		}
	}
}
