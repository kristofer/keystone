package main

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func csvTestHandler(s *Server) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /cohorts/{id}/import", s.requireSuperAdmin(s.handleCSVImport))
	m.HandleFunc("POST /cohorts/{id}/import/preview", s.csvImportLimit(s.requireSuperAdmin(s.handleCSVPreview)))
	m.HandleFunc("POST /cohorts/{id}/import/confirm", s.csvImportLimit(s.requireSuperAdmin(s.handleCSVConfirm)))
	m.HandleFunc("GET /cohorts/{id}/import/results", s.requireSuperAdmin(s.handleCSVResults))
	return m
}

func TestCSVImportMultipart(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	cookie, csrf := login(t, s, store, admin.Email)
	h := csvTestHandler(s)
	path := fmt.Sprintf("/cohorts/%d/import/preview", cohort.ID)
	for _, mode := range []string{"file", "paste", "both"} {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		if err := mw.WriteField("csrf", csrf); err != nil {
			t.Fatal(err)
		}
		if mode != "file" {
			if err := mw.WriteField("csv", "email,name\npaste@example.com,Paste\n"); err != nil {
				t.Fatal(err)
			}
		}
		name := "roster.csv"
		if mode == "paste" {
			name = ""
		}
		file, err := mw.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		if mode != "paste" {
			_, _ = file.Write([]byte("email,name\nfile@example.com,File\n"))
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", path, &body)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if mode == "both" {
			if w.Code != 422 {
				t.Fatalf("%s: %d %s", mode, w.Code, w.Body)
			}
		} else if w.Code != 200 || !strings.Contains(w.Body.String(), mode+"@example.com") {
			t.Fatalf("%s: %d %s", mode, w.Code, w.Body)
		}
	}
}

func TestCSVImportConfirmationBoundToSessionAndCohort(t *testing.T) {
	s, store, _ := newTestServer(t)
	a := mustUser(t, store, "admin@example.com", true)
	b := mustUser(t, store, "other-admin@example.com", true)
	org, _ := store.CreateOrg("school", "School")
	c, _ := store.CreateCohort(org.ID, "class", "Class")
	other, _ := store.CreateCohort(org.ID, "other", "Other")
	cookie, csrf := login(t, s, store, a.Email)
	otherCookie, otherCSRF := login(t, s, store, b.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", c.ID)
	w := do(t, h, request{method: "POST", path: base + "/preview", cookie: cookie, form: url.Values{"csrf": {csrf}, "csv": {"email,name\nnew@example.com,New"}}})
	if w.Code != 200 {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	token := csvInputValue(t, w.Body.String(), "preview")
	for _, tc := range []struct{ path, cookie, csrf, token string }{
		{base, otherCookie, otherCSRF, token},
		{fmt.Sprintf("/cohorts/%d/import", other.ID), cookie, csrf, token},
		{base, cookie, csrf, token + "a"},
	} {
		w = do(t, h, request{method: "POST", path: tc.path + "/confirm", cookie: tc.cookie, form: url.Values{"csrf": {tc.csrf}, "preview": {tc.token}}})
		if w.Code != 422 {
			t.Fatalf("confirmation: %d %s", w.Code, w.Body)
		}
	}
	if _, err := store.UserByEmail("new@example.com"); err == nil {
		t.Fatal("untrusted confirmation created a user")
	}
}

func TestCSVImportStalePreviewDoesNotChangeRole(t *testing.T) {
	s, store, _ := newTestServer(t)
	a := mustUser(t, store, "admin@example.com", true)
	person := mustUser(t, store, "person@example.com", false)
	org, _ := store.CreateOrg("school", "School")
	c, _ := store.CreateCohort(org.ID, "class", "Class")
	cookie, csrf := login(t, s, store, a.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", c.ID)
	w := do(t, h, request{method: "POST", path: base + "/preview", cookie: cookie, form: url.Values{"csrf": {csrf}, "csv": {"email,name,role\nperson@example.com,Person,student"}}})
	if w.Code != 200 {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	token := csvInputValue(t, w.Body.String(), "preview")
	if err := store.SetMember(c.ID, person.ID, RoleInstructor); err != nil {
		t.Fatal(err)
	}
	w = do(t, h, request{method: "POST", path: base + "/confirm", cookie: cookie, form: url.Values{"csrf": {csrf}, "preview": {token}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	if role, err := store.MemberRole(c.ID, person.ID); err != nil || role != RoleInstructor {
		t.Fatalf("role %q: %v", role, err)
	}
}

func csvInputValue(t *testing.T, body, name string) string {
	t.Helper()
	re := regexp.MustCompile(`name="` + name + `" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("missing %s in %s", name, body)
	}
	return m[1]
}

func TestCSVImportFlow(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	existing := mustUser(t, store, "existing@example.com", false)
	member := mustUser(t, store, "member@example.com", false)
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "class", "Class")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, member.ID, RoleInstructor); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, s, store, admin.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", cohort.ID)
	csv := "email,name,role\nnew@example.com,New,\nexisting@example.com,Existing,instructor\nmember@example.com,Member,student\nbad,Bad,student\nNEW@example.com,Duplicate,student\n"
	for _, htmx := range []bool{false, true} {
		w := do(t, h, request{method: "POST", path: base + "/preview", cookie: cookie, htmx: htmx, form: url.Values{"csrf": {csrf}, "csv": {csv}}})
		if w.Code != 200 {
			t.Fatalf("preview: %d %s", w.Code, w.Body)
		}
		for _, text := range []string{"New", "Existing", "Already a member", "Problems", "new@example.com", "Duplicate"} {
			if !strings.Contains(w.Body.String(), text) {
				t.Fatalf("missing %q: %s", text, w.Body)
			}
		}
		if _, err := store.UserByEmail("new@example.com"); err == nil {
			t.Fatal("preview modified database")
		}
		if !htmx {
			payload := csvInputValue(t, w.Body.String(), "preview")
			w = do(t, h, request{method: "POST", path: base + "/confirm", cookie: cookie, form: url.Values{"csrf": {csrf}, "preview": {payload}}})
			if w.Code != http.StatusSeeOther {
				t.Fatalf("confirm: %d %s", w.Code, w.Body)
			}
			result := do(t, h, request{method: "GET", path: w.Header().Get("Location"), cookie: cookie})
			if result.Code != 200 || !strings.Contains(result.Body.String(), "new@example.com") {
				t.Fatalf("results: %d %s", result.Code, result.Body)
			}
			newUser, err := store.UserByEmail("new@example.com")
			if err != nil || newUser.Status != "invited" {
				t.Fatalf("new user: %+v %v", newUser, err)
			}
			if role, _ := store.MemberRole(cohort.ID, existing.ID); role != RoleInstructor {
				t.Fatalf("existing role %q", role)
			}
			if role, _ := store.MemberRole(cohort.ID, member.ID); role != RoleInstructor {
				t.Fatalf("existing membership changed: %q", role)
			}
			if err := store.deliverOutbox(newUserIDOutbox(t, store, newUser.ID), smtpConfig{}, testIssuer); err == nil {
				t.Fatal("expected mail failure")
			}
			result = do(t, h, request{method: "GET", path: w.Header().Get("Location"), cookie: cookie})
			if !strings.Contains(result.Body.String(), "failed") || !strings.Contains(result.Body.String(), "Resend") {
				t.Fatalf("failed invite: %s", result.Body)
			}
			return
		}
	}
}

func newUserIDOutbox(t *testing.T, store *Store, userID int64) int64 {
	t.Helper()
	var id int64
	if err := store.db.QueryRow("SELECT id FROM email_outbox WHERE user_id = ?", userID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCSVImportValidationAndAccess(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	other := mustUser(t, store, "other@example.com", false)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	cookie, csrf := login(t, s, store, admin.Email)
	otherCookie, _ := login(t, s, store, other.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", cohort.ID)
	for _, tc := range []struct {
		cookie, csrf, csv string
		status            int
	}{
		{otherCookie, "", "email,name\na@example.com,A", 403},
		{cookie, "", "email,name\na@example.com,A", 403},
		{cookie, csrf, "wrong,header\nx,y", 422},
		{cookie, csrf, strings.Repeat("x", 600000), 403},
	} {
		w := do(t, h, request{method: "POST", path: base + "/preview", cookie: tc.cookie, form: url.Values{"csrf": {tc.csrf}, "csv": {tc.csv}}})
		if w.Code != tc.status && !(tc.status == 403 && w.Code == 413) {
			t.Fatalf("got %d want %d: %s", w.Code, tc.status, w.Body)
		}
	}
	w := do(t, h, request{method: "POST", path: base + "/confirm", cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}, "preview": {"tampered"}}})
	if w.Code != 422 || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("invalid confirm: %d %s", w.Code, w.Body)
	}
}

func TestCSVImportThirty(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	cookie, csrf := login(t, s, store, admin.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", cohort.ID)
	var csv strings.Builder
	csv.WriteString("email,name\n")
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&csv, "person%d@example.com,Person %d\n", i, i)
	}

	w := do(t, h, request{method: "POST", path: base + "/preview", cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}, "csv": {csv.String()}}})
	if w.Code != 200 {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}

	preview := csvInputValue(t, w.Body.String(), "preview")
	w = do(t, h, request{method: "POST", path: base + "/confirm", cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}, "preview": {preview}}})
	if w.Code != 200 || w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	members, err := store.ListMembers(cohort.ID)
	if err != nil || len(members) != 30 {
		t.Fatalf("members=%d err=%v", len(members), err)
	}
}

func TestCSVImportRegisteredRoutes(t *testing.T) {
	s, store, _ := newTestServer(t)
	a := mustUser(t, store, "admin@example.com", true)
	org, _ := store.CreateOrg("school", "School")
	c, _ := store.CreateCohort(org.ID, "class", "Class")
	cookie, csrf := login(t, s, store, a.Email)
	base := fmt.Sprintf("/cohorts/%d/import", c.ID)
	w := do(t, s, request{method: "GET", path: base, cookie: cookie})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Preview") {
		t.Fatalf("GET: %d %s", w.Code, w.Body)
	}
	w = do(t, s, request{method: "POST", path: base + "/preview", cookie: cookie, form: url.Values{"csrf": {csrf}, "csv": {strings.Repeat("x", csvImportMaxBody+1)}}})
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("body limit: %d %s", w.Code, w.Body)
	}
	w = do(t, s, request{method: "POST", path: base + "/preview", cookie: cookie, form: url.Values{"csrf": {csrf}, "csv": {"email,name\nnew@example.com,New"}}})
	if w.Code != 200 {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	token := csvInputValue(t, w.Body.String(), "preview")
	w = do(t, s, request{method: "POST", path: base + "/confirm", cookie: cookie, form: url.Values{"csrf": {csrf}, "preview": {token}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	w = do(t, s, request{method: "GET", path: w.Header().Get("Location"), cookie: cookie})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Import results") {
		t.Fatalf("results: %d %s", w.Code, w.Body)
	}
}

func TestCSVImportArchivedCohort(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	cookie, csrf := login(t, s, store, admin.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", cohort.ID)
	form := url.Values{"csrf": {csrf}, "csv": {"email,name\nnew@example.com,New"}}
	w := do(t, h, request{method: "POST", path: base + "/preview", cookie: cookie, form: form})
	if w.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	preview := csvInputValue(t, w.Body.String(), "preview")
	result := s.signCSVToken(Session{CSRF: csrf}, csvImportToken{
		Kind: "results", Cohort: cohort.ID, Expires: store.now().Add(time.Hour).Unix(),
	})
	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = ? WHERE id = ?`, store.now().Unix(), cohort.ID); err != nil {
		t.Fatal(err)
	}
	for _, htmx := range []bool{false, true} {
		for _, action := range []struct {
			path string
			form url.Values
		}{
			{"/preview", form},
			{"/confirm", url.Values{"csrf": {csrf}, "preview": {preview}}},
		} {
			w = do(t, h, request{method: "POST", path: base + action.path, cookie: cookie, form: action.form, htmx: htmx})
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Archived cohorts are read-only.") {
				t.Fatalf("%s htmx=%t: %d %s", action.path, htmx, w.Code, w.Body)
			}
			if htmx && w.Header().Get("HX-Retarget") != "#form-error" {
				t.Fatalf("missing HTMX error target: %v", w.Header())
			}
		}
	}
	if _, err := store.UserByEmail("new@example.com"); err == nil {
		t.Fatal("archived cohort import created a user")
	}
	w = do(t, h, request{method: "GET", path: base + "/results?result=" + url.QueryEscape(result), cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Import results") {
		t.Fatalf("archived results: %d %s", w.Code, w.Body)
	}
}
