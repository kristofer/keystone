package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestActivityFiltersBeforePagination(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.test", true)
	person := mustUser(t, store, "person@example.test", false)
	cookie, _ := login(t, srv, store, admin.Email)
	id := strconv.FormatInt(person.ID, 10)
	if err := store.RecordAudit(&person.ID, "app_access_denied", "client", "app-one"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 105; i++ {
		if err := store.RecordAudit(&admin.ID, "other_action", "user", id); err != nil {
			t.Fatal(err)
		}
	}
	query := url.Values{"person": {id}, "app": {"app-one"}, "action": {"app_access_denied"}}
	for _, htmx := range []bool{false, true} {
		w := do(t, srv, request{method: http.MethodGet, path: "/admin/activity?" + query.Encode(), cookie: cookie, htmx: htmx})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "app_access_denied") || strings.Contains(w.Body.String(), "other_action") {
			t.Fatalf("filtered activity (htmx=%v): %d %s", htmx, w.Code, w.Body)
		}
	}
	query.Set("person", "not-an-id")
	w := do(t, srv, request{method: http.MethodGet, path: "/admin/activity?" + query.Encode(), cookie: cookie})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid person: %d %s", w.Code, w.Body)
	}
}
