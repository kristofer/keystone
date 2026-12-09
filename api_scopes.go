package main

import (
	"database/sql"
	"slices"
	"strings"
)

// apiScope is a permission a confidential client may hold to call an API with
// a client_credentials (service) token. Audience names the API that accepts
// the token; it is returned as "aud" by /introspect so the API can check that
// a token was issued for it.
type apiScope struct {
	Name        string
	Audience    string
	Description string
}

// apiScopes is the fixed catalog, in display order. These scopes are never
// released through user sign-in (normalizeScope ignores them).
var apiScopes = []apiScope{
	{"directory.read", "keystone", "Read cohorts, members and membership changes from Keystone"},
	{"horizon.activity.write", "horizon", "Report learning activity events to Horizon"},
	{"horizon.board.write", "horizon", "Create and update team board cards in Horizon"},
}

func lookupAPIScope(name string) (apiScope, bool) {
	for _, sc := range apiScopes {
		if sc.Name == name {
			return sc, true
		}
	}
	return apiScope{}, false
}

// requestedAPIScopes validates a client_credentials scope request against the
// client's allowed scopes. It returns the de-duplicated scope string and the
// audience. All requested scopes must target the same API.
func requestedAPIScopes(raw string, allowed []string) (scope, audience string, err error) {
	var out []string
	for _, name := range strings.Fields(raw) {
		sc, ok := lookupAPIScope(name)
		if !ok || !slices.Contains(allowed, name) {
			return "", "", invalid("scope %q is not available to this client", name)
		}
		if audience != "" && sc.Audience != audience {
			return "", "", invalid("request scopes for one API at a time")
		}
		audience = sc.Audience
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return strings.Join(out, " "), audience, nil
}

type rowQuerier interface {
	Query(string, ...any) (*sql.Rows, error)
}

// appAPIScopes lists the API scopes a client may request, in catalog order.
func (s *Store) appAPIScopes(clientID string) ([]string, error) {
	return clientAPIScopes(s.db, clientID)
}

func clientAPIScopes(q rowQuerier, clientID string) ([]string, error) {
	rows, err := q.Query(`SELECT scope FROM client_api_scopes WHERE client_id = ?`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		held = append(held, name)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var ordered []string
	for _, sc := range apiScopes {
		if slices.Contains(held, sc.Name) {
			ordered = append(ordered, sc.Name)
		}
	}
	return ordered, nil
}

// setAppAPIScopes replaces the API scopes a confidential client may request.
// Removing any scope revokes the client's existing service tokens, so a
// narrowed permission takes effect immediately.
func (s *Store) setAppAPIScopes(actor int64, clientID string, scopes []string) error {
	var next []string
	for _, name := range scopes {
		if _, ok := lookupAPIScope(name); !ok {
			return invalid("unknown API scope %q", name)
		}
		if !slices.Contains(next, name) {
			next = append(next, name)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Take the write lock first so token issuance cannot interleave.
	res, err := tx.Exec(`UPDATE clients SET id = id WHERE id = ?`, clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	var secretHash string
	if err := tx.QueryRow(`SELECT secret_hash FROM clients WHERE id = ?`, clientID).Scan(&secretHash); err != nil {
		return notFound(err)
	}
	if secretHash == "" && len(next) > 0 {
		return invalid("only confidential apps can hold API scopes")
	}
	current, err := clientAPIScopes(tx, clientID)
	if err != nil {
		return err
	}
	removed := false
	for _, name := range current {
		if !slices.Contains(next, name) {
			removed = true
		}
	}
	if _, err := tx.Exec(`DELETE FROM client_api_scopes WHERE client_id = ?`, clientID); err != nil {
		return err
	}
	for _, name := range next {
		if _, err := tx.Exec(`INSERT INTO client_api_scopes (client_id, scope) VALUES (?, ?)`, clientID, name); err != nil {
			return err
		}
	}
	if removed {
		if _, err := tx.Exec(`DELETE FROM tokens WHERE client_id = ? AND user_id IS NULL`, clientID); err != nil {
			return err
		}
	}
	detail := strings.Join(next, " ")
	if detail == "" {
		detail = "none"
	}
	if err := recordAuditWithDetailAt(tx, &actor, "client_api_scopes_updated", "client", clientID, detail, s.now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}
