package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
)

// Directory API: read-only JSON for apps holding a directory.read service
// token (audience "keystone"). Apps use it to know a cohort's members before
// they sign in, and the change feed to stay in sync.

const (
	directoryAudience     = "keystone"
	directoryScope        = "directory.read"
	directoryDefaultLimit = 100
	directoryMaxLimit     = 500
)

type dirPersonJSON struct {
	Sub           string   `json:"sub"`
	Name          string   `json:"name"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	GitHub        string   `json:"github"`
	GitHubTest    bool     `json:"github_test,omitempty"`
	Status        string   `json:"status"`
	SuperAdmin    bool     `json:"super_admin"`
	OrgAdminOf    []string `json:"org_admin_of"`
}

type dirMemberJSON struct {
	dirPersonJSON
	Role string `json:"role"`
}

type dirCohortJSON struct {
	Key      string `json:"key"`
	Org      string `json:"org"`
	Cohort   string `json:"cohort"`
	Name     string `json:"name"`
	Archived bool   `json:"archived"`
}

// dirChangeJSON is one change-feed entry: what happened and the current state
// of what it touched. Gone is true when that subject no longer exists (person
// deleted, membership removed); the state field is then omitted.
type dirChangeJSON struct {
	Cursor      string         `json:"cursor"`
	At          int64          `json:"at"`
	Action      string         `json:"action"`
	Type        string         `json:"type"` // person, membership, cohort, org_admin
	Sub         string         `json:"sub,omitempty"`
	Cohort      string         `json:"cohort,omitempty"`
	Org         string         `json:"org,omitempty"`
	Gone        bool           `json:"gone,omitempty"`
	Person      *dirPersonJSON `json:"person,omitempty"`
	Member      *dirMemberJSON `json:"member,omitempty"`
	CohortState *dirCohortJSON `json:"cohort_state,omitempty"`
}

// changeTypes maps audit actions to change-feed types. Other audit events
// (sign-ins, app changes, emails) are not part of the directory.
var changeTypes = map[string]string{
	"user_created": "person", "user_invited": "person", "user_signed_up": "person", "user_updated": "person",
	"user_disabled": "person", "user_enabled": "person", "user_deleted": "person",
	"user_email_verified": "person", "profile_updated": "person",
	"github_connected": "person", "github_disconnected": "person",
	"github_test_identity_assigned": "person", "github_test_identity_removed": "person",
	"user_super_admin_added": "person", "user_super_admin_removed": "person",
	"cohort_member_added": "membership", "cohort_member_removed": "membership",
	"cohort_member_role_changed": "membership",
	"cohort_created":             "cohort", "cohort_updated": "cohort",
	"cohort_archived": "cohort", "cohort_unarchived": "cohort",
	"org_admin_added": "org_admin", "org_admin_removed": "org_admin",
}

func apiError(w http.ResponseWriter, status int, code, desc string) {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		w.Header().Set("WWW-Authenticate", `Bearer realm="keystone", error="`+code+`"`)
	}
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

// requireServiceToken admits requests carrying a live service token
// (client_credentials, enabled client) issued for audience with scope.
func (s *Server) requireServiceToken(audience, scope string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		raw, ok := "", false
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			raw, ok = strings.TrimSpace(auth[7:]), true
		}
		if !ok || raw == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="keystone"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_request", "error_description": "a bearer token is required"})
			return
		}
		var t Token
		var uid sql.NullInt64
		err := s.store.db.QueryRow(`SELECT client_id, user_id, scope, audience FROM tokens
			WHERE token_hash = ? AND kind = 'access' AND expires_at > ?
			AND EXISTS (SELECT 1 FROM clients WHERE clients.id = tokens.client_id AND disabled_at IS NULL)`,
			hashToken(raw), s.store.now().Unix()).Scan(&t.ClientID, &uid, &t.Scope, &t.Audience)
		if errors.Is(err, sql.ErrNoRows) {
			apiError(w, http.StatusUnauthorized, "invalid_token", "the token is invalid, expired or revoked")
			return
		}
		if err != nil {
			log.Printf("service token lookup: %v", err)
			apiError(w, http.StatusInternalServerError, "server_error", "could not check the token")
			return
		}
		if uid.Valid || t.Audience != audience || !hasScope(t.Scope, scope) {
			apiError(w, http.StatusForbidden, "insufficient_scope", "this API needs a "+scope+" service token")
			return
		}
		h(w, r)
	}
}

func (s *Store) directoryCursor() (string, error) {
	var id int64
	err := s.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM audit_log`).Scan(&id)
	return strconv.FormatInt(id, 10), err
}

func scanDirCohort(row interface{ Scan(...any) error }) (dirCohortJSON, error) {
	var c dirCohortJSON
	err := row.Scan(&c.Org, &c.Cohort, &c.Name, &c.Archived)
	c.Key = c.Org + "/" + c.Cohort
	return c, err
}

const dirCohortCols = `o.slug, c.slug, c.name, c.archived_at IS NOT NULL`

func (s *Store) dirCohortByID(id int64) (*dirCohortJSON, error) {
	c, err := scanDirCohort(s.db.QueryRow(`SELECT `+dirCohortCols+` FROM cohorts c JOIN orgs o ON o.id = c.org_id WHERE c.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

const dirPersonCols = `u.id, u.name, u.email, u.email_verified_at IS NOT NULL, u.github, COALESCE(u.github_id, 0) < 0, u.status, u.super_admin`

func scanDirPerson(row interface{ Scan(...any) error }, extra ...any) (dirPersonJSON, error) {
	var p dirPersonJSON
	var id int64
	dest := append([]any{&id, &p.Name, &p.Email, &p.EmailVerified, &p.GitHub, &p.GitHubTest, &p.Status, &p.SuperAdmin}, extra...)
	err := row.Scan(dest...)
	p.Sub = strconv.FormatInt(id, 10)
	p.OrgAdminOf = []string{}
	return p, err
}

// orgAdminSlugs returns the org slugs each listed user is a lead instructor of.
func (s *Store) orgAdminSlugs(userIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(userIDs) == 0 {
		return out, nil
	}
	args := make([]any, len(userIDs))
	for i, id := range userIDs {
		args[i] = id
	}
	rows, err := s.db.Query(`SELECT a.user_id, o.slug FROM org_admins a JOIN orgs o ON o.id = a.org_id
		WHERE a.user_id IN (?`+strings.Repeat(", ?", len(userIDs)-1)+`) ORDER BY o.slug`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var uid int64
		var slug string
		if err := rows.Scan(&uid, &slug); err != nil {
			return nil, err
		}
		key := strconv.FormatInt(uid, 10)
		out[key] = append(out[key], slug)
	}
	return out, rows.Err()
}

func (s *Store) dirPersonByID(id int64) (*dirPersonJSON, error) {
	p, err := scanDirPerson(s.db.QueryRow(`SELECT `+dirPersonCols+` FROM users u WHERE u.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	admins, err := s.orgAdminSlugs([]string{p.Sub})
	if err != nil {
		return nil, err
	}
	if slugs := admins[p.Sub]; slugs != nil {
		p.OrgAdminOf = slugs
	}
	return &p, nil
}

func (s *Store) dirMember(cohortID, userID int64) (*dirMemberJSON, error) {
	var m dirMemberJSON
	p, err := scanDirPerson(s.db.QueryRow(`SELECT `+dirPersonCols+`, m.role FROM cohort_members m
		JOIN users u ON u.id = m.user_id WHERE m.cohort_id = ? AND m.user_id = ?`, cohortID, userID), &m.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	full, err := s.dirPersonByID(userID)
	if err != nil || full == nil {
		return nil, err
	}
	p.OrgAdminOf = full.OrgAdminOf
	m.dirPersonJSON = p
	return &m, nil
}

func (s *Server) handleDirectoryCohorts(w http.ResponseWriter, r *http.Request) {
	cursor, err := s.store.directoryCursor()
	if err != nil {
		s.directoryFailure(w, err)
		return
	}
	rows, err := s.store.db.Query(`SELECT ` + dirCohortCols + ` FROM cohorts c JOIN orgs o ON o.id = c.org_id ORDER BY o.slug, c.slug`)
	if err != nil {
		s.directoryFailure(w, err)
		return
	}
	defer rows.Close()
	cohorts := []dirCohortJSON{}
	for rows.Next() {
		c, err := scanDirCohort(rows)
		if err != nil {
			s.directoryFailure(w, err)
			return
		}
		cohorts = append(cohorts, c)
	}
	if err := rows.Err(); err != nil {
		s.directoryFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cohorts": cohorts, "cursor": cursor})
}

func (s *Server) handleDirectoryMembers(w http.ResponseWriter, r *http.Request) {
	cursor, err := s.store.directoryCursor()
	if err != nil {
		s.directoryFailure(w, err)
		return
	}
	var cohortID int64
	var cohort dirCohortJSON
	row := s.store.db.QueryRow(`SELECT c.id, `+dirCohortCols+` FROM cohorts c JOIN orgs o ON o.id = c.org_id
		WHERE o.slug = ? AND c.slug = ?`, r.PathValue("org"), r.PathValue("cohort"))
	if err := row.Scan(&cohortID, &cohort.Org, &cohort.Cohort, &cohort.Name, &cohort.Archived); errors.Is(err, sql.ErrNoRows) {
		apiError(w, http.StatusNotFound, "not_found", "no such cohort")
		return
	} else if err != nil {
		s.directoryFailure(w, err)
		return
	}
	cohort.Key = cohort.Org + "/" + cohort.Cohort
	rows, err := s.store.db.Query(`SELECT `+dirPersonCols+`, m.role FROM cohort_members m
		JOIN users u ON u.id = m.user_id WHERE m.cohort_id = ? ORDER BY u.name, u.id`, cohortID)
	if err != nil {
		s.directoryFailure(w, err)
		return
	}
	defer rows.Close()
	members := []dirMemberJSON{}
	var subs []string
	for rows.Next() {
		var m dirMemberJSON
		p, err := scanDirPerson(rows, &m.Role)
		if err != nil {
			s.directoryFailure(w, err)
			return
		}
		m.dirPersonJSON = p
		members = append(members, m)
		subs = append(subs, p.Sub)
	}
	if err := rows.Err(); err != nil {
		s.directoryFailure(w, err)
		return
	}
	rows.Close()
	admins, err := s.store.orgAdminSlugs(subs)
	if err != nil {
		s.directoryFailure(w, err)
		return
	}
	for i := range members {
		if slugs := admins[members[i].Sub]; slugs != nil {
			members[i].OrgAdminOf = slugs
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"cohort": cohort, "members": members, "cursor": cursor})
}

func (s *Server) handleDirectoryChanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, limit := int64(0), directoryDefaultLimit
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			apiError(w, http.StatusBadRequest, "invalid_request", "after must be a cursor returned by this API")
			return
		}
		after = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > directoryMaxLimit {
			apiError(w, http.StatusBadRequest, "invalid_request", "limit must be between 1 and "+strconv.Itoa(directoryMaxLimit))
			return
		}
		limit = n
	}
	actions := make([]any, 0, len(changeTypes))
	for a := range changeTypes {
		actions = append(actions, a)
	}
	args := append([]any{after}, actions...)
	args = append(args, limit+1)
	rows, err := s.store.db.Query(`SELECT id, at, action, target_id FROM audit_log
		WHERE id > ? AND action IN (?`+strings.Repeat(", ?", len(actions)-1)+`) ORDER BY id LIMIT ?`, args...)
	if err != nil {
		s.directoryFailure(w, err)
		return
	}
	type event struct {
		id, at         int64
		action, target string
	}
	var events []event
	for rows.Next() {
		var e event
		if err := rows.Scan(&e.id, &e.at, &e.action, &e.target); err != nil {
			rows.Close()
			s.directoryFailure(w, err)
			return
		}
		events = append(events, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.directoryFailure(w, err)
		return
	}
	hasMore := len(events) > limit
	if hasMore {
		events = events[:limit]
	}
	changes := []dirChangeJSON{}
	next := strconv.FormatInt(after, 10)
	for _, e := range events {
		c, err := s.store.directoryChange(e.id, e.at, e.action, e.target)
		if err != nil {
			s.directoryFailure(w, err)
			return
		}
		changes = append(changes, c)
		next = c.Cursor
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes, "next": next, "has_more": hasMore})
}

// splitPair parses "a:b" audit targets (cohort:user, org:user).
func splitPair(target string) (int64, int64, bool) {
	a, b, ok := strings.Cut(target, ":")
	if !ok {
		return 0, 0, false
	}
	x, err1 := strconv.ParseInt(a, 10, 64)
	y, err2 := strconv.ParseInt(b, 10, 64)
	return x, y, err1 == nil && err2 == nil
}

func (s *Store) directoryChange(id, at int64, action, target string) (dirChangeJSON, error) {
	c := dirChangeJSON{Cursor: strconv.FormatInt(id, 10), At: at, Action: action, Type: changeTypes[action]}
	var err error
	switch c.Type {
	case "person":
		uid, perr := strconv.ParseInt(target, 10, 64)
		if perr != nil {
			c.Gone = true
			break
		}
		c.Sub = target
		c.Person, err = s.dirPersonByID(uid)
		c.Gone = c.Person == nil
	case "membership":
		cohortID, uid, ok := splitPair(target)
		if !ok {
			c.Gone = true
			break
		}
		c.Sub = strconv.FormatInt(uid, 10)
		var cohort *dirCohortJSON
		if cohort, err = s.dirCohortByID(cohortID); err != nil || cohort == nil {
			c.Gone = true
			break
		}
		c.Cohort = cohort.Key
		c.Member, err = s.dirMember(cohortID, uid)
		c.Gone = c.Member == nil
	case "cohort":
		cohortID, perr := strconv.ParseInt(target, 10, 64)
		if perr != nil {
			c.Gone = true
			break
		}
		c.CohortState, err = s.dirCohortByID(cohortID)
		if c.CohortState != nil {
			c.Cohort = c.CohortState.Key
		}
		c.Gone = c.CohortState == nil
	case "org_admin":
		orgID, uid, ok := splitPair(target)
		if !ok {
			c.Gone = true
			break
		}
		c.Sub = strconv.FormatInt(uid, 10)
		if err = s.db.QueryRow(`SELECT slug FROM orgs WHERE id = ?`, orgID).Scan(&c.Org); errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		if err == nil {
			c.Person, err = s.dirPersonByID(uid)
			c.Gone = c.Person == nil
		}
	}
	return c, err
}

func (s *Server) directoryFailure(w http.ResponseWriter, err error) {
	log.Printf("directory api: %v", err)
	apiError(w, http.StatusInternalServerError, "server_error", "could not read the directory")
}
