package main

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// OrgAdminClaim is the organization role released in OIDC claims.
type OrgAdminClaim struct {
	Org  string `json:"org"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// OrgAdminClaims lists an account's organizations in stable order for OIDC.
func (s *Store) OrgAdminClaims(userID int64) ([]OrgAdminClaim, error) {
	rows, err := s.db.Query(`SELECT o.slug, o.name FROM org_admins m
		JOIN orgs o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY o.slug`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	claims := []OrgAdminClaim{}
	for rows.Next() {
		var claim OrgAdminClaim
		if err := rows.Scan(&claim.Org, &claim.Name); err != nil {
			return nil, err
		}
		claim.Role = RoleInstructor
		claims = append(claims, claim)
	}
	return claims, rows.Err()
}

// OrgAdmins returns the people assigned to an organization, ordered by email.
func (s *Store) OrgAdmins(orgID int64) ([]User, error) {
	rows, err := s.db.Query(`SELECT `+qualifiedUserCols("u")+` FROM org_admins m
		JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY u.email`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// UserOrgAdminMemberships returns the organizations where userID is an admin.
func (s *Store) UserOrgAdminMemberships(userID int64) ([]Org, error) {
	return s.orgsForUser(userID, true)
}

// AvailableOrgAdminMemberships returns organizations where userID is not an admin.
func (s *Store) AvailableOrgAdminMemberships(userID int64) ([]Org, error) {
	return s.orgsForUser(userID, false)
}

// AvailableOrgAdminUsers returns people not yet assigned to orgID.
func (s *Store) AvailableOrgAdminUsers(orgID int64) ([]User, error) {
	rows, err := s.db.Query(`SELECT `+qualifiedUserCols("u")+` FROM users u
		WHERE NOT EXISTS (SELECT 1 FROM org_admins m WHERE m.org_id = ? AND m.user_id = u.id)
		ORDER BY u.email`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) orgsForUser(userID int64, assigned bool) ([]Org, error) {
	query := `SELECT o.id, o.slug, o.name FROM orgs o
		JOIN org_admins m ON m.org_id = o.id WHERE m.user_id = ? ORDER BY o.name`
	if !assigned {
		query = `SELECT o.id, o.slug, o.name FROM orgs o
			WHERE NOT EXISTS (SELECT 1 FROM org_admins m WHERE m.org_id = o.id AND m.user_id = ?)
			ORDER BY o.name`
	}
	rows, err := s.db.Query(query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var orgs []Org
	for rows.Next() {
		var org Org
		if err := rows.Scan(&org.ID, &org.Slug, &org.Name); err != nil {
			return nil, err
		}
		orgs = append(orgs, org)
	}
	return orgs, rows.Err()
}

func qualifiedUserCols(alias string) string {
	cols := strings.Split(userCols, ", ")
	for i := range cols {
		cols[i] = alias + "." + cols[i]
	}
	return strings.Join(cols, ", ")
}

// SetOrgAdminWithAudit assigns a lead-instructor role and records the change
// atomically. Repeating an assignment is an idempotent no-op.
func (s *Store) SetOrgAdminWithAudit(actor, orgID, userID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	err = tx.QueryRow(`SELECT 1 FROM org_admins WHERE org_id = ? AND user_id = ?`, orgID, userID).Scan(&exists)
	switch {
	case err == nil:
		return tx.Commit()
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	// Distinguish a missing association from invalid IDs without leaking
	// whether only one of the two supplied IDs exists.
	if err := tx.QueryRow(`SELECT 1 FROM orgs WHERE id = ?`, orgID).Scan(&exists); err != nil {
		return notFound(err)
	}
	if err := tx.QueryRow(`SELECT 1 FROM users WHERE id = ?`, userID).Scan(&exists); err != nil {
		return notFound(err)
	}
	if _, err := tx.Exec(`INSERT INTO org_admins (org_id, user_id) VALUES (?, ?)`, orgID, userID); err != nil {
		return err
	}
	target := strconv.FormatInt(orgID, 10) + ":" + strconv.FormatInt(userID, 10)
	if err := recordAuditWithDetailAt(tx, &actor, "org_admin_added", "org_admin", target, "", s.now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveOrgAdminWithAudit removes exactly the requested organization-person
// association and records it in the same transaction.
func (s *Store) RemoveOrgAdminWithAudit(actor, orgID, userID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM org_admins WHERE org_id = ? AND user_id = ?`, orgID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	target := strconv.FormatInt(orgID, 10) + ":" + strconv.FormatInt(userID, 10)
	if err := recordAuditWithDetailAt(tx, &actor, "org_admin_removed", "org_admin", target, "", s.now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) updateOrgAdminResult(w http.ResponseWriter, r *http.Request, u User, sess Session, orgID int64, err error) {
	if err == nil && isHTMX(r) {
		if r.PostFormValue("return_to") == "org" {
			org, loadErr := s.store.OrgByID(orgID)
			var admins []User
			if loadErr == nil {
				admins, loadErr = s.store.OrgAdmins(orgID)
			}
			if loadErr == nil {
				s.execute(w, http.StatusOK, "org.html", "org-admins",
					map[string]any{"Org": org, "OrgAdmins": admins, "CSRF": sess.CSRF})
				return
			}
			err = loadErr
		}
	}
	if err == nil && r.PostFormValue("return_to") == "org" && !isHTMX(r) {
		http.Redirect(w, r, "/admin/orgs/"+strconv.FormatInt(orgID, 10), http.StatusSeeOther)
		return
	}
	if err == nil && isHTMX(r) {
		d, loadErr := s.orgSettings(orgID, sess)
		if loadErr == nil {
			s.execute(w, http.StatusOK, "org-settings.html", "org-settings", d)
			return
		}
		err = loadErr
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Organization administrator not found.")
		return
	}
	path := "/admin/orgs/" + strconv.FormatInt(orgID, 10) + "/settings"
	if r.PostFormValue("return_to") == "org" {
		path = "/admin/orgs/" + strconv.FormatInt(orgID, 10)
	}
	s.formResult(w, r, err, func(status int, msg string) {
		if r.PostFormValue("return_to") == "org" {
			s.showOrg(w, r, status, u, sess, msg)
			return
		}
		s.showOrgSettings(w, r, u, sess, status, msg)
	},
		"", "", nil, path)
}

func (s *Server) handleAddOrgAdmin(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	orgID, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	person, err := s.store.UserByEmail(r.PostFormValue("email"))
	if errors.Is(err, ErrNotFound) {
		err = invalid("select an existing person")
	}
	if err == nil {
		err = s.store.SetOrgAdminWithAudit(u.ID, orgID, person.ID)
	}
	s.updateOrgAdminResult(w, r, u, sess, orgID, err)
}

func (s *Server) handleRemoveOrgAdmin(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	orgID, orgOK := pathID(r, "id")
	userID, userOK := pathID(r, "uid")
	if !orgOK || !userOK {
		s.renderError(w, r, http.StatusNotFound, "Organization administrator not found.")
		return
	}
	err := s.store.RemoveOrgAdminWithAudit(u.ID, orgID, userID)
	s.updateOrgAdminResult(w, r, u, sess, orgID, err)
}

func (s *Server) updateUserOrgAdminResult(w http.ResponseWriter, r *http.Request, actor User, sess Session, userID int64, err error) {
	if err == nil && isHTMX(r) {
		d, loadErr := s.managedUser(userID, sess)
		if loadErr == nil {
			s.execute(w, http.StatusOK, "user_detail.html", "user-details", d)
			return
		}
		err = loadErr
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Organization administrator not found.")
		return
	}
	path := "/admin/users/" + strconv.FormatInt(userID, 10)
	s.formResult(w, r, err, func(status int, msg string) { s.showUser(w, r, status, actor, sess, msg) },
		"", "", nil, path)
}

func (s *Server) handleAddUserOrgAdmin(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	userID, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	orgID, err := strconv.ParseInt(r.PostFormValue("org_id"), 10, 64)
	if err != nil || orgID < 1 {
		err = invalid("select an organization")
	} else {
		err = s.store.SetOrgAdminWithAudit(actor.ID, orgID, userID)
	}
	s.updateUserOrgAdminResult(w, r, actor, sess, userID, err)
}

func (s *Server) handleRemoveUserOrgAdmin(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	userID, userOK := pathID(r, "id")
	orgID, orgOK := pathID(r, "orgID")
	if !userOK || !orgOK {
		s.renderError(w, r, http.StatusNotFound, "Organization administrator not found.")
		return
	}
	err := s.store.RemoveOrgAdminWithAudit(actor.ID, orgID, userID)
	s.updateUserOrgAdminResult(w, r, actor, sess, userID, err)
}
