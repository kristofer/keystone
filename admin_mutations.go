package main

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

func (s *Store) createUserTransaction(actor *int64, email, name, password string, superAdmin bool) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	name, err = validName(name)
	if err != nil {
		return User{}, err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	user, err := insertUserTx(tx, email, name, hash, superAdmin, s.now().Unix())
	if err != nil {
		return User{}, err
	}
	if actor != nil {
		if err := recordAuditWithDetailAt(tx, actor, "user_created", "user", strconv.FormatInt(user.ID, 10),
			user.Name+" <"+user.Email+">", s.now().Unix()); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return user, nil
}

func insertUserTx(tx *sql.Tx, email, name, passwordHash string, superAdmin bool, createdAt int64) (User, error) {
	res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status, login_history_known)
		VALUES (?, ?, ?, ?, ?, 'active', 1)`, email, name, passwordHash, superAdmin, createdAt)
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	return User{ID: id, Email: email, Name: name, SuperAdmin: superAdmin, PasswordHash: passwordHash,
		Status: "active", LoginHistoryKnown: true}, nil
}

func (s *Store) CreateUserWithAudit(actor int64, email, name, password string, superAdmin bool) (User, error) {
	return s.createUserTransaction(&actor, email, name, password, superAdmin)
}

func (s *Store) CreateUserAndMemberWithAudit(actor int64, email, name, password string, superAdmin bool,
	cohortID int64, role, cohortName string) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	name, err = validName(name)
	if err != nil {
		return User{}, err
	}
	if err := validRole(role); err != nil {
		return User{}, err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	user, err := insertUserTx(tx, email, name, hash, superAdmin, s.now().Unix())
	if err != nil {
		return User{}, err
	}
	at := s.now().Unix()
	if err := recordAuditWithDetailAt(tx, &actor, "user_created", "user", strconv.FormatInt(user.ID, 10),
		user.Name+" <"+user.Email+">", at); err != nil {
		return User{}, err
	}
	if _, _, err := setMemberTx(tx, cohortID, user.ID, role); err != nil {
		return User{}, err
	}
	detail := user.Name + " <" + user.Email + "> added to " + cohortName + " as " + role
	if err := recordAuditWithDetailAt(tx, &actor, "cohort_member_added", "cohort_member",
		strconv.FormatInt(cohortID, 10)+":"+strconv.FormatInt(user.ID, 10), detail, at); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) createInvitedUserWithAudit(actor int64, email, name string, superAdmin bool) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	name, err = validName(name)
	if err != nil {
		return User{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status, login_history_known)
		VALUES (?, ?, '', ?, ?, 'invited', 1)`, email, name, superAdmin, s.now().Unix())
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	u := User{ID: id, Email: email, Name: name, SuperAdmin: superAdmin, Status: "invited", LoginHistoryKnown: true}
	if err := recordAuditWithDetailAt(tx, &actor, "user_invited", "user", strconv.FormatInt(id, 10),
		name+" <"+email+">", s.now().Unix()); err != nil {
		return User{}, err
	}
	u.outboxID, err = queueEmailTx(tx, s.now(), id, email, "invite", "", "", "")
	if err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *Store) createInvitedMemberWithAudit(actor int64, email, name string, cohortID int64, role, cohortName string) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	name, err = validName(name)
	if err != nil {
		return User{}, err
	}
	if err := validRole(role); err != nil {
		return User{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status, login_history_known)
		VALUES (?, ?, '', 0, ?, 'invited', 1)`, email, name, s.now().Unix())
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	u := User{ID: id, Email: email, Name: name, Status: "invited", LoginHistoryKnown: true}
	at := s.now().Unix()
	if err := recordAuditWithDetailAt(tx, &actor, "user_invited", "user", strconv.FormatInt(id, 10),
		name+" <"+email+">", at); err != nil {
		return User{}, err
	}
	if _, _, err := setMemberTx(tx, cohortID, id, role); err != nil {
		return User{}, err
	}
	detail := name + " <" + email + "> added to " + cohortName + " as " + role
	if err := recordAuditWithDetailAt(tx, &actor, "cohort_member_added", "cohort_member",
		strconv.FormatInt(cohortID, 10)+":"+strconv.FormatInt(id, 10), detail, at); err != nil {
		return User{}, err
	}
	u.outboxID, err = queueEmailTx(tx, s.now(), id, email, "invite", "", "", "")
	if err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *Store) createOrgTransaction(actor *int64, slug, name string) (Org, error) {
	slug = strings.TrimSpace(slug)
	if err := validSlug(slug); err != nil {
		return Org{}, err
	}
	name, err := validName(name)
	if err != nil {
		return Org{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Org{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO orgs (slug, name, created_at) VALUES (?, ?, ?)`, slug, name, s.now().Unix())
	if isUnique(err) {
		return Org{}, ErrConflict
	}
	if err != nil {
		return Org{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Org{}, err
	}
	org := Org{ID: id, Slug: slug, Name: name}
	if actor != nil {
		if err := recordAuditWithDetailAt(tx, actor, "org_created", "org", strconv.FormatInt(id, 10),
			org.Name+" ("+org.Slug+")", s.now().Unix()); err != nil {
			return Org{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Org{}, err
	}
	return org, nil
}

func (s *Store) CreateOrgWithAudit(actor int64, slug, name string) (Org, error) {
	return s.createOrgTransaction(&actor, slug, name)
}

func (s *Store) createCohortTransaction(actor *int64, orgID int64, slug, name string) (Cohort, error) {
	slug = strings.TrimSpace(slug)
	if err := validSlug(slug); err != nil {
		return Cohort{}, err
	}
	name, err := validName(name)
	if err != nil {
		return Cohort{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Cohort{}, err
	}
	defer tx.Rollback()
	var org Org
	if err := tx.QueryRow(`SELECT id, slug, name FROM orgs WHERE id = ?`, orgID).
		Scan(&org.ID, &org.Slug, &org.Name); err != nil {
		return Cohort{}, notFound(err)
	}
	res, err := tx.Exec(`INSERT INTO cohorts (org_id, slug, name, created_at) VALUES (?, ?, ?, ?)`,
		orgID, slug, name, s.now().Unix())
	if isUnique(err) {
		return Cohort{}, ErrConflict
	}
	if err != nil {
		return Cohort{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Cohort{}, err
	}
	cohort := Cohort{ID: id, OrgID: org.ID, OrgSlug: org.Slug, OrgName: org.Name, Slug: slug, Name: name}
	if actor != nil {
		if err := recordAuditWithDetailAt(tx, actor, "cohort_created", "cohort", strconv.FormatInt(id, 10),
			cohort.Name+" ("+cohort.Slug+")", s.now().Unix()); err != nil {
			return Cohort{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Cohort{}, err
	}
	return cohort, nil
}

func (s *Store) CreateCohortWithAudit(actor, orgID int64, slug, name string) (Cohort, error) {
	return s.createCohortTransaction(&actor, orgID, slug, name)
}

func setMemberTx(tx *sql.Tx, cohortID, userID int64, role string) (string, bool, error) {
	if err := validRole(role); err != nil {
		return "", false, err
	}
	var oldRole string
	err := tx.QueryRow(`SELECT role FROM cohort_members WHERE cohort_id = ? AND user_id = ?`, cohortID, userID).Scan(&oldRole)
	existed := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}
	if existed && oldRole == role {
		return oldRole, true, nil
	}
	_, err = tx.Exec(`INSERT INTO cohort_members (cohort_id, user_id, role) VALUES (?, ?, ?)
		ON CONFLICT (cohort_id, user_id) DO UPDATE SET role = excluded.role`, cohortID, userID, role)
	if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
		return "", false, ErrNotFound
	}
	return oldRole, existed, err
}

func (s *Store) setMemberTransaction(actor *int64, cohortID, userID int64, role, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	oldRole, existed, err := setMemberTx(tx, cohortID, userID, role)
	if err != nil {
		return err
	}
	if actor != nil && (!existed || oldRole != role) {
		action := "cohort_member_added"
		if existed {
			action = "cohort_member_role_changed"
			if detail == "" {
				detail = "Role changed from " + oldRole + " to " + role
			}
		}
		if err := recordAuditWithDetailAt(tx, actor, action, "cohort_member",
			strconv.FormatInt(cohortID, 10)+":"+strconv.FormatInt(userID, 10), detail, s.now().Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SetMemberWithAudit(actor, cohortID, userID int64, role, detail string) error {
	return s.setMemberTransaction(&actor, cohortID, userID, role, detail)
}

func (s *Store) removeMemberTransaction(actor *int64, cohortID, userID int64, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM cohort_members WHERE cohort_id = ? AND user_id = ?`, cohortID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if actor != nil {
		if err := recordAuditWithDetailAt(tx, actor, "cohort_member_removed", "cohort_member",
			strconv.FormatInt(cohortID, 10)+":"+strconv.FormatInt(userID, 10), detail, s.now().Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) RemoveMemberWithAudit(actor, cohortID, userID int64, detail string) error {
	return s.removeMemberTransaction(&actor, cohortID, userID, detail)
}
