package main

import (
	"database/sql"
	"errors"
)

type accessQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

func checkAppAccess(q accessQuerier, userID int64, clientID string) (bool, string, error) {
	var status string
	var superAdmin bool
	err := q.QueryRow(`SELECT status, super_admin FROM users WHERE id = ?`, userID).Scan(&status, &superAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "User account was not found.", nil
	}
	if err != nil {
		return false, "", err
	}
	if status == "disabled" {
		return false, "Your account is disabled.", nil
	}

	var appDisabled bool
	err = q.QueryRow(`SELECT disabled_at IS NOT NULL FROM clients WHERE id = ?`, clientID).Scan(&appDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "Application was not found.", nil
	}
	if err != nil {
		return false, "", err
	}
	if appDisabled {
		return false, "This application is disabled.", nil
	}

	if status != "active" {
		return false, "Your account is not active yet.", nil
	}

	if superAdmin {
		return true, "Super admin access is allowed.", nil
	}

	var hasDirectGrant bool
	err = q.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM app_grants
		WHERE client_id = ? AND subject_type = 'user' AND subject_id = ?
	)`, clientID, userID).Scan(&hasDirectGrant)
	if err != nil {
		return false, "", err
	}
	if hasDirectGrant {
		return true, "Access granted directly to this user.", nil
	}

	var cohortName string
	err = q.QueryRow(`SELECT c.name
		FROM app_grants g
		JOIN cohort_members m ON m.cohort_id = g.subject_id
		JOIN cohorts c ON c.id = g.subject_id
		WHERE g.client_id = ? AND g.subject_type = 'cohort' AND m.user_id = ?
		ORDER BY c.id LIMIT 1`, clientID, userID).Scan(&cohortName)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "No access grant exists for this application.", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, "Access granted via cohort " + cohortName + ".", nil
}
