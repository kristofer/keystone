package main

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

type accessSubject struct {
	ID       int64
	Type     string
	Label    string
	Archived bool
}

type appAccessData struct {
	App      App
	CSRF     string
	Grants   []accessSubject
	Users    []accessSubject
	Cohorts  []accessSubject
	Eligible int
	Check    *accessCheck
}

type accessCheck struct {
	Email   string
	Allowed bool
	Reason  string
}

func (s *Store) appAccess(id, csrf string) (appAccessData, error) {
	d := appAccessData{CSRF: csrf}
	tx, err := s.db.Begin()
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	d.App, err = scanApp(tx.QueryRow(`SELECT `+appColumns+` FROM clients WHERE id = ?`, id))
	if err != nil {
		return d, err
	}
	rows, err := tx.Query(`SELECT id, name, email FROM users ORDER BY email`)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var subject accessSubject
		var name, email string
		if err = rows.Scan(&subject.ID, &name, &email); err != nil {
			break
		}
		subject.Type, subject.Label = "user", name+" <"+email+">"
		d.Users = append(d.Users, subject)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return d, err
	}
	for _, user := range d.Users {
		allowed, _, err := s.checkAppAccess(tx, user.ID, id)
		if err != nil {
			return d, err
		}
		if allowed {
			d.Eligible++
		}
	}
	rows, err = tx.Query(`SELECT c.id, o.name, c.name, c.archived_at IS NOT NULL
		FROM cohorts c JOIN orgs o ON o.id = c.org_id ORDER BY o.name, c.name`)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var subject accessSubject
		var org, name string
		if err = rows.Scan(&subject.ID, &org, &name, &subject.Archived); err != nil {
			break
		}
		subject.Type, subject.Label = "cohort", org+" / "+name
		d.Cohorts = append(d.Cohorts, subject)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return d, err
	}
	rows, err = tx.Query(`SELECT subject_type, subject_id FROM app_grants WHERE client_id = ? ORDER BY subject_type, subject_id`, id)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var subject accessSubject
		if err = rows.Scan(&subject.Type, &subject.ID); err != nil {
			break
		}
		subject.Label = fmt.Sprintf("Deleted %s #%d", subject.Type, subject.ID)
		choices := d.Users
		if subject.Type == "cohort" {
			choices = d.Cohorts
		}
		for _, choice := range choices {
			if choice.ID == subject.ID {
				subject = choice
				break
			}
		}
		d.Grants = append(d.Grants, subject)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return d, err
	}
	return d, tx.Commit()
}

func (s *Store) changeAppGrant(actor int64, clientID, subjectType, subjectID string, grant bool) error {
	id, err := strconv.ParseInt(subjectID, 10, 64)
	if err != nil || id <= 0 || (subjectType != "user" && subjectType != "cohort") {
		return invalid("select a valid person or cohort")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Acquire the write lock before checking the polymorphic subject.
	result, err := tx.Exec(`UPDATE clients SET id = id WHERE id = ?`, clientID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	var label string
	if subjectType == "user" {
		err = tx.QueryRow(`SELECT name || ' <' || email || '>' FROM users WHERE id = ?`, id).Scan(&label)
	} else {
		err = tx.QueryRow(`SELECT o.name || ' / ' || c.name FROM cohorts c JOIN orgs o ON o.id = c.org_id WHERE c.id = ?`, id).Scan(&label)
	}
	if errors.Is(err, sql.ErrNoRows) {
		if grant {
			return invalid("the selected person or cohort does not exist")
		}
		label = fmt.Sprintf("Deleted %s #%d", subjectType, id)
	} else if err != nil {
		return err
	}
	if grant {
		_, err = tx.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, ?, ?)`, clientID, subjectType, id)
		if isUnique(err) {
			return ErrConflict
		}
	} else {
		result, err = tx.Exec(`DELETE FROM app_grants WHERE client_id = ? AND subject_type = ? AND subject_id = ?`, clientID, subjectType, id)
		if err == nil {
			n, err = result.RowsAffected()
			if err == nil && n == 0 {
				return invalid("that grant does not exist")
			}
		}
	}
	if err != nil {
		return err
	}
	action := "app_access_revoked"
	if grant {
		action = "app_access_granted"
	}
	if err = recordAuditWithDetailAt(tx, &actor, action, "client", clientID,
		fmt.Sprintf("%s #%d: %s", subjectType, id, label), s.now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}
