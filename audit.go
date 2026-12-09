package main

import (
	"database/sql"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// AuditEvent records a user-visible administrative action.
type AuditEvent struct {
	ID          int64
	CreatedAt   time.Time
	ActorUserID *int64
	ActorName   string
	ActorEmail  string
	Action      string
	TargetType  string
	TargetID    string
	Detail      string
}

// RecordAudit stores an audit event. Pass nil for actions without a user actor.
func (s *Store) RecordAudit(actorUserID *int64, action, targetType, targetID string) error {
	return s.RecordAuditWithDetail(actorUserID, action, targetType, targetID, "")
}

// RecordAuditWithDetail stores an event with sanitized, non-secret context.
func (s *Store) RecordAuditWithDetail(actorUserID *int64, action, targetType, targetID, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := recordAuditWithDetailAt(tx, actorUserID, action, targetType, targetID, detail, s.now().Unix()); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// recordAudit adds an audit event to an existing mutation transaction.
func recordAudit(tx *sql.Tx, actorUserID *int64, action, targetType, targetID string) error {
	return recordAuditWithDetail(tx, actorUserID, action, targetType, targetID, "")
}

// recordAuditWithDetail adds an event with sanitized, non-secret context to an
// existing mutation transaction.
func recordAuditWithDetail(tx *sql.Tx, actorUserID *int64, action, targetType, targetID, detail string) error {
	return recordAuditWithDetailAt(tx, actorUserID, action, targetType, targetID, detail, time.Now().Unix())
}

func recordAuditWithDetailAt(tx *sql.Tx, actorUserID *int64, action, targetType, targetID, detail string, at int64) error {
	_, err := tx.Exec(`INSERT INTO audit_log
		(actor_user_id, action, target_type, target_id, detail, at) VALUES (?, ?, ?, ?, ?, ?)`,
		actorUserID, action, targetType, targetID, sanitizeAuditDetail(detail), at)
	return err
}

func (s *Store) addUserAudit(actor, userID int64, action string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := recordAudit(tx, &actor, action, "user", strconv.FormatInt(userID, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) addAudit(actor int64, action, targetType, targetID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := recordAudit(tx, &actor, action, targetType, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

func sanitizeAuditDetail(detail string) string {
	detail = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, detail)
	detail = strings.TrimSpace(detail)
	runes := []rune(detail)
	if len(runes) > 500 {
		detail = string(runes[:500])
	}
	return detail
}

// ListAuditEvents returns recent events with the newest event first.
func (s *Store) ListAuditEvents(limit int) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 100 {
		limit = 100
	}
	return s.listAuditEvents(limit, 0)
}

// ListAuditEventsPage returns up to 100 events for a one-based page and
// whether an older page exists.
func (s *Store) ListAuditEventsPage(page int) ([]AuditEvent, bool, error) {
	if page < 1 {
		page = 1
	}
	if page > 1_000_000 {
		page = 1_000_000
	}
	const pageSize = 100
	events, err := s.listAuditEvents(pageSize+1, (page-1)*pageSize)
	if err != nil {
		return nil, false, err
	}
	hasNext := len(events) > pageSize
	if hasNext {
		events = events[:pageSize]
	}
	return events, hasNext, nil
}

func (s *Store) listAuditEvents(limit, offset int) ([]AuditEvent, error) {
	return s.listFilteredAuditEvents(limit, offset, "", "", "", "")
}

func (s *Store) listFilteredAuditEvents(limit, offset int, person, cohort, app, action string) ([]AuditEvent, error) {
	query := `SELECT a.id, a.at, a.actor_user_id,
		COALESCE(u.name, ''), COALESCE(u.email, ''), a.action, a.target_type, a.target_id, a.detail
		FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id
		WHERE 1=1`
	var args []any
	if person != "" {
		query += ` AND (a.actor_user_id = ? OR (a.target_type = 'user' AND a.target_id = ?) OR
			(a.target_type = 'cohort_member' AND substr(a.target_id, instr(a.target_id, ':') + 1) = ?) OR
			(a.target_type = 'client' AND instr(a.detail, ?) = 1))`
		args = append(args, person, person, person, "user #"+person+":")
	}
	if cohort != "" {
		query += ` AND ((a.target_type = 'cohort' AND a.target_id = ?) OR
			(a.target_type = 'cohort_member' AND substr(a.target_id, 1, instr(a.target_id, ':') - 1) = ?) OR
			(a.target_type = 'client' AND instr(a.detail, ?) = 1))`
		args = append(args, cohort, cohort, "cohort #"+cohort+":")
	}
	if app != "" {
		query += ` AND a.target_type = 'client' AND a.target_id = ?`
		args = append(args, app)
	}
	if action != "" {
		query += ` AND a.action = ?`
		args = append(args, action)
	}
	query += ` ORDER BY a.at DESC, a.id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []AuditEvent
	for rows.Next() {
		var event AuditEvent
		var at int64
		var actorID sql.NullInt64
		if err := rows.Scan(&event.ID, &at, &actorID, &event.ActorName, &event.ActorEmail,
			&event.Action, &event.TargetType, &event.TargetID, &event.Detail); err != nil {
			return nil, err
		}
		event.CreatedAt = time.Unix(at, 0).UTC()
		if actorID.Valid {
			id := actorID.Int64
			event.ActorUserID = &id
		}
		events = append(events, event)
	}
	return events, rows.Err()
}
