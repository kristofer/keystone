package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type peopleQuery struct {
	Search    string
	Status    string
	Org       string
	Cohort    string
	App       string
	AppAccess string
	Profile   string
	SignIn    string
	Sort      string
	Direction string
}

type peopleListRow struct {
	User      User
	Cohorts   string
	LastLogin string
}

type peopleCohortOption struct {
	ID      int64
	OrgName string
	Name    string
}

type peopleSortLink struct {
	Label string
	URL   string
	Sort  string
	Arrow string
}

type peoplePageData struct {
	PeopleUX  bool
	Rows      []peopleListRow
	Total     int
	Query     peopleQuery
	Orgs      []Org
	Cohorts   []peopleCohortOption
	Apps      []App
	SortLinks []peopleSortLink
}

type personCohort struct {
	Membership
	Inherited bool
	Direct    bool
}

type personAppAccess struct {
	App
	Allowed bool
	Direct  bool
	Reason  string
}

var peopleSortColumns = []struct {
	key, label string
}{
	{"name", "Name"},
	{"email", "Email"},
	{"github", "GitHub"},
	{"cohorts", "Cohorts"},
	{"status", "Status"},
	{"last_login", "Last sign-in"},
}

func (s *Store) personOverview(userID int64, orgAdmins []Org) ([]personCohort, []personAppAccess, []AuditEvent, error) {
	memberships, err := s.Memberships(userID)
	if err != nil {
		return nil, nil, nil, err
	}
	adminOrgIDs := make(map[int64]bool, len(orgAdmins))
	for _, org := range orgAdmins {
		adminOrgIDs[org.ID] = true
	}
	cohorts := make([]personCohort, 0, len(memberships))
	seenCohorts := make(map[int64]bool, len(memberships))
	for _, membership := range memberships {
		seenCohorts[membership.ID] = true
		inherited := adminOrgIDs[membership.OrgID] && membership.Role != RoleInstructor
		if adminOrgIDs[membership.OrgID] {
			membership.Role = RoleInstructor
		}
		cohorts = append(cohorts, personCohort{Membership: membership, Inherited: inherited, Direct: true})
	}
	for _, org := range orgAdmins {
		rows, err := s.db.Query(`SELECT `+cohortCols+`, c.archived_at IS NOT NULL
			FROM cohorts c JOIN orgs o ON o.id = c.org_id WHERE c.org_id = ?`, org.ID)
		if err != nil {
			return nil, nil, nil, err
		}
		for rows.Next() {
			var archived bool
			cohort, err := scanCohort(rows, &archived)
			if err != nil {
				rows.Close()
				return nil, nil, nil, err
			}
			if !seenCohorts[cohort.ID] {
				seenCohorts[cohort.ID] = true
				cohorts = append(cohorts, personCohort{
					Membership: Membership{Cohort: cohort, Role: RoleInstructor, Archived: archived},
					Inherited:  true,
				})
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, nil, nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, nil, nil, err
		}
	}
	sort.Slice(cohorts, func(i, j int) bool {
		if cohorts[i].OrgSlug != cohorts[j].OrgSlug {
			return cohorts[i].OrgSlug < cohorts[j].OrgSlug
		}
		return cohorts[i].Slug < cohorts[j].Slug
	})

	apps, err := s.listApps()
	if err != nil {
		return nil, nil, nil, err
	}
	access := make([]personAppAccess, 0, len(apps))
	for _, app := range apps {
		allowed, reason, err := s.checkAppAccess(s.db, userID, app.ID)
		if err != nil {
			return nil, nil, nil, err
		}
		var direct bool
		if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM app_grants
			WHERE client_id = ? AND subject_type = 'user' AND subject_id = ?)`, app.ID, userID).Scan(&direct); err != nil {
			return nil, nil, nil, err
		}
		access = append(access, personAppAccess{App: app, Allowed: allowed, Direct: direct, Reason: reason})
	}

	rows, err := s.db.Query(`SELECT a.id, a.at, a.actor_user_id,
		COALESCE(u.name, ''), COALESCE(u.email, ''), a.action, a.target_type, a.target_id, a.detail
		FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id
		WHERE (a.target_type = 'user' AND a.target_id = ?)
		   OR (a.action = 'app_access_denied' AND a.actor_user_id = ?)
		   OR (a.target_type IN ('cohort_member', 'org_admin') AND a.target_id LIKE '%:' || ?)
		   OR (a.action IN ('app_access_granted', 'app_access_revoked')
		       AND a.detail LIKE 'user #' || ? || ':%')
		ORDER BY a.at DESC, a.id DESC LIMIT 20`, strconv.FormatInt(userID, 10), userID,
		strconv.FormatInt(userID, 10), strconv.FormatInt(userID, 10))
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	activity := make([]AuditEvent, 0, 20)
	for rows.Next() {
		var event AuditEvent
		var at int64
		if err := rows.Scan(&event.ID, &at, &event.ActorUserID, &event.ActorName, &event.ActorEmail,
			&event.Action, &event.TargetType, &event.TargetID, &event.Detail); err != nil {
			return nil, nil, nil, err
		}
		event.CreatedAt = time.Unix(at, 0).UTC()
		activity = append(activity, event)
	}
	return cohorts, access, activity, rows.Err()
}

func (s *Store) peoplePageData(r *http.Request) (peoplePageData, error) {
	q := peopleQuery{
		Search:    strings.TrimSpace(r.URL.Query().Get("q")),
		Status:    r.URL.Query().Get("status"),
		Org:       r.URL.Query().Get("org"),
		Cohort:    r.URL.Query().Get("cohort"),
		App:       r.URL.Query().Get("app"),
		AppAccess: r.URL.Query().Get("app_access"),
		Profile:   r.URL.Query().Get("profile"),
		SignIn:    r.URL.Query().Get("sign_in"),
		Sort:      r.URL.Query().Get("sort"),
		Direction: strings.ToLower(r.URL.Query().Get("direction")),
	}
	if len(q.Search) > 200 {
		q.Search = q.Search[:200]
	}
	if q.Status != "" && q.Status != "active" && q.Status != "invited" && q.Status != "disabled" {
		q.Status = ""
	}
	if q.AppAccess != "has" && q.AppAccess != "none" {
		q.AppAccess = ""
	}
	if q.Profile != "incomplete" {
		q.Profile = ""
	}
	if q.SignIn != "never" {
		q.SignIn = ""
	}
	if q.Sort != "name" && q.Sort != "email" && q.Sort != "github" && q.Sort != "cohorts" &&
		q.Sort != "status" && q.Sort != "last_login" {
		q.Sort = "name"
	}
	if q.Direction != "desc" {
		q.Direction = "asc"
	}

	orgs, err := s.ListOrgs()
	if err != nil {
		return peoplePageData{}, err
	}
	apps, err := s.listApps()
	if err != nil {
		return peoplePageData{}, err
	}
	cohortRows, err := s.db.Query(`SELECT c.id, o.name, c.name FROM cohorts c
		JOIN orgs o ON o.id = c.org_id ORDER BY o.name, c.name`)
	if err != nil {
		return peoplePageData{}, err
	}
	cohorts := make([]peopleCohortOption, 0)
	for cohortRows.Next() {
		var option peopleCohortOption
		if err := cohortRows.Scan(&option.ID, &option.OrgName, &option.Name); err != nil {
			cohortRows.Close()
			return peoplePageData{}, err
		}
		cohorts = append(cohorts, option)
	}
	if err := cohortRows.Err(); err != nil {
		cohortRows.Close()
		return peoplePageData{}, err
	}
	cohortRows.Close()

	if q.Org != "" {
		if _, err := strconv.ParseInt(q.Org, 10, 64); err != nil || !hasOrg(orgs, q.Org) {
			q.Org = ""
		}
	}
	if q.Cohort != "" && !hasCohort(cohorts, q.Cohort) {
		q.Cohort = ""
	}
	if q.App != "" && !hasApp(apps, q.App) {
		q.App = ""
	}

	conditions := []string{"1 = 1"}
	args := []any{}
	if q.Search != "" {
		conditions = append(conditions, `(instr(lower(u.name), lower(?)) > 0 OR
			instr(lower(u.email), lower(?)) > 0 OR instr(lower(u.github), lower(?)) > 0)`)
		args = append(args, q.Search, q.Search, q.Search)
	}
	if q.Status != "" {
		conditions = append(conditions, "u.status = ?")
		args = append(args, q.Status)
	}
	if q.Org != "" {
		conditions = append(conditions, `EXISTS (
			SELECT 1 FROM org_admins oa WHERE oa.user_id = u.id AND oa.org_id = ?
			UNION ALL
			SELECT 1 FROM cohort_members cm JOIN cohorts c ON c.id = cm.cohort_id
			WHERE cm.user_id = u.id AND c.org_id = ?)`)
		args = append(args, q.Org, q.Org)
	}
	if q.Cohort != "" {
		conditions = append(conditions, `EXISTS (SELECT 1 FROM cohort_members cm
			WHERE cm.user_id = u.id AND cm.cohort_id = ?)`)
		args = append(args, q.Cohort)
	}
	if q.Profile == "incomplete" {
		cond, condArgs := s.testGitHub.incompleteSQL("u")
		conditions = append(conditions, cond)
		args = append(args, condArgs...)
	}
	if q.SignIn == "never" {
		conditions = append(conditions, "(u.last_login_at IS NULL AND u.login_history_known = 1)")
	}

	orderBy := map[string]string{
		"name":   "u.name COLLATE NOCASE",
		"email":  "u.email COLLATE NOCASE",
		"github": "u.github COLLATE NOCASE",
		"cohorts": `(SELECT group_concat(o.name || ' / ' || c.name, ', ')
			FROM cohort_members cm JOIN cohorts c ON c.id = cm.cohort_id
			JOIN orgs o ON o.id = c.org_id WHERE cm.user_id = u.id)`,
		"status":     "u.status",
		"last_login": "COALESCE(u.last_login_at, 0)",
	}
	direction := strings.ToUpper(q.Direction)
	rows, err := s.db.Query(`SELECT `+qualifiedUserCols("u")+` FROM users u
		WHERE `+strings.Join(conditions, " AND ")+` ORDER BY `+orderBy[q.Sort]+` `+direction+`, u.email COLLATE NOCASE`, args...)
	if err != nil {
		return peoplePageData{}, err
	}
	users := make([]User, 0)
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return peoplePageData{}, err
		}
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return peoplePageData{}, err
	}
	if err := rows.Close(); err != nil {
		return peoplePageData{}, err
	}
	list := make([]peopleListRow, 0, len(users))
	for _, user := range users {
		memberships, err := s.Memberships(user.ID)
		if err != nil {
			return peoplePageData{}, err
		}
		cohortNames := make([]string, 0, len(memberships))
		for _, membership := range memberships {
			role := membership.Role
			if isOrgAdmin(s.db, membership.OrgID, user.ID) {
				role = RoleInstructor
			}
			name := membership.OrgName + " / " + membership.Name + " (" + role + ")"
			if membership.Archived {
				name += " (archived)"
			}
			cohortNames = append(cohortNames, name)
		}
		lastLogin := "Never"
		if user.LastLoginAt != nil {
			lastLogin = time.Unix(*user.LastLoginAt, 0).UTC().Format("2006-01-02 15:04 UTC")
		} else if !user.LoginHistoryKnown {
			lastLogin = "Unknown"
		}
		list = append(list, peopleListRow{User: user, Cohorts: strings.Join(cohortNames, ", "), LastLogin: lastLogin})
	}
	if err := rows.Err(); err != nil {
		return peoplePageData{}, err
	}
	if q.AppAccess != "" {
		filtered := list[:0]
		for _, item := range list {
			candidates := apps
			if q.App != "" {
				for _, app := range apps {
					if app.ID == q.App {
						candidates = []App{app}
						break
					}
				}
			}
			hasAccess := false
			for _, app := range candidates {
				allowed, _, err := s.checkAppAccess(s.db, item.User.ID, app.ID)
				if err != nil {
					return peoplePageData{}, err
				}
				hasAccess = hasAccess || allowed
			}
			if (q.AppAccess == "has" && hasAccess) || (q.AppAccess == "none" && !hasAccess) {
				filtered = append(filtered, item)
			}
		}
		list = filtered
	}

	d := peoplePageData{PeopleUX: true, Rows: list, Total: len(list), Query: q, Orgs: orgs, Cohorts: cohorts, Apps: apps}
	d.SortLinks = makePeopleSortLinks(q)
	return d, nil
}

func hasOrg(orgs []Org, id string) bool {
	for _, org := range orgs {
		if strconv.FormatInt(org.ID, 10) == id {
			return true
		}
	}
	return false
}

func hasCohort(cohorts []peopleCohortOption, id string) bool {
	for _, cohort := range cohorts {
		if strconv.FormatInt(cohort.ID, 10) == id {
			return true
		}
	}
	return false
}

func hasApp(apps []App, id string) bool {
	for _, app := range apps {
		if app.ID == id {
			return true
		}
	}
	return false
}

func isOrgAdmin(q interface {
	QueryRow(string, ...any) *sql.Row
}, orgID, userID int64) bool {
	var exists bool
	return q.QueryRow(`SELECT EXISTS (SELECT 1 FROM org_admins WHERE org_id = ? AND user_id = ?)`,
		orgID, userID).Scan(&exists) == nil && exists
}

func makePeopleSortLinks(q peopleQuery) []peopleSortLink {
	links := make([]peopleSortLink, 0, len(peopleSortColumns))
	for _, column := range peopleSortColumns {
		direction := "asc"
		arrow := ""
		if q.Sort == column.key {
			if q.Direction == "asc" {
				direction, arrow = "desc", " ↑"
			} else {
				arrow = " ↓"
			}
		}
		values := url.Values{}
		values.Set("q", q.Search)
		values.Set("status", q.Status)
		values.Set("org", q.Org)
		values.Set("cohort", q.Cohort)
		values.Set("app", q.App)
		values.Set("app_access", q.AppAccess)
		values.Set("profile", q.Profile)
		values.Set("sign_in", q.SignIn)
		values.Set("sort", column.key)
		values.Set("direction", direction)
		links = append(links, peopleSortLink{Label: column.label, Sort: column.key, URL: "/admin/users?" + values.Encode(), Arrow: arrow})
	}
	return links
}

func (s *Server) showPeople(w http.ResponseWriter, r *http.Request, status int, actor User, sess Session, msg string) {
	d, err := s.store.peoplePageData(r)
	if err != nil {
		status, msg = userMessage(err)
		d = peoplePageData{PeopleUX: true, Rows: []peopleListRow{}}
	}
	if isHTMX(r) {
		s.execute(w, status, "users.html", "people-results", d)
		return
	}
	p := newPage("People", actor, sess, d)
	p.Error = msg
	s.render(w, status, "users.html", p)
}

func (s *Store) availablePersonCohorts(userID int64) ([]Cohort, error) {
	rows, err := s.db.Query(`SELECT `+cohortCols+` FROM cohorts c JOIN orgs o ON o.id = c.org_id
		WHERE c.archived_at IS NULL AND NOT EXISTS (
			SELECT 1 FROM cohort_members m WHERE m.cohort_id = c.id AND m.user_id = ?)
		ORDER BY o.name, c.name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cohorts := make([]Cohort, 0)
	for rows.Next() {
		cohort, err := scanCohort(rows)
		if err != nil {
			return nil, err
		}
		cohorts = append(cohorts, cohort)
	}
	return cohorts, rows.Err()
}

func (s *Store) setUserSuperAdmin(actor, userID int64, enabled bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current bool
	var status string
	if err := tx.QueryRow(`SELECT super_admin, status FROM users WHERE id = ?`, userID).Scan(&current, &status); err != nil {
		return notFound(err)
	}
	if current == enabled {
		return tx.Commit()
	}
	if !enabled && current && status == "active" {
		var activeAdmins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE super_admin = 1 AND status = 'active'`).Scan(&activeAdmins); err != nil {
			return err
		}
		if activeAdmins <= 1 {
			return invalid("at least one active super admin must remain")
		}
	}
	if _, err := tx.Exec(`UPDATE users SET super_admin = ? WHERE id = ?`, enabled, userID); err != nil {
		return err
	}
	action := "user_super_admin_removed"
	if enabled {
		action = "user_super_admin_added"
	}
	if err := recordAudit(tx, &actor, action, "user", strconv.FormatInt(userID, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) signOutUserEverywhere(actor, userID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRow(`SELECT 1 FROM users WHERE id = ?`, userID).Scan(&exists); err != nil {
		return notFound(err)
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, table := range []string{"tokens", "auth_codes"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, userID); err != nil {
			return err
		}
	}
	if err := recordAudit(tx, &actor, "user_signed_out_everywhere", "user", strconv.FormatInt(userID, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) addPersonToCohort(actor, userID, cohortID int64, role string) error {
	if err := validRole(role); err != nil {
		return err
	}
	cohort, err := s.CohortByID(cohortID)
	if err != nil {
		return err
	}
	var archived bool
	if err := s.db.QueryRow(`SELECT archived_at IS NOT NULL FROM cohorts WHERE id = ?`, cohortID).Scan(&archived); err != nil {
		return notFound(err)
	}
	if archived {
		return invalid("archived cohorts are read-only")
	}
	return s.SetMemberWithAudit(actor, cohortID, userID, role,
		fmt.Sprintf("Added to %s as %s", cohort.Name, role))
}

func (s *Store) removePersonFromCohort(actor, userID, cohortID int64) error {
	cohort, err := s.CohortByID(cohortID)
	if err != nil {
		return err
	}
	var archived bool
	if err := s.db.QueryRow(`SELECT archived_at IS NOT NULL FROM cohorts WHERE id = ?`, cohortID).Scan(&archived); err != nil {
		return notFound(err)
	}
	if archived {
		return invalid("archived cohorts are read-only")
	}
	return s.RemoveMemberWithAudit(actor, cohortID, userID, "Removed from "+cohort.Name)
}

func (s *Server) personActionResult(w http.ResponseWriter, r *http.Request, actor User, sess Session, userID int64, err error) {
	if err == nil && isHTMX(r) {
		d, loadErr := s.managedUser(userID, sess)
		if loadErr == nil {
			s.execute(w, http.StatusOK, "user_detail.html", "user-details", d)
			return
		}
		err = loadErr
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Person or cohort not found.")
		return
	}
	s.formResult(w, r, err, func(status int, msg string) {
		s.showUser(w, r, status, actor, sess, msg)
	}, "", "", nil, "/admin/users/"+strconv.FormatInt(userID, 10))
}

func (s *Server) handleAddPersonCohort(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	userID, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Person not found.")
		return
	}
	cohortID, err := strconv.ParseInt(r.PostFormValue("cohort_id"), 10, 64)
	if err != nil || cohortID < 1 {
		err = invalid("select a cohort")
	} else {
		err = s.store.addPersonToCohort(actor.ID, userID, cohortID, r.PostFormValue("role"))
	}
	s.personActionResult(w, r, actor, sess, userID, err)
}

func (s *Server) handleRemovePersonCohort(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	userID, userOK := pathID(r, "id")
	cohortID, cohortOK := pathID(r, "cohortID")
	if !userOK || !cohortOK {
		s.renderError(w, r, http.StatusNotFound, "Person or cohort not found.")
		return
	}
	s.personActionResult(w, r, actor, sess, userID, s.store.removePersonFromCohort(actor.ID, userID, cohortID))
}

func (s *Server) handleSignOutPersonEverywhere(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	userID, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Person not found.")
		return
	}
	err := s.store.signOutUserEverywhere(actor.ID, userID)
	if err == nil && userID == actor.ID {
		s.setSessionCookie(w, "", -1)
		if isHTMX(r) {
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusOK)
		} else {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return
	}
	s.personActionResult(w, r, actor, sess, userID, err)
}

func (s *Server) handleSetPersonSuperAdmin(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	userID, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Person not found.")
		return
	}
	value := r.PostFormValue("enabled")
	enabled := value == "true" || value == "on"
	s.personActionResult(w, r, actor, sess, userID, s.store.setUserSuperAdmin(actor.ID, userID, enabled))
}
