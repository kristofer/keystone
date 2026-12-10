package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Development seeding: KEYSTONE_SEED_FILE names a JSON file of orgs, cohorts,
// people and apps (with fixed client IDs and secrets) that is loaded once,
// into an empty database, so Horizon, Scaena and other apps can run against a
// real local Keystone. See dev/seed.json.

type seedFile struct {
	Orgs   []seedOrg    `json:"orgs"`
	People []seedPerson `json:"people"`
	Apps   []seedApp    `json:"apps"`
}

type seedOrg struct {
	Slug         string       `json:"slug"`
	Name         string       `json:"name"`
	Cohorts      []seedCohort `json:"cohorts"`
	SignupCohort string       `json:"signup_cohort"` // cohort slug; public sign-up on
}

type seedCohort struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type seedPerson struct {
	Email       string           `json:"email"`
	Name        string           `json:"name"`
	Password    string           `json:"password"`
	SuperAdmin  bool             `json:"super_admin"`
	GitHub      string           `json:"github"`
	GitHubID    int64            `json:"github_id"`
	Memberships []seedMembership `json:"memberships"`
	OrgAdminOf  []string         `json:"org_admin_of"`
}

type seedMembership struct {
	Cohort string `json:"cohort"` // org/cohort
	Role   string `json:"role"`
}

type seedApp struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	Secret         string      `json:"secret"` // empty = public app
	HomeURL        string      `json:"home_url"`
	Description    string      `json:"description"`
	RedirectURIs   []string    `json:"redirect_uris"`
	PostLogoutURIs []string    `json:"post_logout_uris"`
	APIScopes      []string    `json:"api_scopes"`
	Grants         []seedGrant `json:"grants"`
}

type seedGrant struct {
	Cohort string `json:"cohort"` // org/cohort
	Person string `json:"person"` // email
}

// loopbackIssuer reports whether the issuer is a local development address.
func loopbackIssuer(issuer string) bool {
	u, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return strings.HasSuffix(u.Hostname(), ".localhost")
}

// seedFromFile loads path into an empty database and reports whether it did.
// A non-empty database is left alone. Seeding refuses a non-loopback issuer
// unless KEYSTONE_SEED_ALLOW_REMOTE=1, so dev secrets don't reach production.
func seedFromFile(store *Store, path, issuer string) (bool, error) {
	if !loopbackIssuer(issuer) && os.Getenv("KEYSTONE_SEED_ALLOW_REMOTE") != "1" {
		return false, fmt.Errorf("refusing to seed %s for non-local issuer %s; set KEYSTONE_SEED_ALLOW_REMOTE=1 to override", path, issuer)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var f seedFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return false, fmt.Errorf("read seed file: %w", err)
	}

	tx, err := store.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var existing int
	if err := tx.QueryRow(`SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM orgs) + (SELECT COUNT(*) FROM clients)`).Scan(&existing); err != nil {
		return false, err
	}
	if existing > 0 {
		return false, nil
	}
	now := store.now().Unix()

	cohortIDs := map[string]int64{} // org/cohort -> id
	orgIDs := map[string]int64{}
	for _, o := range f.Orgs {
		if err := validSlug(o.Slug); err != nil {
			return false, fmt.Errorf("org %q: %w", o.Slug, err)
		}
		name, err := validName(o.Name)
		if err != nil {
			return false, fmt.Errorf("org %q: %w", o.Slug, err)
		}
		res, err := tx.Exec(`INSERT INTO orgs (slug, name, created_at) VALUES (?, ?, ?)`, o.Slug, name, now)
		if err != nil {
			return false, fmt.Errorf("org %q: %w", o.Slug, err)
		}
		orgID, _ := res.LastInsertId()
		orgIDs[o.Slug] = orgID
		for _, c := range o.Cohorts {
			if err := validSlug(c.Slug); err != nil {
				return false, fmt.Errorf("cohort %s/%s: %w", o.Slug, c.Slug, err)
			}
			cname, err := validName(c.Name)
			if err != nil {
				return false, fmt.Errorf("cohort %s/%s: %w", o.Slug, c.Slug, err)
			}
			res, err := tx.Exec(`INSERT INTO cohorts (org_id, slug, name, created_at) VALUES (?, ?, ?, ?)`, orgID, c.Slug, cname, now)
			if err != nil {
				return false, fmt.Errorf("cohort %s/%s: %w", o.Slug, c.Slug, err)
			}
			cohortIDs[o.Slug+"/"+c.Slug], _ = res.LastInsertId()
		}
		if o.SignupCohort != "" {
			id, ok := cohortIDs[o.Slug+"/"+o.SignupCohort]
			if !ok {
				return false, fmt.Errorf("org %q: unknown signup_cohort %q", o.Slug, o.SignupCohort)
			}
			if _, err := tx.Exec(`UPDATE orgs SET signup_cohort_id = ? WHERE id = ?`, id, orgID); err != nil {
				return false, err
			}
		}
	}

	userIDs := map[string]int64{}
	for _, p := range f.People {
		email, err := normalizeEmail(p.Email)
		if err != nil {
			return false, fmt.Errorf("person %q: %w", p.Email, err)
		}
		name, err := validName(p.Name)
		if err != nil {
			return false, fmt.Errorf("person %q: %w", email, err)
		}
		hash := ""
		if p.Password != "" || p.GitHubID == 0 {
			if hash, err = hashPassword(p.Password); err != nil {
				return false, fmt.Errorf("person %q: %w", email, err)
			}
		}
		var githubID any
		if n, ok := store.testGitHub.number(p.GitHub); ok && p.GitHubID == 0 {
			p.GitHub, githubID = store.testGitHub.login(n), -n // test identity (KEYSTONE_FAKE_GH)
		} else if p.GitHubID > 0 {
			if !validGitHubLogin(p.GitHub) {
				return false, fmt.Errorf("person %q: github login %q is invalid", email, p.GitHub)
			}
			githubID = p.GitHubID
		} else if p.GitHub != "" {
			return false, fmt.Errorf("person %q: github needs github_id, or a test identity with KEYSTONE_FAKE_GH=on", email)
		}
		res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status,
			login_history_known, email_verified_at, github, github_id) VALUES (?, ?, ?, ?, ?, 'active', 1, ?, ?, ?)`,
			email, name, hash, p.SuperAdmin, now, now, p.GitHub, githubID)
		if err != nil {
			return false, fmt.Errorf("person %q: %w", email, err)
		}
		uid, _ := res.LastInsertId()
		userIDs[email] = uid
		for _, m := range p.Memberships {
			cid, ok := cohortIDs[m.Cohort]
			if !ok {
				return false, fmt.Errorf("person %q: unknown cohort %q", email, m.Cohort)
			}
			if _, _, err := setMemberTx(tx, cid, uid, m.Role); err != nil {
				return false, fmt.Errorf("person %q in %s: %w", email, m.Cohort, err)
			}
		}
		for _, slug := range p.OrgAdminOf {
			oid, ok := orgIDs[slug]
			if !ok {
				return false, fmt.Errorf("person %q: unknown org %q", email, slug)
			}
			if _, err := tx.Exec(`INSERT INTO org_admins (org_id, user_id) VALUES (?, ?)`, oid, uid); err != nil {
				return false, err
			}
		}
	}

	for _, a := range f.Apps {
		if a.ID == "" || len(a.ID) > 64 || strings.ContainsAny(a.ID, " /\t\n") {
			return false, fmt.Errorf("app %q: id must be 1-64 characters without spaces or slashes", a.ID)
		}
		name, uris, homeURL, description, err := appValues(a.Name, strings.Join(a.RedirectURIs, "\n"), a.HomeURL, a.Description)
		if err != nil {
			return false, fmt.Errorf("app %q: %w", a.ID, err)
		}
		logoutURIs, err := parsePostLogoutURIs(strings.Join(a.PostLogoutURIs, "\n"))
		if err != nil {
			return false, fmt.Errorf("app %q: %w", a.ID, err)
		}
		secretHash := ""
		if a.Secret != "" {
			if len(a.Secret) < 12 {
				return false, fmt.Errorf("app %q: secret must be at least 12 characters", a.ID)
			}
			secretHash = hashToken(a.Secret)
		}
		if _, err := tx.Exec(`INSERT INTO clients (id, name, secret_hash, redirect_uris, home_url, description, post_logout_uris, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, a.ID, name, secretHash, strings.Join(uris, "\n"), homeURL, description,
			strings.Join(logoutURIs, "\n"), now); err != nil {
			return false, fmt.Errorf("app %q: %w", a.ID, err)
		}
		for _, sc := range a.APIScopes {
			if _, ok := lookupAPIScope(sc); !ok {
				return false, fmt.Errorf("app %q: unknown API scope %q", a.ID, sc)
			}
			if secretHash == "" {
				return false, fmt.Errorf("app %q: only apps with a secret can hold API scopes", a.ID)
			}
			if _, err := tx.Exec(`INSERT INTO client_api_scopes (client_id, scope) VALUES (?, ?)`, a.ID, sc); err != nil {
				return false, err
			}
		}
		for _, g := range a.Grants {
			subjectType, subjectID, ok := "", int64(0), false
			switch {
			case g.Cohort != "" && g.Person == "":
				subjectType = "cohort"
				subjectID, ok = cohortIDs[g.Cohort]
			case g.Person != "" && g.Cohort == "":
				subjectType = "user"
				email, _ := normalizeEmail(g.Person)
				subjectID, ok = userIDs[email]
			}
			if !ok {
				return false, fmt.Errorf("app %q: each grant names one known cohort or person", a.ID)
			}
			if _, err := tx.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, ?, ?)`, a.ID, subjectType, subjectID); err != nil {
				return false, err
			}
		}
	}
	if err := recordAuditWithDetailAt(tx, nil, "database_seeded", "seed", filepath.Base(path),
		fmt.Sprintf("%d orgs, %d people, %d apps", len(f.Orgs), len(f.People), len(f.Apps)), now); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
