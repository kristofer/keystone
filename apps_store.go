package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
)

type App struct {
	Client
	HomeURL     string
	Description string
	Disabled    bool
	APIScopes   []string // API scopes the app may request with client_credentials
	// PostLogoutURIs are where Keystone may send people after signing them
	// out at the app's request (exact match).
	PostLogoutURIs []string
}

func (a App) PostLogoutText() string { return strings.Join(a.PostLogoutURIs, "\n") }

// HasPostLogoutURI reports whether uri is registered exactly.
func (a App) HasPostLogoutURI(uri string) bool { return slices.Contains(a.PostLogoutURIs, uri) }

// parsePostLogoutURIs validates an optional, whitespace-separated list.
func parsePostLogoutURIs(raw string) ([]string, error) {
	var out []string
	for _, line := range strings.Fields(raw) {
		if err := validRedirectURI(line); err != nil {
			return nil, invalid("post-sign-out URI %q must be https (or http on localhost) without a fragment", line)
		}
		if !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	return out, nil
}

// HasAPIScope reports whether the app may request the named API scope.
func (a App) HasAPIScope(name string) bool { return slices.Contains(a.APIScopes, name) }

func (a App) RedirectText() string { return strings.Join(a.RedirectURIs, "\n") }

func appValues(name, redirects, homeURL, description string) (string, []string, string, string, error) {
	name, err := validName(name)
	if err != nil {
		return "", nil, "", "", err
	}
	uris, err := parseRedirectURIs(redirects)
	if err != nil {
		return "", nil, "", "", err
	}
	homeURL = strings.TrimSpace(homeURL)
	if homeURL != "" {
		u, err := url.Parse(homeURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return "", nil, "", "", invalid("home URL must be an absolute http(s) URL without credentials")
		}
	}
	description = strings.TrimSpace(description)
	if len(description) > 2000 {
		return "", nil, "", "", invalid("description must be at most 2000 characters")
	}
	return name, uris, homeURL, description, nil
}

func scanApp(row interface{ Scan(...any) error }) (App, error) {
	var app App
	var uris string
	var disabled sql.NullInt64
	var postLogout string
	if err := row.Scan(&app.ID, &app.Name, &app.SecretHash, &uris, &app.HomeURL, &app.Description, &disabled, &postLogout); err != nil {
		return App{}, notFound(err)
	}
	app.RedirectURIs = strings.Split(uris, "\n")
	app.PostLogoutURIs = strings.Fields(postLogout)
	app.Disabled = disabled.Valid
	return app, nil
}

const appColumns = `id, name, secret_hash, redirect_uris, home_url, description, disabled_at, post_logout_uris`

func (s *Store) appByID(id string) (App, error) {
	app, err := scanApp(s.db.QueryRow(`SELECT `+appColumns+` FROM clients WHERE id = ?`, id))
	if err != nil {
		return App{}, err
	}
	app.APIScopes, err = s.appAPIScopes(id)
	return app, err
}

func (s *Store) listApps() ([]App, error) {
	rows, err := s.db.Query(`SELECT ` + appColumns + ` FROM clients ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var apps []App
	for rows.Next() {
		app, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range apps {
		if apps[i].APIScopes, err = s.appAPIScopes(apps[i].ID); err != nil {
			return nil, err
		}
	}
	return apps, nil
}

func (s *Store) createApp(actor int64, name, redirects, homeURL, description string, confidential bool) (App, string, error) {
	name, uris, homeURL, description, err := appValues(name, redirects, homeURL, description)
	if err != nil {
		return App{}, "", err
	}
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return App{}, "", err
	}
	app := App{Client: Client{ID: hex.EncodeToString(id), Name: name, RedirectURIs: uris}, HomeURL: homeURL, Description: description}
	var secret string
	if confidential {
		secret = randomToken()
		app.SecretHash = hashToken(secret)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return App{}, "", err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO clients (id, name, secret_hash, redirect_uris, home_url, description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		app.ID, app.Name, app.SecretHash, strings.Join(uris, "\n"), homeURL, description, s.now().Unix())
	if err == nil {
		err = recordAuditWithDetailAt(tx, &actor, "client_created", "client", app.ID, app.Name, s.now().Unix())
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return App{}, "", err
	}
	return app, secret, nil
}

func (s *Store) rotateAppSecret(actor int64, id string) (App, string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return App{}, "", err
	}
	defer tx.Rollback()

	app, err := scanApp(tx.QueryRow(`SELECT `+appColumns+` FROM clients WHERE id = ?`, id))
	if err != nil {
		return App{}, "", err
	}
	if !app.Confidential() {
		return App{}, "", invalid("public apps do not have a client secret to rotate")
	}
	secret := randomToken()
	if _, err := tx.Exec(`UPDATE clients SET secret_hash = ? WHERE id = ?`, hashToken(secret), id); err != nil {
		return App{}, "", err
	}
	if err := recordAuditWithDetailAt(tx, &actor, "client_secret_rotated", "client", id, app.Name, s.now().Unix()); err != nil {
		return App{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return App{}, "", err
	}
	app.SecretHash = hashToken(secret)
	return app, secret, nil
}

func (s *Store) updateApp(actor int64, id, name, redirects, homeURL, description string, disabled bool, postLogout string) (App, error) {
	name, uris, homeURL, description, err := appValues(name, redirects, homeURL, description)
	if err != nil {
		return App{}, err
	}
	logoutURIs, err := parsePostLogoutURIs(postLogout)
	if err != nil {
		return App{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return App{}, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE clients SET id = id WHERE id = ?`, id); err != nil {
		return App{}, err
	}
	var wasDisabled bool
	if err := tx.QueryRow(`SELECT disabled_at IS NOT NULL FROM clients WHERE id = ?`, id).Scan(&wasDisabled); err != nil {
		return App{}, notFound(err)
	}
	var disabledAt any
	if disabled {
		disabledAt = s.now().Unix()
	}
	result, err := tx.Exec(`UPDATE clients SET name = ?, redirect_uris = ?, home_url = ?, description = ?, post_logout_uris = ?,
		disabled_at = CASE WHEN ? IS NULL THEN NULL ELSE COALESCE(disabled_at, ?) END WHERE id = ?`,
		name, strings.Join(uris, "\n"), homeURL, description, strings.Join(logoutURIs, "\n"), disabledAt, disabledAt, id)
	if err != nil {
		return App{}, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return App{}, err
	}
	if n == 0 {
		return App{}, ErrNotFound
	}
	if disabled {
		if _, err = tx.Exec(`DELETE FROM auth_codes WHERE client_id = ?`, id); err != nil {
			return App{}, err
		}
		if _, err = tx.Exec(`DELETE FROM tokens WHERE client_id = ?`, id); err != nil {
			return App{}, err
		}
	}
	if err = recordAuditWithDetailAt(tx, &actor, "client_updated", "client", id, name, s.now().Unix()); err != nil {
		return App{}, err
	}
	if disabled != wasDisabled {
		action := "client_enabled"
		if disabled {
			action = "client_disabled"
		}
		if err = recordAuditWithDetailAt(tx, &actor, action, "client", id, name, s.now().Unix()); err != nil {
			return App{}, err
		}
	}
	app, err := scanApp(tx.QueryRow(`SELECT `+appColumns+` FROM clients WHERE id = ?`, id))
	if err != nil {
		return App{}, err
	}
	if app.APIScopes, err = clientAPIScopes(tx, id); err != nil {
		return App{}, err
	}
	if err = tx.Commit(); err != nil {
		return App{}, err
	}
	return app, nil
}
