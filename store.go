package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Roles a user can hold inside a cohort.
const (
	RoleStudent = "student"
	RoleAdmin   = "admin"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// ValidationError is returned for invalid user input; its message is safe to show.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY,
	email TEXT NOT NULL UNIQUE COLLATE NOCASE,
	name TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	super_admin INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orgs (
	id INTEGER PRIMARY KEY,
	slug TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cohorts (
	id INTEGER PRIMARY KEY,
	org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
	slug TEXT NOT NULL,
	name TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE (org_id, slug)
);
CREATE TABLE IF NOT EXISTS cohort_members (
	cohort_id INTEGER NOT NULL REFERENCES cohorts(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role TEXT NOT NULL CHECK (role IN ('student', 'admin')),
	PRIMARY KEY (cohort_id, user_id)
);
CREATE INDEX IF NOT EXISTS cohort_members_user ON cohort_members(user_id);
CREATE TABLE IF NOT EXISTS clients (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	secret_hash TEXT NOT NULL DEFAULT '',
	redirect_uris TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
	code_hash TEXT PRIMARY KEY,
	client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	redirect_uri TEXT NOT NULL,
	scope TEXT NOT NULL,
	nonce TEXT NOT NULL,
	code_challenge TEXT NOT NULL,
	auth_time INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
	token_hash TEXT PRIMARY KEY,
	kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
	client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
	user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
	scope TEXT NOT NULL,
	auth_time INTEGER NOT NULL,
	issued_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	csrf TEXT NOT NULL,
	auth_time INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signing_keys (
	kid TEXT PRIMARY KEY,
	private_key BLOB NOT NULL,
	created_at INTEGER NOT NULL
);
`

// Store is the SQLite-backed persistence layer.
type Store struct {
	db  *sql.DB
	now func() time.Time
}

// OpenStore opens (creating if needed) the SQLite database at path.
func OpenStore(path string) (*Store, error) {
	if path != ":memory:" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("secure database file: %w", err)
		}
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, fmt.Errorf("secure database file: %w", err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("close database file: %w", err)
		}
		for _, suffix := range []string{"-wal", "-shm"} {
			if err := os.Chmod(path+suffix, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("secure database sidecar: %w", err)
			}
		}
	}
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// A single connection keeps SQLite writes serialized and simple.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db, now: time.Now}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// randomToken returns a URL-safe random string with 256 bits of entropy.
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

var slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func validSlug(slug string) error {
	if !slugRE.MatchString(slug) {
		return invalid("slug must be 1-63 lowercase letters, digits or dashes")
	}
	return nil
}

func validName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 200 {
		return "", invalid("name must be 1-200 characters")
	}
	return name, nil
}

func normalizeEmail(email string) (string, error) {
	email = strings.TrimSpace(email)
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || len(email) > 254 {
		return "", invalid("a valid email address is required")
	}
	return strings.ToLower(email), nil
}

// ---- users ----

type User struct {
	ID           int64
	Email        string
	Name         string
	SuperAdmin   bool
	PasswordHash string
}

const userCols = `id, email, name, super_admin, password_hash`

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.SuperAdmin, &u.PasswordHash)
	return u, notFound(err)
}

func (s *Store) CreateUser(email, name, password string, superAdmin bool) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	if name, err = validName(name); err != nil {
		return User{}, err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, err
	}
	res, err := s.db.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at) VALUES (?, ?, ?, ?, ?)`,
		email, name, hash, superAdmin, s.now().Unix())
	if isUnique(err) {
		return User{}, ErrConflict
	} else if err != nil {
		return User{}, err
	}
	id, _ := res.LastInsertId()
	return User{ID: id, Email: email, Name: name, SuperAdmin: superAdmin, PasswordHash: hash}, nil
}

func (s *Store) UserByID(id int64) (User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) UserByEmail(email string) (User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE email = ?`, strings.TrimSpace(email)))
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CountSuperAdmins() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE super_admin = 1`).Scan(&n)
	return n, err
}

func (s *Store) SetPassword(userID int64, password, currentSessionToken string) (string, error) {
	hash, err := hashPassword(password)
	if err != nil {
		return "", err
	}
	nextSessionToken := randomToken()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM tokens WHERE user_id = ?`, userID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`DELETE FROM auth_codes WHERE user_id = ?`, userID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ? AND token_hash != ?`, userID, hashToken(currentSessionToken)); err != nil {
		return "", err
	}
	res, err = tx.Exec(`UPDATE sessions SET token_hash = ? WHERE user_id = ? AND token_hash = ? AND expires_at > ?`,
		hashToken(nextSessionToken), userID, hashToken(currentSessionToken), s.now().Unix())
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return nextSessionToken, nil
}

// Authenticate checks an email/password pair. It returns ErrNotFound for any
// mismatch so callers cannot distinguish unknown users from wrong passwords.
func (s *Store) Authenticate(email, password string) (User, error) {
	u, err := s.UserByEmail(email)
	if errors.Is(err, ErrNotFound) {
		checkPassword(dummyPasswordHash(), password) // equalize timing
		return User{}, ErrNotFound
	} else if err != nil {
		return User{}, err
	}
	if !checkPassword(u.PasswordHash, password) {
		return User{}, ErrNotFound
	}
	return u, nil
}

// ---- orgs and cohorts ----

type Org struct {
	ID   int64
	Slug string
	Name string
}

type Cohort struct {
	ID      int64
	OrgID   int64
	OrgSlug string
	OrgName string
	Slug    string
	Name    string
}

func (s *Store) CreateOrg(slug, name string) (Org, error) {
	slug = strings.TrimSpace(slug)
	if err := validSlug(slug); err != nil {
		return Org{}, err
	}
	name, err := validName(name)
	if err != nil {
		return Org{}, err
	}
	res, err := s.db.Exec(`INSERT INTO orgs (slug, name, created_at) VALUES (?, ?, ?)`, slug, name, s.now().Unix())
	if isUnique(err) {
		return Org{}, ErrConflict
	} else if err != nil {
		return Org{}, err
	}
	id, _ := res.LastInsertId()
	return Org{ID: id, Slug: slug, Name: name}, nil
}

func (s *Store) OrgByID(id int64) (Org, error) {
	var o Org
	err := s.db.QueryRow(`SELECT id, slug, name FROM orgs WHERE id = ?`, id).Scan(&o.ID, &o.Slug, &o.Name)
	return o, notFound(err)
}

func (s *Store) ListOrgs() ([]Org, error) {
	rows, err := s.db.Query(`SELECT id, slug, name FROM orgs ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Org
	for rows.Next() {
		var o Org
		if err := rows.Scan(&o.ID, &o.Slug, &o.Name); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) CreateCohort(orgID int64, slug, name string) (Cohort, error) {
	org, err := s.OrgByID(orgID)
	if err != nil {
		return Cohort{}, err
	}
	slug = strings.TrimSpace(slug)
	if err := validSlug(slug); err != nil {
		return Cohort{}, err
	}
	if name, err = validName(name); err != nil {
		return Cohort{}, err
	}
	res, err := s.db.Exec(`INSERT INTO cohorts (org_id, slug, name, created_at) VALUES (?, ?, ?, ?)`, orgID, slug, name, s.now().Unix())
	if isUnique(err) {
		return Cohort{}, ErrConflict
	} else if err != nil {
		return Cohort{}, err
	}
	id, _ := res.LastInsertId()
	return Cohort{ID: id, OrgID: org.ID, OrgSlug: org.Slug, OrgName: org.Name, Slug: slug, Name: name}, nil
}

const cohortCols = `c.id, c.org_id, o.slug, o.name, c.slug, c.name`

func scanCohort(row interface{ Scan(...any) error }, extra ...any) (Cohort, error) {
	var c Cohort
	dest := append([]any{&c.ID, &c.OrgID, &c.OrgSlug, &c.OrgName, &c.Slug, &c.Name}, extra...)
	return c, notFound(row.Scan(dest...))
}

func (s *Store) CohortByID(id int64) (Cohort, error) {
	return scanCohort(s.db.QueryRow(`SELECT `+cohortCols+` FROM cohorts c JOIN orgs o ON o.id = c.org_id WHERE c.id = ?`, id))
}

func (s *Store) ListCohorts(orgID int64) ([]Cohort, error) {
	rows, err := s.db.Query(`SELECT `+cohortCols+` FROM cohorts c JOIN orgs o ON o.id = c.org_id WHERE c.org_id = ? ORDER BY c.name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Cohort
	for rows.Next() {
		c, err := scanCohort(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- cohort membership ----

type Member struct {
	User
	Role string
}

type Membership struct {
	Cohort
	Role string
}

func validRole(role string) error {
	if role != RoleStudent && role != RoleAdmin {
		return invalid("role must be %q or %q", RoleStudent, RoleAdmin)
	}
	return nil
}

// SetMember adds a user to a cohort or changes their role.
func (s *Store) SetMember(cohortID, userID int64, role string) error {
	if err := validRole(role); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO cohort_members (cohort_id, user_id, role) VALUES (?, ?, ?)
		ON CONFLICT (cohort_id, user_id) DO UPDATE SET role = excluded.role`, cohortID, userID, role)
	if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
		return ErrNotFound
	}
	return err
}

func (s *Store) RemoveMember(cohortID, userID int64) error {
	res, err := s.db.Exec(`DELETE FROM cohort_members WHERE cohort_id = ? AND user_id = ?`, cohortID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MemberRole returns the user's role in a cohort or ErrNotFound.
func (s *Store) MemberRole(cohortID, userID int64) (string, error) {
	var role string
	err := s.db.QueryRow(`SELECT role FROM cohort_members WHERE cohort_id = ? AND user_id = ?`, cohortID, userID).Scan(&role)
	return role, notFound(err)
}

func (s *Store) Member(cohortID, userID int64) (Member, error) {
	var m Member
	err := s.db.QueryRow(`SELECT u.id, u.email, u.name, u.super_admin, u.password_hash, m.role
		FROM cohort_members m JOIN users u ON u.id = m.user_id WHERE m.cohort_id = ? AND m.user_id = ?`, cohortID, userID).
		Scan(&m.ID, &m.Email, &m.Name, &m.SuperAdmin, &m.PasswordHash, &m.Role)
	return m, notFound(err)
}

func (s *Store) ListMembers(cohortID int64) ([]Member, error) {
	rows, err := s.db.Query(`SELECT u.id, u.email, u.name, u.super_admin, u.password_hash, m.role
		FROM cohort_members m JOIN users u ON u.id = m.user_id WHERE m.cohort_id = ? ORDER BY m.role, u.email`, cohortID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Member
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.ID, &m.Email, &m.Name, &m.SuperAdmin, &m.PasswordHash, &m.Role); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Memberships lists every cohort the user belongs to, with their role.
func (s *Store) Memberships(userID int64) ([]Membership, error) {
	rows, err := s.db.Query(`SELECT `+cohortCols+`, m.role FROM cohort_members m
		JOIN cohorts c ON c.id = m.cohort_id JOIN orgs o ON o.id = c.org_id
		WHERE m.user_id = ? ORDER BY o.slug, c.slug`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Membership
	for rows.Next() {
		var role string
		c, err := scanCohort(rows, &role)
		if err != nil {
			return nil, err
		}
		out = append(out, Membership{Cohort: c, Role: role})
	}
	return out, rows.Err()
}

// ---- OAuth clients ----

type Client struct {
	ID           string
	Name         string
	SecretHash   string
	RedirectURIs []string
}

// Confidential reports whether the client authenticates with a secret.
func (c Client) Confidential() bool { return c.SecretHash != "" }

func (c Client) HasRedirectURI(uri string) bool {
	for _, u := range c.RedirectURIs {
		if u == uri {
			return true
		}
	}
	return false
}

func parseRedirectURIs(raw string) ([]string, error) {
	var out []string
	for _, line := range strings.Fields(raw) {
		if err := validRedirectURI(line); err != nil {
			return nil, err
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, invalid("at least one redirect URI is required")
	}
	return out, nil
}

// CreateClient registers an OAuth client. Confidential clients receive a
// secret that is returned once and only stored hashed.
func (s *Store) CreateClient(name, redirectURIs string, confidential bool) (Client, string, error) {
	name, err := validName(name)
	if err != nil {
		return Client{}, "", err
	}
	uris, err := parseRedirectURIs(redirectURIs)
	if err != nil {
		return Client{}, "", err
	}
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return Client{}, "", err
	}
	c := Client{ID: hex.EncodeToString(idBytes), Name: name, RedirectURIs: uris}
	var secret string
	if confidential {
		secret = randomToken()
		c.SecretHash = hashToken(secret)
	}
	_, err = s.db.Exec(`INSERT INTO clients (id, name, secret_hash, redirect_uris, created_at) VALUES (?, ?, ?, ?, ?)`,
		c.ID, c.Name, c.SecretHash, strings.Join(uris, "\n"), s.now().Unix())
	if err != nil {
		return Client{}, "", err
	}
	return c, secret, nil
}

func scanClient(row interface{ Scan(...any) error }) (Client, error) {
	var c Client
	var uris string
	if err := row.Scan(&c.ID, &c.Name, &c.SecretHash, &uris); err != nil {
		return Client{}, notFound(err)
	}
	c.RedirectURIs = strings.Split(uris, "\n")
	return c, nil
}

func (s *Store) ClientByID(id string) (Client, error) {
	return scanClient(s.db.QueryRow(`SELECT id, name, secret_hash, redirect_uris FROM clients WHERE id = ?`, id))
}

func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query(`SELECT id, name, secret_hash, redirect_uris FROM clients ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- authorization codes and tokens ----

type AuthCode struct {
	ClientID      string
	UserID        int64
	RedirectURI   string
	Scope         string
	Nonce         string
	CodeChallenge string
	AuthTime      int64
	ExpiresAt     int64
}

func (s *Store) CreateAuthCode(ac AuthCode) (string, error) {
	code := randomToken()
	_, err := s.db.Exec(`INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, hashToken(code), ac.ClientID, ac.UserID, ac.RedirectURI, ac.Scope, ac.Nonce,
		ac.CodeChallenge, ac.AuthTime, ac.ExpiresAt)
	return code, err
}

// ConsumeAuthCode atomically deletes and returns a code so it can only be used once.
func (s *Store) ConsumeAuthCode(code string) (AuthCode, error) {
	var ac AuthCode
	err := s.db.QueryRow(`DELETE FROM auth_codes WHERE code_hash = ?
		RETURNING client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at`, hashToken(code)).
		Scan(&ac.ClientID, &ac.UserID, &ac.RedirectURI, &ac.Scope, &ac.Nonce, &ac.CodeChallenge, &ac.AuthTime, &ac.ExpiresAt)
	if err != nil {
		return AuthCode{}, notFound(err)
	}
	if s.now().Unix() >= ac.ExpiresAt {
		return AuthCode{}, ErrNotFound
	}
	return ac, nil
}

type Token struct {
	Kind      string
	ClientID  string
	UserID    int64 // zero for client_credentials tokens
	Scope     string
	AuthTime  int64
	IssuedAt  int64
	ExpiresAt int64
}

func (s *Store) IssueToken(t Token) (string, error) {
	raw := randomToken()
	var uid any
	if t.UserID != 0 {
		uid = t.UserID
	}
	_, err := s.db.Exec(`INSERT INTO tokens (token_hash, kind, client_id, user_id, scope, auth_time, issued_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, hashToken(raw), t.Kind, t.ClientID, uid, t.Scope, t.AuthTime, t.IssuedAt, t.ExpiresAt)
	return raw, err
}

// LookupToken returns an unexpired token of the given kind.
func (s *Store) LookupToken(raw, kind string) (Token, error) {
	var t Token
	var uid sql.NullInt64
	err := s.db.QueryRow(`SELECT kind, client_id, user_id, scope, auth_time, issued_at, expires_at FROM tokens
		WHERE token_hash = ? AND kind = ? AND expires_at > ?`, hashToken(raw), kind, s.now().Unix()).
		Scan(&t.Kind, &t.ClientID, &uid, &t.Scope, &t.AuthTime, &t.IssuedAt, &t.ExpiresAt)
	t.UserID = uid.Int64
	return t, notFound(err)
}

// ConsumeRefreshToken atomically removes a refresh token issued to clientID.
func (s *Store) ConsumeRefreshToken(raw, clientID string) (Token, error) {
	var t Token
	var uid sql.NullInt64
	err := s.db.QueryRow(`DELETE FROM tokens WHERE token_hash = ? AND kind = 'refresh' AND client_id = ?
		RETURNING kind, client_id, user_id, scope, auth_time, issued_at, expires_at`, hashToken(raw), clientID).
		Scan(&t.Kind, &t.ClientID, &uid, &t.Scope, &t.AuthTime, &t.IssuedAt, &t.ExpiresAt)
	if err != nil {
		return Token{}, notFound(err)
	}
	t.UserID = uid.Int64
	if s.now().Unix() >= t.ExpiresAt {
		return Token{}, ErrNotFound
	}
	return t, nil
}

// PurgeExpired removes expired codes, tokens and sessions.
func (s *Store) PurgeExpired() error {
	now := s.now().Unix()
	for _, table := range []string{"auth_codes", "tokens", "sessions"} {
		if _, err := s.db.Exec(`DELETE FROM `+table+` WHERE expires_at <= ?`, now); err != nil {
			return err
		}
	}
	return nil
}

// ---- browser sessions ----

type Session struct {
	token    string
	UserID   int64
	CSRF     string
	AuthTime int64
}

func (s *Store) CreateSession(userID int64, ttl time.Duration) (string, Session, error) {
	raw := randomToken()
	now := s.now()
	sess := Session{UserID: userID, CSRF: randomToken(), AuthTime: now.Unix()}
	_, err := s.db.Exec(`INSERT INTO sessions (token_hash, user_id, csrf, auth_time, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hashToken(raw), userID, sess.CSRF, sess.AuthTime, now.Add(ttl).Unix())
	return raw, sess, err
}

func (s *Store) SessionByToken(raw string) (Session, error) {
	var sess Session
	err := s.db.QueryRow(`SELECT user_id, csrf, auth_time FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		hashToken(raw), s.now().Unix()).Scan(&sess.UserID, &sess.CSRF, &sess.AuthTime)
	return sess, notFound(err)
}

func (s *Store) DeleteSession(raw string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(raw))
	return err
}

// ---- signing key ----

// SigningKey loads the newest RSA signing key, generating one on first use.
func (s *Store) SigningKey() (*rsa.PrivateKey, string, error) {
	var kid string
	var der []byte
	err := s.db.QueryRow(`SELECT kid, private_key FROM signing_keys ORDER BY created_at DESC, kid LIMIT 1`).Scan(&kid, &der)
	if err == nil {
		key, err := x509.ParsePKCS1PrivateKey(der)
		return key, kid, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	kid = keyID(&key.PublicKey)
	_, err = s.db.Exec(`INSERT INTO signing_keys (kid, private_key, created_at) VALUES (?, ?, ?)`,
		kid, x509.MarshalPKCS1PrivateKey(key), s.now().Unix())
	return key, kid, err
}
