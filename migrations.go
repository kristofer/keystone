package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const currentSchemaVersion = 10

type migrationExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

var schemaMigrations = []struct {
	version int
	apply   func(migrationExecutor) error
}{
	{
		version: 1,
		apply: func(tx migrationExecutor) error {
			_, err := tx.ExecContext(context.Background(), schema)
			return err
		},
	},
	{
		version: 2,
		apply: func(tx migrationExecutor) error {
			statements := []string{
				`ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('invited', 'active', 'disabled'))`,
				`ALTER TABLE users ADD COLUMN status_before_disabled TEXT DEFAULT NULL CHECK (status_before_disabled IN ('active', 'invited'))`,
				`ALTER TABLE users ADD COLUMN last_login_at INTEGER`,
				`ALTER TABLE users ADD COLUMN login_history_known INTEGER NOT NULL DEFAULT 0 CHECK (login_history_known IN (0, 1))`,
				`ALTER TABLE cohorts ADD COLUMN archived_at INTEGER`,
				`ALTER TABLE clients ADD COLUMN home_url TEXT NOT NULL DEFAULT ''`,
				`ALTER TABLE clients ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
				`ALTER TABLE clients ADD COLUMN disabled_at INTEGER`,
				`CREATE TABLE audit_log (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					at INTEGER NOT NULL,
					actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
					action TEXT NOT NULL,
					target_type TEXT NOT NULL,
					target_id TEXT NOT NULL,
					detail TEXT NOT NULL DEFAULT ''
				)`,
			}
			for _, statement := range statements {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		version: 3,
		apply: func(tx migrationExecutor) error {
			statements := []string{
				`CREATE TABLE app_grants (
					client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
					subject_type TEXT NOT NULL CHECK (subject_type IN ('cohort', 'user')),
					subject_id INTEGER NOT NULL CHECK (subject_id > 0),
					UNIQUE (client_id, subject_type, subject_id)
				)`,
				`CREATE TRIGGER app_grants_validate_subject_insert
				BEFORE INSERT ON app_grants
				WHEN (NEW.subject_type = 'user' AND NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.subject_id))
					OR (NEW.subject_type = 'cohort' AND NOT EXISTS (SELECT 1 FROM cohorts WHERE id = NEW.subject_id))
				BEGIN
					SELECT RAISE(ABORT, 'app grant subject does not exist');
				END`,
				`CREATE TRIGGER app_grants_validate_subject_update
				BEFORE UPDATE OF subject_type, subject_id ON app_grants
				WHEN (NEW.subject_type = 'user' AND NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.subject_id))
					OR (NEW.subject_type = 'cohort' AND NOT EXISTS (SELECT 1 FROM cohorts WHERE id = NEW.subject_id))
				BEGIN
					SELECT RAISE(ABORT, 'app grant subject does not exist');
				END`,
				`CREATE TRIGGER app_grants_delete_user_subject
				AFTER DELETE ON users
				BEGIN
					DELETE FROM app_grants WHERE subject_type = 'user' AND subject_id = OLD.id;
				END`,
				`CREATE TRIGGER app_grants_delete_cohort_subject
				AFTER DELETE ON cohorts
				BEGIN
					DELETE FROM app_grants WHERE subject_type = 'cohort' AND subject_id = OLD.id;
				END`,
			}
			for _, statement := range statements {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		version: 4,
		apply: func(tx migrationExecutor) error {
			statements := []string{
				`ALTER TABLE users ADD COLUMN email_verified_at INTEGER`,
				`ALTER TABLE users ADD COLUMN force_password_change INTEGER NOT NULL DEFAULT 0 CHECK (force_password_change IN (0, 1))`,
				`CREATE TABLE email_tokens (
					token_hash TEXT PRIMARY KEY,
					user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
					purpose TEXT NOT NULL CHECK (purpose IN ('invite', 'reset')),
					expires_at INTEGER NOT NULL,
					used_at INTEGER
				)`,
				`CREATE INDEX email_tokens_user_purpose ON email_tokens(user_id, purpose)`,
				`CREATE TABLE email_outbox (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
					to_addr TEXT NOT NULL,
					template TEXT NOT NULL,
					payload TEXT NOT NULL,
					status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
					error TEXT NOT NULL DEFAULT '',
					created_at INTEGER NOT NULL,
					sent_at INTEGER
				)`,
			}
			for _, statement := range statements {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		version: 5,
		apply: func(tx migrationExecutor) error {
			statements := []string{
				`ALTER TABLE users ADD COLUMN github TEXT NOT NULL DEFAULT ''`,
				`ALTER TABLE users ADD COLUMN github_id INTEGER`,
				`ALTER TABLE users ADD COLUMN github_epoch INTEGER NOT NULL DEFAULT 0`,
				`CREATE UNIQUE INDEX users_github ON users(github COLLATE NOCASE) WHERE github != ''`,
				`CREATE UNIQUE INDEX users_github_id ON users(github_id) WHERE github_id IS NOT NULL`,
				`CREATE TABLE github_oauth_states (
					state_hash TEXT PRIMARY KEY,
					session_hash TEXT NOT NULL REFERENCES sessions(token_hash) ON DELETE CASCADE,
					next TEXT NOT NULL,
					epoch INTEGER NOT NULL,
					expires_at INTEGER NOT NULL
				)`,
				`CREATE TABLE org_admins (
					org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
					user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
					PRIMARY KEY(org_id, user_id)
				)`,
				`CREATE INDEX org_admins_user ON org_admins(user_id)`,
			}
			for _, statement := range statements {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// API scopes a client may request with client_credentials, and the
		// audience (target API) recorded on each issued token.
		version: 6,
		apply: func(tx migrationExecutor) error {
			statements := []string{
				`CREATE TABLE client_api_scopes (
					client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
					scope TEXT NOT NULL,
					PRIMARY KEY (client_id, scope)
				)`,
				`ALTER TABLE tokens ADD COLUMN audience TEXT NOT NULL DEFAULT ''`,
			}
			for _, statement := range statements {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// Cohort roles become student, ta and instructor; "admin" is renamed
		// "instructor". SQLite cannot alter a CHECK constraint, so the table
		// is rebuilt. Nothing references cohort_members, so no foreign keys
		// need deferring.
		version: 7,
		apply: func(tx migrationExecutor) error {
			statements := []string{
				`CREATE TABLE cohort_members_new (
					cohort_id INTEGER NOT NULL REFERENCES cohorts(id) ON DELETE CASCADE,
					user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
					role TEXT NOT NULL CHECK (role IN ('student', 'ta', 'instructor')),
					PRIMARY KEY (cohort_id, user_id)
				)`,
				`INSERT INTO cohort_members_new (cohort_id, user_id, role)
					SELECT cohort_id, user_id, CASE role WHEN 'admin' THEN 'instructor' ELSE role END FROM cohort_members`,
				`DROP TABLE cohort_members`,
				`ALTER TABLE cohort_members_new RENAME TO cohort_members`,
				`CREATE INDEX cohort_members_user ON cohort_members(user_id)`,
			}
			for _, statement := range statements {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
	{
		// Pending "Sign in with GitHub" and "accept invite with GitHub"
		// attempts, bound to the starting browser by a cookie (browser_hash).
		version: 8,
		apply: func(tx migrationExecutor) error {
			_, err := tx.ExecContext(context.Background(), `CREATE TABLE github_login_states (
				state_hash TEXT PRIMARY KEY,
				browser_hash TEXT NOT NULL,
				purpose TEXT NOT NULL CHECK (purpose IN ('login', 'invite')),
				invite_hash TEXT NOT NULL DEFAULT '',
				next TEXT NOT NULL DEFAULT '/',
				expires_at INTEGER NOT NULL
			)`)
			return err
		},
	},
	{
		// Where an app may send people after Keystone signs them out
		// (RP-initiated logout), newline-separated like redirect_uris.
		version: 9,
		apply: func(tx migrationExecutor) error {
			_, err := tx.ExecContext(context.Background(), `ALTER TABLE clients ADD COLUMN post_logout_uris TEXT NOT NULL DEFAULT ''`)
			return err
		},
	},
	{
		// Public sign-up: an org's sign-up cohort (NULL = sign-up off), and the
		// app a person signed up from, offered once after they activate.
		version: 10,
		apply: func(tx migrationExecutor) error {
			for _, statement := range []string{
				`ALTER TABLE orgs ADD COLUMN signup_cohort_id INTEGER REFERENCES cohorts(id) ON DELETE SET NULL`,
				`ALTER TABLE users ADD COLUMN signup_client TEXT NOT NULL DEFAULT ''`,
			} {
				if _, err := tx.ExecContext(context.Background(), statement); err != nil {
					return err
				}
			}
			return nil
		},
	},
}

func runMigrations(db *sql.DB) error {
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		err = runMigrationsOnce(db)
		if !isSQLiteBusy(err) {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 25 * time.Millisecond)
	}
	return err
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "SQLITE_BUSY") ||
		strings.Contains(message, "SQLITE_LOCKED") ||
		strings.Contains(message, "database is locked")
}

func runMigrationsOnce(db *sql.DB) error {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	inTransaction := true
	defer func() {
		if inTransaction {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return err
	}
	var current int
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}
	if current > currentSchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", current, currentSchemaVersion)
	}

	for _, migration := range schemaMigrations {
		if migration.version <= current {
			continue
		}
		if err := migration.apply(conn); err != nil {
			return fmt.Errorf("apply schema migration %d: %w", migration.version, err)
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			migration.version, time.Now().Unix()); err != nil {
			return fmt.Errorf("record schema migration %d: %w", migration.version, err)
		}
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return fmt.Errorf("commit schema migrations: %w", err)
	}
	inTransaction = false
	return nil
}
