package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const currentSchemaVersion = 2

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
