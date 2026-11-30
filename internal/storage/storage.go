// Package storage opens the single server database and applies schema migrations.
package storage

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

func Open(ctx context.Context, dir string) (*sql.DB, error) {
	// Require an existing directory: deployments must provision their persistent volume.
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("data directory is unavailable: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("data path must be a directory")
	}
	probe, err := os.CreateTemp(dir, ".plasma-sync-write-*")
	if err != nil {
		return nil, fmt.Errorf("data directory is not writable: %w", err)
	}
	name := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(name)
	if closeErr != nil {
		return nil, fmt.Errorf("data directory write check: %w", closeErr)
	}
	if removeErr != nil {
		return nil, fmt.Errorf("data directory write check: %w", removeErr)
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, "plasma-sync.db")}
	q := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(ON)"}, "_txlock": {"immediate"}}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	// DSN pragmas apply to every replacement connection as well.
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{"PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON"} {
		if _, err = db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure database: %w", err)
		}
	}
	if err = migrate(ctx, db, dir); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

const SchemaVersion = 2

func migrate(ctx context.Context, db *sql.DB, dir string) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > SchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", version, SchemaVersion)
	}
	files := []string{"001_meta.sql", "002_sync.sql"}
	for version < SchemaVersion {
		next := version + 1
		if err := os.MkdirAll(filepath.Join(dir, "backups"), 0700); err != nil {
			return err
		}
		// Unique names preserve earlier recovery points after an interrupted migration.
		f, err := os.CreateTemp(filepath.Join(dir, "backups"), fmt.Sprintf("pre-v%d-*.db", next))
		if err != nil {
			return err
		}
		path := f.Name()
		if err := f.Close(); err != nil {
			return err
		}
		if err := backupReserved(ctx, db, path); err != nil {
			return fmt.Errorf("pre-migration backup: %w", err)
		}
		script, err := migrations.ReadFile("migrations/" + files[version])
		if err != nil {
			return err
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(script)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %d: %w", next, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration: %w", err)
		}
		version = next
	}
	return nil
}
