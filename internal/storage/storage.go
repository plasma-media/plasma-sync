// Package storage opens the single server database and applies schema migrations.
package storage

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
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
	db, err := sql.Open("sqlite", filepath.Join(dir, "plasma-sync.db"))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	// Keep one connection alive so connection-local pragmas remain in effect.
	db.SetMaxIdleConns(1)
	for _, pragma := range []string{"PRAGMA busy_timeout=5000", "PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON"} {
		if _, err = db.ExecContext(ctx, pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure database: %w", err)
		}
	}
	if err = migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func migrate(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > 1 {
		return fmt.Errorf("database schema version %d is newer than supported version 1", version)
	}
	if version == 0 {
		script, err := migrations.ReadFile("migrations/001_meta.sql")
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(script)); err != nil {
			return fmt.Errorf("apply migration 1: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration: %w", err)
	}
	return nil
}
