package storage

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Backup writes a consistent SQLite snapshot, including committed WAL content.
// Existing files are never overwritten. The parent must already exist.
func Backup(ctx context.Context, db *sql.DB, path string) error {
	// Reserve the name with private permissions before SQLite opens it.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		return fmt.Errorf("backup destination already exists")
	}
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return backupReserved(ctx, db, path)
}

func backupReserved(ctx context.Context, db *sql.DB, path string) error {
	_, err := db.ExecContext(ctx, "VACUUM INTO '"+strings.ReplaceAll(path, "'", "''")+"'")
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("backup: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
