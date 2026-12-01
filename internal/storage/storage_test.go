package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationAndReopen(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 2; i++ {
		db, err := Open(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		var version, count int
		if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != SchemaVersion {
			t.Fatalf("version %d: %v", version, err)
		}
		if err := db.QueryRow("SELECT COUNT(*) FROM meta").Scan(&count); err != nil || count != i+1 {
			t.Fatalf("meta count %d: %v", count, err)
		}
		if i == 0 {
			if _, err := db.Exec("INSERT INTO meta VALUES ('test','preserved')"); err != nil {
				t.Fatal(err)
			}
		}
		for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "2", "foreign_keys": "1", "busy_timeout": "5000"} {
			var got string
			if err := db.QueryRow("PRAGMA " + pragma).Scan(&got); err != nil || got != want {
				t.Fatalf("%s=%s err=%v", pragma, got, err)
			}
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvalidDataDirectory(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing"), file} {
		if db, err := Open(context.Background(), path); err == nil {
			_ = db.Close()
			t.Fatal("expected error")
		}
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0700)
		if db, err := Open(context.Background(), dir); err == nil {
			_ = db.Close()
			t.Fatal("expected permission error")
		}
	}
}

func TestFutureSchemaRefused(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if db, err := Open(context.Background(), dir); err == nil {
		_ = db.Close()
		t.Fatal("future schema accepted")
	} else if !strings.Contains(err.Error(), "newer") {
		t.Fatal(err)
	}
}
