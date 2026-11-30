package main

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PLASMA_SYNC_DATA_DIR", dir)
	args := os.Args
	t.Cleanup(func() { os.Args = args })
	dest := filepath.Join(dir, "backup.db")
	os.Args = []string{"plasma-sync", "backup", dest}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dest)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var result string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		t.Fatal(result, err)
	}
	if err := run(); err == nil {
		t.Fatal("existing backup overwritten")
	}
}

func TestHealthcheck(t *testing.T) {
	for _, status := range []int{200, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				t.Error(r.URL.Path)
			}
			w.WriteHeader(status)
		}))
		err := healthcheck(strings.TrimPrefix(srv.URL, "http://"))
		srv.Close()
		if (err == nil) != (status == 200) {
			t.Fatalf("status %d: %v", status, err)
		}
	}
}
