package storage

import (
	"os"
	"path/filepath"
	"testing"
)

// These semantics apply to both build-tag implementations. Run the same tests
// on each host OS; cross-compilation alone does not exercise filesystem behavior.
func TestPublishBackup(t *testing.T) {
	dir := t.TempDir()
	source, target := filepath.Join(dir, "temp"), filepath.Join(dir, "backup.db")
	mustPublish(t, os.WriteFile(source, []byte("complete snapshot"), 0600))
	mustPublish(t, publishBackup(source, target))
	body, err := os.ReadFile(target)
	mustPublish(t, err)
	if string(body) != "complete snapshot" {
		t.Fatal("snapshot changed")
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatalf("temporary name remains: %v", err)
	}
	mustPublish(t, os.WriteFile(source, []byte("replacement"), 0600))
	if err := publishBackup(source, target); !os.IsExist(err) {
		t.Fatalf("expected destination exists, got %v", err)
	}
	body, err = os.ReadFile(target)
	mustPublish(t, err)
	if string(body) != "complete snapshot" {
		t.Fatal("overwrote backup")
	}
	body, err = os.ReadFile(source)
	mustPublish(t, err)
	if string(body) != "replacement" {
		t.Fatal("failed publication damaged source")
	}
}

func TestPublishBackupConcurrent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "backup.db")
	sources := []string{filepath.Join(dir, "first"), filepath.Join(dir, "second")}
	for _, source := range sources {
		mustPublish(t, os.WriteFile(source, []byte(filepath.Base(source)), 0600))
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, source := range sources {
		go func(source string) { <-start; results <- publishBackup(source, target) }(source)
	}
	close(start)
	won, existed := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			won++
		} else if os.IsExist(err) {
			existed++
		} else {
			t.Fatal(err)
		}
	}
	if won != 1 || existed != 1 {
		t.Fatalf("winners=%d, conflicts=%d", won, existed)
	}
	body, err := os.ReadFile(target)
	mustPublish(t, err)
	if string(body) != "first" && string(body) != "second" {
		t.Fatalf("partial snapshot: %q", body)
	}
}

func mustPublish(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
