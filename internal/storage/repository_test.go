package storage

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var testCtx = context.Background()

func testRepo(t *testing.T) (*Repository, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(testCtx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return New(db), dir
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func seed(t *testing.T, r *Repository) {
	t.Helper()
	h := sha256.Sum256([]byte("pss_device"))
	must(t, r.CreateDevice(testCtx, Device{ID: "device", Name: "TV", TokenHash: h[:], CreatedAt: 1}))
	must(t, r.CreateStaging(testCtx, Staging{ID: "stage", GroupID: "group", Generation: "gen", CreatedBy: "device", CreatedAt: 1}))
	must(t, r.PutBlock(testCtx, "stage", 0, []byte("snapshot")))
	rev, err := r.Commit(testCtx, "stage", 0, 1, 2)
	must(t, err)
	if rev != 1 {
		t.Fatal(rev)
	}
}

func TestDevicesAndPassword(t *testing.T) {
	r, _ := testRepo(t)
	if _, err := r.PasswordHash(testCtx); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	must(t, func() error {
		if err := r.SetPasswordHash(testCtx, "plaintext", false); err == nil {
			return errors.New("plaintext accepted")
		}
		return nil
	}())
	hash, err := bcrypt.GenerateFromPassword([]byte("server password"), 12)
	must(t, err)
	must(t, r.SetPasswordHash(testCtx, string(hash), true))
	if err := r.SetPasswordHash(testCtx, string(hash), true); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	got, err := r.PasswordHash(testCtx)
	must(t, err)
	if got != string(hash) {
		t.Fatal("hash changed")
	}
	id, err := r.ServerID(testCtx)
	must(t, err)
	id2, err := r.ServerID(testCtx)
	must(t, err)
	if id == "" || id != id2 {
		t.Fatal("unstable server ID")
	}
	seed(t, r)
	ds, err := r.Devices(testCtx)
	must(t, err)
	if len(ds) != 1 {
		t.Fatal(ds)
	}
	d, err := r.DeviceByTokenHash(testCtx, ds[0].TokenHash)
	must(t, err)
	if d.ID != "device" {
		t.Fatal(d)
	}
	must(t, r.TouchDevice(testCtx, "device", 10))
	must(t, r.TouchDevice(testCtx, "device", 5))
	must(t, r.RevokeDevice(testCtx, "device", 11))
	must(t, r.RevokeDevice(testCtx, "device", 12))
	must(t, r.TouchDevice(testCtx, "device", 13))
	d, err = r.DeviceByTokenHash(testCtx, ds[0].TokenHash)
	must(t, err)
	if d.LastSeenAt.Int64 != 10 || d.RevokedAt.Int64 != 11 {
		t.Fatal(d)
	}
	if err := r.CreateDevice(testCtx, Device{ID: "bad", TokenHash: []byte("raw token")}); err == nil {
		t.Fatal("invalid hash accepted")
	}
	if err := r.CreateDevice(testCtx, Device{ID: "duplicate", TokenHash: d.TokenHash}); err == nil {
		t.Fatal("duplicate token accepted")
	}
	var count int
	must(t, r.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='pairing_codes'").Scan(&count))
	if count != 0 {
		t.Fatal("pairing_codes exists")
	}
}

func TestPublicationPacketsAndCleanup(t *testing.T) {
	r, _ := testRepo(t)
	if _, err := r.Head(testCtx); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	seed(t, r)
	p := Packet{Generation: "gen", ObjectID: "one", Device: "device", Body: []byte("packet"), CreatedAt: 3}
	seq, err := r.AppendPacket(testCtx, p)
	must(t, err)
	same, err := r.AppendPacket(testCtx, p)
	must(t, err)
	if seq != same {
		t.Fatal("duplicate sequence")
	}
	p.Body = []byte("different")
	if _, err := r.AppendPacket(testCtx, p); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	h, err := r.Head(testCtx)
	must(t, err)
	if h.Revision != 2 {
		t.Fatal(h)
	}
	packets, err := r.Packets(testCtx, "gen", 0, 1, 10)
	must(t, err)
	if len(packets) != 0 {
		t.Fatal("read beyond cut")
	}
	packets, err = r.Packets(testCtx, "gen", 0, h.Revision, 10)
	must(t, err)
	if len(packets) != 1 || string(packets[0].Body) != "packet" {
		t.Fatal(packets)
	}
	must(t, r.CreateStaging(testCtx, Staging{ID: "next", GroupID: "group", Generation: "nextgen", Parent: sql.NullString{String: "gen", Valid: true}, CreatedBy: "device", CreatedAt: 1}))
	if _, err := r.Commit(testCtx, "next", 1, 0, 4); !errors.Is(err, ErrConflict) {
		t.Fatal("stale cut accepted", err)
	}
	must(t, r.PutBlock(testCtx, "next", 1, []byte("gap")))
	if _, err := r.Commit(testCtx, "next", 2, 1, 4); !errors.Is(err, ErrConflict) {
		t.Fatal("block gap accepted", err)
	}
	must(t, r.PutBlock(testCtx, "next", 0, []byte("zero")))
	rev, err := r.Commit(testCtx, "next", 2, 2, 4)
	must(t, err)
	if rev != 3 {
		t.Fatal(rev)
	}
	if _, err := r.Commit(testCtx, "stage", 0, 1, 5); !errors.Is(err, ErrConflict) {
		t.Fatal("non-head retry accepted", err)
	}
	if err := r.PutBlock(testCtx, "stage", 0, []byte("mutate")); !errors.Is(err, ErrConflict) {
		t.Fatal("committed block mutable", err)
	}
	p.ObjectID = "late"
	if _, err := r.AppendPacket(testCtx, p); !errors.Is(err, ErrConflict) {
		t.Fatal("old generation write", err)
	}
	must(t, r.CreateStaging(testCtx, Staging{ID: "expired", GroupID: "group", Generation: "uncommitted", CreatedBy: "device", CreatedAt: 1}))
	must(t, r.PutBlock(testCtx, "expired", 0, []byte("temporary")))
	now := time.Now()
	must(t, r.CreateStaging(testCtx, Staging{ID: "fresh", GroupID: "group", Generation: "freshgen", CreatedBy: "device", CreatedAt: now.UnixMilli()}))
	n, err := r.CleanupStaging(testCtx, now)
	must(t, err)
	if n != 1 {
		t.Fatal(n)
	}
	b, err := r.Block(testCtx, "stage", 0)
	must(t, err)
	if string(b) != "snapshot" {
		t.Fatal(b)
	}
	if _, err := r.Block(testCtx, "expired", 0); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Limits are enforced in SQLite, including writes from future repository callers.
	if err := r.PutBlock(testCtx, "fresh", 256, []byte("bad")); err == nil {
		t.Fatal("index limit")
	}
	if err := r.PutBlock(testCtx, "fresh", 0, make([]byte, 262145)); err == nil {
		t.Fatal("block size limit")
	}
	p.Generation = "nextgen"
	p.Body = make([]byte, 1048577)
	if _, err := r.AppendPacket(testCtx, p); err == nil {
		t.Fatal("packet size limit")
	}
	h, err = r.Head(testCtx)
	must(t, err)
	if h.Revision != 3 {
		t.Fatal("failed write advanced revision", h)
	}
}

func TestReplacementConnectionPragmas(t *testing.T) {
	r, _ := testRepo(t)
	conn, err := r.db.Conn(testCtx)
	must(t, err)
	// database/sql discards this physical connection just as after a driver failure.
	err = conn.Raw(func(any) error { return driver.ErrBadConn })
	if !errors.Is(err, driver.ErrBadConn) {
		t.Fatal(err)
	}
	_ = conn.Close()
	for pragma, want := range map[string]string{"journal_mode": "wal", "synchronous": "2", "foreign_keys": "1", "busy_timeout": "5000"} {
		var got string
		must(t, r.db.QueryRow("PRAGMA "+pragma).Scan(&got))
		if got != want {
			t.Fatalf("%s=%s", pragma, got)
		}
	}
	if err := r.PutBlock(testCtx, "missing", 0, []byte("x")); err == nil {
		t.Fatal("foreign key lost")
	}
}

func TestUpgradeBackupAndReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "plasma-sync.db"))
	must(t, err)
	script, err := migrations.ReadFile("migrations/001_meta.sql")
	must(t, err)
	_, err = db.Exec(string(script))
	must(t, err)
	_, err = db.Exec("INSERT INTO meta VALUES('legacy','preserved')")
	must(t, err)
	must(t, db.Close())
	db, err = Open(testCtx, dir)
	must(t, err)
	r := New(db)
	seed(t, r)
	paths, err := filepath.Glob(filepath.Join(dir, "backups", "pre-v2-*.db"))
	must(t, err)
	if len(paths) != 1 {
		t.Fatal(paths)
	}
	old, err := sql.Open("sqlite", paths[0])
	must(t, err)
	var v int
	must(t, old.QueryRow("PRAGMA user_version").Scan(&v))
	if v != 1 {
		t.Fatal(v)
	}
	var value string
	must(t, old.QueryRow("SELECT value FROM meta WHERE key='legacy'").Scan(&value))
	if value != "preserved" {
		t.Fatal(value)
	}
	must(t, old.Close())
	backup := filepath.Join(dir, "a'quoted.db")
	must(t, Backup(testCtx, db, backup))
	if err := Backup(testCtx, db, backup); err == nil {
		t.Fatal("overwrote backup")
	}
	restored, err := sql.Open("sqlite", backup)
	must(t, err)
	var integrity string
	must(t, restored.QueryRow("PRAGMA integrity_check").Scan(&integrity))
	if integrity != "ok" {
		t.Fatal(integrity)
	}
	var n int
	must(t, restored.QueryRow("SELECT count(*) FROM generations").Scan(&n))
	if n != 1 {
		t.Fatal(n)
	}
	must(t, restored.Close())
	must(t, db.Close())
	db, err = Open(testCtx, dir)
	must(t, err)
	must(t, db.Close())
	after, err := filepath.Glob(filepath.Join(dir, "backups", "*.db"))
	must(t, err)
	if len(after) != 2 {
		t.Fatal("reopen migrated again", after)
	}
}

func TestMigrationStopsWhenBackupFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "plasma-sync.db")
	db, err := sql.Open("sqlite", path)
	must(t, err)
	script, err := migrations.ReadFile("migrations/001_meta.sql")
	must(t, err)
	_, err = db.Exec(string(script))
	must(t, err)
	must(t, db.Close())
	must(t, os.WriteFile(filepath.Join(dir, "backups"), []byte("blocked"), 0600))
	if db, err := Open(testCtx, dir); err == nil {
		db.Close()
		t.Fatal("migration proceeded without backup")
	}
	db, err = sql.Open("sqlite", path)
	must(t, err)
	defer db.Close()
	var version int
	must(t, db.QueryRow("PRAGMA user_version").Scan(&version))
	if version != 1 {
		t.Fatal(version)
	}
}

func TestConcurrentCAS(t *testing.T) {
	r, dir := testRepo(t)
	seed(t, r)
	db2, err := Open(testCtx, dir)
	must(t, err)
	defer db2.Close()
	r2 := New(db2)
	for _, id := range []string{"a", "b"} {
		must(t, r.CreateStaging(testCtx, Staging{ID: id, GroupID: "group", Generation: id, Parent: sql.NullString{String: "gen", Valid: true}, CreatedBy: "device", CreatedAt: 1}))
	}
	errs := make(chan error, 2)
	for i, repo := range []*Repository{r, r2} {
		go func(i int, repo *Repository) {
			_, err := repo.Commit(testCtx, []string{"a", "b"}[i], 1, 0, 2)
			errs <- err
		}(i, repo)
	}
	successes, conflicts := 0, 0
	for i := 0; i < 2; i++ {
		err := <-errs
		if err == nil {
			successes++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatal(successes, conflicts)
	}
}

func TestDatasetDeleteAndPacketsPage(t *testing.T) {
	r, _ := testRepo(t)
	if _, _, err := r.Dataset(testCtx); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := r.Revision(testCtx); err != nil {
		t.Fatal(err)
	}
	seed(t, r)
	h, ancestors, err := r.Dataset(testCtx)
	must(t, err)
	if h.Generation != "gen" || len(ancestors) != 0 {
		t.Fatal(h, ancestors)
	}
	advanceHead(t, r, 1)
	h, ancestors, err = r.Dataset(testCtx)
	must(t, err)
	if len(ancestors) != 1 || ancestors[0] != "gen" || h.Parent.String != "gen" {
		t.Fatal(h, ancestors)
	}
	_, err = r.AppendPacket(testCtx, Packet{Generation: "gen2", ObjectID: "a", Device: "device", Body: []byte(`{"a":1}`), CreatedAt: 5})
	must(t, err)
	_, err = r.AppendPacket(testCtx, Packet{Generation: "gen2", ObjectID: "b", Device: "device", Body: []byte(`{"b":1}`), CreatedAt: 6})
	must(t, err)
	own, err := r.PacketsPage(testCtx, "gen2", 0, 100, "", 10)
	must(t, err)
	if len(own) != 2 {
		t.Fatal(own)
	}
	hidden, err := r.PacketsPage(testCtx, "gen2", 0, 100, "device", 10)
	must(t, err)
	if len(hidden) != 0 {
		t.Fatal(hidden)
	}
	rev, err := r.DeleteDataset(testCtx)
	must(t, err)
	if rev != 5 {
		t.Fatal(rev)
	}
	if _, _, err := r.Dataset(testCtx); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if again, err := r.Revision(testCtx); err != nil || again != rev {
		t.Fatal(again, err)
	}
	var n int
	must(t, r.db.QueryRow("SELECT count(*) FROM packets").Scan(&n))
	if n != 0 {
		t.Fatal(n)
	}
	must(t, r.db.QueryRow("SELECT count(*) FROM blocks").Scan(&n))
	if n != 0 {
		t.Fatal(n)
	}
	// A missing staging is reported inside the write transaction.
	if err := r.PutBlock(testCtx, "gone", 0, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestCommitConflictTypes(t *testing.T) {
	r, _ := testRepo(t)
	seed(t, r)
	// Step 2: the generation already exists with another staging; the check
	// fires before CAS, whatever expectedRevision claims (§3.2 step order).
	must(t, r.CreateStaging(testCtx, Staging{ID: "other", GroupID: "group", Generation: "gen", Parent: sql.NullString{String: "gen", Valid: true}, CreatedBy: "device", CreatedAt: 6}))
	if _, err := r.Commit(testCtx, "other", 1, 0, 6); !errors.Is(err, ErrGenerationConflict) {
		t.Fatal(err)
	}
	if _, err := r.Commit(testCtx, "other", 0, 0, 6); !errors.Is(err, ErrGenerationConflict) {
		t.Fatal(err)
	}
	// A missing staging with a current CAS value is staging_expired, and a
	// stale CAS value wins over the missing staging (§3.2 step order).
	if _, err := r.Commit(testCtx, "gone", 1, 0, 6); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := r.Commit(testCtx, "gone", 0, 0, 6); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatal(err)
	}
	// Stale CAS on a valid fresh staging is revision_mismatch.
	must(t, r.CreateStaging(testCtx, Staging{ID: "fresh", GroupID: "group", Generation: "freshgen", Parent: sql.NullString{String: "gen", Valid: true}, CreatedBy: "device", CreatedAt: 7}))
	if _, err := r.Commit(testCtx, "fresh", 0, 0, 7); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatal(err)
	}
	// Incomplete blocks with a current CAS value is staging_incomplete.
	if _, err := r.Commit(testCtx, "fresh", 1, 1, 7); !errors.Is(err, ErrStagingIncomplete) {
		t.Fatal(err)
	}
}

func TestCommitCreateOnlyIfEmpty(t *testing.T) {
	r, _ := testRepo(t)
	// A parent on the empty server is a fork attempt: it must conflict so two
	// simultaneous first publications cannot both win (§3.2 step 4).
	hash := sha256.Sum256([]byte("x"))
	must(t, r.CreateDevice(testCtx, Device{ID: "device", Name: "TV", TokenHash: hash[:], CreatedAt: 1}))
	must(t, r.CreateStaging(testCtx, Staging{ID: "root", GroupID: "group", Generation: "rootgen", Parent: sql.NullString{String: "oldgen", Valid: true}, CreatedBy: "device", CreatedAt: 2}))
	if _, err := r.Commit(testCtx, "root", 0, 0, 3); !errors.Is(err, ErrGenerationConflict) {
		t.Fatal(err)
	}
	// The same staging without a parent is the allowed first publication.
	if _, err := r.db.Exec("UPDATE stagings SET parent=NULL WHERE id='root'"); err != nil {
		t.Fatal(err)
	}
	rev, err := r.Commit(testCtx, "root", 0, 0, 3)
	must(t, err)
	if rev != 1 {
		t.Fatal(rev)
	}
}

func TestKilledWriter(t *testing.T) {
	if dir := os.Getenv("PLASMA_TEST_KILL_DIR"); dir != "" {
		db, err := Open(testCtx, dir)
		must(t, err)
		r := New(db)
		seed(t, r)
		_, err = r.AppendPacket(testCtx, Packet{Generation: "gen", ObjectID: "acked", Device: "device", Body: []byte("durable packet"), CreatedAt: 3})
		must(t, err)
		// Begin the next write and dirty many pages before signalling the parent.
		tx, err := db.BeginTx(testCtx, nil)
		must(t, err)
		_, err = tx.Exec("INSERT INTO packets(generation,object_id,device,body,created_at,revision) VALUES('gen','unacked','device',zeroblob(1048576),4,3)")
		must(t, err)
		fmt.Println("ACKED_AND_WRITING")
		time.Sleep(time.Hour)
		os.Exit(2)
	}
	for i := 0; i < 5; i++ {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestKilledWriter$")
		cmd.Env = append(os.Environ(), "PLASMA_TEST_KILL_DIR="+dir)
		stdout, err := cmd.StdoutPipe()
		must(t, err)
		cmd.Stderr = os.Stderr
		must(t, cmd.Start())
		done := make(chan string, 1)
		go func() {
			s := bufio.NewScanner(stdout)
			if s.Scan() {
				done <- s.Text()
			} else {
				done <- "EOF"
			}
		}()
		select {
		case line := <-done:
			if strings.TrimSpace(line) != "ACKED_AND_WRITING" {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatal(line)
			}
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal("child timed out")
		}
		must(t, cmd.Process.Kill())
		if err := cmd.Wait(); err == nil {
			t.Fatal("child not killed")
		}
		db, err := Open(testCtx, dir)
		must(t, err)
		var integrity string
		must(t, db.QueryRow("PRAGMA integrity_check").Scan(&integrity))
		if integrity != "ok" {
			t.Fatal(integrity)
		}
		ps, err := New(db).Packets(testCtx, "gen", 0, 100, 10)
		must(t, err)
		if len(ps) != 1 || ps[0].ObjectID != "acked" || string(ps[0].Body) != "durable packet" {
			t.Fatal("ACK lost or partial write survived", ps)
		}
		var foreignKey string
		rows, err := db.Query("PRAGMA foreign_key_check")
		must(t, err)
		if rows.Next() {
			_ = rows.Scan(&foreignKey)
			t.Fatal("foreign key violation")
		}
		must(t, rows.Close())
		must(t, db.Close())
	}
}
