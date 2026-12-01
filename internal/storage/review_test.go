package storage

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func advanceHead(t *testing.T, r *Repository, expected int64) {
	t.Helper()
	must(t, r.CreateStaging(testCtx, Staging{ID: "second", GroupID: "group", Generation: "gen2", Parent: sql.NullString{String: "gen", Valid: true}, CreatedBy: "device", CreatedAt: 4}))
	_, err := r.Commit(testCtx, "second", expected, 0, 5)
	must(t, err)
}

func TestPacketSequenceEqualsRevision(t *testing.T) {
	r, _ := testRepo(t)
	seed(t, r)
	for i := 0; i < 2; i++ {
		generation := "gen"
		if i == 1 {
			advanceHead(t, r, 2)
			generation = "gen2"
		}
		seq, err := r.AppendPacket(testCtx, Packet{Generation: generation, ObjectID: "object", Device: "device", Body: []byte("body"), CreatedAt: 6})
		must(t, err)
		h, err := r.Head(testCtx)
		must(t, err)
		if seq != h.Revision {
			t.Fatalf("seq=%d, head revision=%d", seq, h.Revision)
		}
		ps, err := r.Packets(testCtx, generation, 0, h.Revision, 10)
		must(t, err)
		if len(ps) != 1 || ps[0].Seq != ps[0].Revision {
			t.Fatalf("packet seq != revision: %+v", ps)
		}
	}
}

func TestCommitRetryRequiresCurrentExactPublication(t *testing.T) {
	t.Run("blockCount", func(t *testing.T) {
		r, _ := testRepo(t)
		seed(t, r)
		if _, err := r.Commit(testCtx, "stage", 0, 0, 8); !errors.Is(err, ErrConflict) {
			t.Fatalf("changed blockCount accepted: %v", err)
		}
	})
	t.Run("currentRevision", func(t *testing.T) {
		r, _ := testRepo(t)
		seed(t, r)
		_, err := r.AppendPacket(testCtx, Packet{Generation: "gen", ObjectID: "packet", Device: "device", Body: []byte("data")})
		must(t, err)
		current, err := r.Commit(testCtx, "stage", 0, 1, 8)
		must(t, err)
		if current != 2 {
			t.Fatalf("retry returned stale revision %d", current)
		}
	})
	t.Run("nonHead", func(t *testing.T) {
		r, _ := testRepo(t)
		seed(t, r)
		_, err := r.AppendPacket(testCtx, Packet{Generation: "gen", ObjectID: "packet", Device: "device", Body: []byte("data")})
		must(t, err)
		advanceHead(t, r, 2)
		for _, expected := range []int64{0, 3} {
			if _, err := r.Commit(testCtx, "stage", expected, 1, 9); !errors.Is(err, ErrConflict) {
				t.Fatalf("non-head staging accepted with expected=%d: %v", expected, err)
			}
		}
	})
}

func TestOldGenerationPacketRetryRequiresBootstrap(t *testing.T) {
	r, _ := testRepo(t)
	seed(t, r)
	p := Packet{Generation: "gen", ObjectID: "retry", Device: "device", Body: []byte("exact bytes")}
	_, err := r.AppendPacket(testCtx, p)
	must(t, err)
	advanceHead(t, r, 2)
	// Contract 22:135 requires bootstrap for old generations, with no retry exception.
	if _, err := r.AppendPacket(testCtx, p); !errors.Is(err, ErrBootstrapRequired) {
		t.Fatalf("old-generation duplicate did not require bootstrap: %v", err)
	}
	h, err := r.Head(testCtx)
	must(t, err)
	if h.Revision != 3 {
		t.Fatal(h)
	}
}

func TestUpgradeV2PacketSequences(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "plasma-sync.db"))
	must(t, err)
	for _, name := range []string{"001_meta.sql", "002_sync.sql"} {
		script, err := migrations.ReadFile("migrations/" + name)
		must(t, err)
		_, err = db.Exec(string(script))
		must(t, err)
	}
	r := New(db)
	seed(t, r)
	// v2 assigned independent sequences 1,2, which overlap revisions 2,3.
	_, err = db.Exec("INSERT INTO packets(seq,generation,object_id,device,body,created_at,revision) VALUES(1,'gen','first','device',X'01',3,2),(2,'gen','second','device',X'02',4,3)")
	must(t, err)
	_, err = db.Exec("UPDATE meta SET value='3' WHERE key='revision'")
	must(t, err)
	must(t, db.Close())
	db, err = Open(testCtx, dir)
	must(t, err)
	defer db.Close()
	r = New(db)
	ps, err := r.Packets(testCtx, "gen", 0, 3, 10)
	must(t, err)
	if len(ps) != 2 || ps[0].Seq != 2 || ps[1].Seq != 3 || ps[0].Body[0] != 1 || ps[1].Body[0] != 2 {
		t.Fatalf("migration lost or renumbered incorrectly: %+v", ps)
	}
	seq, err := r.AppendPacket(testCtx, Packet{Generation: "gen", ObjectID: "third", Device: "device", Body: []byte("third")})
	must(t, err)
	if seq != 4 {
		t.Fatal(seq)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "backups", "pre-v3-*.db"))
	must(t, err)
	if len(paths) != 1 {
		t.Fatal(paths)
	}
	backup, err := sql.Open("sqlite", paths[0])
	must(t, err)
	defer backup.Close()
	var oldSeq int64
	must(t, backup.QueryRow("SELECT seq FROM packets WHERE object_id='first'").Scan(&oldSeq))
	if oldSeq != 1 {
		t.Fatal("backup did not preserve v2", oldSeq)
	}
}

func TestBackupPublishedOnlyAfterCompletion(t *testing.T) {
	r, dir := testRepo(t)
	conn, err := r.db.Conn(testCtx)
	must(t, err)
	ctx, cancel := context.WithCancel(testCtx)
	defer cancel()
	path := filepath.Join(dir, "atomic.db")
	done := make(chan error, 1)
	go func() { done <- Backup(ctx, r.db, path) }()
	// Holding the sole database connection pauses VACUUM after file preparation.
	deadline := time.Now().Add(5 * time.Second)
	for {
		entries, err := os.ReadDir(dir)
		must(t, err)
		prepared := false
		for _, entry := range entries {
			if entry.Name() == "atomic.db" || len(entry.Name()) > 0 && entry.Name()[0] == '.' {
				prepared = true
			}
		}
		if prepared {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			conn.Close()
			<-done
			t.Fatal("backup did not prepare a file")
		}
		time.Sleep(time.Millisecond)
	}
	_, statErr := os.Stat(path)
	cancel()
	must(t, conn.Close())
	if err := <-done; err == nil {
		t.Fatal("cancelled backup succeeded")
	}
	if !os.IsNotExist(statErr) {
		t.Fatalf("unfinished backup was published: %v", statErr)
	}
	entries, err := filepath.Glob(filepath.Join(dir, ".plasma-backup-*"))
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("temporary backup leaked", entries)
	}
	must(t, Backup(testCtx, r.db, path))
	info, err := os.Stat(path)
	must(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
}
