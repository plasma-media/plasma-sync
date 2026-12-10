package storage

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

// PS-GROUP: step 4 of Commit no longer pins the dataset to one group. A
// child publication must continue the current head by parent == head, but
// may carry another group. Steps 1-3 and 5 are unchanged; an empty server
// still accepts only a parentless first publication.

// stageChild stages one block for a child of the seeded root generation.
func stageChild(t *testing.T, r *Repository, id, group, generation, parent string) {
	t.Helper()
	must(t, r.CreateStaging(testCtx, Staging{ID: id, GroupID: group, Generation: generation, Parent: sql.NullString{String: parent, Valid: true}, CreatedBy: "device", CreatedAt: 1}))
	must(t, r.PutBlock(testCtx, id, 0, []byte("snapshot")))
}

// A child with a new group and parent == head is accepted: the head swaps to
// the child's generation and group.
func TestCommitAcceptsGroupSwitch(t *testing.T) {
	r, _ := testRepo(t)
	seed(t, r)
	stageChild(t, r, "switch", "newgroup", "newgen", "gen")
	rev, err := r.Commit(testCtx, "switch", 1, 1, 3)
	must(t, err)
	if rev != 2 {
		t.Fatal(rev)
	}
	h, err := r.Head(testCtx)
	must(t, err)
	if h.Generation != "newgen" || h.GroupID != "newgroup" || !h.Parent.Valid || h.Parent.String != "gen" {
		t.Fatal(h)
	}
}

// The unchanged rejections around the switch: without a parent, with a
// foreign parent and with a stale revision.
func TestCommitGroupSwitchRejectsBrokenChains(t *testing.T) {
	r, _ := testRepo(t)
	seed(t, r)
	// Without a parent over a non-empty head.
	must(t, r.CreateStaging(testCtx, Staging{ID: "rootless", GroupID: "newgroup", Generation: "rootlessgen", CreatedBy: "device", CreatedAt: 1}))
	must(t, r.PutBlock(testCtx, "rootless", 0, []byte("s")))
	if _, err := r.Commit(testCtx, "rootless", 1, 1, 2); !errors.Is(err, ErrGenerationConflict) {
		t.Fatal("parentless child accepted", err)
	}
	// With a parent that is not the current head.
	stageChild(t, r, "foreign", "newgroup", "foreigngen", "othergen")
	if _, err := r.Commit(testCtx, "foreign", 1, 1, 2); !errors.Is(err, ErrGenerationConflict) {
		t.Fatal("foreign parent accepted", err)
	}
	// With a stale revision the CAS rejects before the parent check.
	stageChild(t, r, "stale", "newgroup", "stalegen", "gen")
	if _, err := r.Commit(testCtx, "stale", 0, 1, 2); !errors.Is(err, ErrRevisionMismatch) {
		t.Fatal("stale revision accepted", err)
	}
	// The head is untouched by all three attempts.
	h, err := r.Head(testCtx)
	must(t, err)
	if h.Generation != "gen" || h.GroupID != "group" || h.Revision != 1 {
		t.Fatal(h)
	}
}

// Two simultaneous children of the same head: the CAS keeps exactly one
// winner even when both switch to different groups.
func TestSimultaneousGroupSwitchChildren(t *testing.T) {
	r, dir := testRepo(t)
	seed(t, r)
	db2, err := Open(testCtx, dir)
	must(t, err)
	defer db2.Close()
	r2 := New(db2)
	stageChild(t, r, "a", "ga", "gena", "gen")
	stageChild(t, r, "b", "gb", "genb", "gen")
	errs := make(chan error, 2)
	for i, repo := range []*Repository{r, r2} {
		id := []string{"a", "b"}[i]
		go func(repo *Repository, id string) {
			_, err := repo.Commit(testCtx, id, 1, 1, 2)
			errs <- err
		}(repo, id)
	}
	successes, conflicts := 0, 0
	for i := 0; i < 2; i++ {
		err := <-errs
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatal(successes, conflicts)
	}
	h, err := r.Head(testCtx)
	must(t, err)
	if h.Revision != 2 || !h.Parent.Valid || h.Parent.String != "gen" {
		t.Fatal(h)
	}
	wantGroup := map[string]string{"gena": "ga", "genb": "gb"}[h.Generation]
	if wantGroup == "" || h.GroupID != wantGroup {
		t.Fatal("head is not one of the children:", h)
	}
}

// After the switch the ancestors contain the old generation, packets append
// only to the new generation, cleanup never touches committed generations of
// either group, and an exact retry of the switch commit keeps working.
func TestGroupSwitchAncestorsCleanupAndRetry(t *testing.T) {
	r, _ := testRepo(t)
	seed(t, r)
	stageChild(t, r, "switch", "newgroup", "newgen", "gen")
	if _, err := r.Commit(testCtx, "switch", 1, 1, 3); err != nil {
		t.Fatal(err)
	}
	h, ancestors, err := r.Dataset(testCtx)
	must(t, err)
	if h.GroupID != "newgroup" || len(ancestors) != 1 || ancestors[0] != "gen" {
		t.Fatal(h, ancestors)
	}
	// Packets append to the new generation only; the old one needs bootstrap.
	if _, err := r.AppendPacket(testCtx, Packet{Generation: "newgen", ObjectID: "one", Device: "device", Body: []byte("p"), CreatedAt: 4}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.AppendPacket(testCtx, Packet{Generation: "gen", ObjectID: "two", Device: "device", Body: []byte("p"), CreatedAt: 5}); !errors.Is(err, ErrBootstrapRequired) {
		t.Fatal("old generation write accepted", err)
	}
	// Cleanup removes the expired uncommitted staging but never the
	// committed generations of either group.
	now := time.Now()
	must(t, r.CreateStaging(testCtx, Staging{ID: "abandoned", GroupID: "newgroup", Generation: "abandonedgen", CreatedBy: "device", CreatedAt: now.Add(-8 * 24 * time.Hour).UnixMilli()}))
	must(t, r.PutBlock(testCtx, "abandoned", 0, []byte("temp")))
	n, err := r.CleanupStaging(testCtx, now)
	must(t, err)
	if n != 1 {
		t.Fatal(n)
	}
	if _, err := r.Staging(testCtx, "abandoned"); !errors.Is(err, ErrNotFound) {
		t.Fatal("abandoned staging survived", err)
	}
	for _, id := range []string{"stage", "switch"} {
		if _, err := r.Block(testCtx, id, 0); err != nil {
			t.Fatal("committed blocks of "+id+" lost:", err)
		}
	}
	// A repeat of the switch commit returns the current cut revision.
	current, err := r.Revision(testCtx)
	must(t, err)
	rev, err := r.Commit(testCtx, "switch", current-1, 1, 6)
	must(t, err)
	if rev != current {
		t.Fatal(rev, current)
	}
}

// A restart reopens the same database: the switched head, its ancestors and
// the revision survive.
func TestGroupSwitchSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(testCtx, dir)
	must(t, err)
	r := New(db)
	seed(t, r)
	stageChild(t, r, "switch", "newgroup", "newgen", "gen")
	if _, err := r.Commit(testCtx, "switch", 1, 1, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := r.AppendPacket(testCtx, Packet{Generation: "newgen", ObjectID: "one", Device: "device", Body: []byte("p"), CreatedAt: 4}); err != nil {
		t.Fatal(err)
	}
	must(t, db.Close())
	db, err = Open(testCtx, dir)
	must(t, err)
	defer db.Close()
	r = New(db)
	h, ancestors, err := r.Dataset(testCtx)
	must(t, err)
	if h.Generation != "newgen" || h.GroupID != "newgroup" || !h.Parent.Valid || h.Parent.String != "gen" || h.Revision != 3 || len(ancestors) != 1 || ancestors[0] != "gen" {
		t.Fatal(h, ancestors)
	}
}