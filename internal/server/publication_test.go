package server

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"
)

// Staging, blocks and the commit flow of §3.2, including the idempotent
// retry of the current publication (step 1) and block immutability.
func TestStagingBlocksCommit(t *testing.T) {
	h, _, _ := openAPI(t, nil)

	// Staging with a JSON body limit: oversized metadata is too_large.
	huge := make([]byte, 17<<10)
	for i := range huge {
		huge[i] = ' '
	}
	if r := do(h, "POST", "/v1/stagings", "pss-one", huge); r.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized staging: %d", r.status)
	}
	stagingID := stage(t, h, "pss-one", "g1", "gen1", nil)

	// Block upload: 201 first, 200 on the identical retry, 409 on other bytes.
	r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("snap"))
	if r.status != http.StatusCreated {
		t.Fatalf("block: %d %s", r.status, r.body.String())
	}
	r = do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("snap"))
	if r.status != http.StatusOK {
		t.Fatalf("block retry: %d", r.status)
	}
	r = do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("other"))
	if r.status != http.StatusConflict {
		t.Fatalf("block rewrite: %d", r.status)
	}
	if p := problemOf(t, r); p.Code != CodeObjectConflict {
		t.Fatalf("code %s", p.Code)
	}
	// Index and size limits (§3.4).
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/256", "pss-one", []byte("x")); r.status != http.StatusBadRequest {
		t.Fatalf("index limit: %d", r.status)
	}
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/notanumber", "pss-one", []byte("x")); r.status != http.StatusBadRequest {
		t.Fatal(r.status)
	}
	big := make([]byte, 256<<10)
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/1", "pss-one", big); r.status != http.StatusCreated {
		t.Fatalf("max block size: %d %s", r.status, r.body.String())
	}
	over := make([]byte, 256<<10+1)
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/1", "pss-one", over); r.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized block: %d", r.status)
	}
	// Unknown staging: 404 staging_expired for writes and reads.
	r = do(h, "PUT", "/v1/stagings/nope/blocks/0", "pss-one", []byte("x"))
	if r.status != http.StatusNotFound {
		t.Fatalf("unknown staging write: %d", r.status)
	}
	if p := problemOf(t, r); p.Code != CodeStagingExpired {
		t.Fatalf("code %s", p.Code)
	}
	if r := do(h, "GET", "/v1/stagings/nope/blocks/0", "pss-one", nil); r.status != http.StatusNotFound {
		t.Fatalf("unknown staging read: %d", r.status)
	}
	// Uploaded bytes read back unchanged.
	r = do(h, "GET", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", nil)
	if r.status != http.StatusOK || r.body.String() != "snap" || r.header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("block read: %d %q", r.status, r.body.String())
	}
	if r := do(h, "GET", "/v1/stagings/"+stagingID+"/blocks/5", "pss-one", nil); r.status != http.StatusNotFound {
		t.Fatalf("missing block: %d", r.status)
	}

	// Commit with a block gap is staging_incomplete; unknown staging is
	// staging_expired; only the complete manifest publishes.
	cr := do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 3, ExpectedRevision: 0}))
	if cr.status != http.StatusBadRequest || problemOf(t, cr).Code != CodeStagingIncomplete {
		t.Fatalf("gap commit: %d %s", cr.status, cr.body.String())
	}
	cr = do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: "nope", BlockCount: 0, ExpectedRevision: 0}))
	if cr.status != http.StatusNotFound || problemOf(t, cr).Code != CodeStagingExpired {
		t.Fatalf("unknown staging commit: %d %s", cr.status, cr.body.String())
	}
	cr = do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 257, ExpectedRevision: 0}))
	if cr.status != http.StatusBadRequest || problemOf(t, cr).Code != CodeInvalid {
		t.Fatalf("blockCount limit: %d %s", cr.status, cr.body.String())
	}
	cr = do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 2, ExpectedRevision: 0}))
	if cr.status != http.StatusCreated {
		t.Fatalf("commit: %d %s", cr.status, cr.body.String())
	}
	var committed datasetResponse
	decodeJSON(t, cr, &committed)
	if committed.Revision != 1 || committed.Head == nil || committed.Head.Generation != "gen1" {
		t.Fatalf("%+v", committed)
	}

	// An exact retry answers 200 with the current cut revision; a changed
	// blockCount conflicts; the published staging is immutable.
	p := packetBody("g1", "gen1", `,"after":true`)
	if r := do(h, "PUT", "/v1/generations/gen1/packets/"+packetID(p), "pss-one", p); r.status != http.StatusCreated {
		t.Fatalf("packet: %d", r.status)
	}
	cr = do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 2, ExpectedRevision: 0}))
	if cr.status != http.StatusOK {
		t.Fatalf("commit retry: %d %s", cr.status, cr.body.String())
	}
	decodeJSON(t, cr, &committed)
	if committed.Revision != 2 {
		t.Fatalf("retry must return the current cut revision: %+v", committed)
	}
	cr = do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 1, ExpectedRevision: 2}))
	if cr.status != http.StatusConflict || problemOf(t, cr).Code != CodeGenerationConflict {
		t.Fatalf("changed manifest retry: %d %s", cr.status, cr.body.String())
	}
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("snap")); r.status != http.StatusConflict {
		t.Fatalf("published staging stays writable: %d", r.status)
	}
}

// "Create only if empty" (§3.2 step 4): a first publication must have no
// parent, and the CAS value 0 never creates over an existing dataset.
func TestCreateOnlyIfEmpty(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	// A parent on the empty server is a fork attempt.
	r := publish(t, h, "pss-one", "g1", "genX", strPtr("older"), []string{"s"}, 0)
	if r.status != http.StatusConflict {
		t.Fatalf("fork on empty: %d %s", r.status, r.body.String())
	}
	if p := problemOf(t, r); p.Code != CodeGenerationConflict {
		t.Fatalf("code %s", p.Code)
	}
	// The root publication succeeds with parent == null.
	r = publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	if r.status != http.StatusCreated {
		t.Fatalf("root: %d %s", r.status, r.body.String())
	}
	// A second root with the current revision conflicts on the parent.
	r = publish(t, h, "pss-two", "g1", "gen2", nil, []string{"s"}, 1)
	if r.status != http.StatusConflict || problemOf(t, r).Code != CodeGenerationConflict {
		t.Fatalf("second root: %d %s", r.status, r.body.String())
	}
	// A second root with expectedRevision 0 fails CAS instead.
	r = publish(t, h, "pss-two", "g1", "gen3", nil, []string{"s"}, 0)
	if r.status != http.StatusPreconditionFailed || problemOf(t, r).Code != CodeRevisionMismatch {
		t.Fatalf("stale root: %d %s", r.status, r.body.String())
	}
}

// The head swap is compare-and-swap (§3.2 step 3): a stale or future
// expectedRevision answers 412 revision_mismatch with the current cut.
func TestCommitRevisionMismatch(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	r := publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	if r.status != http.StatusCreated {
		t.Fatalf("root: %d %s", r.status, r.body.String())
	}
	for _, expected := range []int64{0, 2, 99} {
		t.Run("expected="+strconv.FormatInt(expected, 10), func(t *testing.T) {
			r := publish(t, h, "pss-one", "g1", "gen2", strPtr("gen1"), []string{"s"}, expected)
			if r.status != http.StatusPreconditionFailed {
				t.Fatalf("status %d: %s", r.status, r.body.String())
			}
			p := problemOf(t, r)
			if p.Code != CodeRevisionMismatch || p.Head == nil || p.Head.Generation != "gen1" || p.Revision != 1 {
				t.Fatalf("%+v", p)
			}
		})
	}
	// A staging claiming an already published generation conflicts, whatever
	// its CAS value (§3.2 step 2 runs before step 3).
	r = publish(t, h, "pss-one", "g1", "gen1", strPtr("gen1"), []string{"s"}, 1)
	if r.status != http.StatusConflict || problemOf(t, r).Code != CodeGenerationConflict {
		t.Fatalf("generation replay: %d %s", r.status, r.body.String())
	}
}

// Concurrent publications: N goroutines race the same CAS value and exactly
// one wins; the others observe 412 or 409 and the head is the winner's.
func TestConcurrentHeadCommits(t *testing.T) {
	const n = 8
	h, _, _ := openAPI(t, nil)
	r := publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	if r.status != http.StatusCreated {
		t.Fatalf("root: %d %s", r.status, r.body.String())
	}
	stagings := make([]string, n)
	for i := range stagings {
		stagings[i] = stage(t, h, "pss-one", "g1", fmt.Sprintf("gen-%d", i), strPtr("gen1"))
		if rr := do(h, "PUT", "/v1/stagings/"+stagings[i]+"/blocks/0", "pss-one", []byte("snap")); rr.status != http.StatusCreated {
			t.Fatalf("block: %d", rr.status)
		}
	}
	results := make(chan response, n)
	for i := range stagings {
		go func(stagingID string) {
			body := mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 1, ExpectedRevision: 1})
			results <- do(h, "POST", "/v1/dataset/head", "pss-one", body)
		}(stagings[i])
	}
	created := 0
	var winner string
	codes := map[string]int{}
	for i := 0; i < n; i++ {
		rr := <-results
		switch rr.status {
		case http.StatusCreated:
			created++
			var d datasetResponse
			decodeJSON(t, rr, &d)
			winner = d.Head.Generation
		case http.StatusPreconditionFailed:
			codes[problemOf(t, rr).Code]++
		case http.StatusConflict:
			codes[problemOf(t, rr).Code]++
		default:
			t.Fatalf("unexpected status %d: %s", rr.status, rr.body.String())
		}
	}
	if created != 1 {
		t.Fatalf("exactly one publication must win, got %d (codes %v)", created, codes)
	}
	for code := range codes {
		if code != CodeRevisionMismatch && code != CodeGenerationConflict {
			t.Fatalf("unexpected loser code %s", code)
		}
	}
	r = do(h, "GET", "/v1/dataset", "pss-one", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Head.Generation != winner || cut.Revision != 2 {
		t.Fatalf("head is not the winner's: %+v", cut)
	}
}
