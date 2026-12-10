package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// Routing answers problem+json even where ServeMux would emit plain text
// (§3.1; review finding): wrong methods carry Allow, unknown paths 404.
func TestRoutingProblems(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	r := do(h, "POST", "/v1/dataset", "pss-one", nil)
	if r.status != http.StatusMethodNotAllowed {
		t.Fatalf("status %d: %s", r.status, r.body.String())
	}
	if p := problemOf(t, r); p.Code != CodeInvalid {
		t.Fatalf("code %s", p.Code)
	}
	if r.header.Get("Allow") == "" {
		t.Fatal("missing Allow header")
	}
	// Unknown paths answer problem+json too, without any auth.
	r = do(h, "GET", "/v1/unknown", "", nil)
	if r.status != http.StatusNotFound || problemOf(t, r).Code != CodeNotFound {
		t.Fatalf("unknown path: %d %s", r.status, r.body.String())
	}
	r = do(h, "PATCH", "/v1/stagings/x/blocks/0", "pss-one", nil)
	if r.status != http.StatusMethodNotAllowed {
		t.Fatalf("patch block: %d %s", r.status, r.body.String())
	}
}

// The §3.4 per-token request budget: a sliding one-second window per device.
func TestPerTokenRateLimit(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) {
		d.Limits.RequestsPerSecondPerToken = 2
	})
	if r := do(h, "GET", "/v1/dataset", "pss-one", nil); r.status != http.StatusOK {
		t.Fatalf("first: %d", r.status)
	}
	if r := do(h, "GET", "/v1/dataset", "pss-one", nil); r.status != http.StatusOK {
		t.Fatalf("second: %d", r.status)
	}
	r := do(h, "GET", "/v1/dataset", "pss-one", nil)
	if r.status != http.StatusTooManyRequests || problemOf(t, r).Code != CodeRateLimited {
		t.Fatalf("third: %d %s", r.status, r.body.String())
	}
	if n, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || n < 1 || n > 2 {
		t.Fatalf("Retry-After %q", r.header.Get("Retry-After"))
	}
	// The budget is per device.
	if r := do(h, "GET", "/v1/dataset", "pss-two", nil); r.status != http.StatusOK {
		t.Fatalf("other device: %d", r.status)
	}
	// The window slides: after a second the device is admitted again.
	time.Sleep(1100 * time.Millisecond)
	if r := do(h, "GET", "/v1/dataset", "pss-one", nil); r.status != http.StatusOK {
		t.Fatalf("after the window: %d %s", r.status, r.body.String())
	}
}

// The §3.4 per-token connection budget: in-flight requests hold a slot, a
// long poll holds one for its whole wait, and cancellation frees the slot
// as soon as the handler returns.
func TestPerTokenConnectionLimit(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) {
		d.Limits.ConcurrentConnectionsPerToken = 1
	})
	out := pollAsync(h, "/v1/dataset/changes?since=0&timeout=2", "pss-one")
	time.Sleep(100 * time.Millisecond)
	r := do(h, "GET", "/v1/dataset", "pss-one", nil)
	if r.status != http.StatusTooManyRequests || problemOf(t, r).Code != CodeRateLimited {
		t.Fatalf("second connection: %d %s", r.status, r.body.String())
	}
	if n, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || n < 1 {
		t.Fatalf("Retry-After %q", r.header.Get("Retry-After"))
	}
	// Another device is not affected.
	if r := do(h, "GET", "/v1/dataset", "pss-two", nil); r.status != http.StatusOK {
		t.Fatalf("other device: %d", r.status)
	}
	// The slot frees when the poll ends on its own.
	if got := await(t, out, 5*time.Second); got.status != http.StatusNoContent {
		t.Fatalf("poll: %d", got.status)
	}
	if r := do(h, "GET", "/v1/dataset", "pss-one", nil); r.status != http.StatusOK {
		t.Fatalf("slot not released after the poll: %d %s", r.status, r.body.String())
	}
	// Cancellation frees the slot at once.
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/v1/dataset/changes?since=0&timeout=30", nil)
	req = req.WithContext(ctx)
	req.Header.Set("Authorization", "Bearer pss-one")
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled poll kept the connection slot")
	}
	if r := do(h, "GET", "/v1/dataset", "pss-one", nil); r.status != http.StatusOK {
		t.Fatalf("slot not released after cancellation: %d %s", r.status, r.body.String())
	}
}

// §3.1 scopes the mandatory Content-Digest to packets, but a digest sent
// with a block is verified before the write all the same (review finding).
func TestBlockDigestVerifiedWhenPresent(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	stagingID := stage(t, h, "pss-one", "g1", "gen1", nil)
	r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("snap"))
	if r.status != http.StatusCreated {
		t.Fatalf("digest-free block: %d %s", r.status, r.body.String())
	}
	req := httptest.NewRequest("PUT", "/v1/stagings/"+stagingID+"/blocks/1", bytes.NewReader([]byte("next")))
	req.Header.Set("Authorization", "Bearer pss-one")
	req.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString([]byte("wrong digest"))+":")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatching block digest accepted: %d %s", w.Code, w.Body.String())
	}
	sum := sha256.Sum256([]byte("next"))
	req = httptest.NewRequest("PUT", "/v1/stagings/"+stagingID+"/blocks/1", bytes.NewReader([]byte("next")))
	req.Header.Set("Authorization", "Bearer pss-one")
	req.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("matching block digest rejected: %d %s", w.Code, w.Body.String())
	}
}

// PS-GROUP supersedes the foreign-group rejection (review mutation R1): a
// candidate with another group continues the chain when its parent is the
// current head, and the dataset switches group (§3.2 step 4). A foreign
// parent still conflicts: the parent chain is the only fixed point.
func TestCommitAcceptsGroupSwitch(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	stagingID := stage(t, h, "pss-one", "g2", "gen2", strPtr("gen1"))
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("snap2")); r.status != http.StatusCreated {
		t.Fatalf("block: %d", r.status)
	}
	r := do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 1, ExpectedRevision: 1}))
	if r.status != http.StatusCreated {
		t.Fatalf("group switch commit: %d %s", r.status, r.body.String())
	}
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Head == nil || cut.Head.Generation != "gen2" || cut.Head.Group != "g2" || cut.Head.Parent == nil || *cut.Head.Parent != "gen1" || cut.Revision != 2 {
		t.Fatalf("%+v", cut)
	}
	// The head is the new group's generation and keeps the old generation
	// among its ancestors.
	r = do(h, "GET", "/v1/dataset", "pss-one", nil)
	cut = datasetResponse{}
	decodeJSON(t, r, &cut)
	if cut.Head == nil || cut.Head.Generation != "gen2" || cut.Head.Group != "g2" || len(cut.Head.Ancestors) != 1 || cut.Head.Ancestors[0] != "gen1" || cut.Revision != 2 {
		t.Fatalf("%+v", cut)
	}
	// A foreign parent still conflicts.
	foreign := stage(t, h, "pss-one", "g3", "gen3", strPtr("gen1"))
	if rr := do(h, "PUT", "/v1/stagings/"+foreign+"/blocks/0", "pss-one", []byte("snap3")); rr.status != http.StatusCreated {
		t.Fatalf("block: %d", rr.status)
	}
	r = do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: foreign, BlockCount: 1, ExpectedRevision: 2}))
	if r.status != http.StatusConflict || problemOf(t, r).Code != CodeGenerationConflict {
		t.Fatalf("foreign parent commit: %d %s", r.status, r.body.String())
	}
	r = do(h, "GET", "/v1/dataset", "pss-one", nil)
	cut = datasetResponse{}
	decodeJSON(t, r, &cut)
	if cut.Head == nil || cut.Head.Generation != "gen2" || cut.Head.Group != "g2" || cut.Revision != 2 {
		t.Fatalf("%+v", cut)
	}
}

// A long poll that ends before its deadline frees the one-poll slot for the
// very next poll of the same device. Regression for the reviewer's
// surviving mutation R2.
func TestLongPollSlotReleasedEarly(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) { d.Limits.MaxLongPollSeconds = 30 })
	publish(t, h, "pss-two", "g1", "gen1", nil, []string{"s"}, 0)
	// The first poll wakes long before its 30-second deadline.
	out := pollAsync(h, "/v1/dataset/changes?since=1&timeout=30", "pss-two")
	time.Sleep(100 * time.Millisecond)
	if r := putPacket(h, "pss-one", "gen1", packetBody("g1", "gen1", `,"wake":1`)); r.status != http.StatusCreated {
		t.Fatalf("packet: %d %s", r.status, r.body.String())
	}
	if got := await(t, out, 2*time.Second); got.status != http.StatusOK {
		t.Fatalf("first poll: %d %s", got.status, got.body.String())
	}
	r := do(h, "GET", "/v1/dataset/changes?since=2&timeout=1", "pss-two", nil)
	if r.status != http.StatusNoContent {
		t.Fatalf("slot not released after the early wake: %d %s", r.status, r.body.String())
	}
	// The same holds for a poll ended by cancellation before its deadline.
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/v1/dataset/changes?since=2&timeout=30", nil)
	req = req.WithContext(ctx)
	req.Header.Set("Authorization", "Bearer pss-two")
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled poll never returned")
	}
	r = do(h, "GET", "/v1/dataset/changes?since=2&timeout=1", "pss-two", nil)
	if r.status != http.StatusNoContent {
		t.Fatalf("slot not released after cancellation: %d %s", r.status, r.body.String())
	}
}

// Two dependent publications: A commits at revision 2 while other devices
// push to continue the chain at revision 3 the moment it appears. Each
// commit answer must describe exactly its own publication with its own
// revision, even when a successor lands between the commit and the answer.
// Regression for the review finding on inconsistent revision/head
// composition.
func TestConsecutiveCommitsAnswerOwnCut(t *testing.T) {
	db, repo, auth, dir := stack(t)
	watchA := NewWatcher()
	hA := buildHandler(db, repo, auth, dir, func(d *Dependencies, _ string) { d.Watch = watchA })
	hB := buildHandler(db, repo, auth, dir, nil)
	if r := publish(t, hB, "pss-one", "g1", "root", nil, []string{"s"}, 0); r.status != 201 {
		t.Fatal(r.status)
	}
	a := stage(t, hA, "pss-one", "g1", "a", strPtr("root"))
	b := stage(t, hB, "pss-two", "g1", "b", strPtr("a"))
	watchA.mu.Lock()
	locked := true
	answer := make(chan response, 1)
	body := mustJSON(t, commitRequest{Staging: a, BlockCount: 0, ExpectedRevision: 1})
	go func() { answer <- do(hA, "POST", "/v1/dataset/head", "pss-one", body) }()
	defer func() {
		if locked {
			watchA.mu.Unlock()
		}
		select {
		case <-answer:
		case <-time.After(2 * time.Second):
			t.Error("commit A did not finish")
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		rev, err := repo.Revision(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if rev == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("A did not commit")
		}
		time.Sleep(time.Millisecond)
	}
	rB := do(hB, "POST", "/v1/dataset/head", "pss-two", mustJSON(t, commitRequest{Staging: b, BlockCount: 0, ExpectedRevision: 2}))
	if rB.status != 201 {
		t.Fatalf("B: %d %s", rB.status, rB.body.String())
	}
	watchA.mu.Unlock()
	locked = false
	rA := <-answer
	answer <- rA // leave completion evidence for unconditional cleanup
	var d datasetResponse
	decodeJSON(t, rA, &d)
	if rA.status != 201 || d.Revision != 2 || d.Head == nil || d.Head.Generation != "a" || d.Head.Parent == nil || *d.Head.Parent != "root" {
		t.Fatalf("inconsistent A: %d %+v", rA.status, d)
	}
	var next datasetResponse
	decodeJSON(t, rB, &next)
	if next.Revision != 3 || next.Head == nil || next.Head.Generation != "b" {
		t.Fatalf("inconsistent B: %+v", next)
	}
}
