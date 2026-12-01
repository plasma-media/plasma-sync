package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// pollAsync runs one long-poll request on the handler and reports the
// response through a channel, so tests can time out instead of hanging.
func pollAsync(h http.Handler, path, token string) chan response {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	out := make(chan response, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		out <- response{status: w.Code, header: w.Header(), body: *w.Body}
	}()
	return out
}

func await(t *testing.T, out chan response, within time.Duration) response {
	t.Helper()
	select {
	case r := <-out:
		return r
	case <-time.After(within):
		t.Fatal("long poll never answered")
		return response{}
	}
}

// A long poll answers 204 on timeout (§3.2) instead of holding the request.
func TestLongPollTimeoutReturns204(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) { d.Limits.MaxLongPollSeconds = 1 })
	start := time.Now()
	r := await(t, pollAsync(h, "/v1/dataset/changes?since=0&timeout=1", "pss-one"), 5*time.Second)
	if r.status != http.StatusNoContent {
		t.Fatalf("status %d: %s", r.status, r.body.String())
	}
	if took := time.Since(start); took < 500*time.Millisecond {
		t.Fatalf("returned too early: %v", took)
	}
}

// A commit or packet write wakes the long poll with the new revision (§3.5).
func TestLongPollWakesOnPublication(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	r := publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	if r.status != http.StatusCreated {
		t.Fatalf("publish: %d %s", r.status, r.body.String())
	}
	out := pollAsync(h, "/v1/dataset/changes?since=1&timeout=10", "pss-two")
	time.Sleep(100 * time.Millisecond)
	p := packetBody("g1", "gen1", `,"wake":2`)
	if r := putPacket(h, "pss-two", "gen1", p); r.status != http.StatusCreated {
		t.Fatalf("packet: %d", r.status)
	}
	got := await(t, out, 2*time.Second)
	if got.status != http.StatusOK {
		t.Fatalf("status %d: %s", got.status, got.body.String())
	}
	var resp changesResponse
	decodeJSON(t, got, &resp)
	if resp.Revision != 2 || resp.ServerID == "" {
		t.Fatalf("%+v", resp)
	}
	// A revision already past `since` answers immediately without waiting.
	out = pollAsync(h, "/v1/dataset/changes?since=0&timeout=10", "pss-one")
	got = await(t, out, time.Second)
	if got.status != http.StatusOK {
		t.Fatalf("immediate answer: %d", got.status)
	}
}

// Closing the connection ends the long poll at once (§3.5: отмена прерывает
// внешний I/O): the handler returns without writing a response.
func TestLongPollCancelOnDisconnect(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("GET", "/v1/dataset/changes?since=0&timeout=30", nil)
	r = r.WithContext(ctx)
	r.Header.Set("Authorization", "Bearer pss-one")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, r)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled connection kept the long poll")
	}
	if w.Body.Len() != 0 {
		t.Fatalf("disconnect wrote a response: %q", w.Body.String())
	}
}

// Revoking the device ends its in-flight long poll through the authenticator
// context and answers 401 revoked while the connection is still open (§4.2:
// отзыв закрывает long-poll; review finding: the answer must be defined, not
// an empty 200). The production push belongs to S4's revocation endpoint;
// this test drives the same interface its authenticator will implement.
func TestLongPollRevocationCancels(t *testing.T) {
	h, _, auth := openAPI(t, nil)
	out := pollAsync(h, "/v1/dataset/changes?since=0&timeout=30", "pss-one")
	time.Sleep(100 * time.Millisecond)
	auth.revoke("tv1")
	var r response
	select {
	case r = <-out:
	case <-time.After(2 * time.Second):
		t.Fatal("revocation did not end the long poll")
	}
	if r.status != http.StatusUnauthorized {
		t.Fatalf("revoked poll answered %d: %s", r.status, r.body.String())
	}
	if p := problemOf(t, r); p.Code != CodeRevoked || r.header.Get("WWW-Authenticate") == "" {
		t.Fatalf("%+v", p)
	}
	r = do(h, "GET", "/v1/dataset", "pss-one", nil)
	if r.status != http.StatusUnauthorized || problemOf(t, r).Code != CodeRevoked {
		t.Fatalf("revoked token still works: %d %s", r.status, r.body.String())
	}
}

// One long poll per token (§3.4): the second concurrent poll of the same
// device gets 429 rate_limited with Retry-After; another device is free.
func TestLongPollOnePerToken(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) { d.Limits.MaxLongPollSeconds = 30 })
	out := pollAsync(h, "/v1/dataset/changes?since=0&timeout=2", "pss-one")
	time.Sleep(100 * time.Millisecond)
	r := do(h, "GET", "/v1/dataset/changes?since=0&timeout=2", "pss-one", nil)
	if r.status != http.StatusTooManyRequests {
		t.Fatalf("second poll: %d %s", r.status, r.body.String())
	}
	p := problemOf(t, r)
	if p.Code != CodeRateLimited {
		t.Fatalf("code %s", p.Code)
	}
	retryAfter := r.header.Get("Retry-After")
	if n, err := strconv.Atoi(retryAfter); err != nil || n < 1 || n > 3 {
		t.Fatalf("Retry-After %q", retryAfter)
	}
	// A different device may poll at the same time.
	other := pollAsync(h, "/v1/dataset/changes?since=0&timeout=2", "pss-two")
	select {
	case <-other:
		t.Fatal("second device's poll was rejected or ended early unexpectedly")
	case <-time.After(300 * time.Millisecond):
	}
	await(t, other, 5*time.Second)
	await(t, out, 5*time.Second)
}

// Parameter rules: negative or malformed since/timeout are invalid; a huge
// timeout clamps to the server maximum.
func TestChangesParameterValidation(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) { d.Limits.MaxLongPollSeconds = 1 })
	for _, q := range []string{"since=-1", "since=x", "timeout=-1", "timeout=x"} {
		t.Run(q, func(t *testing.T) {
			r := do(h, "GET", "/v1/dataset/changes?"+q, "pss-one", nil)
			if r.status != http.StatusBadRequest {
				t.Fatalf("status %d", r.status)
			}
			if p := problemOf(t, r); p.Code != CodeInvalid {
				t.Fatalf("code %s", p.Code)
			}
		})
	}
	// timeout=3600 clamps to the 1-second test limit: 204, not a hang.
	start := time.Now()
	r := await(t, pollAsync(h, "/v1/dataset/changes?since=0&timeout=3600", "pss-one"), 5*time.Second)
	if r.status != http.StatusNoContent || time.Since(start) > 3*time.Second {
		t.Fatalf("clamp: status %d after %v", r.status, time.Since(start))
	}
	// The clamp happens before the unit conversion: the largest int64 must
	// not overflow time.Duration into an immediate answer (review finding).
	start = time.Now()
	r = await(t, pollAsync(h, "/v1/dataset/changes?since=0&timeout=9223372036854775807", "pss-one"), 5*time.Second)
	if r.status != http.StatusNoContent {
		t.Fatalf("huge timeout: status %d", r.status)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Fatalf("huge timeout ended after %v, clamp was skipped", elapsed)
	}
}

// PLASMA_SYNC_MAX_STORAGE: once the quota is exhausted, new bytes answer
// 507 storage_full while byte-identical retries, the commit of an already
// staged publication and all reads keep working (§3.4, §5; review finding).
func TestStorageFullRejectsWrites(t *testing.T) {
	db, repo, auth, dir := stack(t)
	generous := buildHandler(db, repo, auth, dir, nil)
	// Phase one: a publication, one packet and a fully staged successor.
	rootStaging := stage(t, generous, "pss-one", "g1", "gen1", nil)
	if r := do(generous, "PUT", "/v1/stagings/"+rootStaging+"/blocks/0", "pss-one", []byte("snap")); r.status != http.StatusCreated {
		t.Fatalf("root block: %d", r.status)
	}
	if r := do(generous, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: rootStaging, BlockCount: 1, ExpectedRevision: 0})); r.status != http.StatusCreated {
		t.Fatalf("publish: %d %s", r.status, r.body.String())
	}
	stored := packetBody("g1", "gen1", `,"stored":1`)
	r := putPacket(generous, "pss-one", "gen1", stored)
	if r.status != http.StatusCreated {
		t.Fatalf("packet under budget: %d %s", r.status, r.body.String())
	}
	var storedSeq seqResponse
	decodeJSON(t, r, &storedSeq)
	nextStaging := stage(t, generous, "pss-one", "g1", "gen2", strPtr("gen1"))
	if r := do(generous, "PUT", "/v1/stagings/"+nextStaging+"/blocks/0", "pss-one", []byte("next")); r.status != http.StatusCreated {
		t.Fatalf("staged block: %d", r.status)
	}
	// An uncommitted block for the identical-retry case: published stagings
	// are immutable, so the retry must target a staging that is still open.
	extraStaging := stage(t, generous, "pss-one", "g1", "gen3", strPtr("gen2"))
	if r := do(generous, "PUT", "/v1/stagings/"+extraStaging+"/blocks/0", "pss-one", []byte("extra")); r.status != http.StatusCreated {
		t.Fatalf("extra block: %d", r.status)
	}
	// Phase two: the live database exceeds one byte, so every byte-adding
	// write is over the quota while proven retries stay available.
	tight := handlerOver(db, repo, auth, dir, func(d *Dependencies, dir string) {
		d.Quota = NewQuota(filepath.Join(dir, "plasma-sync.db"), 1)
	})
	r = putPacket(tight, "pss-one", "gen1", stored)
	if r.status != http.StatusOK {
		t.Fatalf("identical packet retry under quota: %d %s", r.status, r.body.String())
	}
	var retry seqResponse
	decodeJSON(t, r, &retry)
	if retry.Seq != storedSeq.Seq {
		t.Fatalf("retry seq %d != %d", retry.Seq, storedSeq.Seq)
	}
	fresh := packetBody("g1", "gen1", `,"fresh":1`)
	r = putPacket(tight, "pss-one", "gen1", fresh)
	if r.status != http.StatusInsufficientStorage || problemOf(t, r).Code != CodeStorageFull {
		t.Fatalf("fresh packet: %d %s", r.status, r.body.String())
	}
	r = do(tight, "PUT", "/v1/stagings/"+extraStaging+"/blocks/0", "pss-one", []byte("extra"))
	if r.status != http.StatusOK {
		t.Fatalf("identical block retry under quota: %d %s", r.status, r.body.String())
	}
	r = do(tight, "PUT", "/v1/stagings/"+extraStaging+"/blocks/1", "pss-one", []byte("new bytes"))
	if r.status != http.StatusInsufficientStorage || problemOf(t, r).Code != CodeStorageFull {
		t.Fatalf("fresh block: %d %s", r.status, r.body.String())
	}
	r = do(tight, "POST", "/v1/stagings", "pss-one", mustJSON(t, stagingRequest{Group: "g1", Generation: "gen3", Parent: strPtr("gen2")}))
	if r.status != http.StatusInsufficientStorage || problemOf(t, r).Code != CodeStorageFull {
		t.Fatalf("new staging: %d %s", r.status, r.body.String())
	}
	// Committing the already staged successor stays allowed: its bytes are
	// accounted, and blocking it would strand the publication.
	r = do(tight, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: nextStaging, BlockCount: 1, ExpectedRevision: 2}))
	if r.status != http.StatusCreated {
		t.Fatalf("commit of a staged publication: %d %s", r.status, r.body.String())
	}
	// Reads still work while writes are rejected.
	if r := do(tight, "GET", "/v1/dataset", "pss-one", nil); r.status != http.StatusOK {
		t.Fatalf("read under quota: %d", r.status)
	}
	r = do(tight, "GET", "/v1/dataset/changes?since=3&timeout=0", "pss-one", nil)
	if r.status != http.StatusNoContent {
		t.Fatalf("long poll under quota: %d", r.status)
	}
}

// DELETE /v1/dataset?confirm=<serverId> removes the server copy: explicit
// confirm, wake for long polls, empty dataset afterwards and the first
// publication allowed again.
func TestDeleteDataset(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	p := packetBody("g1", "gen1", `,"one":1`)
	putPacket(h, "pss-two", "gen1", p)
	r := do(h, "GET", "/v1/dataset", "pss-two", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Revision != 2 || cut.ServerID == "" {
		t.Fatalf("%+v", cut)
	}
	// Wrong or missing confirm is rejected.
	if r := do(h, "DELETE", "/v1/dataset", "pss-one", nil); r.status != http.StatusBadRequest {
		t.Fatalf("missing confirm: %d", r.status)
	}
	if r := do(h, "DELETE", "/v1/dataset?confirm=wrong", "pss-one", nil); r.status != http.StatusBadRequest {
		t.Fatalf("wrong confirm: %d", r.status)
	}
	// A waiting long poll wakes on the deletion.
	out := pollAsync(h, "/v1/dataset/changes?since=2&timeout=10", "pss-two")
	time.Sleep(100 * time.Millisecond)
	r = do(h, "DELETE", "/v1/dataset?confirm="+cut.ServerID, "pss-one", nil)
	if r.status != http.StatusOK {
		t.Fatalf("delete: %d %s", r.status, r.body.String())
	}
	var del changesResponse
	decodeJSON(t, r, &del)
	if del.Revision != 3 || del.ServerID != cut.ServerID {
		t.Fatalf("%+v", del)
	}
	if got := await(t, out, 2*time.Second); got.status != http.StatusOK {
		t.Fatalf("long poll after delete: %d %s", got.status, got.body.String())
	}
	// The dataset is empty again: explicit head null and a fresh revision.
	r = do(h, "GET", "/v1/dataset", "pss-two", nil)
	decodeJSON(t, r, &cut)
	if cut.Head != nil || cut.Revision != 3 {
		t.Fatalf("dataset not empty: %+v", cut)
	}
	// Packets of the removed generation bootstrap the client to reconcile.
	r = do(h, "GET", "/v1/generations/gen1/packets", "pss-two", nil)
	if pr := problemOf(t, r); r.status != http.StatusConflict || pr.Code != CodeBootstrapRequired || pr.Head != nil {
		t.Fatalf("old packets after delete: %d %s", r.status, r.body.String())
	}
	// The first publication is allowed again, with parent == null.
	r = publish(t, h, "pss-one", "g1", "fresh", nil, []string{"s2"}, 3)
	if r.status != http.StatusCreated {
		t.Fatalf("republish after delete: %d %s", r.status, r.body.String())
	}
	if head := headJSONOf(t, r); head.Generation != "fresh" || head.Parent != nil || len(head.Ancestors) != 0 {
		t.Fatalf("%+v", head)
	}
}
