package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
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

// A candidate that claims another group cannot continue the chain: the
// dataset keeps one group (§3.2 step 4). Regression for the reviewer's
// surviving mutation R1.
func TestCommitRejectsForeignGroup(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	stagingID := stage(t, h, "pss-one", "g2", "gen2", strPtr("gen1"))
	if r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/0", "pss-one", []byte("snap2")); r.status != http.StatusCreated {
		t.Fatalf("block: %d", r.status)
	}
	r := do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 1, ExpectedRevision: 1}))
	if r.status != http.StatusConflict || problemOf(t, r).Code != CodeGenerationConflict {
		t.Fatalf("foreign group commit: %d %s", r.status, r.body.String())
	}
	// The head is unchanged and still belongs to g1.
	r = do(h, "GET", "/v1/dataset", "pss-one", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Head == nil || cut.Head.Generation != "gen1" || cut.Head.Group != "g1" || cut.Revision != 1 {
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
	const iterations = 60
	const hammers = 4
	for i := 0; i < iterations; i++ {
		h, _, _ := openAPI(t, func(d *Dependencies, dir string) {
			d.Limits.RequestsPerSecondPerToken = 1000000
		})
		if r := publish(t, h, "pss-one", "g1", "root", nil, []string{"s"}, 0); r.status != http.StatusCreated {
			t.Fatalf("root: %d %s", r.status, r.body.String())
		}
		aGen := fmt.Sprintf("a-%d", i)
		aStaging := stage(t, h, "pss-one", "g1", aGen, strPtr("root"))
		if r := do(h, "PUT", "/v1/stagings/"+aStaging+"/blocks/0", "pss-one", []byte("a")); r.status != http.StatusCreated {
			t.Fatalf("a block: %d", r.status)
		}
		answerA := make(chan response, 1)
		go func() {
			answerA <- do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: aStaging, BlockCount: 1, ExpectedRevision: 1}))
		}()
		// The hammers keep waiting for revision 2 and continue the chain at
		// revision 3 as soon as one of them acquires the connection.
		landed := make(chan response, hammers)
		var stop sync.Mutex
		stopped := false
		var wg sync.WaitGroup
		for hj := 0; hj < hammers; hj++ {
			bGen := fmt.Sprintf("b-%d-%d", i, hj)
			bStaging := stage(t, h, "pss-one", "g1", bGen, strPtr(aGen))
			if r := do(h, "PUT", "/v1/stagings/"+bStaging+"/blocks/0", "pss-one", []byte("b")); r.status != http.StatusCreated {
				t.Fatalf("b block: %d", r.status)
			}
			wg.Add(1)
			go func(stagingID string) {
				defer wg.Done()
				for attempt := 0; attempt < 20000; attempt++ {
					stop.Lock()
					s := stopped
					stop.Unlock()
					if s {
						return
					}
					r := do(h, "POST", "/v1/dataset/head", "pss-one", mustJSON(t, commitRequest{Staging: stagingID, BlockCount: 1, ExpectedRevision: 2}))
					if r.status == http.StatusCreated {
						stop.Lock()
						stopped = true
						stop.Unlock()
						landed <- r
						return
					}
					if r.status != http.StatusPreconditionFailed && r.status != http.StatusConflict {
						t.Errorf("hammer answered %d: %s", r.status, r.body.String())
						return
					}
				}
			}(bStaging)
		}
		go func() { wg.Wait(); close(landed) }()
		answerB, ok := <-landed
		if !ok {
			t.Fatalf("iteration %d: no successor landed", i)
		}
		rA := <-answerA
		if rA.status != http.StatusCreated {
			t.Fatalf("iteration %d: A answered %d: %s", i, rA.status, rA.body.String())
		}
		// A's answer must describe its own publication: its head with its own
		// revision, never a successor's head mixed with revision 2.
		var dA datasetResponse
		decodeJSON(t, rA, &dA)
		if dA.Revision != 2 || dA.Head == nil || dA.Head.Generation != aGen || dA.Head.Parent == nil || *dA.Head.Parent != "root" {
			t.Fatalf("iteration %d: inconsistent answer for A: %+v", i, dA)
		}
		// The successor's answer is its own cut as well.
		var dB datasetResponse
		decodeJSON(t, answerB, &dB)
		if dB.Revision != 3 || dB.Head == nil || dB.Head.Parent == nil || *dB.Head.Parent != aGen {
			t.Fatalf("iteration %d: inconsistent answer for the successor: %+v", i, dB)
		}
		wg.Wait()
	}
}
