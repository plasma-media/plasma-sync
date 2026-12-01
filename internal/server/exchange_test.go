package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// PUT of the same package is idempotent (§3.2, S3 acceptance): the retry
// answers 200 with the original seq and does not move the revision.
func TestPutPacketIdempotent(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	body := packetBody("g1", "gen1", `,"events":[{"id":"e1"}]`)

	r := putPacket(h, "pss-one", "gen1", body)
	if r.status != http.StatusCreated {
		t.Fatalf("first put status %d: %s", r.status, r.body.String())
	}
	var first seqResponse
	decodeJSON(t, r, &first)
	if first.Seq != 2 || first.ServerID == "" {
		t.Fatalf("%+v", first)
	}

	r = putPacket(h, "pss-one", "gen1", body)
	if r.status != http.StatusOK {
		t.Fatalf("retry status %d: %s", r.status, r.body.String())
	}
	var retry seqResponse
	decodeJSON(t, r, &retry)
	if retry.Seq != first.Seq {
		t.Fatalf("retry seq %d != %d", retry.Seq, first.Seq)
	}
	r = do(h, "GET", "/v1/dataset", "pss-one", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Revision != 2 {
		t.Fatalf("retry moved revision: %+v", cut)
	}

	// Other bytes get their own id, so reusing this id means the body no
	// longer matches its sha-256: invalid, never a rewrite (§3.2). The
	// same-id-different-bytes conflict stays a storage invariant.
	other := packetBody("g1", "gen1", `,"events":[{"id":"e2"}]`)
	if packetID(other) == packetID(body) {
		t.Fatal("bodies must differ")
	}
	r = putPacketWithID(h, "pss-one", "gen1", packetID(body), other)
	if r.status != http.StatusBadRequest || problemOf(t, r).Code != CodeInvalid {
		t.Fatalf("status %d: %s", r.status, r.body.String())
	}
}

// The §3.2 packet checks: size, JSON object, format, generation match, id
// digest and Content-Digest, each with the §3.3 error code.
func TestPutPacketRejections(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	bad := []struct {
		name   string
		body   []byte
		idFunc func([]byte) string
		status int
		code   string
	}{
		{"not json", []byte("not json"), packetID, http.StatusBadRequest, CodeInvalid},
		{"not an object", []byte(`[1,2]`), packetID, http.StatusBadRequest, CodeInvalid},
		{"format 2", []byte(`{"format":2,"group":"g1","generation":"gen1","x":1}`), packetID, http.StatusBadRequest, CodeInvalid},
		{"wrong generation field", packetBody("g1", "other", ""), func([]byte) string {
			return packetID([]byte(`{"format":1,"group":"g1","generation":"gen1"}`))
		}, http.StatusBadRequest, CodeInvalid},
		{"id not hex", packetBody("g1", "gen1", ""), func([]byte) string {
			return "zz" + packetID(packetBody("g1", "gen1", ""))[2:]
		}, http.StatusBadRequest, CodeInvalid},
		{"id not the body sha", packetBody("g1", "gen1", `,"real":1`), func([]byte) string {
			return packetID(packetBody("g1", "gen1", `,"other":true`))
		}, http.StatusBadRequest, CodeInvalid},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			r := putPacketWithID(h, "pss-one", "gen1", tc.idFunc(tc.body), tc.body)
			if r.status != tc.status {
				t.Fatalf("status %d: %s", r.status, r.body.String())
			}
			if p := problemOf(t, r); p.Code != tc.code {
				t.Fatalf("code %s", p.Code)
			}
		})
	}
	// A well-formed packet with the wrong group is invalid data (§3.2).
	wrongGroup := packetBody("g2", "gen1", "")
	r := putPacketWithID(h, "pss-one", "gen1", packetID(wrongGroup), wrongGroup)
	if r.status != http.StatusBadRequest || problemOf(t, r).Code != CodeInvalid {
		t.Fatalf("wrong group: %d %s", r.status, r.body.String())
	}
	// Content-Digest is mandatory for packets and verified before the write
	// (§3.1, review finding): a missing or mismatching digest rejects the
	// write, a matching one is accepted.
	good := packetBody("g1", "gen1", `,"digest":1`)
	digestReq := httptest.NewRequest("PUT", "/v1/generations/gen1/packets/"+packetID(good), bytes.NewReader(good))
	digestReq.Header.Set("Authorization", "Bearer pss-one")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, digestReq)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing digest accepted: %d %s", w.Code, w.Body.String())
	}
	if p := problemOf(t, response{status: w.Code, header: w.Header(), body: *w.Body}); p.Code != CodeInvalid {
		t.Fatalf("code %s", p.Code)
	}
	digestReq = httptest.NewRequest("PUT", "/v1/generations/gen1/packets/"+packetID(good), bytes.NewReader(good))
	digestReq.Header.Set("Authorization", "Bearer pss-one")
	digestReq.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString([]byte("wrong digest bytes"))+":")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, digestReq)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatching digest accepted: %d %s", w.Code, w.Body.String())
	}
	if p := problemOf(t, response{status: w.Code, header: w.Header(), body: *w.Body}); p.Code != CodeInvalid {
		t.Fatalf("code %s", p.Code)
	}
	sum := sha256.Sum256(good)
	digestReq = httptest.NewRequest("PUT", "/v1/generations/gen1/packets/"+packetID(good), bytes.NewReader(good))
	digestReq.Header.Set("Authorization", "Bearer pss-one")
	digestReq.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, digestReq)
	if w.Code != http.StatusCreated {
		t.Fatalf("matching digest rejected: %d %s", w.Code, w.Body.String())
	}
}

// A packet PUT to the empty server or a non-head generation answers
// bootstrap_required with the current head (§3.2, 22:135) — including retries
// after a lost ACK; reads of an old generation answer 410 (§3.3).
func TestOldGenerationRequiresBootstrap(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	empty := packetBody("g1", "gen1", "")
	r := putPacket(h, "pss-one", "gen1", empty)
	if r.status != http.StatusConflict {
		t.Fatalf("empty server: %d %s", r.status, r.body.String())
	}
	p := problemOf(t, r)
	if p.Code != CodeBootstrapRequired || p.Head != nil {
		t.Fatalf("%+v", p)
	}

	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	publish(t, h, "pss-one", "g1", "gen2", strPtr("gen1"), []string{"s2"}, 1)
	old := packetBody("g1", "gen1", `,"lost":true`)
	r = putPacket(h, "pss-two", "gen1", old)
	if r.status != http.StatusConflict {
		t.Fatalf("old generation: %d %s", r.status, r.body.String())
	}
	p = problemOf(t, r)
	if p.Code != CodeBootstrapRequired || p.Head == nil || p.Head.Generation != "gen2" || p.Revision != 2 {
		t.Fatalf("%+v", p)
	}
	// Reads of an old generation are 410 and never mix into the feed.
	r = do(h, "GET", "/v1/generations/gen1/packets?after=0&upTo=3", "pss-two", nil)
	if r.status != http.StatusGone || problemOf(t, r).Code != CodeGenerationGone {
		t.Fatalf("old generation read: %d %s", r.status, r.body.String())
	}
	// An unknown generation is a plain 404.
	r = do(h, "GET", "/v1/generations/never/packets", "pss-two", nil)
	if r.status != http.StatusNotFound || problemOf(t, r).Code != CodeNotFound {
		t.Fatalf("unknown generation read: %d %s", r.status, r.body.String())
	}
}

// Pages are bounded by count and bytes with a minimum of one packet, honour
// the inspected revision and excludeOwn, and page by seq (§3.2).
func TestPacketsPagination(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, dir string) {
		d.Limits.MaxPacketsPerPage = 3
		d.Limits.MaxPageBytes = 4 << 20
	})
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	put := func(device, extra string) int64 {
		t.Helper()
		body := packetBody("g1", "gen1", extra)
		r := putPacket(h, device, "gen1", body)
		if r.status != http.StatusCreated {
			t.Fatalf("put %d: %s", r.status, r.body.String())
		}
		var s seqResponse
		decodeJSON(t, r, &s)
		return s.Seq
	}
	put("pss-one", `,"a":1`)
	put("pss-two", `,"b":2`)
	cut := put("pss-two", `,"c":3`)
	put("pss-two", `,"d":4`)

	// The inspected revision bounds the page: nothing beyond the cut.
	r := do(h, "GET", "/v1/generations/gen1/packets?after=0&upTo="+strconv.FormatInt(cut, 10), "pss-one", nil)
	if r.status != http.StatusOK {
		t.Fatalf("status %d: %s", r.status, r.body.String())
	}
	var page packetsResponse
	decodeJSON(t, r, &page)
	if len(page.Items) != 3 {
		t.Fatalf("cut page: %+v", page)
	}
	// Walking every page under the cut must never surface the packet written
	// after it, whatever the page boundaries are.
	cutAfter, cutTotal := int64(0), 0
	for {
		r := do(h, "GET", "/v1/generations/gen1/packets?after="+strconv.FormatInt(cutAfter, 10)+"&upTo="+strconv.FormatInt(cut, 10), "pss-one", nil)
		decodeJSON(t, r, &page)
		for _, item := range page.Items {
			if item.Seq > cut {
				t.Fatalf("packet beyond the cut: %+v", item)
			}
		}
		cutTotal += len(page.Items)
		if page.Next == nil {
			break
		}
		cutAfter = *page.Next
	}
	if cutTotal != 3 {
		t.Fatalf("cut walk returned %d packets", cutTotal)
	}

	// excludeOwn hides only the requesting device's packets: pss-one sees the
	// three packets of tv2, and none of its own.
	r = do(h, "GET", "/v1/generations/gen1/packets?after=0&upTo=9&excludeOwn=true", "pss-one", nil)
	decodeJSON(t, r, &page)
	if len(page.Items) != 3 {
		t.Fatalf("excludeOwn page: %+v", page)
	}
	own := packetBody("g1", "gen1", `,"a":1`)
	for _, item := range page.Items {
		if string(item.Packet) == string(own) {
			t.Fatal("own packet appeared in the excludeOwn page")
		}
	}
	// Bad excludeOwn values are invalid.
	if r := do(h, "GET", "/v1/generations/gen1/packets?excludeOwn=yes", "pss-one", nil); r.status != http.StatusBadRequest {
		t.Fatal(r.status)
	}

	// Count bound: three packets per page, continuing via next.
	seen := 0
	var after int64
	for {
		r := do(h, "GET", "/v1/generations/gen1/packets?after="+strconv.FormatInt(after, 10)+"&upTo=9", "pss-one", nil)
		decodeJSON(t, r, &page)
		seen += len(page.Items)
		if page.Next == nil {
			break
		}
		after = *page.Next
		if len(page.Items) != 3 {
			t.Fatalf("count bound broken: %+v", page)
		}
	}
	if seen != 4 {
		t.Fatalf("seen %d", seen)
	}

	// Byte bound: the page returns at least one packet and continues.
	h2, _, _ := openAPI(t, func(d *Dependencies, dir string) {
		d.Limits.MaxPacketsPerPage = 64
		d.Limits.MaxPageBytes = 8
	})
	publish(t, h2, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)
	put2 := func(extra string) {
		body := packetBody("g1", "gen1", extra)
		if r := putPacket(h2, "pss-one", "gen1", body); r.status != http.StatusCreated {
			t.Fatalf("put %d", r.status)
		}
	}
	put2(`,"a":1`)
	put2(`,"b":2`)
	total := 0
	var cursor int64
	for {
		r := do(h2, "GET", "/v1/generations/gen1/packets?after="+strconv.FormatInt(cursor, 10)+"&upTo=9", "pss-one", nil)
		decodeJSON(t, r, &page)
		total += len(page.Items)
		if page.Next == nil {
			break
		}
		if len(page.Items) == 0 {
			t.Fatal("page below the minimum of one packet")
		}
		cursor = *page.Next
	}
	if total != 2 {
		t.Fatalf("byte-bounded pages returned %d packets", total)
	}
	// Negative cursors are invalid.
	if r := do(h2, "GET", "/v1/generations/gen1/packets?after=-1", "pss-one", nil); r.status != http.StatusBadRequest {
		t.Fatal(r.status)
	}
	if r := do(h2, "GET", "/v1/generations/gen1/packets?upTo=-1", "pss-one", nil); r.status != http.StatusBadRequest {
		t.Fatal(r.status)
	}
}

// Concurrent PUTs of the same id: identical bytes all succeed with the same
// seq and move the revision once; different bytes leave exactly one winner.
func TestConcurrentPacketPuts(t *testing.T) {
	h, _, _ := openAPI(t, nil)
	publish(t, h, "pss-one", "g1", "gen1", nil, []string{"s"}, 0)

	same := packetBody("g1", "gen1", `,"same":1`)
	const n = 8
	results := make(chan response, n)
	for i := 0; i < n; i++ {
		go func() { results <- putPacket(h, "pss-two", "gen1", same) }()
	}
	seqs := map[int64]bool{}
	for i := 0; i < n; i++ {
		r := <-results
		if r.status != http.StatusCreated && r.status != http.StatusOK {
			t.Fatalf("concurrent identical put failed: %d %s", r.status, r.body.String())
		}
		var s seqResponse
		decodeJSON(t, r, &s)
		seqs[s.Seq] = true
	}
	if len(seqs) != 1 {
		t.Fatalf("identical puts disagree on seq: %v", seqs)
	}
	r := do(h, "GET", "/v1/dataset", "pss-one", nil)
	var cut datasetResponse
	decodeJSON(t, r, &cut)
	if cut.Revision != 2 {
		t.Fatalf("revision after concurrent identical puts: %+v", cut)
	}

	winnerSeq := int64(0)
	results = make(chan response, n)
	for i := 0; i < n; i++ {
		// Distinct packets racing for the next sequence: every writer gets
		// its own consecutive seq and all of them are stored.
		body := packetBody("g1", "gen1", fmt.Sprintf(`,"clash":%d`, i+1))
		go func(b []byte) { results <- putPacket(h, "pss-two", "gen1", b) }(body)
	}
	created := 0
	for i := 0; i < n; i++ {
		r := <-results
		if r.status != http.StatusCreated {
			t.Fatalf("unexpected status %d: %s", r.status, r.body.String())
		}
		created++
		var s seqResponse
		decodeJSON(t, r, &s)
		if s.Seq > winnerSeq {
			winnerSeq = s.Seq
		}
	}
	if created != n {
		t.Fatalf("all %d writers must succeed, got %d", n, created)
	}
	r = do(h, "GET", "/v1/generations/gen1/packets?after=0&upTo=99", "pss-one", nil)
	var page packetsResponse
	decodeJSON(t, r, &page)
	if len(page.Items) != n+1 || page.Items[len(page.Items)-1].Seq != winnerSeq {
		t.Fatalf("stored packets: %+v", page)
	}
}
