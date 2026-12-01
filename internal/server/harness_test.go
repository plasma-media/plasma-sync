package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/plasma-media/plasma-sync/internal/storage"
)

// fakeAuth is the test token source: two devices with fixed tokens, and a
// revoke that cancels the contexts of in-flight requests at once.
type fakeAuth struct {
	mu      sync.Mutex
	tokens  map[string]string
	revoked map[string]bool
	cancels map[string][]context.CancelFunc
}

func (f *fakeAuth) Authorize(ctx context.Context, token string) (context.Context, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	device, ok := f.tokens[token]
	if !ok {
		return nil, "", ErrUnknownToken
	}
	if f.revoked[device] {
		return nil, "", ErrRevokedToken
	}
	deviceCtx, cancel := context.WithCancel(ctx)
	f.cancels[device] = append(f.cancels[device], cancel)
	return deviceCtx, device, nil
}

func (f *fakeAuth) revoke(device string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked[device] = true
	for _, cancel := range f.cancels[device] {
		cancel()
	}
	f.cancels[device] = nil
}

// openAPI builds the full handler over a real SQLite repository. mutate may
// replace limits, the quota or the watcher for one test; dir is the database
// directory behind the handler.
func openAPI(t *testing.T, mutate func(d *Dependencies, dir string)) (http.Handler, *storage.Repository, *fakeAuth) {
	t.Helper()
	dir := t.TempDir()
	db, err := storage.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repo := storage.New(db)
	// The fake tokens map to device rows so the staging foreign key holds.
	for _, device := range []string{"tv1", "tv2"} {
		sum := sha256.Sum256([]byte(device))
		if err := repo.CreateDevice(context.Background(), storage.Device{ID: device, Name: device, TokenHash: sum[:], CreatedAt: 1}); err != nil {
			t.Fatal(err)
		}
	}
	auth := &fakeAuth{
		tokens:  map[string]string{"pss-one": "tv1", "pss-two": "tv2"},
		revoked: map[string]bool{},
		cancels: map[string][]context.CancelFunc{},
	}
	d := Dependencies{
		DB:      db,
		Repo:    repo,
		Auth:    auth,
		Version: "test-version",
		Limits:  DefaultLimits(1 << 30),
		Quota:   NewQuota(filepath.Join(dir, "plasma-sync.db"), 1<<30),
		Watch:   NewWatcher(),
	}
	if mutate != nil {
		mutate(&d, dir)
	}
	return Handler(d), repo, auth
}

type response struct {
	status int
	header http.Header
	body   bytes.Buffer
}

func do(h http.Handler, method, path, token string, body []byte) response {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return response{status: w.Code, header: w.Header(), body: *w.Body}
}

func decodeJSON(t *testing.T, r response, into any) {
	t.Helper()
	if err := json.Unmarshal(r.body.Bytes(), into); err != nil {
		t.Fatalf("bad JSON %q: %v", r.body.String(), err)
	}
}

func problemOf(t *testing.T, r response) problem {
	t.Helper()
	var p problem
	decodeJSON(t, r, &p)
	if r.header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("problem is not application/problem+json: %s", r.header.Get("Content-Type"))
	}
	return p
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// packetBody builds a deterministic envelope; the id is its sha-256.
func packetBody(group, generation, extra string) []byte {
	return []byte(fmt.Sprintf(`{"format":1,"group":%q,"generation":%q%s}`, group, generation, extra))
}

func packetID(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// stage performs POST /v1/stagings and returns the staging id.
func stage(t *testing.T, h http.Handler, token, group, generation string, parent *string) string {
	t.Helper()
	r := do(h, "POST", "/v1/stagings", token, mustJSON(t, stagingRequest{Group: group, Generation: generation, Parent: parent}))
	if r.status != http.StatusCreated {
		t.Fatalf("staging status %d: %s", r.status, r.body.String())
	}
	var resp struct {
		Staging string `json:"staging"`
	}
	decodeJSON(t, r, &resp)
	return resp.Staging
}

// publish performs the whole §3.2 publication flow and returns the head
// response of the commit.
func publish(t *testing.T, h http.Handler, token, group, generation string, parent *string, blocks []string, expected int64) response {
	t.Helper()
	stagingID := stage(t, h, token, group, generation, parent)
	for i, b := range blocks {
		r := do(h, "PUT", "/v1/stagings/"+stagingID+"/blocks/"+strconv.Itoa(i), token, []byte(b))
		if r.status != http.StatusCreated {
			t.Fatalf("block status %d: %s", r.status, r.body.String())
		}
	}
	return do(h, "POST", "/v1/dataset/head", token, mustJSON(t, commitRequest{Staging: stagingID, BlockCount: len(blocks), ExpectedRevision: expected}))
}

func headJSONOf(t *testing.T, r response) headJSON {
	t.Helper()
	var d datasetResponse
	decodeJSON(t, r, &d)
	if d.Head == nil {
		t.Fatalf("expected a head: %s", r.body.String())
	}
	return *d.Head
}
