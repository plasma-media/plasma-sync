package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/plasma-media/plasma-sync/internal/storage"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSetupCSRF(t *testing.T) {
	_, _, build, _, _ := identityStack(t)
	for _, tc := range []struct {
		media, origin, host string
		want                int
	}{
		{"text/plain", "http://evil.example", "192.168.1.2", 403},
		{"application/json", "http://evil.example", "192.168.1.2", 403},
		{"application/json", "http://192.168.1.3", "192.168.1.2", 403},
		{"application/json", "http://evil.example", "evil.example", 403},
		{"application/json", "null", "192.168.1.2", 403},
		{"application/json; charset=utf-8", "http://192.168.1.2", "192.168.1.2", 201},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+"/v1/setup", strings.NewReader(`{"password":"pass"}`))
		r.Header.Set("Content-Type", tc.media)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		build().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
	a := api{dep: Dependencies{PublicURL: "https://sync.example"}}
	r := httptest.NewRequest("POST", "https://sync.example/v1/setup", nil)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://sync.example")
	if !a.setupOriginAllowed(r) {
		t.Fatal("configured origin rejected")
	}
	r.TLS = nil // TLS terminates at the configured reverse proxy.
	if !a.setupOriginAllowed(r) {
		t.Fatal("configured proxy origin rejected")
	}
}

func TestLoginResponseContract(t *testing.T) {
	repo, _, build, _, _ := identityStack(t)
	if err := SetPassword(t.Context(), repo, "pass", true); err != nil {
		t.Fatal(err)
	}
	r := do(build(), "POST", "/v1/login", "", []byte(`{"password":"pass","deviceName":"TV"}`))
	var login map[string]string
	decodeJSON(t, r, &login)
	id, _ := repo.ServerID(t.Context())
	if login["serverId"] != id {
		t.Fatal("missing serverId", login)
	}
	r = do(build(), "GET", "/v1/devices", login["token"], nil)
	var devices []deviceJSON
	decodeJSON(t, r, &devices)
	currents := 0
	for _, d := range devices {
		if d.Current {
			currents++
			if d.ID != login["deviceId"] {
				t.Fatal("wrong current")
			}
		}
	}
	if currents != 1 {
		t.Fatal("current missing", devices)
	}
}

func TestAdmissionFloodDoesNotLockOtherIPs(t *testing.T) {
	now := time.Unix(1000, 0)
	var l loginLimiter
	for i := 0; i < 100; i++ {
		now = now.Add(time.Second)
		_, ok := l.reserve("attacker", now)
		if ok {
			l.result("attacker", now, false)
		}
		if _, ok := l.reserve("legitimate", now); !ok {
			t.Fatal("attacker locked another IP")
		}
	}
	for i := 0; i < 4200; i++ {
		now = now.Add(time.Second)
		if _, ok := l.reserve(fmt.Sprint(i), now); !ok {
			t.Fatal("table full denied fresh IP", i)
		}
	}
	if len(l.ips) != 4096 || l.ips["0"] != nil {
		t.Fatal("LRU not bounded/evicted")
	}
	// Global rejection must not allocate one bucket per rejected input.
	for i := 0; i < 10000; i++ {
		l.reserve("flood-"+fmt.Sprint(i), now)
	}
	if len(l.ips) != 4096 {
		t.Fatal(len(l.ips))
	}
	now = now.Add(time.Second)
	if _, ok := l.reserve("fresh-user", now); !ok {
		t.Fatal("fresh user locked after flood")
	}
	r := httptest.NewRequest("POST", "/v1/login", nil)
	r.RemoteAddr = "[fd00::1234]:33"
	a := api{}
	a.loginAdmission(httptest.NewRecorder(), r)
	r.RemoteAddr = "[fd00::9876]:33"
	w := httptest.NewRecorder()
	a.loginAdmission(w, r)
	if w.Code != 429 {
		t.Fatal("IPv6 /64 bypass")
	}
}

func TestLoginRouteRecordsFailures(t *testing.T) {
	repo, _, _, _, _ := identityStack(t)
	if err := SetPassword(t.Context(), repo, "pass", true); err != nil {
		t.Fatal(err)
	}
	a := api{dep: Dependencies{Repo: repo}}
	for i := 1; i <= 3; i++ {
		a.logins.mu.Lock()
		if b := a.logins.ips["192.0.2.1"]; b != nil {
			b.next = time.Time{}
		}
		a.logins.mu.Unlock()
		r := httptest.NewRequest("POST", "/v1/login", strings.NewReader(`{"password":"wrong","deviceName":"TV"}`))
		r.RemoteAddr = "192.0.2.1:1"
		before := time.Now()
		w := httptest.NewRecorder()
		a.login(w, r)
		if w.Code != 401 {
			t.Fatal(w.Code)
		}
		a.logins.mu.Lock()
		b := *a.logins.ips["192.0.2.1"]
		a.logins.mu.Unlock()
		if b.failures != uint(i) || b.next.Before(before.Add(time.Second*time.Duration(1<<(i-1)))) {
			t.Fatal("route did not record exponential failure", b)
		}
	}
}

// The repository spy checks the access strategy, not elapsed CPU time. Indexed
// digest lookup must not be replaced by enumeration with early-exit ==.
type authSpy struct {
	mu                 sync.Mutex
	d                  storage.Device
	lookup, enumerated int
	read, release      chan struct{}
	once               sync.Once
}

func (s *authSpy) DeviceByTokenHash(_ context.Context, hash []byte) (storage.Device, error) {
	s.mu.Lock()
	s.lookup++
	d := s.d
	s.mu.Unlock()
	if s.read != nil {
		s.once.Do(func() { close(s.read) })
		<-s.release
	}
	if !bytes.Equal(hash, d.TokenHash) {
		return storage.Device{}, storage.ErrNotFound
	}
	return d, nil
}
func (s *authSpy) Devices(context.Context) ([]storage.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enumerated++
	return []storage.Device{s.d}, nil
}
func (s *authSpy) TouchDevice(context.Context, string, int64) error { return nil }
func (s *authSpy) RevokeDevice(context.Context, string, int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.RevokedAt = sql.NullInt64{Int64: 1, Valid: true}
	return nil
}
func TestTokenUsesIndexedDigestLookup(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	s := &authSpy{d: storage.Device{ID: "tv", TokenHash: sum[:]}}
	auth := &TokenAuthenticator{Repo: s}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, err := auth.Authorize(ctx, "token"); err != nil {
		t.Fatal(err)
	}
	if s.lookup != 1 || s.enumerated != 0 {
		t.Fatal("token lookup enumerates/compares device hashes", s.lookup, s.enumerated)
	}
}
func TestAuthorizeRevokeRegistrationIsSerialized(t *testing.T) {
	sum := sha256.Sum256([]byte("token"))
	s := &authSpy{d: storage.Device{ID: "tv", TokenHash: sum[:]}, read: make(chan struct{}), release: make(chan struct{})}
	auth := &TokenAuthenticator{Repo: s}
	type result struct {
		ctx context.Context
		err error
	}
	answer := make(chan result, 1)
	go func() { ctx, _, err := auth.Authorize(t.Context(), "token"); answer <- result{ctx, err} }()
	<-s.read
	// At the precise DB-read boundary the mutex must already protect access.
	if auth.mu.TryLock() {
		auth.mu.Unlock()
		close(s.release)
		<-answer
		t.Fatal("revocation can slip between read and registration")
	}
	revoked := make(chan error, 1)
	go func() { revoked <- auth.Revoke(t.Context(), "tv") }()
	close(s.release)
	got := <-answer
	if got.err != nil {
		t.Fatal(got.err)
	}
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	select {
	case <-got.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("grant escaped revocation")
	}
}

func TestRevocationMapsStorageCancellationTo401(t *testing.T) {
	grant, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequest("POST", "/v1/stagings", nil)
	r = r.WithContext(context.WithValue(r.Context(), grantContextKey{}, grant))
	w := httptest.NewRecorder()
	a := api{}
	a.internal(w, r, context.Canceled)
	var p problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if w.Code != 401 || p.Code != CodeRevoked {
		t.Fatal(w.Code, p)
	}
	if errors.Is(r.Context().Err(), context.Canceled) {
		t.Fatal("request unexpectedly disconnected")
	}
}

type revokedDuringRead struct{}

func (revokedDuringRead) Authorize(ctx context.Context, _ string) (context.Context, string, error) {
	grant, cancel := context.WithCancel(ctx)
	cancel()
	return grant, "tv", nil
}
func TestRevokedDataRouteReturns401(t *testing.T) {
	h, _, _ := openAPI(t, func(d *Dependencies, _ string) { d.Auth = revokedDuringRead{} })
	for _, path := range []string{"/v1/dataset", "/v1/dataset/changes?since=0&timeout=1"} {
		r := do(h, "GET", path, "token", nil)
		if r.status != 401 || problemOf(t, r).Code != CodeRevoked {
			t.Fatal(path, r.status, r.body.String())
		}
	}
}

func TestXFFRightmostAcrossHeaderLines(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/login", nil)
	r.RemoteAddr = "192.168.1.4:33"
	r.Header.Add("X-Forwarded-For", "1.2.3.4, 198.51.100.7")
	r.Header.Add("X-Forwarded-For", "203.0.113.8")
	if got := clientIP(r, true); got != "203.0.113.8" {
		t.Fatal("client controlled prefix used", got)
	}
	if got := clientIP(r, false); got != "192.168.1.4" {
		t.Fatal("untrusted header used", got)
	}
}
