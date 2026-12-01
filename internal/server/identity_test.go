package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/plasma-media/plasma-sync/internal/logging"
	"github.com/plasma-media/plasma-sync/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

func identityStack(t *testing.T) (*storage.Repository, *TokenAuthenticator, func() http.Handler, *bytes.Buffer, *Watcher) {
	t.Helper()
	db, repo, _, _ := stack(t)
	auth := &TokenAuthenticator{Repo: repo}
	var logs bytes.Buffer
	watch := NewWatcher()
	build := func() http.Handler {
		return Handler(Dependencies{DB: db, Repo: repo, Auth: auth, Limits: DefaultLimits(1 << 30), Watch: watch, Logger: logging.New(&logs, nil)})
	}
	return repo, auth, build, &logs, watch
}
func loginDevice(t *testing.T, h http.Handler, password string) (string, string) {
	t.Helper()
	r := do(h, "POST", "/v1/login", "", mustJSON(t, map[string]string{"password": password, "deviceName": "TV"}))
	if r.status != 201 {
		t.Fatalf("login: %d %s", r.status, r.body.String())
	}
	var v map[string]string
	decodeJSON(t, r, &v)
	return v["token"], v["deviceId"]
}
func TestSetupLoginDevicesAndSecrets(t *testing.T) {
	repo, _, build, logs, _ := identityStack(t)
	ctx := context.Background()
	password := "unique-password-secret"
	r := do(build(), "POST", "/v1/login", "", []byte(`{"password":"x","deviceName":"TV"}`))
	if r.status != 409 {
		t.Fatal(r.status)
	}
	r = do(build(), "POST", "/v1/setup", "", mustJSON(t, map[string]string{"password": password}))
	if r.status != 201 {
		t.Fatal(r.status)
	}
	hash, err := repo.PasswordHash(ctx)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || hash == password {
		t.Fatal("not a bcrypt hash")
	}
	cost, _ := bcrypt.Cost([]byte(hash))
	if cost < 12 {
		t.Fatal(cost)
	}
	if r := do(build(), "POST", "/v1/setup", "", []byte(`{"password":"replacement"}`)); r.status != 409 {
		t.Fatal(r.status)
	}
	if r := do(build(), "POST", "/v1/login", "", []byte(`{"password":"wrong","deviceName":"TV"}`)); r.status != 401 {
		t.Fatal(r.status)
	}
	token, id := loginDevice(t, build(), password)
	token2, id2 := loginDevice(t, build(), password)
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "pss_"))
	if err != nil || len(raw) != 32 || !strings.HasPrefix(token, "pss_") || token == token2 || id == id2 {
		t.Fatal("bad tokens")
	}
	sum := sha256.Sum256([]byte(token))
	d, err := repo.DeviceByTokenHash(ctx, sum[:])
	if err != nil || d.ID != id || bytes.Equal(d.TokenHash, []byte(token)) {
		t.Fatal("wrong stored token")
	}
	if r := do(build(), "GET", "/v1/devices", "", nil); r.status != 401 {
		t.Fatal(r.status)
	}
	if r := do(build(), "PATCH", "/v1/devices/"+id, token, []byte(`{"name":"Living room"}`)); r.status != 204 {
		t.Fatal(r.status)
	}
	r = do(build(), "GET", "/v1/devices", token, nil)
	if r.status != 200 || !strings.Contains(r.body.String(), "Living room") || strings.Contains(r.body.String(), "TokenHash") || strings.Contains(r.body.String(), token) {
		t.Fatal(r.status, r.body.String())
	}
	if r := do(build(), "PATCH", "/v1/devices/"+id, token, []byte(`{"name":" "}`)); r.status != 400 {
		t.Fatal(r.status)
	}
	if r := do(build(), "PATCH", "/v1/devices/missing", token, []byte(`{"name":"TV"}`)); r.status != 404 {
		t.Fatal(r.status)
	}
	if err := SetPassword(ctx, repo, "replacement", false); err != nil {
		t.Fatal(err)
	}
	if r := do(build(), "GET", "/v1/devices", token, nil); r.status != 200 {
		t.Fatal("reset revoked token", r.status)
	}
	if r := do(build(), "DELETE", "/v1/devices/"+id, token2, nil); r.status != 204 {
		t.Fatal(r.status)
	}
	r = do(build(), "GET", "/v1/devices", token, nil)
	if r.status != 401 || problemOf(t, r).Code != CodeRevoked {
		t.Fatal(r.status)
	}
	if r := do(build(), "DELETE", "/v1/devices/missing", token2, nil); r.status != 404 {
		t.Fatal(r.status)
	}
	for _, secret := range []string{password, token, token2} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("secret in logs")
		}
	}
}
func TestPasswordByteLimitAndConcurrentSetup(t *testing.T) {
	repo, _, build, _, _ := identityStack(t)
	for _, p := range []string{"", strings.Repeat("é", 37)} {
		if r := do(build(), "POST", "/v1/setup", "", mustJSON(t, map[string]string{"password": p})); r.status != 400 {
			t.Fatal(r.status)
		}
	}
	if _, err := repo.PasswordHash(context.Background()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- do(build(), "POST", "/v1/setup", "", mustJSON(t, map[string]string{"password": strings.Repeat("é", 36)})).status
		}()
	}
	wg.Wait()
	close(statuses)
	counts := map[int]int{}
	for s := range statuses {
		counts[s]++
	}
	if counts[201] != 1 || counts[409] != 1 {
		t.Fatal(counts)
	}
	if err := SetPassword(context.Background(), repo, strings.Repeat("x", 73), false); err == nil {
		t.Fatal("accepted 73 bytes")
	}
	r := do(build(), "POST", "/v1/login", "", mustJSON(t, map[string]string{"password": strings.Repeat("é", 36) + "x", "deviceName": "TV"}))
	if r.status != 400 {
		t.Fatal(r.status)
	}
}
func TestProductionRevocationEndsPoll(t *testing.T) {
	repo, auth, build, _, watch := identityStack(t)
	if err := SetPassword(context.Background(), repo, "pass", true); err != nil {
		t.Fatal(err)
	}
	token, id := loginDevice(t, build(), "pass")
	admin, _ := loginDevice(t, build(), "pass")
	h := build()
	answer := make(chan response, 1)
	go func() { answer <- do(h, "GET", "/v1/dataset/changes?since=0&timeout=25", token, nil) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		watch.mu.Lock()
		n := len(watch.subs)
		watch.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("poll did not subscribe")
		}
		time.Sleep(time.Millisecond)
	}
	if r := do(h, "DELETE", "/v1/devices/"+id, admin, nil); r.status != 204 {
		t.Fatal(r.status)
	}
	select {
	case r := <-answer:
		if r.status != 401 || problemOf(t, r).Code != CodeRevoked {
			t.Fatal(r.status, r.body.String())
		}
	case <-time.After(time.Second):
		t.Fatal("poll survived revoke")
	}
	if _, _, err := auth.Authorize(context.Background(), token); !errors.Is(err, ErrRevokedToken) {
		t.Fatal(err)
	}
}
func TestLoginLimiterIPGlobalExponentialAndProxy(t *testing.T) {
	now := time.Unix(100, 0)
	var l loginLimiter
	if _, ok := l.reserve("a", now); !ok {
		t.Fatal("first blocked")
	}
	l.result("a", now, false)
	if delay, ok := l.reserve("a", now); ok || delay != time.Second {
		t.Fatal(delay, ok)
	}
	if _, ok := l.reserve("b", now); ok {
		t.Fatal("no global admission limit")
	}
	for i := 0; i < 6; i++ {
		now = now.Add(time.Minute)
		if _, ok := l.reserve("a", now); !ok {
			t.Fatal("expired")
		}
		l.result("a", now, false)
	}
	if delay, ok := l.reserve("a", now); ok || delay != 32*time.Second {
		t.Fatal("no exponential delay", delay)
	}
	for i := 0; i < 11; i++ {
		now = now.Add(time.Minute)
		ip := string(rune(1000 + i))
		if _, ok := l.reserve(ip, now); !ok {
			t.Fatal("admission")
		}
		l.result(ip, now, false)
	}
	if delay, ok := l.reserve("fresh", now); ok || delay <= 100*time.Millisecond {
		t.Fatal("no global failure backoff", delay)
	}
	r := httptest.NewRequest("POST", "/v1/login", nil)
	r.RemoteAddr = "192.168.1.3:42"
	r.Header.Set("X-Forwarded-For", "203.0.113.1, 10.0.0.1")
	if clientIP(r, false) != "192.168.1.3" || clientIP(r, true) != "203.0.113.1" {
		t.Fatal("proxy trust")
	}
	r.Header.Set("X-Forwarded-For", "invalid")
	if clientIP(r, true) != "192.168.1.3" {
		t.Fatal("malformed proxy")
	}
	a := api{}
	w := httptest.NewRecorder()
	a.loginAdmission(w, r)
	w = httptest.NewRecorder()
	a.loginAdmission(w, r)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code)
	}
	var p map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
}

func TestInternalLogsDoNotEchoSecretInputs(t *testing.T) {
	var logs bytes.Buffer
	a := api{dep: Dependencies{Logger: logging.New(&logs, nil)}}
	const token = "pss_runtime-secret"
	const password = "runtime-password"
	r := httptest.NewRequest("PATCH", "/v1/devices/"+token, strings.NewReader(password))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Pattern = "/v1/devices/{id}"
	w := httptest.NewRecorder()
	a.internal(w, r, errors.New("invalid input "+password+" "+token))
	if logs.Len() == 0 {
		t.Fatal("error was not logged")
	}
	for _, secret := range []string{token, password} {
		if strings.Contains(logs.String(), secret) || strings.Contains(w.Body.String(), secret) {
			t.Fatal("secret echoed")
		}
	}
}

func TestLoginRouteEnforcesAdmission(t *testing.T) {
	_, _, build, _, _ := identityStack(t)
	h := build()
	first := do(h, "POST", "/v1/login", "", []byte(`{"password":"x","deviceName":"TV"}`))
	if first.status != 409 {
		t.Fatal(first.status)
	}
	second := do(h, "POST", "/v1/login", "", []byte(`{"password":"x","deviceName":"TV"}`))
	if second.status != 429 || second.header.Get("Retry-After") == "" {
		t.Fatal("login route bypassed admission", second.status)
	}
	for _, trust := range []bool{false, true} {
		a := api{dep: Dependencies{TrustProxy: trust}}
		r := httptest.NewRequest("POST", "/v1/login", strings.NewReader("invalid"))
		r.RemoteAddr = "192.168.1.2:1234"
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		a.login(httptest.NewRecorder(), r)
		expected := "192.168.1.2"
		if trust {
			expected = "203.0.113.9"
		}
		if a.logins.ips[expected] == nil {
			t.Fatal("trust setting not wired to admission", trust)
		}
	}
}
