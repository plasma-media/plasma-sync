package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/plasma-media/plasma-sync/internal/storage"
	"golang.org/x/crypto/bcrypt"
)

// SetPassword never accepts bcrypt's silently truncated input. Reset preserves
// independent device grants; revocation is a separate explicit operation.
func SetPassword(ctx context.Context, repo *storage.Repository, password string, first bool) error {
	if len(password) == 0 || len(password) > 72 {
		return errors.New("password must contain 1 to 72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	return repo.SetPasswordHash(ctx, string(hash), first)
}

type loginBucket struct {
	failures   uint
	next, seen time.Time
}
type loginLimiter struct {
	mu     sync.Mutex
	ips    map[string]*loginBucket
	global loginBucket
}

// Reserve before hashing, including successful logins, to bound expensive work.
// Unknown IPs cannot grow memory past 4096 buckets; live buckets are not evicted.
func (l *loginLimiter) reserve(ip string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ips == nil {
		l.ips = map[string]*loginBucket{}
	}
	for key, b := range l.ips {
		if now.Sub(b.seen) > 15*time.Minute && now.After(b.next) {
			delete(l.ips, key)
		}
	}
	b := l.ips[ip]
	if b == nil {
		if len(l.ips) >= 4096 {
			return time.Minute, false
		}
		b = &loginBucket{}
		l.ips[ip] = b
	}
	b.seen = now
	retry := b.next.Sub(now)
	if g := l.global.next.Sub(now); g > retry {
		retry = g
	}
	if retry > 0 {
		return retry, false
	}
	b.next = now.Add(time.Second)
	l.global.next = now.Add(100 * time.Millisecond)
	return 0, true
}
func (l *loginLimiter) result(ip string, now time.Time, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.ips[ip]
	for _, item := range []struct {
		b         *loginBucket
		threshold uint
	}{{b, 0}, {&l.global, 10}} {
		if success {
			item.b.failures = 0
			continue
		}
		if item.b.failures < item.threshold+6 {
			item.b.failures++
		}
		if item.b.failures > item.threshold {
			item.b.next = now.Add(time.Second * time.Duration(1<<(item.b.failures-item.threshold-1)))
		}
	}
}
func clientIP(r *http.Request, trust bool) string {
	if trust {
		if ip := net.ParseIP(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return "unknown"
}
func (a *api) loginAdmission(w http.ResponseWriter, r *http.Request) (string, bool) {
	ip := clientIP(r, a.dep.TrustProxy)
	if retry, ok := a.logins.reserve(ip, time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry/time.Second)+1))
		writeProblem(w, 429, CodeRateLimited, "login attempt limit exceeded")
		return ip, false
	}
	return ip, true
}
func identityJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 16385))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeProblem(w, 400, CodeInvalid, "invalid JSON request")
		return false
	}
	if dec.Decode(new(any)) != io.EOF {
		writeProblem(w, 400, CodeInvalid, "expected one JSON object")
		return false
	}
	return true
}
func (a *api) setup(w http.ResponseWriter, r *http.Request) {
	if _, err := a.dep.Repo.PasswordHash(r.Context()); err == nil {
		writeProblem(w, 409, "already_setup", "server password is already set")
		return
	} else if !errors.Is(err, storage.ErrNotFound) {
		a.internal(w, r, err)
		return
	}
	if _, ok := a.loginAdmission(w, r); !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !identityJSON(w, r, &req) {
		return
	}
	if len(req.Password) == 0 || len(req.Password) > 72 {
		writeProblem(w, 400, CodeInvalid, "password must contain 1 to 72 bytes")
		return
	}
	err := SetPassword(r.Context(), a.dep.Repo, req.Password, true)
	if errors.Is(err, storage.ErrConflict) {
		writeProblem(w, 409, "already_setup", "server password is already set")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
func (a *api) login(w http.ResponseWriter, r *http.Request) {
	ip, ok := a.loginAdmission(w, r)
	if !ok {
		return
	}
	var req struct {
		Password   string `json:"password"`
		DeviceName string `json:"deviceName"`
	}
	if !identityJSON(w, r, &req) {
		return
	}
	if len(req.Password) == 0 || len(req.Password) > 72 || !validDeviceName(req.DeviceName) {
		writeProblem(w, 400, CodeInvalid, "password or device name is invalid")
		return
	}
	hash, err := a.dep.Repo.PasswordHash(r.Context())
	if errors.Is(err, storage.ErrNotFound) {
		writeProblem(w, 409, "setup_required", "set the server password first")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	success := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) == nil
	a.logins.result(ip, time.Now(), success)
	if !success {
		unauthorized(w, CodeUnauthorized, "invalid password")
		return
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		a.internal(w, r, err)
		return
	}
	token := "pss_" + base64.RawURLEncoding.EncodeToString(random)
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		a.internal(w, r, err)
		return
	}
	id := base64.RawURLEncoding.EncodeToString(idBytes)
	sum := sha256.Sum256([]byte(token))
	if err := a.dep.Repo.CreateDevice(r.Context(), storage.Device{ID: id, Name: req.DeviceName, TokenHash: sum[:], CreatedAt: time.Now().UnixMilli()}); err != nil {
		a.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSONStatus(w, 201, map[string]string{"token": token, "deviceId": id})
}
func validDeviceName(name string) bool {
	return utf8.ValidString(name) && strings.TrimSpace(name) != "" && len(name) <= 256
}

type deviceJSON struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	CreatedAt  int64  `json:"createdAt"`
	LastSeenAt *int64 `json:"lastSeenAt"`
	RevokedAt  *int64 `json:"revokedAt"`
}

func (a *api) devices(w http.ResponseWriter, r *http.Request, ctx context.Context, _ string) {
	ds, err := a.dep.Repo.Devices(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	out := make([]deviceJSON, 0, len(ds))
	for _, d := range ds {
		v := deviceJSON{ID: d.ID, Name: d.Name, CreatedAt: d.CreatedAt}
		if d.LastSeenAt.Valid {
			n := d.LastSeenAt.Int64
			v.LastSeenAt = &n
		}
		if d.RevokedAt.Valid {
			n := d.RevokedAt.Int64
			v.RevokedAt = &n
		}
		out = append(out, v)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, map[string]any{"devices": out})
}
func (a *api) device(w http.ResponseWriter, r *http.Request, ctx context.Context, _ string) {
	var err error
	if r.Method == http.MethodDelete {
		revoker, ok := a.dep.Auth.(interface {
			Revoke(context.Context, string) error
		})
		if !ok {
			writeProblem(w, 503, CodeUnavailable, "revocation unavailable")
			return
		}
		err = revoker.Revoke(ctx, r.PathValue("id"))
	} else {
		var req struct {
			Name string `json:"name"`
		}
		if !identityJSON(w, r, &req) {
			return
		}
		if !validDeviceName(req.Name) {
			writeProblem(w, 400, CodeInvalid, "invalid device name")
			return
		}
		err = a.dep.Repo.RenameDevice(ctx, r.PathValue("id"), req.Name)
	}
	if errors.Is(err, storage.ErrNotFound) {
		writeProblem(w, 404, CodeNotFound, "device not found")
		return
	}
	if err != nil {
		a.internal(w, r, err)
		return
	}
	w.WriteHeader(204)
}
