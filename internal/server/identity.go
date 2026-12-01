package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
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
	mu       sync.Mutex
	ips      map[string]*loginBucket
	credits  float64
	refilled time.Time
}

// Global smoothing has a bounded burst and no failure-derived lockout.
func (l *loginLimiter) reserve(ip string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ips == nil {
		l.ips = map[string]*loginBucket{}
		l.credits = 10
		l.refilled = now
	}
	b := l.ips[ip]
	if b != nil && now.Before(b.next) {
		b.seen = now
		return b.next.Sub(now), false
	}
	l.credits += now.Sub(l.refilled).Seconds() * 10
	if l.credits > 10 {
		l.credits = 10
	}
	l.refilled = now
	if l.credits < 1 {
		return 100 * time.Millisecond, false
	}
	l.credits--
	if b == nil {
		if len(l.ips) >= 4096 {
			var oldest string
			var age time.Time
			for key, v := range l.ips {
				if oldest == "" || v.seen.Before(age) {
					oldest = key
					age = v.seen
				}
			}
			delete(l.ips, oldest)
		}
		b = &loginBucket{}
		l.ips[ip] = b
	}
	if now.Sub(b.seen) > 15*time.Minute {
		b.failures = 0
	}
	b.seen = now
	b.next = now.Add(time.Second)
	return 0, true
}
func (l *loginLimiter) result(ip string, now time.Time, success bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.ips[ip]
	if b == nil {
		return
	}
	if success {
		b.failures = 0
		return
	}
	if b.failures < 6 {
		b.failures++
	}
	b.next = now.Add(time.Second * time.Duration(1<<(b.failures-1)))
}
func clientIP(r *http.Request, trust bool) string {
	if trust {
		values := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if ip := net.ParseIP(strings.TrimSpace(values[len(values)-1])); ip != nil {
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
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
		ip = parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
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
func (a *api) setupOriginAllowed(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		ip := net.ParseIP(host)
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		allowed := host == "localhost" || ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
		if public, err := url.Parse(a.dep.PublicURL); err == nil && public.Host != "" && strings.EqualFold(public.Host, r.Host) {
			allowed = true
			scheme = public.Scheme
		}
		if !allowed {
			return false
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != scheme || !strings.EqualFold(u.Host, r.Host) || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
	}
	return r.Host != "" && !strings.ContainsAny(r.Host, " /\\")
}
func (a *api) setup(w http.ResponseWriter, r *http.Request) {
	if !a.setupOriginAllowed(r) {
		writeProblem(w, 403, "forbidden", "same-origin application/json required")
		return
	}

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
	serverID, err := a.serverID(r.Context())
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSONStatus(w, 201, map[string]string{"token": token, "deviceId": id, "serverId": serverID})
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
	Current    bool   `json:"current"`
}

func (a *api) devices(w http.ResponseWriter, r *http.Request, ctx context.Context, current string) {
	ds, err := a.dep.Repo.Devices(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	out := make([]deviceJSON, 0, len(ds))
	for _, d := range ds {
		v := deviceJSON{ID: d.ID, Name: d.Name, CreatedAt: d.CreatedAt, Current: d.ID == current}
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
	writeJSON(w, out)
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
