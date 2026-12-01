package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/plasma-media/plasma-sync/internal/storage"
)

// Authenticator resolves device tokens for the auth middleware. S4 issues
// tokens and owns the production source; tests use fakes.
type Authenticator interface {
	// Authorize maps a bearer token to its device. The returned context is
	// cancelled when the device loses access, so long polls end at once.
	Authorize(ctx context.Context, token string) (context.Context, string, error)
}

var (
	// ErrUnknownToken maps to 401 unauthorized (AUTHORIZATION on the TV).
	ErrUnknownToken = errors.New("unknown device token")
	// ErrRevokedToken maps to 401 revoked (AUTHORIZATION on the TV).
	ErrRevokedToken = errors.New("revoked device token")
)

// TokenAuthenticator verifies the SHA-256 of the wire token against the
// devices table and registers cancellation for in-flight access grants.
type deviceRepository interface {
	DeviceByTokenHash(context.Context, []byte) (storage.Device, error)
	TouchDevice(context.Context, string, int64) error
	RevokeDevice(context.Context, string, int64) error
	Devices(context.Context) ([]storage.Device, error)
}
type grantContextKey struct{}

func revokedRequest(r *http.Request) bool {
	ctx, _ := r.Context().Value(grantContextKey{}).(context.Context)
	return ctx != nil && ctx.Err() != nil && r.Context().Err() == nil
}

type TokenAuthenticator struct {
	Repo   deviceRepository
	mu     sync.Mutex
	active map[string]map[*context.CancelFunc]struct{}
}

func (t *TokenAuthenticator) Authorize(ctx context.Context, token string) (context.Context, string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sum := sha256.Sum256([]byte(token))
	d, err := t.Repo.DeviceByTokenHash(ctx, sum[:])
	if errors.Is(err, storage.ErrNotFound) {
		return nil, "", ErrUnknownToken
	}
	if err != nil {
		return nil, "", err
	}
	if d.RevokedAt.Valid {
		return nil, "", ErrRevokedToken
	}
	if err := t.Repo.TouchDevice(ctx, d.ID, time.Now().UnixMilli()); err != nil {
		return nil, "", err
	}
	deviceCtx, cancel := context.WithCancel(ctx)
	if t.active == nil {
		t.active = make(map[string]map[*context.CancelFunc]struct{})
	}
	if t.active[d.ID] == nil {
		t.active[d.ID] = make(map[*context.CancelFunc]struct{})
	}
	key := &cancel
	t.active[d.ID][key] = struct{}{}
	context.AfterFunc(deviceCtx, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		delete(t.active[d.ID], key)
		if len(t.active[d.ID]) == 0 {
			delete(t.active, d.ID)
		}
	})
	return deviceCtx, d.ID, nil
}

// Revoke serializes durable revocation with authorization registration: no
// request can slip between checking the row and subscribing for cancellation.
func (t *TokenAuthenticator) Revoke(ctx context.Context, id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.Repo.RevokeDevice(ctx, id, time.Now().UnixMilli()); err != nil {
		return err
	}
	for cancel := range t.active[id] {
		(*cancel)()
	}
	delete(t.active, id)
	return nil
}

func bearerToken(r *http.Request) string {
	const prefix = "bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

func unauthorized(w http.ResponseWriter, code, detail string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="plasma-sync"`)
	writeProblem(w, http.StatusUnauthorized, code, detail)
}

func (a *api) authorized(w http.ResponseWriter, r *http.Request) (context.Context, string, bool) {
	token := bearerToken(r)
	if token == "" {
		unauthorized(w, CodeUnauthorized, "a device token is required")
		return nil, "", false
	}
	ctx, device, err := a.dep.Auth.Authorize(r.Context(), token)
	switch {
	case errors.Is(err, ErrRevokedToken):
		unauthorized(w, CodeRevoked, "the device token was revoked")
	case errors.Is(err, ErrUnknownToken):
		unauthorized(w, CodeUnauthorized, "the device token is unknown")
	case err != nil:
		a.internal(w, r, err)
	default:
		return ctx, device, true
	}
	return nil, "", false
}

// authRoute wraps a data endpoint with token verification (§3.1: every route
// except /healthz, /v1/info and the S4 login requires a device token) and
// the §3.4 per-token request budget. An admitted request releases its
// connection slot when the handler returns, so cancellation frees it at once.
func (a *api) authRoute(h func(http.ResponseWriter, *http.Request, context.Context, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requestCtx, cancel := context.WithCancel(r.Context())
		defer cancel()
		r = r.WithContext(requestCtx)
		ctx, device, ok := a.authorized(w, r)
		if !ok {
			return
		}
		if retry, allowed := a.limiter.allow(device, time.Now()); !allowed {
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second)+1, 10))
			writeProblem(w, http.StatusTooManyRequests, CodeRateLimited, "per-token request limit exceeded")
			return
		}
		defer a.limiter.release(device)
		r = r.WithContext(context.WithValue(r.Context(), grantContextKey{}, ctx))
		h(w, r, ctx, device)
	}
}
