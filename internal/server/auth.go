package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"strings"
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
// devices table. The derived context is the request context: revocation takes
// effect on the next request until S4 adds in-process push cancellation.
type TokenAuthenticator struct{ Repo *storage.Repository }

func (t TokenAuthenticator) Authorize(ctx context.Context, token string) (context.Context, string, error) {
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
	return ctx, d.ID, nil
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
		h(w, r, ctx, device)
	}
}
