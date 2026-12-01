package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/plasma-media/plasma-sync/internal/storage"
)

// Dependencies wires the endpoints. DB only serves /healthz; Repo owns the
// dataset. Auth comes from S4 in production and from fakes in tests.
type Dependencies struct {
	DB         Pinger
	Repo       *storage.Repository
	Auth       Authenticator
	Version    string
	Limits     Limits
	Quota      *Quota
	Watch      *Watcher
	Logger     *slog.Logger
	TrustProxy bool
	PublicURL  string
}

type api struct {
	dep           Dependencies
	polls         pollers
	limiter       *tokenLimiter
	logins        loginLimiter
	serverIDCache atomic.Pointer[string]
}

// dispatch routes one path by method and answers every other method as
// problem+json with an Allow header (§3.1: errors are application/problem+json,
// including the ones ServeMux would emit as plain text).
func dispatch(allow string, handlers map[string]http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h, ok := handlers[r.Method]
		if !ok && r.Method == http.MethodHead {
			// HEAD shares the GET handler; net/http suppresses the body.
			h, ok = handlers[http.MethodGet]
		}
		if ok {
			h(w, r)
			return
		}
		w.Header().Set("Allow", allow)
		writeProblem(w, http.StatusMethodNotAllowed, CodeInvalid, "method "+r.Method+" is not allowed; use "+allow)
	}
}

// Handler builds the HTTP API v1: /healthz and /v1/info are public; every
// data route requires a device token. /v1/login and /v1/devices belong to S4.
func Handler(d Dependencies) http.Handler {
	if d.Watch == nil {
		d.Watch = NewWatcher()
	}
	a := &api{dep: d, polls: newPollers(), limiter: newTokenLimiter(d.Limits)}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/setup", dispatch("POST", map[string]http.HandlerFunc{http.MethodPost: a.setup}))
	mux.HandleFunc("/v1/login", dispatch("POST", map[string]http.HandlerFunc{http.MethodPost: a.login}))
	mux.HandleFunc("/v1/devices", dispatch("GET", map[string]http.HandlerFunc{http.MethodGet: a.authRoute(a.devices)}))
	mux.HandleFunc("/v1/devices/{id}", dispatch("DELETE, PATCH", map[string]http.HandlerFunc{http.MethodDelete: a.authRoute(a.device), http.MethodPatch: a.authRoute(a.device)}))
	mux.HandleFunc("/healthz", dispatch("GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.health}))
	mux.HandleFunc("/v1/info", dispatch("GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.info}))
	mux.HandleFunc("/v1/dataset", dispatch("GET, DELETE", map[string]http.HandlerFunc{
		http.MethodGet:    a.authRoute(a.getDataset),
		http.MethodDelete: a.authRoute(a.deleteDataset),
	}))
	mux.HandleFunc("/v1/dataset/changes", dispatch("GET", map[string]http.HandlerFunc{http.MethodGet: a.authRoute(a.changes)}))
	mux.HandleFunc("/v1/dataset/head", dispatch("POST", map[string]http.HandlerFunc{http.MethodPost: a.authRoute(a.commit)}))
	mux.HandleFunc("/v1/stagings", dispatch("POST", map[string]http.HandlerFunc{http.MethodPost: a.authRoute(a.createStaging)}))
	mux.HandleFunc("/v1/stagings/{staging}/blocks/{index}", dispatch("GET, PUT", map[string]http.HandlerFunc{
		http.MethodGet: a.authRoute(a.getBlock),
		http.MethodPut: a.authRoute(a.putBlock),
	}))
	mux.HandleFunc("/v1/generations/{generation}/packets", dispatch("GET", map[string]http.HandlerFunc{http.MethodGet: a.authRoute(a.getPackets)}))
	mux.HandleFunc("/v1/generations/{generation}/packets/{id}", dispatch("PUT", map[string]http.HandlerFunc{http.MethodPut: a.authRoute(a.putPacket)}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, http.StatusNotFound, CodeNotFound, "no such endpoint")
	})
	return a.protocolCheck(a.limitBody(mux))
}

// serverID is generated once per database and survives restarts; it is cached
// after the first read. Every dataset answer repeats it so the provider can
// verify the server behind an address never changed (§3.1).
func (a *api) serverID(ctx context.Context) (string, error) {
	if id := a.serverIDCache.Load(); id != nil {
		return *id, nil
	}
	id, err := a.dep.Repo.ServerID(ctx)
	if err != nil {
		return "", err
	}
	a.serverIDCache.Store(&id)
	return id, nil
}

func (a *api) internal(w http.ResponseWriter, r *http.Request, err error) {
	if revokedRequest(r) {
		unauthorized(w, CodeRevoked, "the device token was revoked")
		return
	}
	if a.dep.Logger != nil {
		// Raw URLs and database errors may contain attacker-supplied secrets.
		// Route patterns identify the failing operation without echoing input.
		a.dep.Logger.Error("request failed", "method", r.Method, "route", r.Pattern)
	}
	writeProblem(w, http.StatusInternalServerError, CodeInternal, "internal error")
}

// protocolCheck rejects unsupported protocol versions on /v1 routes (§3.1):
// the client sends Plasma-Sync-Protocol: 1; anything else is UPDATE_REQUIRED.
func (a *api) protocolCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("Plasma-Sync-Protocol"); v != "" && strings.HasPrefix(r.URL.Path, "/v1/") {
			if n, err := strconv.Atoi(v); err != nil || n != 1 {
				writeProblem(w, http.StatusBadRequest, CodeProtocolUnsupported, "protocol "+strconv.Quote(v)+" is not supported; use 1")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// limitBody caps every request body and rejects bodies on methods that take
// none, without buffering packet-sized requests (S1 behaviour, reworked for
// endpoints that do consume bodies).
func (a *api) limitBody(next http.Handler) http.Handler {
	max := a.dep.Limits.MaxJSONBodyBytes
	wrap := a.dep.Limits.MaxPacketBytes + 1
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, wrap)
		if r.Method == http.MethodGet || r.Method == http.MethodDelete {
			n, err := io.Copy(io.Discard, io.LimitReader(r.Body, max+1))
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeProblem(w, http.StatusRequestEntityTooLarge, CodeTooLarge, "this method takes no request body")
				} else {
					writeProblem(w, http.StatusBadRequest, CodeInvalid, "request body is unreadable")
				}
				return
			}
			if n > max {
				writeProblem(w, http.StatusRequestEntityTooLarge, CodeTooLarge, "this method takes no request body")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *api) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if a.dep.DB.PingContext(ctx) != nil {
		writeProblem(w, http.StatusServiceUnavailable, CodeUnavailable, "database is unavailable")
		return
	}
	writeJSON(w, map[string]string{"status": "ok"})
}

func (a *api) info(w http.ResponseWriter, r *http.Request) {
	id, err := a.serverID(r.Context())
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSON(w, struct {
		Server    string `json:"server"`
		Version   string `json:"version"`
		Protocols []int  `json:"protocols"`
		ServerID  string `json:"serverId"`
		Limits    Limits `json:"limits"`
	}{"plasma-sync", a.dep.Version, []int{1}, id, a.dep.Limits})
}

// headJSON is the cut descriptor of §3.2: ancestors run oldest first and
// exclude the head itself.
type headJSON struct {
	Group      string   `json:"group"`
	Generation string   `json:"generation"`
	Parent     *string  `json:"parent"`
	Ancestors  []string `json:"ancestors"`
	Staging    string   `json:"staging"`
	BlockCount int      `json:"blockCount"`
}

func headOf(h storage.Head, ancestors []string) *headJSON {
	if ancestors == nil {
		ancestors = []string{}
	}
	var parent *string
	if h.Parent.Valid {
		v := h.Parent.String
		parent = &v
	}
	return &headJSON{
		Group:      h.GroupID,
		Generation: h.Generation,
		Parent:     parent,
		Ancestors:  ancestors,
		Staging:    h.Staging,
		BlockCount: h.BlockCount,
	}
}

type datasetResponse struct {
	ServerID string    `json:"serverId"`
	Revision int64     `json:"revision"`
	Head     *headJSON `json:"head"`
}

// writeDataset answers with the cut; head == nil means "no dataset" (§3.2).
func (a *api) writeDataset(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, revision int64, head *headJSON) {
	id, err := a.serverID(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSONStatus(w, status, datasetResponse{ServerID: id, Revision: revision, Head: head})
}

// writeDatasetProblem adds the current cut to a conflict answer. An empty
// server reports head == null; a database failure answers without the cut.
func (a *api) writeDatasetProblem(ctx context.Context, w http.ResponseWriter, status int, code, detail string) {
	p := problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Code: code, Detail: detail}
	if h, ancestors, err := a.dep.Repo.Dataset(ctx); err == nil {
		p.Head = headOf(h, ancestors)
		p.Revision = h.Revision
	} else if rev, rerr := a.dep.Repo.Revision(ctx); rerr == nil {
		p.Revision = rev
	}
	if id, err := a.serverID(ctx); err == nil {
		p.ServerID = id
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(p)
}

func (a *api) getDataset(w http.ResponseWriter, r *http.Request, ctx context.Context, _ string) {
	h, ancestors, err := a.dep.Repo.Dataset(ctx)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		rev, rerr := a.dep.Repo.Revision(ctx)
		if rerr != nil {
			a.internal(w, r, rerr)
			return
		}
		a.writeDataset(ctx, w, r, http.StatusOK, rev, nil)
	case err != nil:
		a.internal(w, r, err)
	default:
		a.writeDataset(ctx, w, r, http.StatusOK, h.Revision, headOf(h, ancestors))
	}
}

type changesResponse struct {
	ServerID string `json:"serverId"`
	Revision int64  `json:"revision"`
}

// queryInt64 parses a non-negative query parameter with a default.
func queryInt64(q url.Values, key string, def int64) (int64, error) {
	v := q.Get(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative number", key)
	}
	return n, nil
}

// changes implements the §3.5 long poll: it returns once the revision moves
// past `since`, answers 204 on timeout, and ends without a response when the
// connection closes or the device loses access.
func (a *api) changes(w http.ResponseWriter, r *http.Request, ctx context.Context, device string) {
	q := r.URL.Query()
	since, err := queryInt64(q, "since", 0)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "since must be a revision number")
		return
	}
	timeout, err := queryInt64(q, "timeout", 0)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "timeout must be a number of seconds")
		return
	}
	// Clamp the seconds before converting units: a huge value would overflow
	// time.Duration and end the poll at once instead of clamping (review).
	if timeout > int64(a.dep.Limits.MaxLongPollSeconds) {
		timeout = int64(a.dep.Limits.MaxLongPollSeconds)
	}
	wait := time.Duration(timeout) * time.Second
	rev, err := a.dep.Repo.Revision(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if rev > since {
		a.writeChanges(ctx, w, r, http.StatusOK, rev)
		return
	}
	if wait <= 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	deadline := time.Now().Add(wait)
	if retry, held := a.polls.enter(device, deadline); held {
		defer a.polls.leave(device, deadline)
	} else {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second)+1, 10))
		writeProblem(w, http.StatusTooManyRequests, CodeRateLimited, "one long poll per token")
		return
	}
	ch := a.dep.Watch.subscribe()
	defer a.dep.Watch.unsubscribe(ch)
	// Re-check after subscribing: a commit between the first read and the
	// subscription must still wake this poll.
	if rev, err = a.dep.Repo.Revision(ctx); err != nil {
		a.internal(w, r, err)
		return
	}
	if rev > since {
		a.writeChanges(ctx, w, r, http.StatusOK, rev)
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ch:
			if revokedRequest(r) {
				unauthorized(w, CodeRevoked, "the device token was revoked")
				return
			}
			if rev, err = a.dep.Repo.Revision(ctx); err != nil {
				a.internal(w, r, err)
				return
			}
			if rev > since {
				a.writeChanges(ctx, w, r, http.StatusOK, rev)
				return
			}
		case <-timer.C:
			if revokedRequest(r) {
				unauthorized(w, CodeRevoked, "the device token was revoked")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case <-ctx.Done():
			if r.Context().Err() != nil {
				// The connection is gone: nothing to answer.
				return
			}
			// The authenticator cancelled access (revocation) while the
			// connection is still open: answer 401 revoked so the client
			// pauses immediately (§3.3, §4.2). S4 drives the cancellation
			// from DELETE /v1/devices/{id}; tests fake it via the
			// Authenticator context.
			unauthorized(w, CodeRevoked, "the device token was revoked")
			return
		}
	}
}

func (a *api) writeChanges(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, rev int64) {
	id, err := a.serverID(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSONStatus(w, status, changesResponse{ServerID: id, Revision: rev})
}

func (a *api) deleteDataset(w http.ResponseWriter, r *http.Request, ctx context.Context, _ string) {
	confirm := r.URL.Query().Get("confirm")
	if confirm == "" {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "confirm the deletion with the server id")
		return
	}
	id, err := a.serverID(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	if confirm != id {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "confirm must match the server id")
		return
	}
	rev, err := a.dep.Repo.DeleteDataset(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	a.dep.Watch.Publish()
	writeJSONStatus(w, http.StatusOK, changesResponse{ServerID: id, Revision: rev})
}
