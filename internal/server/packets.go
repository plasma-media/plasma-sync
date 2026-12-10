package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/plasma-media/plasma-sync/internal/storage"
)

type seqResponse struct {
	ServerID string `json:"serverId"`
	Seq      int64  `json:"seq"`
}

type packetItem struct {
	Seq    int64           `json:"seq"`
	ID     string          `json:"id"`
	Packet json.RawMessage `json:"packet"`
}

type packetsResponse struct {
	ServerID string       `json:"serverId"`
	Items    []packetItem `json:"items"`
	Next     *int64       `json:"next"`
}

// isHexString reports whether s consists only of hex digits.
func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// verifyDigest checks the RFC 9530 Content-Digest header when present (§3.1):
// sha-256=:BASE64:. An unsupported or mismatching digest rejects the write
// before it reaches the database.
func verifyDigest(header string, body []byte) error {
	if header == "" {
		return nil
	}
	value, ok := strings.CutPrefix(header, "sha-256=:")
	if !ok || !strings.HasSuffix(value, ":") {
		return fmt.Errorf("unsupported digest algorithm")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(value, ":"))
	if err != nil || len(raw) != sha256.Size {
		return fmt.Errorf("unsupported digest algorithm")
	}
	sum := sha256.Sum256(body)
	if !bytes.Equal(raw, sum[:]) {
		return fmt.Errorf("digest mismatch")
	}
	return nil
}

// putPacket is the §3.5 exchange write: idempotent by packet id, appended to
// the current generation only, acknowledged after the durable commit.
func (a *api) putPacket(w http.ResponseWriter, r *http.Request, ctx context.Context, device string) {
	generation := r.PathValue("generation")
	objectID := strings.ToLower(r.PathValue("id"))
	if !validName(generation) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "generation is required")
		return
	}
	if len(objectID) != 64 || !isHexString(objectID) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet id must be a 64-character hex sha-256")
		return
	}
	body, err := readBody(r, a.dep.Limits.MaxPacketBytes)
	if err != nil {
		a.writeBodyError(w, err, "packet")
		return
	}
	// Top-level envelope checks only: the server never parses events (§1).
	var probe struct {
		Format     *int   `json:"format"`
		Group      string `json:"group"`
		Generation string `json:"generation"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet body must be a JSON object")
		return
	}
	if probe.Format == nil || *probe.Format != 1 {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet format must be 1")
		return
	}
	if !validName(probe.Group) || !validName(probe.Generation) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet group and generation are required")
		return
	}
	if probe.Generation != generation {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet generation must match the path")
		return
	}
	// §3.2 defines the id as the hex sha-256 of the body, and §22 requires
	// the server to check object identity before storing (review finding).
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != objectID {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet id must be the sha-256 of the body")
		return
	}
	// §3.1 requires Content-Digest on packets and the check happens before
	// the write (review finding).
	if r.Header.Get("Content-Digest") == "" {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "Content-Digest: sha-256=:…: is required")
		return
	}
	if err := verifyDigest(r.Header.Get("Content-Digest"), body); err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "Content-Digest does not match the body")
		return
	}
	head, herr := a.dep.Repo.Head(ctx)
	if herr != nil {
		if errors.Is(herr, storage.ErrNotFound) {
			// An empty server has no generation to append to.
			a.writeDatasetProblem(ctx, w, http.StatusConflict, CodeBootstrapRequired, "the dataset is empty; publish a snapshot first")
			return
		}
		a.internal(w, r, herr)
		return
	}
	// The generation check runs first (PS-GROUP-2): a lagging TV after a
	// group switch sends the old group with the old generation, and must
	// land on bootstrap_required so it re-reads the head, never on a
	// permanent 400.
	if generation != head.Generation {
		// Old generations require bootstrap, including retries after a lost
		// ACK (22-sync-contract.md:135, plasma-sync-server.md:89).
		a.writeDatasetProblem(ctx, w, http.StatusConflict, CodeBootstrapRequired, "the generation is not the current head; reconcile first")
		return
	}
	if probe.Group != head.GroupID {
		// The generation is current, so a foreign group is invalid data.
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "packet group must match the dataset group")
		return
	}
	// An exact byte-identical retry adds nothing and must keep succeeding
	// after the quota is exhausted (§3.2 idempotency; review finding); only
	// new bytes need budget.
	identical := false
	if existing, perr := a.dep.Repo.Packet(ctx, generation, objectID); perr == nil {
		identical = bytes.Equal(existing.Body, body)
	} else if !errors.Is(perr, storage.ErrNotFound) {
		a.internal(w, r, perr)
		return
	}
	if !identical && a.dep.Quota.exceeded() {
		a.writeDatasetProblem(ctx, w, http.StatusInsufficientStorage, CodeStorageFull, "the server storage quota is exhausted")
		return
	}
	cut := head.Revision
	seq, err := a.dep.Repo.AppendPacket(ctx, storage.Packet{
		Generation: generation,
		ObjectID:   objectID,
		Device:     device,
		Body:       body,
		CreatedAt:  time.Now().UnixMilli(),
	})
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrBootstrapRequired):
			a.writeDatasetProblem(ctx, w, http.StatusConflict, CodeBootstrapRequired, "the generation is not the current head; reconcile first")
		case errors.Is(err, storage.ErrNotFound):
			a.writeDatasetProblem(ctx, w, http.StatusConflict, CodeBootstrapRequired, "the dataset is empty; publish a snapshot first")
		case errors.Is(err, storage.ErrConflict):
			writeProblem(w, http.StatusConflict, CodeObjectConflict, "the same packet id is stored with other bytes")
		default:
			a.internal(w, r, err)
		}
		return
	}
	status := http.StatusOK
	if seq > cut {
		// A new packet received a fresh sequence; a retry repeats the original.
		status = http.StatusCreated
		a.dep.Watch.Publish()
	}
	id, err := a.serverID(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSONStatus(w, status, seqResponse{ServerID: id, Seq: seq})
}

// getPackets serves one bounded page of a generation (§3.2): at most 64
// packets, at most 4 MiB of packet bytes, always at least one packet when
// any is in range, and a `next` cursor unless the range is exhausted.
func (a *api) getPackets(w http.ResponseWriter, r *http.Request, ctx context.Context, device string) {
	generation := r.PathValue("generation")
	if !validName(generation) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "generation is required")
		return
	}
	q := r.URL.Query()
	after, err := queryInt64(q, "after", 0)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "after must be a sequence number")
		return
	}
	excludeOwn := q.Get("excludeOwn")
	if excludeOwn != "" && excludeOwn != "true" && excludeOwn != "false" {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "excludeOwn must be true or false")
		return
	}
	head, herr := a.dep.Repo.Head(ctx)
	if herr != nil {
		if errors.Is(herr, storage.ErrNotFound) {
			a.writeDatasetProblem(ctx, w, http.StatusConflict, CodeBootstrapRequired, "the dataset is empty")
			return
		}
		a.internal(w, r, herr)
		return
	}
	if generation != head.Generation {
		// Old generations never mix into the current feed: 410 makes the
		// client reconcile through the new head (§3.3).
		if _, gerr := a.dep.Repo.Generation(ctx, generation); gerr != nil {
			if errors.Is(gerr, storage.ErrNotFound) {
				writeProblem(w, http.StatusNotFound, CodeNotFound, "generation is unknown")
				return
			}
			a.internal(w, r, gerr)
			return
		}
		a.writeDatasetProblem(ctx, w, http.StatusGone, CodeGenerationGone, "the generation is not current; reconcile to the new head")
		return
	}
	upTo := head.Revision
	if v := q.Get("upTo"); v != "" {
		if n, perr := strconv.ParseInt(v, 10, 64); perr != nil || n < 0 {
			writeProblem(w, http.StatusBadRequest, CodeInvalid, "upTo must be a revision number")
			return
		} else {
			upTo = n
		}
	}
	excludeDevice := ""
	if excludeOwn == "true" {
		excludeDevice = device
	}
	// Fetch one row beyond the page to learn whether the range continues.
	page := a.dep.Limits.MaxPacketsPerPage
	ps, err := a.dep.Repo.PacketsPage(ctx, generation, after, upTo, excludeDevice, page+1)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	items := make([]packetItem, 0, len(ps))
	var total int64
	for _, p := range ps {
		if len(items) >= page {
			break
		}
		if len(items) > 0 && total+int64(len(p.Body)) > a.dep.Limits.MaxPageBytes {
			break
		}
		if !json.Valid(p.Body) {
			a.internal(w, r, fmt.Errorf("stored packet %d is not valid JSON", p.Seq))
			return
		}
		total += int64(len(p.Body))
		items = append(items, packetItem{Seq: p.Seq, ID: p.ObjectID, Packet: json.RawMessage(p.Body)})
	}
	var next *int64
	if len(items) < len(ps) || len(ps) > page {
		// The page hit a limit with more data in range: continue from the end.
		if n := len(items); n > 0 {
			v := items[n-1].Seq
			next = &v
		}
	}
	id, err := a.serverID(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSONStatus(w, http.StatusOK, packetsResponse{ServerID: id, Items: items, Next: next})
}
