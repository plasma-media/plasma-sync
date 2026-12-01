package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/plasma-media/plasma-sync/internal/storage"
)

var (
	errBodyTooLarge   = errors.New("request body too large")
	errBodyUnreadable = errors.New("request body is unreadable")
)

// readBody reads one capped request body. The middleware already caps at the
// packet limit; this enforces the per-route limit and maps failures to the
// §3.3 codes too_large and invalid.
func readBody(r *http.Request, max int64) ([]byte, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, errBodyTooLarge
		}
		return nil, errBodyUnreadable
	}
	if int64(len(body)) > max {
		return nil, errBodyTooLarge
	}
	return body, nil
}

func (a *api) writeBodyError(w http.ResponseWriter, err error, detail string) {
	if errors.Is(err, errBodyTooLarge) {
		writeProblem(w, http.StatusRequestEntityTooLarge, CodeTooLarge, detail+" exceeds the size limit")
		return
	}
	writeProblem(w, http.StatusBadRequest, CodeInvalid, detail+" is unreadable")
}

// validName keeps opaque identifiers bounded: non-empty and short enough for
// any log line or index (generation and group are UUIDs on the wire).
func validName(v string) bool {
	return v != "" && len(v) <= 128
}

type stagingRequest struct {
	Group      string  `json:"group"`
	Generation string  `json:"generation"`
	Parent     *string `json:"parent"`
}

// createStaging opens an upload area for a new publication (§3.2). The
// generation checks run at commit; a lost race therefore fails atomically
// there instead of half-uploading.
func (a *api) createStaging(w http.ResponseWriter, r *http.Request, ctx context.Context, device string) {
	body, err := readBody(r, a.dep.Limits.MaxJSONBodyBytes)
	if err != nil {
		a.writeBodyError(w, err, "staging request")
		return
	}
	var req stagingRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "staging request must be a JSON object")
		return
	}
	if !validName(req.Group) || !validName(req.Generation) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "group and generation are required")
		return
	}
	if req.Parent != nil && !validName(*req.Parent) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "parent must be a generation or null")
		return
	}
	// New uploads need budget before their first byte: the row and its blocks
	// count against PLASMA_SYNC_MAX_STORAGE (§3.4, §5; review finding). A
	// commit of an already staged publication stays allowed.
	if a.dep.Quota.exceeded() {
		a.writeDatasetProblem(ctx, w, http.StatusInsufficientStorage, CodeStorageFull, "the server storage quota is exhausted")
		return
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		a.internal(w, r, err)
		return
	}
	stagingID := hex.EncodeToString(raw)
	var parent sql.NullString
	if req.Parent != nil {
		parent = sql.NullString{String: *req.Parent, Valid: true}
	}
	if err := a.dep.Repo.CreateStaging(ctx, storage.Staging{
		ID:         stagingID,
		GroupID:    req.Group,
		Generation: req.Generation,
		Parent:     parent,
		CreatedBy:  device,
		CreatedAt:  time.Now().UnixMilli(),
	}); err != nil {
		a.internal(w, r, err)
		return
	}
	id, err := a.serverID(ctx)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	writeJSONStatus(w, http.StatusCreated, struct {
		ServerID string `json:"serverId"`
		Staging  string `json:"staging"`
	}{id, stagingID})
}

// getBlock serves snapshot bytes: blocks are opaque and never recoded (§3.1).
func (a *api) getBlock(w http.ResponseWriter, r *http.Request, ctx context.Context, _ string) {
	stagingID := r.PathValue("staging")
	index, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || index < 0 || stagingID == "" {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "block index must be a non-negative number")
		return
	}
	if index >= a.dep.Limits.MaxBlocksPerSnapshot {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "block index exceeds the snapshot limit")
		return
	}
	if _, err := a.dep.Repo.Staging(ctx, stagingID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			a.writeDatasetProblem(ctx, w, http.StatusNotFound, CodeStagingExpired, "staging is gone; compare the dataset again")
			return
		}
		a.internal(w, r, err)
		return
	}
	block, err := a.dep.Repo.Block(ctx, stagingID, index)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeProblem(w, http.StatusNotFound, CodeNotFound, "block is not uploaded")
			return
		}
		a.internal(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(block)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(block)
}

// putBlock uploads one snapshot block. An identical retry is idempotent; the
// same index with other bytes and any write to a published staging conflict.
func (a *api) putBlock(w http.ResponseWriter, r *http.Request, ctx context.Context, device string) {
	stagingID := r.PathValue("staging")
	index, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || index < 0 || stagingID == "" {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "block index must be a non-negative number")
		return
	}
	if index >= a.dep.Limits.MaxBlocksPerSnapshot {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "block index exceeds the snapshot limit")
		return
	}
	body, err := readBody(r, a.dep.Limits.MaxBlockBytes)
	if err != nil {
		a.writeBodyError(w, err, "block")
		return
	}
	// §3.1 scopes the mandatory digest to packets, but a digest sent with a
	// block is verified before the write all the same.
	if err := verifyDigest(r.Header.Get("Content-Digest"), body); err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "Content-Digest does not match the body")
		return
	}
	// The pre-read selects the success status and proves an existing block:
	// whether the repeat is identical (idempotent) or conflicting, it never
	// adds bytes, so only a fresh index needs budget (review finding).
	_, berr := a.dep.Repo.Block(ctx, stagingID, index)
	created := errors.Is(berr, storage.ErrNotFound)
	if berr != nil && !created {
		a.internal(w, r, berr)
		return
	}
	if created && a.dep.Quota.exceeded() {
		a.writeDatasetProblem(ctx, w, http.StatusInsufficientStorage, CodeStorageFull, "the server storage quota is exhausted")
		return
	}
	if err := a.dep.Repo.PutBlock(ctx, stagingID, index, body); err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			a.writeDatasetProblem(ctx, w, http.StatusNotFound, CodeStagingExpired, "staging is gone; restart the publication")
		case errors.Is(err, storage.ErrConflict):
			writeProblem(w, http.StatusConflict, CodeObjectConflict, "the block is published or stored with other bytes")
		default:
			a.internal(w, r, err)
		}
		return
	}
	if created {
		w.WriteHeader(http.StatusCreated)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type commitRequest struct {
	Staging          string `json:"staging"`
	BlockCount       int    `json:"blockCount"`
	ExpectedRevision int64  `json:"expectedRevision"`
}

// commit swaps the head by compare-and-swap (§3.2 steps 1-6). Only an exact
// retry of the current publication returns 200; a fresh commit is 201.
func (a *api) commit(w http.ResponseWriter, r *http.Request, ctx context.Context, _ string) {
	body, err := readBody(r, a.dep.Limits.MaxJSONBodyBytes)
	if err != nil {
		a.writeBodyError(w, err, "commit request")
		return
	}
	var req commitRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "commit request must be a JSON object")
		return
	}
	if !validName(req.Staging) {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "staging is required")
		return
	}
	if req.BlockCount < 0 || req.BlockCount > a.dep.Limits.MaxBlocksPerSnapshot {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "blockCount exceeds the snapshot limit")
		return
	}
	if req.ExpectedRevision < 0 {
		writeProblem(w, http.StatusBadRequest, CodeInvalid, "expectedRevision must be a non-negative revision")
		return
	}
	// A retry of the current publication answers 200 (§3.2 step 1).
	retry := false
	if h, _, herr := a.dep.Repo.Dataset(ctx); herr == nil {
		retry = h.Staging == req.Staging && h.BlockCount == req.BlockCount
	}
	rev, err := a.dep.Repo.Commit(ctx, req.Staging, req.ExpectedRevision, req.BlockCount, time.Now().UnixMilli())
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			a.writeDatasetProblem(ctx, w, http.StatusNotFound, CodeStagingExpired, "staging is gone; compare the dataset again")
		case errors.Is(err, storage.ErrRevisionMismatch):
			a.writeDatasetProblem(ctx, w, http.StatusPreconditionFailed, CodeRevisionMismatch, "the dataset changed since the inspected revision")
		case errors.Is(err, storage.ErrGenerationConflict):
			a.writeDatasetProblem(ctx, w, http.StatusConflict, CodeGenerationConflict, "another generation continues the dataset")
		case errors.Is(err, storage.ErrStagingIncomplete):
			a.writeDatasetProblem(ctx, w, http.StatusBadRequest, CodeStagingIncomplete, "not all blocks of the snapshot are uploaded")
		default:
			a.internal(w, r, err)
		}
		return
	}
	a.dep.Watch.Publish()
	// The answer is built from one transactional boundary: the descriptor of
	// exactly this publication with the revision its own commit produced.
	// Reading the dataset afterwards could merge a concurrent request's head
	// with this revision into a cut that never existed (review finding).
	head, herr := a.ownHead(ctx, req.Staging, req.BlockCount)
	if herr != nil {
		// The publication was deleted between commit and this read: answer
		// with a consistent current state instead of mixing cuts.
		if h, ancestors, derr := a.dep.Repo.Dataset(ctx); derr == nil {
			head, rev = headOf(h, ancestors), h.Revision
		} else if cur, rerr := a.dep.Repo.Revision(ctx); rerr == nil {
			head, rev = nil, cur
		} else {
			a.internal(w, r, herr)
			return
		}
	}
	status := http.StatusCreated
	if retry {
		status = http.StatusOK
	}
	a.writeDataset(ctx, w, r, status, rev, head)
}

// ownHead builds the cut descriptor of one publication from immutable rows:
// the staging row and the parent chain of its generation. Neither changes
// after the commit, so the descriptor and the commit's own revision describe
// a cut that really existed.
func (a *api) ownHead(ctx context.Context, stagingID string, blockCount int) (*headJSON, error) {
	s, err := a.dep.Repo.Staging(ctx, stagingID)
	if err != nil {
		return nil, err
	}
	ancestors, err := a.dep.Repo.AncestorsOf(ctx, s.Generation)
	if err != nil {
		return nil, err
	}
	var parent *string
	if s.Parent.Valid {
		v := s.Parent.String
		parent = &v
	}
	return &headJSON{
		Group:      s.GroupID,
		Generation: s.Generation,
		Parent:     parent,
		Ancestors:  ancestors,
		Staging:    stagingID,
		BlockCount: blockCount,
	}, nil
}
