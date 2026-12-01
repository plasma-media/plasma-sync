package server

import (
	"encoding/json"
	"net/http"
)

// Machine-readable problem codes of §3.3. The TV maps these onto SyncError
// values; the mapping itself belongs to the client (§3.3 lists the pairs).
const (
	CodeUnauthorized        = "unauthorized"
	CodeRevoked             = "revoked"
	CodeProtocolUnsupported = "protocol_unsupported"
	CodeBootstrapRequired   = "bootstrap_required"
	CodeGenerationConflict  = "generation_conflict"
	CodeRevisionMismatch    = "revision_mismatch"
	CodeStagingExpired      = "staging_expired"
	CodeStagingIncomplete   = "staging_incomplete"
	CodeInvalid             = "invalid"
	CodeObjectConflict      = "object_conflict"
	CodeTooLarge            = "too_large"
	CodeRateLimited         = "rate_limited"
	CodeStorageFull         = "storage_full"
	CodeNotFound            = "not_found"
	CodeGenerationGone      = "generation_gone"
	CodeUnavailable         = "unavailable"
	CodeInternal            = "internal"
)

// problem is an RFC 9457 body with the `code` extension member the client
// reads. Dataset conflicts also carry the current cut so the client can
// reconcile without a separate inspect round trip (§3.2: "с текущей головой").
type problem struct {
	Type     string    `json:"type"`
	Title    string    `json:"title"`
	Status   int       `json:"status"`
	Code     string    `json:"code"`
	Detail   string    `json:"detail,omitempty"`
	ServerID string    `json:"serverId,omitempty"`
	Revision int64     `json:"revision,omitempty"`
	Head     *headJSON `json:"head,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Code:   code,
		Detail: detail,
	})
}
