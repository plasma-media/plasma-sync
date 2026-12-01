package server

// Limits are the §3.4 defaults, echoed by /v1/info so clients know what not
// to send. Enforced in S3: packet, block, page, JSON body and long-poll caps,
// the storage quota and one long poll per token. The per-token request and
// connection limits belong to auth (S4), which owns per-token accounting.
type Limits struct {
	MaxPacketBytes                int64 `json:"maxPacketBytes"`
	MaxBlockBytes                 int64 `json:"maxBlockBytes"`
	MaxBlocksPerSnapshot          int   `json:"maxBlocksPerSnapshot"`
	MaxPacketsPerPage             int   `json:"maxPacketsPerPage"`
	MaxPageBytes                  int64 `json:"maxPageBytes"`
	MaxJSONBodyBytes              int64 `json:"maxJSONBodyBytes"`
	MaxLongPollSeconds            int   `json:"maxLongPollSeconds"`
	MaxStorageBytes               int64 `json:"maxStorageBytes"`
	RequestsPerSecondPerToken     int   `json:"requestsPerSecondPerToken"`
	ConcurrentConnectionsPerToken int   `json:"concurrentConnectionsPerToken"`
	LongPollsPerToken             int   `json:"longPollsPerToken"`
}

// DefaultLimits matches the kernel MAX_* constants (§3.4): packet 1 MiB,
// stored block 256 KiB, 256 blocks per snapshot, page 64 packets / 4 MiB.
func DefaultLimits(maxStorageBytes int64) Limits {
	return Limits{
		MaxPacketBytes:                MaxBodyBytes,
		MaxBlockBytes:                 256 << 10,
		MaxBlocksPerSnapshot:          256,
		MaxPacketsPerPage:             64,
		MaxPageBytes:                  4 << 20,
		MaxJSONBodyBytes:              16 << 10,
		MaxLongPollSeconds:            25,
		MaxStorageBytes:               maxStorageBytes,
		RequestsPerSecondPerToken:     10,
		ConcurrentConnectionsPerToken: 4,
		LongPollsPerToken:             1,
	}
}
