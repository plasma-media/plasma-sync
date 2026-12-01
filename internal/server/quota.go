package server

import "os"

// Quota rejects writes once the database files reach PLASMA_SYNC_MAX_STORAGE
// (§3.4, §5: 507 storage_full; reads keep working). It measures the live
// database and its WAL, which is the space the deployment actually spends.
type Quota struct {
	path string
	max  int64
}

func NewQuota(dbPath string, max int64) *Quota {
	return &Quota{path: dbPath, max: max}
}

func (q *Quota) exceeded() bool {
	if q == nil || q.max <= 0 {
		return false
	}
	var total int64
	for _, path := range []string{q.path, q.path + "-wal"} {
		if info, err := os.Stat(path); err == nil {
			total += info.Size()
		}
	}
	return total >= q.max
}
