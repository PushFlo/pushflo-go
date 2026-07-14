package envelope

import (
	"sync"
	"time"
)

// ReplayCache records message ids that have already been processed so replays
// can be rejected. Implementations must be safe for concurrent use.
type ReplayCache interface {
	// CheckAndRecord returns true if id was seen within the retention window.
	// Otherwise it records id and returns false.
	CheckAndRecord(id string) (seen bool)
}

// MemoryReplayCache is an in-process ReplayCache with TTL-based expiry. The TTL
// should be >= the Opener's MaxClockSkew, otherwise an attacker could replay a
// message after its id expires but while its timestamp is still acceptable.
//
// For a fleet of executors, or to survive restarts, back this with a shared
// store (Redis SETNX with TTL, a database unique constraint, etc.) by
// implementing ReplayCache yourself.
type MemoryReplayCache struct {
	ttl   time.Duration
	now   func() time.Time
	mu    sync.Mutex
	seen  map[string]time.Time
	limit int
}

// NewMemoryReplayCache creates a cache retaining ids for ttl.
func NewMemoryReplayCache(ttl time.Duration) *MemoryReplayCache {
	return &MemoryReplayCache{
		ttl:   ttl,
		now:   time.Now,
		seen:  make(map[string]time.Time),
		limit: 100_000,
	}
}

// CheckAndRecord implements ReplayCache.
func (m *MemoryReplayCache) CheckAndRecord(id string) bool {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	if last, ok := m.seen[id]; ok && now.Sub(last) < m.ttl {
		return true
	}
	// Opportunistic cleanup to bound memory.
	if len(m.seen) >= m.limit {
		for k, t := range m.seen {
			if now.Sub(t) >= m.ttl {
				delete(m.seen, k)
			}
		}
	}
	m.seen[id] = now
	return false
}
