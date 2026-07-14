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

// DefaultReplayCacheLimit is the maximum number of ids MemoryReplayCache
// retains unless configured otherwise.
const DefaultReplayCacheLimit = 100_000

// MemoryReplayCache is an in-process ReplayCache with TTL-based expiry and a
// hard entry limit. The TTL should be >= the Opener's MaxClockSkew, otherwise
// an attacker could replay a message after its id expires but while its
// timestamp is still acceptable.
//
// Memory is strictly bounded: when the limit is reached, the oldest entries
// are evicted first. Under a sustained flood of unique, validly signed
// messages this shrinks the effective replay window below the TTL (an
// attacker with a valid signing key could replay an evicted id), so size the
// limit for your peak rate x TTL, or use a shared store.
//
// For a fleet of executors, or to survive restarts, back this with a shared
// store (Redis SETNX with TTL, a database unique constraint, etc.) by
// implementing ReplayCache yourself.
type MemoryReplayCache struct {
	ttl   time.Duration
	now   func() time.Time
	limit int

	mu    sync.Mutex
	seen  map[string]time.Time
	order []replayEntry // insertion order (times are monotonically non-decreasing)
}

type replayEntry struct {
	id string
	at time.Time
}

// NewMemoryReplayCache creates a cache retaining ids for ttl, holding at most
// DefaultReplayCacheLimit entries.
func NewMemoryReplayCache(ttl time.Duration) *MemoryReplayCache {
	return NewMemoryReplayCacheWithLimit(ttl, DefaultReplayCacheLimit)
}

// NewMemoryReplayCacheWithLimit creates a cache retaining ids for ttl,
// holding at most limit entries (oldest evicted first).
func NewMemoryReplayCacheWithLimit(ttl time.Duration, limit int) *MemoryReplayCache {
	if limit <= 0 {
		limit = DefaultReplayCacheLimit
	}
	return &MemoryReplayCache{
		ttl:   ttl,
		now:   time.Now,
		seen:  make(map[string]time.Time),
		limit: limit,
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

	// Drop expired entries from the front of the insertion queue.
	m.pruneLocked(now)

	// Enforce the hard cap by evicting the oldest entries.
	for len(m.seen) >= m.limit && len(m.order) > 0 {
		m.evictFrontLocked()
	}

	m.seen[id] = now
	m.order = append(m.order, replayEntry{id: id, at: now})
	return false
}

// Len returns the number of ids currently retained.
func (m *MemoryReplayCache) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.seen)
}

func (m *MemoryReplayCache) pruneLocked(now time.Time) {
	for len(m.order) > 0 && now.Sub(m.order[0].at) >= m.ttl {
		m.evictFrontLocked()
	}
}

func (m *MemoryReplayCache) evictFrontLocked() {
	e := m.order[0]
	m.order[0] = replayEntry{} // release for GC
	m.order = m.order[1:]
	// An id re-recorded after expiry appears twice in order; only delete the
	// map entry if it still refers to this occurrence.
	if at, ok := m.seen[e.id]; ok && at.Equal(e.at) {
		delete(m.seen, e.id)
	}
}
