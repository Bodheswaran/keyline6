package outbox

import (
	"crypto/ed25519"
	"encoding/hex"
	"sync"
)

// DedupCache implements a bounded per-peer ring/set cache of seen 128-bit MsgIDs.
type DedupCache struct {
	mu      sync.Mutex
	maxSize int
	byPeer  map[string]*peerDedupRing
}

type peerDedupRing struct {
	ring []MsgID
	pos  int
	full bool
	set  map[MsgID]struct{}
}

// NewDedupCache creates a bounded per-peer receiver deduplication cache.
func NewDedupCache(maxPerPeer int) *DedupCache {
	if maxPerPeer <= 0 {
		maxPerPeer = DefaultDedupCacheSize
	}
	return &DedupCache{
		maxSize: maxPerPeer,
		byPeer:  make(map[string]*peerDedupRing),
	}
}

// CheckAndMark returns true if (peerEdPub, msgID) was already seen within the
// bounded per-peer window; otherwise records it and returns false.
func (c *DedupCache) CheckAndMark(peerEdPub ed25519.PublicKey, msgID MsgID) bool {
	if len(peerEdPub) != ed25519.PublicKeySize {
		return false
	}
	peerHex := hex.EncodeToString(peerEdPub)

	c.mu.Lock()
	defer c.mu.Unlock()

	r, ok := c.byPeer[peerHex]
	if !ok {
		r = &peerDedupRing{
			ring: make([]MsgID, c.maxSize),
			set:  make(map[MsgID]struct{}, c.maxSize),
		}
		c.byPeer[peerHex] = r
	}
	if _, seen := r.set[msgID]; seen {
		return true
	}
	if r.full {
		evict := r.ring[r.pos]
		delete(r.set, evict)
	}
	r.ring[r.pos] = msgID
	r.set[msgID] = struct{}{}
	r.pos++
	if r.pos >= len(r.ring) {
		r.pos = 0
		r.full = true
	}
	return false
}
