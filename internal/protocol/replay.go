package protocol

import (
	"errors"
	"sync"
	"time"

	"github.com/flynn/noise"
)

const (
	// ReplayWindowBits is the WireGuard-style sliding window size in bits
	// (256 bits = 4 uint64 words).
	ReplayWindowBits = 256
	replayWords      = ReplayWindowBits / 64

	defaultRateLimitEntries = 4096
)

var (
	ErrReplayPacket = errors.New("protocol: replayed or stale transport nonce")
	ErrNonceExhausted = errors.New("protocol: transport nonce exhausted, rekey required")
)

// ReplayWindow implements a 256-bit WireGuard-style sliding-window anti-replay
// filter for unreliable/reordered datagram transport.
// Call Check before AEAD verification and Accept only after AEAD succeeds.
type ReplayWindow struct {
	mu          sync.Mutex
	initialized bool
	last        uint64
	bitmap      [replayWords]uint64
}

// Check verifies that nonce is eligible (neither a duplicate nor older than the
// 256-packet sliding window) without mutating window state.
func (w *ReplayWindow) Check(nonce uint64) error {
	if nonce >= noise.MaxNonce {
		return ErrNonceExhausted
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		return nil
	}
	if nonce > w.last {
		return nil
	}
	diff := w.last - nonce
	if diff >= ReplayWindowBits {
		return ErrReplayPacket
	}
	word := diff / 64
	bit := diff % 64
	if (w.bitmap[word] & (1 << bit)) != 0 {
		return ErrReplayPacket
	}
	return nil
}

// Accept marks nonce as seen. Must be invoked only after AEAD authentication
// succeeds so unauthenticated packets cannot advance the window.
func (w *ReplayWindow) Accept(nonce uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		w.initialized = true
		w.last = nonce
		w.bitmap[0] = 1
		return
	}
	if nonce > w.last {
		shift := nonce - w.last
		if shift >= ReplayWindowBits {
			clear(w.bitmap[:])
		} else {
			w.shiftLeft(shift)
		}
		w.last = nonce
		w.bitmap[0] |= 1
		return
	}
	diff := w.last - nonce
	if diff >= ReplayWindowBits {
		return
	}
	w.bitmap[diff/64] |= 1 << (diff % 64)
}

func (w *ReplayWindow) shiftLeft(shift uint64) {
	wordShift := int(shift / 64)
	bitShift := shift % 64
	if wordShift > 0 {
		for i := replayWords - 1; i >= 0; i-- {
			if i-wordShift >= 0 {
				w.bitmap[i] = w.bitmap[i-wordShift]
			} else {
				w.bitmap[i] = 0
			}
		}
	}
	if bitShift > 0 {
		for i := replayWords - 1; i > 0; i-- {
			w.bitmap[i] = (w.bitmap[i] << bitShift) | (w.bitmap[i-1] >> (64 - bitShift))
		}
		w.bitmap[0] <<= bitShift
	}
}

// SourceRateLimiter enforces per-source-address token-bucket rate limits for
// incoming handshake packets with bounded table memory.
type SourceRateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	maxEntries int
	buckets    map[string]*tokenBucket
}

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// NewSourceRateLimiter creates a per-source token bucket rate limiter.
func NewSourceRateLimiter(ratePerSec float64, burst int) *SourceRateLimiter {
	if ratePerSec <= 0 {
		ratePerSec = 2
	}
	if burst <= 0 {
		burst = 5
	}
	return &SourceRateLimiter{
		ratePerSec: ratePerSec,
		burst:      float64(burst),
		maxEntries: defaultRateLimitEntries,
		buckets:    make(map[string]*tokenBucket),
	}
}

// Allow consumes one token for source at timestamp now.
func (r *SourceRateLimiter) Allow(source string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	b, ok := r.buckets[source]
	if !ok {
		if len(r.buckets) >= r.maxEntries {
			r.evictOldest(now)
		}
		b = &tokenBucket{
			tokens:   r.burst,
			lastSeen: now,
		}
		r.buckets[source] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * r.ratePerSec
			if b.tokens > r.burst {
				b.tokens = r.burst
			}
		}
		b.lastSeen = now
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func (r *SourceRateLimiter) evictOldest(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range r.buckets {
		if now.Sub(v.lastSeen) > 5*time.Minute {
			delete(r.buckets, k)
			return
		}
		if oldestKey == "" || v.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.lastSeen
		}
	}
	if oldestKey != "" {
		delete(r.buckets, oldestKey)
	}
}
