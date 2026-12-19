package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

const (
	// CookieSize is the truncated HMAC-SHA256 stateless MAC cookie size.
	CookieSize = 16

	cookieSecretTTL = 2 * time.Minute
)

// CookieIssuer issues and verifies stateless HMAC-SHA256 MAC cookies for
// handshake load-shedding without storing per-initiator state.
type CookieIssuer struct {
	mu        sync.Mutex
	curSecret [32]byte
	prevSecret [32]byte
	rotatedAt time.Time
}

// NewCookieIssuer creates a CookieIssuer with a fresh CSPRNG secret.
func NewCookieIssuer(now time.Time) (*CookieIssuer, error) {
	c := &CookieIssuer{rotatedAt: now.UTC()}
	if _, err := rand.Read(c.curSecret[:]); err != nil {
		return nil, fmt.Errorf("init cookie secret: %w", err)
	}
	return c, nil
}

// Issue computes a stateless 16-byte MAC cookie bound to sourceAddr and sessionID.
func (c *CookieIssuer) Issue(sourceAddr string, sessionID uint32, now time.Time) [CookieSize]byte {
	c.mu.Lock()
	c.maybeRotateLocked(now)
	secret := c.curSecret
	c.mu.Unlock()

	return computeCookie(secret[:], sourceAddr, sessionID)
}

// Verify checks whether cookie matches the current or previous rotating secret.
func (c *CookieIssuer) Verify(sourceAddr string, sessionID uint32, cookie [CookieSize]byte, now time.Time) bool {
	c.mu.Lock()
	c.maybeRotateLocked(now)
	cur := c.curSecret
	prev := c.prevSecret
	c.mu.Unlock()

	expectedCur := computeCookie(cur[:], sourceAddr, sessionID)
	if hmac.Equal(cookie[:], expectedCur[:]) {
		return true
	}
	expectedPrev := computeCookie(prev[:], sourceAddr, sessionID)
	return !isZero16(prev[:16]) && hmac.Equal(cookie[:], expectedPrev[:])
}

func (c *CookieIssuer) maybeRotateLocked(now time.Time) {
	if now.Sub(c.rotatedAt) < cookieSecretTTL {
		return
	}
	c.prevSecret = c.curSecret
	_, _ = rand.Read(c.curSecret[:])
	c.rotatedAt = now.UTC()
}

func computeCookie(secret []byte, sourceAddr string, sessionID uint32) [CookieSize]byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("keyline6-cookie-v1"))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(sourceAddr)))
	mac.Write(lenBuf[:])
	mac.Write([]byte(sourceAddr))
	binary.BigEndian.PutUint32(lenBuf[:], sessionID)
	mac.Write(lenBuf[:])
	sum := mac.Sum(nil)
	var out [CookieSize]byte
	copy(out[:], sum[:CookieSize])
	return out
}

func isZero16(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
