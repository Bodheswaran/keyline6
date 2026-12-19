// Package transport embeds yggdrasil-go's core.Core PacketConn directly over
// outbound QUIC-over-UDP private relays with zero OS TUN/TAP or netstack.
package transport

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMaxBackoff caps yggdrasil-go's built-in exponential peer reconnect
	// backoff at 30s (minimum allowed by yggdrasil-go is 5s).
	DefaultMaxBackoff = 30 * time.Second
	minYggBackoff     = 5 * time.Second
)

var (
	ErrInvalidRelayURI  = errors.New("transport: invalid relay URI (must be quic://host:port?key=<64-hex>)")
	ErrMissingPinnedKey = errors.New("transport: relay URI missing pinned 64-hex ?key= public key")
	ErrInvalidMaxBackoff = errors.New("transport: maxbackoff must be >= 5s")
)

// ValidateRelayURI enforces strict outbound QUIC-over-UDP peering with a
// pinned 32-byte (64-hex) Ed25519 public key. TCP, TLS, WS, and unpinned URIs
// are rejected.
func ValidateRelayURI(raw string) (*url.URL, ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil, ErrInvalidRelayURI
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidRelayURI, err)
	}
	if !strings.EqualFold(u.Scheme, "quic") {
		return nil, nil, fmt.Errorf("%w: scheme %q forbidden (only quic:// allowed)", ErrInvalidRelayURI, u.Scheme)
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return nil, nil, fmt.Errorf("%w: host and port required", ErrInvalidRelayURI)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("%w: invalid port %q", ErrInvalidRelayURI, portStr)
	}

	keys := u.Query()["key"]
	if len(keys) != 1 {
		return nil, nil, ErrMissingPinnedKey
	}
	pubBytes, err := hex.DecodeString(keys[0])
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("%w: expected 64 hex chars", ErrMissingPinnedKey)
	}

	u.Scheme = "quic"
	return u, ed25519.PublicKey(pubBytes), nil
}

// NormalizeRelayURI validates raw and applies ?maxbackoff=<duration> (default
// 30s) so yggdrasil-go's internal link actor caps reconnect backoff cleanly.
func NormalizeRelayURI(raw string, maxBackoff time.Duration) (string, ed25519.PublicKey, error) {
	if maxBackoff == 0 {
		maxBackoff = DefaultMaxBackoff
	}
	if maxBackoff < minYggBackoff {
		return "", nil, fmt.Errorf("%w: got %s", ErrInvalidMaxBackoff, maxBackoff)
	}

	u, pub, err := ValidateRelayURI(raw)
	if err != nil {
		return "", nil, err
	}
	q := u.Query()
	if existing := q.Get("maxbackoff"); existing != "" {
		d, err := time.ParseDuration(existing)
		if err != nil || d < minYggBackoff {
			return "", nil, fmt.Errorf("%w: %q", ErrInvalidMaxBackoff, existing)
		}
	} else {
		q.Set("maxbackoff", maxBackoff.String())
	}
	u.RawQuery = q.Encode()
	return u.String(), pub, nil
}
