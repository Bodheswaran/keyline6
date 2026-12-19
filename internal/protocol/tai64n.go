// Package protocol implements KeyLine6's Noise_IK datagram transport,
// TAI64N handshake replay protection, stateless MAC cookie load-shedding,
// sliding-window transport replay filtering, and fixed-bucket padded framing.
package protocol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"keyline6/internal/identity"
)

const (
	// TAI64NSize is the fixed 12-byte WireGuard/Noise TAI64N timestamp length.
	TAI64NSize = 12

	// tai64BaseOffset is 2^62 + 10 (the TAI offset relative to Unix epoch).
	tai64BaseOffset uint64 = 0x400000000000000a

	// MaxClockSkew is the ±5 minute clock skew bound for Noise_IK initiation.
	MaxClockSkew = 5 * time.Minute
)

var (
	ErrInvalidTAI64N   = errors.New("protocol: invalid TAI64N timestamp")
	ErrClockSkew       = errors.New("protocol: handshake timestamp exceeds ±5 minute clock skew bound")
	ErrReplayHandshake = errors.New("protocol: replayed or non-monotonic handshake TAI64N timestamp")
)

// TAI64N represents a 12-byte big-endian TAI64N timestamp.
type TAI64N [TAI64NSize]byte

// EncodeTAI64N encodes t into a 12-byte TAI64N timestamp.
func EncodeTAI64N(t time.Time) TAI64N {
	var out TAI64N
	u := t.UTC()
	secs := tai64BaseOffset + uint64(u.Unix())
	ns := uint32(u.Nanosecond())
	binary.BigEndian.PutUint64(out[0:8], secs)
	binary.BigEndian.PutUint32(out[8:12], ns)
	return out
}

// DecodeTAI64N decodes a 12-byte TAI64N timestamp back to UTC time.
func DecodeTAI64N(ts TAI64N) (time.Time, error) {
	secs := binary.BigEndian.Uint64(ts[0:8])
	ns := binary.BigEndian.Uint32(ts[8:12])
	if ns >= 1_000_000_000 {
		return time.Time{}, fmt.Errorf("%w: nanoseconds %d out of range", ErrInvalidTAI64N, ns)
	}
	if secs < tai64BaseOffset {
		return time.Time{}, fmt.Errorf("%w: timestamp precedes unix epoch", ErrInvalidTAI64N)
	}
	unixSecs := int64(secs - tai64BaseOffset)
	return time.Unix(unixSecs, int64(ns)).UTC(), nil
}

// TAI64NStore persists the highest accepted TAI64N timestamp per peer
// Ed25519 public key to prevent cross-restart Noise_IK initiation replays.
type TAI64NStore struct {
	mu   sync.Mutex
	path string
	last map[string]TAI64N
}

type tai64nDiskState struct {
	Version int               `json:"version"`
	Peers   map[string]string `json:"peers"`
}

// NewTAI64NStore creates or loads a persisted TAI64N replay store at path
// (or in-memory if path is empty).
func NewTAI64NStore(path string) (*TAI64NStore, error) {
	s := &TAI64NStore{
		path: path,
		last: make(map[string]TAI64N),
	}
	if path == "" {
		return s, nil
	}
	if err := s.loadLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// CheckAndUpdate validates that rawTS is within ±MaxClockSkew of now and
// strictly greater than the last accepted timestamp for edPub, persisting the
// new high-water mark atomically.
func (s *TAI64NStore) CheckAndUpdate(edPub ed25519.PublicKey, rawTS TAI64N, now time.Time) error {
	if len(edPub) != ed25519.PublicKeySize {
		return identity.ErrInvalidKeyLength
	}
	ts, err := DecodeTAI64N(rawTS)
	if err != nil {
		return err
	}
	skew := now.UTC().Sub(ts)
	if skew > MaxClockSkew || skew < -MaxClockSkew {
		return fmt.Errorf("%w: delta %s (peer=%s local=%s)", ErrClockSkew, skew.Round(time.Second), ts.Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}

	peerKey := hex.EncodeToString(edPub)

	s.mu.Lock()
	defer s.mu.Unlock()

	if prev, ok := s.last[peerKey]; ok {
		if bytes.Compare(rawTS[:], prev[:]) <= 0 {
			return ErrReplayHandshake
		}
	}
	prevVal, hadPrev := s.last[peerKey]
	s.last[peerKey] = rawTS
	if err := s.saveLocked(); err != nil {
		if hadPrev {
			s.last[peerKey] = prevVal
		} else {
			delete(s.last, peerKey)
		}
		return err
	}
	return nil
}

func (s *TAI64NStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	disk := tai64nDiskState{
		Version: 1,
		Peers:   make(map[string]string, len(s.last)),
	}
	for k, v := range s.last {
		disk.Peers[k] = hex.EncodeToString(v[:])
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal tai64n store: %w", err)
	}
	return identity.WriteAtomic0600(s.path, data)
}

func (s *TAI64NStore) loadLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat tai64n store: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: got %o", identity.ErrInsecureFileMode, info.Mode().Perm())
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read tai64n store: %w", err)
	}
	var disk tai64nDiskState
	if err := json.Unmarshal(data, &disk); err != nil {
		return fmt.Errorf("parse tai64n store: %w", err)
	}
	for k, vHex := range disk.Peers {
		raw, err := hex.DecodeString(vHex)
		if err != nil || len(raw) != TAI64NSize {
			return fmt.Errorf("%w: corrupt stored timestamp for %s", ErrInvalidTAI64N, k)
		}
		var ts TAI64N
		copy(ts[:], raw)
		s.last[k] = ts
	}
	return nil
}
