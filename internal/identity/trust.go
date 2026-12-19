package identity

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"time"
)

var (
	ErrPeerRevoked    = errors.New("identity: peer key is permanently revoked")
	ErrPeerNotAllowed = errors.New("identity: peer is not in allow-list")
	ErrPeerKeyMismatch = errors.New("identity: peer x25519 key does not match allow-listed binding")
)

// PeerRecord stores an allow-listed peer keyed by full Ed25519 public key.
type PeerRecord struct {
	Ed25519Pub    ed25519.PublicKey             `json:"ed25519_pub"`
	X25519Pub     [32]byte                      `json:"x25519_pub"`
	CreatedAtUnix int64                         `json:"created_at_unix"`
	BindingSig    [ed25519.SignatureSize]byte   `json:"binding_sig"`
	IPv6          string                        `json:"ipv6"`
	Alias         string                        `json:"alias,omitempty"`
	AddedAtUnix   int64                         `json:"added_at_unix"`
}

// PublicBundle converts the stored PeerRecord into a PublicBundle.
func (r PeerRecord) PublicBundle() PublicBundle {
	return PublicBundle{
		Ed25519Pub:    append(ed25519.PublicKey(nil), r.Ed25519Pub...),
		X25519Pub:     r.X25519Pub,
		CreatedAtUnix: r.CreatedAtUnix,
		BindingSig:    r.BindingSig,
	}
}

// RevocationRecord is a permanent deny tombstone preventing a revoked key from
// ever being accepted or re-paired.
type RevocationRecord struct {
	Ed25519Pub    ed25519.PublicKey `json:"ed25519_pub"`
	RevokedAtUnix int64             `json:"revoked_at_unix"`
	Reason        string            `json:"reason,omitempty"`
}

type trustDiskState struct {
	Version int                         `json:"version"`
	Allowed map[string]PeerRecord       `json:"allowed"`
	Revoked map[string]RevocationRecord `json:"revoked"`
}

// TrustStore maintains the peer allow-list and /revoke tombstone deny list.
type TrustStore struct {
	mu      sync.RWMutex
	path    string
	allowed map[string]PeerRecord
	revoked map[string]RevocationRecord
}

// NewTrustStore creates or loads a TrustStore backed by path (if non-empty).
func NewTrustStore(path string) (*TrustStore, error) {
	ts := &TrustStore{
		path:    path,
		allowed: make(map[string]PeerRecord),
		revoked: make(map[string]RevocationRecord),
	}
	if path == "" {
		return ts, nil
	}
	if err := ts.loadLocked(); err != nil {
		return nil, err
	}
	return ts, nil
}

func keyID(edPub ed25519.PublicKey) (string, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return "", ErrInvalidKeyLength
	}
	return hex.EncodeToString(edPub), nil
}

// Pair verifies a peer's Noise binding, enforces the revocation tombstone list,
// and adds the peer to the allow-list.
func (s *TrustStore) Pair(bundle PublicBundle, alias string, now time.Time) (PeerRecord, error) {
	if err := VerifyNoiseBinding(bundle); err != nil {
		return PeerRecord{}, err
	}
	idHex, err := keyID(bundle.Ed25519Pub)
	if err != nil {
		return PeerRecord{}, err
	}
	ip, err := DeriveIPv6(bundle.Ed25519Pub)
	if err != nil {
		return PeerRecord{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, revoked := s.revoked[idHex]; revoked {
		return PeerRecord{}, ErrPeerRevoked
	}

	rec := PeerRecord{
		Ed25519Pub:    append(ed25519.PublicKey(nil), bundle.Ed25519Pub...),
		X25519Pub:     bundle.X25519Pub,
		CreatedAtUnix: bundle.CreatedAtUnix,
		BindingSig:    bundle.BindingSig,
		IPv6:          ip.String(),
		Alias:         alias,
		AddedAtUnix:   now.Unix(),
	}
	s.allowed[idHex] = rec
	if err := s.saveLocked(); err != nil {
		delete(s.allowed, idHex)
		return PeerRecord{}, err
	}
	return rec, nil
}

// Revoke removes a peer from the allow-list and records a permanent tombstone.
func (s *TrustStore) Revoke(edPub ed25519.PublicKey, reason string, now time.Time) error {
	idHex, err := keyID(edPub)
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prevAllowed, hadAllowed := s.allowed[idHex]
	prevRevoked, hadRevoked := s.revoked[idHex]
	delete(s.allowed, idHex)
	s.revoked[idHex] = RevocationRecord{
		Ed25519Pub:    append(ed25519.PublicKey(nil), edPub...),
		RevokedAtUnix: now.Unix(),
		Reason:        reason,
	}
	if err := s.saveLocked(); err != nil {
		if hadAllowed {
			s.allowed[idHex] = prevAllowed
		}
		if hadRevoked {
			s.revoked[idHex] = prevRevoked
		} else {
			delete(s.revoked, idHex)
		}
		return err
	}
	return nil
}

// IsRevoked reports whether edPub has a deny tombstone.
func (s *TrustStore) IsRevoked(edPub ed25519.PublicKey) bool {
	idHex, err := keyID(edPub)
	if err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.revoked[idHex]
	return ok
}

// IsAllowed reports whether edPub is in the allow-list and not revoked.
func (s *TrustStore) IsAllowed(edPub ed25519.PublicKey) (PeerRecord, bool) {
	idHex, err := keyID(edPub)
	if err != nil {
		return PeerRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, revoked := s.revoked[idHex]; revoked {
		return PeerRecord{}, false
	}
	rec, ok := s.allowed[idHex]
	return rec, ok
}

// Authorize verifies that edPub is not revoked, exists in the allow-list, and
// matches the pinned X25519 Noise static public key. Never authorizes by IPv6.
func (s *TrustStore) Authorize(edPub ed25519.PublicKey, xPub [32]byte) (PeerRecord, error) {
	idHex, err := keyID(edPub)
	if err != nil {
		return PeerRecord{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, revoked := s.revoked[idHex]; revoked {
		return PeerRecord{}, ErrPeerRevoked
	}
	rec, ok := s.allowed[idHex]
	if !ok {
		return PeerRecord{}, ErrPeerNotAllowed
	}
	if subtle.ConstantTimeCompare(rec.X25519Pub[:], xPub[:]) != 1 {
		return PeerRecord{}, ErrPeerKeyMismatch
	}
	return rec, nil
}

// ApplyRotation validates a RotationProof from an existing allow-listed peer,
// tombstones the old Ed25519 key, and promotes the new identity bundle.
func (s *TrustStore) ApplyRotation(proof *RotationProof, now time.Time) (PeerRecord, error) {
	if err := VerifyRotationProof(proof); err != nil {
		return PeerRecord{}, err
	}
	oldHex, err := keyID(proof.OldEd25519Pub)
	if err != nil {
		return PeerRecord{}, err
	}
	newHex, err := keyID(proof.NewBundle.Ed25519Pub)
	if err != nil {
		return PeerRecord{}, err
	}
	newIP, err := DeriveIPv6(proof.NewBundle.Ed25519Pub)
	if err != nil {
		return PeerRecord{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, revoked := s.revoked[oldHex]; revoked {
		return PeerRecord{}, ErrPeerRevoked
	}
	if _, revoked := s.revoked[newHex]; revoked {
		return PeerRecord{}, ErrPeerRevoked
	}
	oldRec, ok := s.allowed[oldHex]
	if !ok {
		return PeerRecord{}, ErrPeerNotAllowed
	}

	newRec := PeerRecord{
		Ed25519Pub:    append(ed25519.PublicKey(nil), proof.NewBundle.Ed25519Pub...),
		X25519Pub:     proof.NewBundle.X25519Pub,
		CreatedAtUnix: proof.NewBundle.CreatedAtUnix,
		BindingSig:    proof.NewBundle.BindingSig,
		IPv6:          newIP.String(),
		Alias:         oldRec.Alias,
		AddedAtUnix:   now.Unix(),
	}

	delete(s.allowed, oldHex)
	s.revoked[oldHex] = RevocationRecord{
		Ed25519Pub:    append(ed25519.PublicKey(nil), proof.OldEd25519Pub...),
		RevokedAtUnix: now.Unix(),
		Reason:        "rotated",
	}
	s.allowed[newHex] = newRec

	if err := s.saveLocked(); err != nil {
		delete(s.allowed, newHex)
		delete(s.revoked, oldHex)
		s.allowed[oldHex] = oldRec
		return PeerRecord{}, err
	}
	return newRec, nil
}

// ListAllowed returns a snapshot of all currently trusted peers.
func (s *TrustStore) ListAllowed() []PeerRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PeerRecord, 0, len(s.allowed))
	for _, rec := range s.allowed {
		out = append(out, rec)
	}
	return out
}

// ListRevoked returns a snapshot of all revocation tombstones.
func (s *TrustStore) ListRevoked() []RevocationRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]RevocationRecord, 0, len(s.revoked))
	for _, rec := range s.revoked {
		out = append(out, rec)
	}
	return out
}

// LookupByIPv6 finds an allow-listed peer matching a derived 200::/7 IPv6
// address for transport routing only (authentication still requires Authorize).
func (s *TrustStore) LookupByIPv6(ip net.IP) (PeerRecord, bool) {
	if len(ip) == 0 {
		return PeerRecord{}, false
	}
	target := ip.String()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rec := range s.allowed {
		if rec.IPv6 == target {
			return rec, true
		}
	}
	return PeerRecord{}, false
}

func (s *TrustStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	state := trustDiskState{
		Version: 1,
		Allowed: s.allowed,
		Revoked: s.revoked,
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal trust store: %w", err)
	}
	return WriteAtomic0600(s.path, data)
}

func (s *TrustStore) loadLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat trust store: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: got %o", ErrInsecureFileMode, info.Mode().Perm())
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read trust store: %w", err)
	}
	var state trustDiskState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("parse trust store: %w", err)
	}
	for idHex, rec := range state.Allowed {
		if err := VerifyNoiseBinding(rec.PublicBundle()); err != nil {
			return fmt.Errorf("corrupt allow-list entry %s: %w", idHex, err)
		}
		s.allowed[idHex] = rec
	}
	for idHex, rev := range state.Revoked {
		delete(s.allowed, idHex)
		s.revoked[idHex] = rev
	}
	return nil
}
