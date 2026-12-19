// Package outbox implements KeyLine6's HKDF-keyed ChaCha20-Poly1305 encrypted
// sender outbox with atomic 0600 persistence, per-peer caps, 128-bit MsgIDs,
// ACK tracking, and bounded receiver deduplication.
package outbox

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"keyline6/internal/identity"
)

const (
	// OutboxKeyDomain is the HKDF-SHA256 domain separation info string used to
	// derive the outbox AEAD key from the unlocked root secret.
	OutboxKeyDomain = "p2pchat-outbox-aead-v1"
	outboxFileAAD   = "keyline6-outbox-store-v1"

	DefaultMaxMessagesPerPeer = 100
	DefaultMaxBytesPerPeer    = 512 * 1024
	DefaultDedupCacheSize     = 1024
)

var (
	ErrOutboxCountCap   = errors.New("outbox: per-peer message count cap reached")
	ErrOutboxByteCap    = errors.New("outbox: per-peer byte cap reached")
	ErrOutboxCorrupted  = errors.New("outbox: failed to decrypt or parse persisted outbox")
	ErrInvalidKey       = errors.New("outbox: invalid HKDF/AEAD key material")
	ErrEntryNotFound    = errors.New("outbox: message entry not found")
)

// DeliveryState tracks outbound message progression.
type DeliveryState string

const (
	StateQueued DeliveryState = "queued"
	StateSent   DeliveryState = "sent"
	StateAcked  DeliveryState = "acked"
)

// MsgID is a 128-bit random message identifier.
type MsgID [16]byte

// String returns the hex representation of MsgID.
func (id MsgID) String() string {
	return hex.EncodeToString(id[:])
}

// IsZero reports whether id is all zeroes.
func (id MsgID) IsZero() bool {
	var acc byte
	for _, b := range id {
		acc |= b
	}
	return acc == 0
}

// NewMsgID generates a 128-bit CSPRNG MsgID.
func NewMsgID() (MsgID, error) {
	var id MsgID
	if _, err := rand.Read(id[:]); err != nil {
		return MsgID{}, fmt.Errorf("generate msg id: %w", err)
	}
	if id.IsZero() {
		id[0] = 1
	}
	return id, nil
}

// DeriveOutboxKey derives a 32-byte ChaCha20-Poly1305 key via HKDF-SHA256 with
// OutboxKeyDomain from the unlocked Ed25519 root secret.
func DeriveOutboxKey(id *identity.Identity) ([]byte, error) {
	if id == nil || len(id.Ed25519Priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	seed := id.Ed25519Priv.Seed()
	defer identity.ZeroBytes(seed)

	r := hkdf.New(sha256.New, seed, id.Ed25519Pub, []byte(OutboxKeyDomain))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		identity.ZeroBytes(key)
		return nil, fmt.Errorf("hkdf outbox key: %w", err)
	}
	return key, nil
}

// Entry represents one queued or in-flight outbound frame for a single peer.
type Entry struct {
	MsgID         MsgID         `json:"msg_id"`
	PeerHex       string        `json:"peer_hex"`
	GroupID       *[16]byte     `json:"group_id,omitempty"`
	WirePayload   []byte        `json:"wire_payload"`
	State         DeliveryState `json:"state"`
	CreatedAtUnix int64         `json:"created_at_unix"`
	LastSentUnix  int64         `json:"last_sent_unix,omitempty"`
	Attempts      int           `json:"attempts"`
}

// Config configures an encrypted Store.
type Config struct {
	Key                []byte
	Path               string
	MaxMessagesPerPeer int
	MaxBytesPerPeer    int
	Now                func() time.Time
}

type diskEnvelope struct {
	Version    uint8  `json:"version"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

type diskState struct {
	Version int                `json:"version"`
	Entries map[string][]Entry `json:"entries"` // keyed by peerHex
}

// Store persists encrypted outbound entries per peer using atomic 0600 files.
type Store struct {
	mu      sync.Mutex
	key     []byte
	aead    cipher.AEAD
	path    string
	maxMsgs int
	maxByte int
	now     func() time.Time
	entries map[string][]Entry
	closed  bool
}

// NewStore creates or loads an HKDF-keyed AEAD outbox store.
func NewStore(cfg Config) (*Store, error) {
	if len(cfg.Key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKey
	}
	keyCopy := make([]byte, len(cfg.Key))
	copy(keyCopy, cfg.Key)

	aead, err := chacha20poly1305.New(keyCopy)
	if err != nil {
		identity.ZeroBytes(keyCopy)
		return nil, fmt.Errorf("init outbox aead: %w", err)
	}
	if cfg.MaxMessagesPerPeer <= 0 {
		cfg.MaxMessagesPerPeer = DefaultMaxMessagesPerPeer
	}
	if cfg.MaxBytesPerPeer <= 0 {
		cfg.MaxBytesPerPeer = DefaultMaxBytesPerPeer
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}

	s := &Store{
		key:     keyCopy,
		aead:    aead,
		path:    cfg.Path,
		maxMsgs: cfg.MaxMessagesPerPeer,
		maxByte: cfg.MaxBytesPerPeer,
		now:     cfg.Now,
		entries: make(map[string][]Entry),
	}
	if s.path != "" {
		if err := s.loadLocked(); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

// Close zeros derived key material held by the outbox Store.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	identity.ZeroBytes(s.key)
	for k, list := range s.entries {
		for i := range list {
			identity.ZeroBytes(list[i].WirePayload)
		}
		delete(s.entries, k)
	}
}

// Enqueue adds an outbound payload for peerEdPub, enforcing per-peer count and
// byte caps and persisting atomically.
func (s *Store) Enqueue(peerEdPub ed25519.PublicKey, msgID MsgID, groupID *[16]byte, wirePayload []byte) (Entry, error) {
	if len(peerEdPub) != ed25519.PublicKeySize {
		return Entry{}, identity.ErrInvalidKeyLength
	}
	if msgID.IsZero() {
		var err error
		msgID, err = NewMsgID()
		if err != nil {
			return Entry{}, err
		}
	}
	peerHex := hex.EncodeToString(peerEdPub)
	payloadCopy := append([]byte(nil), wirePayload...)

	var groupCopy *[16]byte
	if groupID != nil {
		g := *groupID
		groupCopy = &g
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Entry{}, errors.New("outbox: store is closed")
	}

	list := s.entries[peerHex]
	if len(list) >= s.maxMsgs {
		return Entry{}, fmt.Errorf("%w: peer %s at %d/%d messages", ErrOutboxCountCap, peerHex[:12], len(list), s.maxMsgs)
	}
	totalBytes := 0
	for _, e := range list {
		totalBytes += len(e.WirePayload)
	}
	if totalBytes+len(payloadCopy) > s.maxByte {
		return Entry{}, fmt.Errorf("%w: peer %s would exceed %d bytes", ErrOutboxByteCap, peerHex[:12], s.maxByte)
	}

	entry := Entry{
		MsgID:         msgID,
		PeerHex:       peerHex,
		GroupID:       groupCopy,
		WirePayload:   payloadCopy,
		State:         StateQueued,
		CreatedAtUnix: s.now().Unix(),
	}
	s.entries[peerHex] = append(list, entry)
	if err := s.saveLocked(); err != nil {
		s.entries[peerHex] = list
		return Entry{}, err
	}
	return cloneEntry(entry), nil
}

// MarkSent transitions an entry from Queued/Sent to Sent and increments Attempts.
func (s *Store) MarkSent(peerEdPub ed25519.PublicKey, msgID MsgID) error {
	if len(peerEdPub) != ed25519.PublicKeySize {
		return identity.ErrInvalidKeyLength
	}
	peerHex := hex.EncodeToString(peerEdPub)

	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.entries[peerHex]
	for i := range list {
		if list[i].MsgID == msgID {
			prev := list[i]
			list[i].State = StateSent
			list[i].Attempts++
			list[i].LastSentUnix = s.now().Unix()
			if err := s.saveLocked(); err != nil {
				list[i] = prev
				return err
			}
			return nil
		}
	}
	return ErrEntryNotFound
}

// Ack marks msgID as acknowledged for peerEdPub and removes it from the stored outbox.
func (s *Store) Ack(peerEdPub ed25519.PublicKey, msgID MsgID) (Entry, bool, error) {
	if len(peerEdPub) != ed25519.PublicKeySize {
		return Entry{}, false, identity.ErrInvalidKeyLength
	}
	peerHex := hex.EncodeToString(peerEdPub)

	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.entries[peerHex]
	for i := range list {
		if list[i].MsgID == msgID {
			removed := cloneEntry(list[i])
			removed.State = StateAcked
			next := append([]Entry(nil), list[:i]...)
			next = append(next, list[i+1:]...)
			if len(next) == 0 {
				delete(s.entries, peerHex)
			} else {
				s.entries[peerHex] = next
			}
			if err := s.saveLocked(); err != nil {
				s.entries[peerHex] = list
				return Entry{}, false, err
			}
			identity.ZeroBytes(list[i].WirePayload)
			return removed, true, nil
		}
	}
	return Entry{}, false, nil
}

// PendingForPeer returns a copy of all unacknowledged entries for peerEdPub.
func (s *Store) PendingForPeer(peerEdPub ed25519.PublicKey) []Entry {
	if len(peerEdPub) != ed25519.PublicKeySize {
		return nil
	}
	peerHex := hex.EncodeToString(peerEdPub)
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.entries[peerHex]
	out := make([]Entry, len(list))
	for i, e := range list {
		out[i] = cloneEntry(e)
	}
	return out
}

// Stats returns total pending message count and total payload bytes for peerEdPub.
func (s *Store) Stats(peerEdPub ed25519.PublicKey) (count int, totalBytes int) {
	if len(peerEdPub) != ed25519.PublicKeySize {
		return 0, 0
	}
	peerHex := hex.EncodeToString(peerEdPub)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries[peerHex] {
		count++
		totalBytes += len(e.WirePayload)
	}
	return count, totalBytes
}

// AllPending returns all unacknowledged entries across all peers.
func (s *Store) AllPending() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Entry
	for _, list := range s.entries {
		for _, e := range list {
			out = append(out, cloneEntry(e))
		}
	}
	return out
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	plain, err := json.Marshal(diskState{
		Version: 1,
		Entries: s.entries,
	})
	if err != nil {
		return fmt.Errorf("marshal outbox: %w", err)
	}
	defer identity.ZeroBytes(plain)

	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate outbox nonce: %w", err)
	}
	ct := s.aead.Seal(nil, nonce, plain, []byte(outboxFileAAD))
	envBytes, err := json.Marshal(diskEnvelope{
		Version:    1,
		Nonce:      nonce,
		Ciphertext: ct,
	})
	if err != nil {
		return fmt.Errorf("marshal outbox envelope: %w", err)
	}
	return identity.WriteAtomic0600(s.path, envBytes)
}

func (s *Store) loadLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat outbox: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: got %o", identity.ErrInsecureFileMode, info.Mode().Perm())
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read outbox: %w", err)
	}
	var env diskEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%w: %v", ErrOutboxCorrupted, err)
	}
	if env.Version != 1 || len(env.Nonce) != chacha20poly1305.NonceSize {
		return ErrOutboxCorrupted
	}
	plain, err := s.aead.Open(nil, env.Nonce, env.Ciphertext, []byte(outboxFileAAD))
	if err != nil {
		return ErrOutboxCorrupted
	}
	defer identity.ZeroBytes(plain)

	var st diskState
	if err := json.Unmarshal(plain, &st); err != nil {
		return fmt.Errorf("%w: %v", ErrOutboxCorrupted, err)
	}
	if st.Entries != nil {
		s.entries = st.Entries
	}
	return nil
}

func cloneEntry(e Entry) Entry {
	cp := e
	cp.WirePayload = append([]byte(nil), e.WirePayload...)
	if e.GroupID != nil {
		g := *e.GroupID
		cp.GroupID = &g
	}
	return cp
}

// FrameType identifies KeyLine6 application-layer datagrams carried inside
// Noise_IK encrypted transport payloads.
type FrameType byte

const (
	FrameDirectText  FrameType = 0x01
	FrameAck         FrameType = 0x02
	FrameGroupText   FrameType = 0x10
	FrameGroupRoster FrameType = 0x11
)

var ErrInvalidAppFrame = errors.New("outbox: invalid application frame")

// EncodeDirectText builds FrameDirectText: Type(1) || MsgID(16) || Body.
func EncodeDirectText(msgID MsgID, body []byte) []byte {
	out := make([]byte, 1+16+len(body))
	out[0] = byte(FrameDirectText)
	copy(out[1:17], msgID[:])
	copy(out[17:], body)
	return out
}

// DecodeDirectText parses FrameDirectText.
func DecodeDirectText(raw []byte) (MsgID, []byte, error) {
	if len(raw) < 17 || FrameType(raw[0]) != FrameDirectText {
		return MsgID{}, nil, ErrInvalidAppFrame
	}
	var id MsgID
	copy(id[:], raw[1:17])
	body := append([]byte(nil), raw[17:]...)
	return id, body, nil
}

// EncodeAck builds FrameAck: Type(1) || MsgID(16).
func EncodeAck(msgID MsgID) []byte {
	out := make([]byte, 17)
	out[0] = byte(FrameAck)
	copy(out[1:17], msgID[:])
	return out
}

// DecodeAck parses FrameAck.
func DecodeAck(raw []byte) (MsgID, error) {
	if len(raw) != 17 || FrameType(raw[0]) != FrameAck {
		return MsgID{}, ErrInvalidAppFrame
	}
	var id MsgID
	copy(id[:], raw[1:17])
	return id, nil
}

// EncodeGroupText builds FrameGroupText:
// Type(1) || GroupID(16) || GroupMsgID(16) || RosterVersion(4) || Body.
func EncodeGroupText(groupID [16]byte, msgID MsgID, rosterVer uint32, body []byte) []byte {
	out := make([]byte, 1+16+16+4+len(body))
	out[0] = byte(FrameGroupText)
	copy(out[1:17], groupID[:])
	copy(out[17:33], msgID[:])
	binary.BigEndian.PutUint32(out[33:37], rosterVer)
	copy(out[37:], body)
	return out
}

// DecodeGroupText parses FrameGroupText.
func DecodeGroupText(raw []byte) (groupID [16]byte, msgID MsgID, rosterVer uint32, body []byte, err error) {
	if len(raw) < 37 || FrameType(raw[0]) != FrameGroupText {
		return groupID, msgID, 0, nil, ErrInvalidAppFrame
	}
	copy(groupID[:], raw[1:17])
	copy(msgID[:], raw[17:33])
	rosterVer = binary.BigEndian.Uint32(raw[33:37])
	body = append([]byte(nil), raw[37:]...)
	return groupID, msgID, rosterVer, body, nil
}
