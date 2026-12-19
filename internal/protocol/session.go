package protocol

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"keyline6/internal/identity"
)

// Session holds an authenticated, bidirectional Noise_IK transport session
// using stateless manual-nonce ChaCha20-Poly1305 AEAD + sliding-window replay
// protection so unreliable/reordered datagrams never desync the cipher state.
type Session struct {
	LocalSessionID uint32
	PeerSessionID  uint32
	Peer           identity.PeerRecord

	mu       sync.RWMutex
	peerAddr net.Addr

	sendCS     *noise.CipherState
	recvCS     *noise.CipherState
	sendCipher noise.Cipher
	recvCipher noise.Cipher

	sendNonce  atomic.Uint64
	recvCount  atomic.Uint64
	recvWindow ReplayWindow

	createdAt          time.Time
	lastActiveUnixNano atomic.Int64
	rekeyAfterMessages uint64
	rekeyAfterDuration time.Duration
	closed             atomic.Bool
}

func newSession(
	localID uint32,
	peerID uint32,
	peer identity.PeerRecord,
	peerAddr net.Addr,
	sendCS *noise.CipherState,
	recvCS *noise.CipherState,
	rekeyMsgs uint64,
	rekeyDur time.Duration,
	now time.Time,
) *Session {
	s := &Session{
		LocalSessionID:     localID,
		PeerSessionID:      peerID,
		Peer:               peer,
		peerAddr:           peerAddr,
		sendCS:             sendCS,
		recvCS:             recvCS,
		sendCipher:         sendCS.Cipher(),
		recvCipher:         recvCS.Cipher(),
		createdAt:          now.UTC(),
		rekeyAfterMessages: rekeyMsgs,
		rekeyAfterDuration: rekeyDur,
	}
	s.lastActiveUnixNano.Store(now.UTC().UnixNano())
	return s
}

// PeerAddr returns the peer's current overlay address.
func (s *Session) PeerAddr() net.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peerAddr
}

// UpdatePeerAddr updates the peer's overlay address after authenticating a packet.
func (s *Session) UpdatePeerAddr(addr net.Addr) {
	if addr == nil {
		return
	}
	s.mu.Lock()
	s.peerAddr = addr
	s.mu.Unlock()
}

// EncryptTransport frames, bucket-pads, and AEAD-encrypts plaintext into a
// single datagram of exact size 256, 1024, or 4096 bytes.
func (s *Session) EncryptTransport(plaintext []byte, mtu int, flags byte, now time.Time) ([]byte, error) {
	if s.closed.Load() {
		return nil, ErrInvalidFrame
	}
	reqWire := TransportHeaderSize + InnerPlaintextPrefixSize + len(plaintext) + AEADTagSize
	bucket, err := SelectBucket(reqWire, mtu)
	if err != nil {
		return nil, err
	}

	n := s.sendNonce.Add(1) - 1
	if n >= noise.MaxNonce {
		return nil, ErrNonceExhausted
	}

	targetPlainLen := bucket - TransportHeaderSize - AEADTagSize
	padded, err := PadPlaintext(plaintext, targetPlainLen)
	if err != nil {
		return nil, err
	}
	defer identity.ZeroBytes(padded)

	hdr := EncodeTransportHeader(TransportHeader{
		Flags:     flags,
		SessionID: s.PeerSessionID,
		Nonce:     n,
	})
	out := make([]byte, TransportHeaderSize, bucket)
	copy(out, hdr[:])
	out = s.sendCipher.Encrypt(out, n, hdr[:], padded)
	s.lastActiveUnixNano.Store(now.UTC().UnixNano())
	return out, nil
}

// DecryptTransport checks the sliding-window replay filter, verifies AEAD
// authentication using the explicit header nonce, updates the window ONLY upon
// authentication success, and unpads the plaintext.
func (s *Session) DecryptTransport(hdr TransportHeader, ad, ciphertext []byte, now time.Time) ([]byte, error) {
	if s.closed.Load() {
		return nil, ErrInvalidFrame
	}
	if err := s.recvWindow.Check(hdr.Nonce); err != nil {
		return nil, err
	}
	padded, err := s.recvCipher.Decrypt(nil, hdr.Nonce, ad, ciphertext)
	if err != nil {
		return nil, err
	}
	defer identity.ZeroBytes(padded)

	s.recvWindow.Accept(hdr.Nonce)
	s.recvCount.Add(1)
	s.lastActiveUnixNano.Store(now.UTC().UnixNano())

	return UnpadPlaintext(padded)
}

// NeedsRekey reports whether message-count or age thresholds require a fresh
// Noise_IK handshake for ephemeral forward secrecy.
func (s *Session) NeedsRekey(now time.Time) bool {
	if s.closed.Load() {
		return true
	}
	if s.rekeyAfterMessages > 0 && (s.sendNonce.Load() >= s.rekeyAfterMessages || s.recvCount.Load() >= s.rekeyAfterMessages) {
		return true
	}
	if s.rekeyAfterDuration > 0 && now.UTC().Sub(s.createdAt) >= s.rekeyAfterDuration {
		return true
	}
	return false
}

// Close marks the session closed.
func (s *Session) Close() {
	s.closed.Store(true)
}
