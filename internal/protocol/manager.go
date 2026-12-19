package protocol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"

	"keyline6/internal/identity"
)

const (
	defaultHalfOpenExpiry     = 15 * time.Second
	defaultMaxHandshakeTries  = 5
	defaultRetryBaseDelay     = 500 * time.Millisecond
	defaultRekeyAfterMessages = 65536
	defaultRekeyAfterDuration = 15 * time.Minute
	defaultCookieThreshold    = 4

	// HybridPQSuiteLabel identifies the X25519 + ML-KEM-768 key exchange suite.
	HybridPQSuiteLabel = "X25519+ML-KEM-768"

	pqHybridInfoI2R = "p2pchat-pq-hybrid-v1-i2r"
	pqHybridInfoR2I = "p2pchat-pq-hybrid-v1-r2i"

	// bundleWireSize = Ed25519Pub(32) + X25519Pub(32) + CreatedAt(8) + BindingSig(64).
	bundleWireSize = ed25519.PublicKeySize + 32 + 8 + ed25519.SignatureSize

	// msg1PlainSize = TAI64N(12) + PublicBundle(136) + ML-KEM-768 EK(1184) = 1332 B.
	msg1PlainSize = TAI64NSize + bundleWireSize + mlkem.EncapsulationKeySize768

	// msg2PlainSize = PublicBundle(136) + ML-KEM-768 CT(1088) = 1224 B.
	msg2PlainSize = bundleWireSize + mlkem.CiphertextSize768
)

var (
	ErrHandshakeTimeout = errors.New("protocol: Noise_IK handshake failed after 5 attempts")
	ErrHalfOpenLimit    = errors.New("protocol: peer already has an active half-open handshake slot")
	ErrRateLimited      = errors.New("protocol: handshake rate-limited")
	ErrCookieRequired   = errors.New("protocol: stateless MAC cookie required under load")
	ErrSessionNotFound  = errors.New("protocol: unknown session ID")
	ErrPeerMismatch     = errors.New("protocol: handshake peer identity mismatch")
)

var noiseSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// ReceivedDatagram represents an authenticated, decrypted, unpadded application
// datagram delivered by Manager.
type ReceivedDatagram struct {
	Peer    identity.PeerRecord
	Addr    net.Addr
	Flags   byte
	Payload []byte
}

// Config configures a protocol Manager bound to a net.PacketConn.
type Config struct {
	Identity           *identity.Identity
	Trust              *identity.TrustStore
	Replay             *TAI64NStore
	Conn               net.PacketConn
	MTU                int
	HalfOpenExpiry     time.Duration
	MaxAttempts        int
	RetryBaseDelay     time.Duration
	RekeyAfterMessages uint64
	RekeyAfterDuration time.Duration
	CookieThreshold    int
	RateLimitPerSec    float64
	RateLimitBurst     int
	Now                func() time.Time
	OnMessage          func(ReceivedDatagram)
}

type outboundHandshake struct {
	peerHex   string
	sessionID uint32
	hs        *noise.HandshakeState
	dk        *mlkem.DecapsulationKey768
	createdAt time.Time
	cookieCh  chan [CookieSize]byte
	doneCh    chan handshakeOutcome
}

type handshakeOutcome struct {
	session *Session
	err     error
}

type halfOpenSlot struct {
	createdAt time.Time
	sessionID uint32
}

// Manager coordinates Noise_IK handshakes, session rekeying, replay/DoS
// defenses, and single-datagram transport over net.PacketConn.
type Manager struct {
	cfg     Config
	cookies *CookieIssuer
	limiter *SourceRateLimiter

	mu             sync.Mutex
	bySessionID    map[uint32]*Session
	byPeerHex      map[string]*Session
	pendingOut     map[string]*outboundHandshake
	pendingIn      map[string]halfOpenSlot
	cachedCook     map[string][CookieSize]byte
	rekeying       map[string]bool
	lastSentTAI64N map[string]TAI64N
	forceCookie    atomic.Bool

	inbox chan ReceivedDatagram
	stop  chan struct{}
	once  sync.Once
}

// NewManager creates a protocol Manager. Call Serve(ctx) to start the read loop,
// or feed packets directly via HandlePacket in unit/fuzz tests.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Identity == nil || cfg.Trust == nil || cfg.Replay == nil {
		return nil, errors.New("protocol: identity, trust store, and replay store are required")
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.HalfOpenExpiry <= 0 {
		cfg.HalfOpenExpiry = defaultHalfOpenExpiry
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = defaultMaxHandshakeTries
	}
	if cfg.RetryBaseDelay <= 0 {
		cfg.RetryBaseDelay = defaultRetryBaseDelay
	}
	if cfg.RekeyAfterMessages == 0 {
		cfg.RekeyAfterMessages = defaultRekeyAfterMessages
	}
	if cfg.RekeyAfterDuration <= 0 {
		cfg.RekeyAfterDuration = defaultRekeyAfterDuration
	}
	if cfg.CookieThreshold <= 0 {
		cfg.CookieThreshold = defaultCookieThreshold
	}

	cookies, err := NewCookieIssuer(cfg.Now())
	if err != nil {
		return nil, err
	}
	return &Manager{
		cfg:         cfg,
		cookies:     cookies,
		limiter:     NewSourceRateLimiter(cfg.RateLimitPerSec, cfg.RateLimitBurst),
		bySessionID:    make(map[uint32]*Session),
		byPeerHex:      make(map[string]*Session),
		pendingOut:     make(map[string]*outboundHandshake),
		pendingIn:      make(map[string]halfOpenSlot),
		cachedCook:     make(map[string][CookieSize]byte),
		rekeying:       make(map[string]bool),
		lastSentTAI64N: make(map[string]TAI64N),
		inbox:          make(chan ReceivedDatagram, 128),
		stop:        make(chan struct{}),
	}, nil
}

// SetForceCookie enables or disables unconditional MAC cookie load-shedding
// (useful for stress tests and load-shedding activation).
func (m *Manager) SetForceCookie(enabled bool) {
	m.forceCookie.Store(enabled)
}

// Inbox returns the channel of authenticated application datagrams (when
// OnMessage is nil).
func (m *Manager) Inbox() <-chan ReceivedDatagram {
	return m.inbox
}

// EffectiveMTU returns the datagram MTU capped at MaxWireFrameSize (4096 B).
func (m *Manager) EffectiveMTU() int {
	mtu := MaxWireFrameSize
	if m.cfg.MTU > 0 && m.cfg.MTU < mtu {
		mtu = m.cfg.MTU
	}
	if m.cfg.Conn != nil {
		if mConn, ok := m.cfg.Conn.(interface{ MTU() uint64 }); ok {
			if cm := int(mConn.MTU()); cm > 0 && cm < mtu {
				mtu = cm
			}
		}
	}
	return mtu
}

// Serve reads datagrams from Config.Conn until ctx is canceled or Close is called.
func (m *Manager) Serve(ctx context.Context) error {
	if m.cfg.Conn == nil {
		return errors.New("protocol: PacketConn is nil")
	}
	_ = m.cfg.Conn.SetReadDeadline(time.Time{})
	stopCtx := context.AfterFunc(ctx, func() {
		_ = m.cfg.Conn.SetReadDeadline(time.Now())
	})
	defer stopCtx()

	buf := make([]byte, MaxWireFrameSize+64)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.stop:
			return nil
		default:
		}
		n, from, err := m.cfg.Conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-m.stop:
				return nil
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				_ = m.cfg.Conn.SetReadDeadline(time.Time{})
				continue
			}
			return err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		_ = m.HandlePacket(pkt, from)
	}
}

// Close shuts down the Manager and closes active sessions.
func (m *Manager) Close() {
	m.once.Do(func() {
		close(m.stop)
		if m.cfg.Conn != nil {
			_ = m.cfg.Conn.SetReadDeadline(time.Now())
		}
		m.mu.Lock()
		for _, s := range m.bySessionID {
			s.Close()
		}
		m.mu.Unlock()
	})
}

// ActiveSession returns the current session for peerEdPub, if established.
func (m *Manager) ActiveSession(peerEdPub ed25519.PublicKey) (*Session, bool) {
	peerHex := hex.EncodeToString(peerEdPub)
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byPeerHex[peerHex]
	return s, ok
}

// Send authenticates/handshakes with peer (if needed), encrypts payload into a
// fixed-bucket single datagram, and writes it to PacketConn.
func (m *Manager) Send(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, payload []byte) error {
	if m.cfg.Conn == nil {
		return errors.New("protocol: PacketConn is nil")
	}
	if _, err := m.cfg.Trust.Authorize(peer.Ed25519Pub, peer.X25519Pub); err != nil {
		return err
	}
	sess, err := m.EnsureSession(ctx, peer, peerAddr)
	if err != nil {
		return err
	}
	wire, err := sess.EncryptTransport(payload, m.EffectiveMTU(), 0, m.cfg.Now())
	if err != nil {
		return err
	}
	if _, err := m.cfg.Conn.WriteTo(wire, peerAddr); err != nil {
		return err
	}

	// Trigger background rekey if thresholds are reached.
	if sess.NeedsRekey(m.cfg.Now()) {
		m.triggerBackgroundRekey(peer, peerAddr)
	}
	return nil
}

func (m *Manager) triggerBackgroundRekey(peer identity.PeerRecord, peerAddr net.Addr) {
	peerHex := hex.EncodeToString(peer.Ed25519Pub)
	m.mu.Lock()
	if m.rekeying[peerHex] {
		m.mu.Unlock()
		return
	}
	m.rekeying[peerHex] = true
	m.mu.Unlock()

	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.rekeying, peerHex)
			m.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), m.cfg.HalfOpenExpiry)
		defer cancel()
		_, _ = m.performHandshake(ctx, peer, peerAddr)
	}()
}

// EnsureSession returns an established, non-revoked session for peer or runs a
// bounded 5-attempt Noise_IK handshake.
func (m *Manager) EnsureSession(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr) (*Session, error) {
	if _, err := m.cfg.Trust.Authorize(peer.Ed25519Pub, peer.X25519Pub); err != nil {
		return nil, err
	}
	peerHex := hex.EncodeToString(peer.Ed25519Pub)
	now := m.cfg.Now()

	m.mu.Lock()
	m.sweepExpiredLocked(now)
	if sess, ok := m.byPeerHex[peerHex]; ok && !sess.NeedsRekey(now) {
		m.mu.Unlock()
		return sess, nil
	}
	if existing, ok := m.pendingOut[peerHex]; ok {
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case out := <-existing.doneCh:
			return out.session, out.err
		}
	}
	m.mu.Unlock()

	return m.performHandshake(ctx, peer, peerAddr)
}

func (m *Manager) performHandshake(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr) (*Session, error) {
	peerHex := hex.EncodeToString(peer.Ed25519Pub)

	m.mu.Lock()
	m.sweepExpiredLocked(m.cfg.Now())
	if existing, ok := m.pendingOut[peerHex]; ok {
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case out := <-existing.doneCh:
			return out.session, out.err
		}
	}
	sid, err := randomUint32()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	ob := &outboundHandshake{
		peerHex:   peerHex,
		sessionID: sid,
		createdAt: m.cfg.Now(),
		cookieCh:  make(chan [CookieSize]byte, 2),
		doneCh:    make(chan handshakeOutcome, 8),
	}
	m.pendingOut[peerHex] = ob
	cachedCookie := m.cachedCook[peerHex]
	m.mu.Unlock()

	finish := func(sess *Session, ferr error) (*Session, error) {
		m.mu.Lock()
		if cur, ok := m.pendingOut[peerHex]; ok && cur == ob {
			delete(m.pendingOut, peerHex)
		}
		ob.dk = nil
		ob.hs = nil
		m.mu.Unlock()
		// Fan out result to any waiters.
		for i := 0; i < 8; i++ {
			select {
			case ob.doneCh <- handshakeOutcome{session: sess, err: ferr}:
			default:
			}
		}
		return sess, ferr
	}

	cookieRetries := 0
	for attempt := 0; attempt < m.cfg.MaxAttempts; attempt++ {
		if m.cfg.Now().Sub(ob.createdAt) >= m.cfg.HalfOpenExpiry && attempt > 0 {
			return finish(nil, ErrHandshakeTimeout)
		}
		hs, dk, msg1, err := m.newInitiatorMessage(peerHex, peer.X25519Pub, m.cfg.Now())
		if err != nil {
			return finish(nil, err)
		}
		m.mu.Lock()
		ob.hs = hs
		ob.dk = dk
		m.mu.Unlock()

		wire, err := EncodeHandshakeInit(HandshakeInitFrame{
			SessionID:    ob.sessionID,
			Cookie:       cachedCookie,
			NoiseMessage: msg1,
		}, m.EffectiveMTU())
		if err != nil {
			return finish(nil, err)
		}
		if _, err := m.cfg.Conn.WriteTo(wire, peerAddr); err != nil {
			return finish(nil, err)
		}

		waitDur := m.cfg.RetryBaseDelay << attempt
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return finish(nil, ctx.Err())
		case <-m.stop:
			timer.Stop()
			return finish(nil, errors.New("protocol: manager closed"))
		case newCookie := <-ob.cookieCh:
			timer.Stop()
			cachedCookie = newCookie
			m.mu.Lock()
			m.cachedCook[peerHex] = newCookie
			m.mu.Unlock()
			if cookieRetries < 2 {
				cookieRetries++
				attempt-- // Re-send immediately with cookie without burning retry attempt.
			}
			continue
		case out := <-ob.doneCh:
			timer.Stop()
			if out.err == nil && out.session != nil {
				return finish(out.session, nil)
			}
		case <-timer.C:
		}
	}
	return finish(nil, ErrHandshakeTimeout)
}

func (m *Manager) newInitiatorMessage(peerHex string, peerStatic [32]byte, now time.Time) (*noise.HandshakeState, *mlkem.DecapsulationKey768, []byte, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noiseSuite,
		Random:      rand.Reader,
		Pattern:     noise.HandshakeIK,
		Initiator:   true,
		StaticKeypair: noise.DHKey{
			Private: append([]byte(nil), m.cfg.Identity.X25519Priv[:]...),
			Public:  append([]byte(nil), m.cfg.Identity.X25519Pub[:]...),
		},
		PeerStatic: append([]byte(nil), peerStatic[:]...),
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init noise_ik initiator: %w", err)
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ml-kem-768 key: %w", err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()

	ts := m.nextMonotonicTAI64N(peerHex, now)
	bundleBytes := encodeBundle(m.cfg.Identity.Public())
	payload := make([]byte, 0, msg1PlainSize)
	payload = append(payload, ts[:]...)
	payload = append(payload, bundleBytes...)
	payload = append(payload, ekBytes...)
	defer identity.ZeroBytes(payload)

	msg, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("write noise_ik init: %w", err)
	}
	return hs, dk, msg, nil
}

func (m *Manager) nextMonotonicTAI64N(peerHex string, now time.Time) TAI64N {
	ts := EncodeTAI64N(now)
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.lastSentTAI64N[peerHex]; ok && bytes.Compare(ts[:], prev[:]) <= 0 {
		secs := binary.BigEndian.Uint64(prev[0:8])
		ns := binary.BigEndian.Uint32(prev[8:12]) + 1
		if ns >= 1_000_000_000 {
			secs++
			ns = 0
		}
		binary.BigEndian.PutUint64(ts[0:8], secs)
		binary.BigEndian.PutUint32(ts[8:12], ns)
	}
	m.lastSentTAI64N[peerHex] = ts
	return ts
}

// HandlePacket processes a single received wire datagram. It is safe for unit
// testing and fuzzing directly without a network socket.
func (m *Manager) HandlePacket(pkt []byte, from net.Addr) error {
	pt, err := DecodePacketType(pkt, m.EffectiveMTU())
	if err != nil {
		return err
	}
	switch pt {
	case PacketHandshakeInit:
		return m.handleHandshakeInit(pkt, from)
	case PacketHandshakeResp:
		return m.handleHandshakeResp(pkt, from)
	case PacketCookieReply:
		return m.handleCookieReply(pkt)
	case PacketTransport:
		return m.handleTransport(pkt, from)
	default:
		return ErrInvalidFrame
	}
}

func (m *Manager) handleHandshakeInit(pkt []byte, from net.Addr) error {
	now := m.cfg.Now()
	src := "<nil>"
	if from != nil {
		src = from.String()
	}
	if !m.limiter.Allow(src, now) {
		return ErrRateLimited
	}

	f, err := DecodeHandshakeInit(pkt)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.sweepExpiredLocked(now)
	loadShed := m.forceCookie.Load() || len(m.pendingOut)+len(m.pendingIn) >= m.cfg.CookieThreshold
	m.mu.Unlock()

	if loadShed && !m.cookies.Verify(src, f.SessionID, f.Cookie, now) {
		if m.cfg.Conn != nil && from != nil {
			cookie := m.cookies.Issue(src, f.SessionID, now)
			reply, rErr := EncodeCookieReply(CookieReplyFrame{
				PeerSessionID: f.SessionID,
				Cookie:        cookie,
			}, m.EffectiveMTU())
			if rErr == nil {
				_, _ = m.cfg.Conn.WriteTo(reply, from)
			}
		}
		return ErrCookieRequired
	}

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noiseSuite,
		Random:      rand.Reader,
		Pattern:     noise.HandshakeIK,
		Initiator:   false,
		StaticKeypair: noise.DHKey{
			Private: append([]byte(nil), m.cfg.Identity.X25519Priv[:]...),
			Public:  append([]byte(nil), m.cfg.Identity.X25519Pub[:]...),
		},
	})
	if err != nil {
		return fmt.Errorf("init noise_ik responder: %w", err)
	}

	plain, _, _, err := hs.ReadMessage(nil, f.NoiseMessage)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidFrame, err)
	}
	defer identity.ZeroBytes(plain)
	if len(plain) != msg1PlainSize {
		return ErrInvalidFrame
	}

	var ts TAI64N
	copy(ts[:], plain[:TAI64NSize])
	peerBundle, err := decodeBundle(plain[TAI64NSize : TAI64NSize+bundleWireSize])
	if err != nil {
		return err
	}
	if !bytes.Equal(hs.PeerStatic(), peerBundle.X25519Pub[:]) {
		return ErrPeerMismatch
	}
	if err := identity.VerifyNoiseBinding(peerBundle); err != nil {
		return err
	}
	peerRec, err := m.cfg.Trust.Authorize(peerBundle.Ed25519Pub, peerBundle.X25519Pub)
	if err != nil {
		return err
	}
	if err := m.cfg.Replay.CheckAndUpdate(peerBundle.Ed25519Pub, ts, now); err != nil {
		return err
	}

	ek, err := mlkem.NewEncapsulationKey768(plain[TAI64NSize+bundleWireSize:])
	if err != nil {
		return fmt.Errorf("%w: invalid ml-kem-768 encapsulation key: %v", ErrInvalidFrame, err)
	}

	peerHex := hex.EncodeToString(peerBundle.Ed25519Pub)
	localSID, err := randomUint32()
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.sweepExpiredLocked(now)
	if slot, exists := m.pendingIn[peerHex]; exists && now.Sub(slot.createdAt) < m.cfg.HalfOpenExpiry {
		// Max 1 half-open slot per peer: if a duplicate init arrives for the
		// exact same SessionID, allow; otherwise reject concurrent slot flood.
		if slot.sessionID != f.SessionID {
			m.mu.Unlock()
			return ErrHalfOpenLimit
		}
	}
	m.pendingIn[peerHex] = halfOpenSlot{createdAt: now, sessionID: f.SessionID}
	m.mu.Unlock()

	pqShared, pqCT := ek.Encapsulate()
	defer identity.ZeroBytes(pqShared)
	defer identity.ZeroBytes(pqCT)

	respBundle := encodeBundle(m.cfg.Identity.Public())
	respPayload := make([]byte, 0, msg2PlainSize)
	respPayload = append(respPayload, respBundle...)
	respPayload = append(respPayload, pqCT...)
	defer identity.ZeroBytes(respPayload)

	msg2, csItoR, csRtoI, err := hs.WriteMessage(nil, respPayload)
	if err != nil {
		return fmt.Errorf("write noise_ik resp: %w", err)
	}

	hybridItoR, hybridRtoI, err := deriveHybridCipherStates(hs.ChannelBinding(), csItoR, csRtoI, pqShared)
	if err != nil {
		return err
	}

	wire, err := EncodeHandshakeResp(HandshakeRespFrame{
		SenderSessionID: localSID,
		PeerSessionID:   f.SessionID,
		NoiseMessage:    msg2,
	}, m.EffectiveMTU())
	if err != nil {
		return err
	}

	// Responder sends with hybridRtoI and receives with hybridItoR.
	sess := newSession(
		localSID,
		f.SessionID,
		peerRec,
		from,
		hybridRtoI,
		hybridItoR,
		m.cfg.RekeyAfterMessages,
		m.cfg.RekeyAfterDuration,
		now,
	)
	m.installSession(sess)

	if m.cfg.Conn != nil && from != nil {
		_, _ = m.cfg.Conn.WriteTo(wire, from)
	}
	return nil
}

func (m *Manager) handleHandshakeResp(pkt []byte, from net.Addr) error {
	f, err := DecodeHandshakeResp(pkt)
	if err != nil {
		return err
	}
	now := m.cfg.Now()

	m.mu.Lock()
	var ob *outboundHandshake
	var hs *noise.HandshakeState
	var dk *mlkem.DecapsulationKey768
	for _, cand := range m.pendingOut {
		if cand.sessionID == f.PeerSessionID {
			ob = cand
			hs = cand.hs
			dk = cand.dk
			break
		}
	}
	m.mu.Unlock()

	if ob == nil || hs == nil || dk == nil {
		return ErrSessionNotFound
	}

	plain, csItoR, csRtoI, err := hs.ReadMessage(nil, f.NoiseMessage)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidFrame, err)
	}
	defer identity.ZeroBytes(plain)
	if len(plain) != msg2PlainSize {
		return ErrInvalidFrame
	}
	peerBundle, err := decodeBundle(plain[:bundleWireSize])
	if err != nil {
		return err
	}
	if !bytes.Equal(hs.PeerStatic(), peerBundle.X25519Pub[:]) {
		return ErrPeerMismatch
	}
	if hex.EncodeToString(peerBundle.Ed25519Pub) != ob.peerHex {
		return ErrPeerMismatch
	}
	if err := identity.VerifyNoiseBinding(peerBundle); err != nil {
		return err
	}
	peerRec, err := m.cfg.Trust.Authorize(peerBundle.Ed25519Pub, peerBundle.X25519Pub)
	if err != nil {
		return err
	}

	pqShared, err := dk.Decapsulate(plain[bundleWireSize:])
	if err != nil {
		return fmt.Errorf("%w: ml-kem-768 decapsulation failed: %v", ErrInvalidFrame, err)
	}
	defer identity.ZeroBytes(pqShared)

	hybridItoR, hybridRtoI, err := deriveHybridCipherStates(hs.ChannelBinding(), csItoR, csRtoI, pqShared)
	if err != nil {
		return err
	}

	m.mu.Lock()
	ob.dk = nil
	ob.hs = nil
	m.mu.Unlock()

	// Initiator sends with hybridItoR and receives with hybridRtoI.
	sess := newSession(
		ob.sessionID,
		f.SenderSessionID,
		peerRec,
		from,
		hybridItoR,
		hybridRtoI,
		m.cfg.RekeyAfterMessages,
		m.cfg.RekeyAfterDuration,
		now,
	)
	m.installSession(sess)

	select {
	case ob.doneCh <- handshakeOutcome{session: sess}:
	default:
	}
	return nil
}

func (m *Manager) handleCookieReply(pkt []byte) error {
	f, err := DecodeCookieReply(pkt)
	if err != nil {
		return err
	}
	m.mu.Lock()
	var ob *outboundHandshake
	for _, cand := range m.pendingOut {
		if cand.sessionID == f.PeerSessionID {
			ob = cand
			break
		}
	}
	m.mu.Unlock()
	if ob == nil {
		return ErrSessionNotFound
	}
	select {
	case ob.cookieCh <- f.Cookie:
	default:
	}
	return nil
}

func (m *Manager) handleTransport(pkt []byte, from net.Addr) error {
	hdr, ad, ct, err := DecodeTransport(pkt)
	if err != nil {
		return err
	}
	m.mu.Lock()
	sess, ok := m.bySessionID[hdr.SessionID]
	m.mu.Unlock()
	if !ok {
		return ErrSessionNotFound
	}

	// Re-verify peer is still allow-listed and not revoked.
	if _, err := m.cfg.Trust.Authorize(sess.Peer.Ed25519Pub, sess.Peer.X25519Pub); err != nil {
		return err
	}

	plain, err := sess.DecryptTransport(hdr, ad, ct, m.cfg.Now())
	if err != nil {
		return err
	}
	if from != nil {
		sess.UpdatePeerAddr(from)
	}
	m.mu.Lock()
	delete(m.pendingIn, hex.EncodeToString(sess.Peer.Ed25519Pub))
	m.mu.Unlock()

	dgram := ReceivedDatagram{
		Peer:    sess.Peer,
		Addr:    from,
		Flags:   hdr.Flags,
		Payload: plain,
	}
	if m.cfg.OnMessage != nil {
		m.cfg.OnMessage(dgram)
		return nil
	}
	select {
	case m.inbox <- dgram:
	default:
	}
	return nil
}

func (m *Manager) installSession(sess *Session) {
	peerHex := hex.EncodeToString(sess.Peer.Ed25519Pub)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bySessionID[sess.LocalSessionID] = sess
	m.byPeerHex[peerHex] = sess
}

func (m *Manager) sweepExpiredLocked(now time.Time) {
	for k, ob := range m.pendingOut {
		if now.Sub(ob.createdAt) >= m.cfg.HalfOpenExpiry {
			delete(m.pendingOut, k)
		}
	}
	for k, slot := range m.pendingIn {
		if now.Sub(slot.createdAt) >= m.cfg.HalfOpenExpiry {
			delete(m.pendingIn, k)
		}
	}
}

func encodeBundle(b identity.PublicBundle) []byte {
	out := make([]byte, bundleWireSize)
	copy(out[0:32], b.Ed25519Pub)
	copy(out[32:64], b.X25519Pub[:])
	binary.BigEndian.PutUint64(out[64:72], uint64(b.CreatedAtUnix))
	copy(out[72:136], b.BindingSig[:])
	return out
}

func decodeBundle(raw []byte) (identity.PublicBundle, error) {
	if len(raw) != bundleWireSize {
		return identity.PublicBundle{}, ErrInvalidFrame
	}
	var b identity.PublicBundle
	b.Ed25519Pub = append(ed25519.PublicKey(nil), raw[0:32]...)
	copy(b.X25519Pub[:], raw[32:64])
	b.CreatedAtUnix = int64(binary.BigEndian.Uint64(raw[64:72]))
	copy(b.BindingSig[:], raw[72:136])
	return b, nil
}

func deriveHybridCipherStates(
	channelBinding []byte,
	csItoR *noise.CipherState,
	csRtoI *noise.CipherState,
	pqShared []byte,
) (*noise.CipherState, *noise.CipherState, error) {
	if len(pqShared) != mlkem.SharedKeySize {
		return nil, nil, ErrInvalidFrame
	}
	kI2R := csItoR.UnsafeKey()
	kR2I := csRtoI.UnsafeKey()
	defer identity.ZeroBytes(kI2R[:])
	defer identity.ZeroBytes(kR2I[:])

	ikmI2R := make([]byte, 0, 32+mlkem.SharedKeySize)
	ikmI2R = append(ikmI2R, kI2R[:]...)
	ikmI2R = append(ikmI2R, pqShared...)
	defer identity.ZeroBytes(ikmI2R)

	ikmR2I := make([]byte, 0, 32+mlkem.SharedKeySize)
	ikmR2I = append(ikmR2I, kR2I[:]...)
	ikmR2I = append(ikmR2I, pqShared...)
	defer identity.ZeroBytes(ikmR2I)

	derivedI2R, err := hkdf.Key(sha256.New, ikmI2R, channelBinding, pqHybridInfoI2R, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("derive pq hybrid i2r key: %w", err)
	}
	defer identity.ZeroBytes(derivedI2R)

	derivedR2I, err := hkdf.Key(sha256.New, ikmR2I, channelBinding, pqHybridInfoR2I, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("derive pq hybrid r2i key: %w", err)
	}
	defer identity.ZeroBytes(derivedR2I)

	var outKeyI2R, outKeyR2I [32]byte
	copy(outKeyI2R[:], derivedI2R)
	copy(outKeyR2I[:], derivedR2I)
	defer identity.ZeroBytes(outKeyI2R[:])
	defer identity.ZeroBytes(outKeyR2I[:])

	return noise.UnsafeNewCipherState(noiseSuite, outKeyI2R, 0),
		noise.UnsafeNewCipherState(noiseSuite, outKeyR2I, 0),
		nil
}

func randomUint32() (uint32, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(buf[:])
	if v == 0 {
		v = 1
	}
	return v, nil
}
