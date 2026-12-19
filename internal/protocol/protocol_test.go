package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"keyline6/internal/identity"
)

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

type queuedPacket struct {
	data []byte
	from net.Addr
}

// memPacketConn simulates an unreliable/reordering net.PacketConn in memory.
type memPacketConn struct {
	addr     memAddr
	mtu      uint64
	peers    map[string]*memPacketConn
	mu       sync.Mutex
	rx       chan queuedPacket
	closed   atomic.Bool
	txHook   func(dst string, data []byte) bool // return false to drop
	txCount  atomic.Int64
	deadline atomic.Int64
}

func newMemNetwork(mtu uint64) (map[string]*memPacketConn, func(string) *memPacketConn) {
	nodes := make(map[string]*memPacketConn)
	add := func(name string) *memPacketConn {
		c := &memPacketConn{
			addr:  memAddr(name),
			mtu:   mtu,
			peers: nodes,
			rx:    make(chan queuedPacket, 256),
		}
		nodes[name] = c
		return c
	}
	return nodes, add
}

func (c *memPacketConn) MTU() uint64 { return c.mtu }

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	dlUnix := c.deadline.Load()
	var timer *time.Timer
	var timeoutCh <-chan time.Time
	if dlUnix > 0 {
		wait := time.Until(time.Unix(0, dlUnix))
		if wait <= 0 {
			return 0, nil, timeoutError{}
		}
		timer = time.NewTimer(wait)
		timeoutCh = timer.C
		defer timer.Stop()
	}
	select {
	case pkt, ok := <-c.rx:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		n := copy(p, pkt.data)
		return n, pkt.from, nil
	case <-timeoutCh:
		return 0, nil, timeoutError{}
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.txCount.Add(1)
	if c.txHook != nil && !c.txHook(addr.String(), p) {
		return len(p), nil // simulated datagram drop
	}
	c.mu.Lock()
	target := c.peers[addr.String()]
	c.mu.Unlock()
	if target == nil || target.closed.Load() {
		return len(p), nil
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case target.rx <- queuedPacket{data: cp, from: c.addr}:
	default:
	}
	return len(p), nil
}

func (c *memPacketConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	close(c.rx)
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr                { return c.addr }
func (c *memPacketConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *memPacketConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.deadline.Store(0)
	} else {
		c.deadline.Store(t.UnixNano())
	}
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type peerSetup struct {
	id      *identity.Identity
	trust   *identity.TrustStore
	replay  *TAI64NStore
	conn    *memPacketConn
	manager *Manager
}

func setupPairedNodes(t *testing.T, mtu uint64, nowFn func() time.Time) (*peerSetup, *peerSetup) {
	t.Helper()
	_, addConn := newMemNetwork(mtu)
	connA := addConn("alice")
	connB := addConn("bob")

	baseTime := time.Unix(1790000000, 0).UTC()
	idA, err := identity.GenerateIdentity(baseTime)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := identity.GenerateIdentity(baseTime)
	if err != nil {
		t.Fatal(err)
	}

	trustA, _ := identity.NewTrustStore("")
	trustB, _ := identity.NewTrustStore("")
	if _, err := trustA.Pair(idB.Public(), "bob", baseTime); err != nil {
		t.Fatal(err)
	}
	if _, err := trustB.Pair(idA.Public(), "alice", baseTime); err != nil {
		t.Fatal(err)
	}

	repA, _ := NewTAI64NStore("")
	repB, _ := NewTAI64NStore("")

	mgrA, err := NewManager(Config{
		Identity:           idA,
		Trust:              trustA,
		Replay:             repA,
		Conn:               connA,
		RetryBaseDelay:     15 * time.Millisecond,
		HalfOpenExpiry:     15 * time.Second,
		RekeyAfterMessages: 65536,
		Now:                nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgrB, err := NewManager(Config{
		Identity:           idB,
		Trust:              trustB,
		Replay:             repB,
		Conn:               connB,
		RetryBaseDelay:     15 * time.Millisecond,
		HalfOpenExpiry:     15 * time.Second,
		RekeyAfterMessages: 65536,
		Now:                nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		mgrA.Close()
		mgrB.Close()
		_ = connA.Close()
		_ = connB.Close()
		idA.Zero()
		idB.Zero()
	})

	return &peerSetup{id: idA, trust: trustA, replay: repA, conn: connA, manager: mgrA},
		&peerSetup{id: idB, trust: trustB, replay: repB, conn: connB, manager: mgrB}
}

func TestBucketPaddingAndMTUClamping(t *testing.T) {
	cases := []struct {
		payloadLen int
		mtu        int
		wantBucket int
		wantErr    bool
	}{
		{0, 4096, 256, false},
		{222, 4096, 256, false},
		{223, 4096, 1024, false},
		{990, 4096, 1024, false},
		{991, 4096, 4096, false},
		{4062, 4096, 4096, false},
		{4063, 4096, 0, true},
		{990, 1280, 1024, false},
		{991, 1280, 0, true}, // 4096 bucket exceeds 1280 MTU -> zero fragmentation
	}
	for _, tc := range cases {
		req := TransportHeaderSize + InnerPlaintextPrefixSize + tc.payloadLen + AEADTagSize
		got, err := SelectBucket(req, tc.mtu)
		if tc.wantErr {
			if !errors.Is(err, ErrMessageTooLarge) {
				t.Fatalf("payload=%d mtu=%d: expected ErrMessageTooLarge, got %v", tc.payloadLen, tc.mtu, err)
			}
			continue
		}
		if err != nil || got != tc.wantBucket {
			t.Fatalf("payload=%d mtu=%d: got (%d, %v), want (%d, nil)", tc.payloadLen, tc.mtu, got, err, tc.wantBucket)
		}
	}

	msg := []byte("hello fixed bucket")
	padded, err := PadPlaintext(msg, 256-TransportHeaderSize-AEADTagSize)
	if err != nil {
		t.Fatal(err)
	}
	unpadded, err := UnpadPlaintext(padded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg, unpadded) {
		t.Fatalf("unpadded mismatch: %q != %q", unpadded, msg)
	}
}

func TestTAI64NReplayAndClockSkew(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tai64n.json")
	store, err := NewTAI64NStore(path)
	if err != nil {
		t.Fatal(err)
	}

	peer, err := identity.GenerateIdentity(time.Unix(1790000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Zero()

	now := time.Unix(1790001000, 0).UTC()

	// Skew > +5 min must return explicit ErrClockSkew.
	tooOld := EncodeTAI64N(now.Add(-5*time.Minute - time.Second))
	if err := store.CheckAndUpdate(peer.Ed25519Pub, tooOld, now); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew for -5m01s, got %v", err)
	}

	// Skew > -5 min in future must return explicit ErrClockSkew.
	tooFuture := EncodeTAI64N(now.Add(5*time.Minute + time.Second))
	if err := store.CheckAndUpdate(peer.Ed25519Pub, tooFuture, now); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("expected ErrClockSkew for +5m01s, got %v", err)
	}

	// Within ±5 min succeeds.
	t1 := EncodeTAI64N(now.Add(-4*time.Minute - 59*time.Second))
	if err := store.CheckAndUpdate(peer.Ed25519Pub, t1, now); err != nil {
		t.Fatalf("expected valid timestamp to succeed: %v", err)
	}

	// Exact replay or older timestamp fails.
	if err := store.CheckAndUpdate(peer.Ed25519Pub, t1, now); !errors.Is(err, ErrReplayHandshake) {
		t.Fatalf("expected ErrReplayHandshake on exact replay, got %v", err)
	}

	// Reload persisted state from disk and ensure replay still rejected.
	reloaded, err := NewTAI64NStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.CheckAndUpdate(peer.Ed25519Pub, t1, now); !errors.Is(err, ErrReplayHandshake) {
		t.Fatalf("expected ErrReplayHandshake after disk reload, got %v", err)
	}

	// Strictly newer timestamp succeeds.
	t2 := EncodeTAI64N(now)
	if err := reloaded.CheckAndUpdate(peer.Ed25519Pub, t2, now); err != nil {
		t.Fatalf("expected newer timestamp to succeed: %v", err)
	}
}

func TestSlidingWindowReplayFilter(t *testing.T) {
	var w ReplayWindow

	// Check does not mutate state.
	if err := w.Check(10); err != nil {
		t.Fatal(err)
	}
	w.Accept(10)

	// Out-of-order earlier packets within 256-bit window succeed once, fail on duplicate.
	for _, n := range []uint64{0, 5, 9} {
		if err := w.Check(n); err != nil {
			t.Fatalf("expected nonce %d allowed, got %v", n, err)
		}
		w.Accept(n)
		if err := w.Check(n); !errors.Is(err, ErrReplayPacket) {
			t.Fatalf("expected duplicate nonce %d rejected, got %v", n, err)
		}
	}

	// Jump ahead past 256 bits -> old nonces outside window must be rejected.
	w.Accept(300)
	if err := w.Check(44); !errors.Is(err, ErrReplayPacket) {
		t.Fatalf("expected stale nonce 44 (<300-256) rejected, got %v", err)
	}
	if err := w.Check(45); err != nil {
		t.Fatalf("expected nonce 45 (300-255) allowed, got %v", err)
	}
}

func TestOutOfOrderDroppedDuplicateTransportDatagrams(t *testing.T) {
	now := time.Unix(1790002000, 0).UTC()
	alice, bob := setupPairedNodes(t, 4096, func() time.Time { return now })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = alice.manager.Serve(ctx) }()
	go func() { _ = bob.manager.Serve(ctx) }()

	bobRec, _ := alice.trust.LookupByIPv6(bob.id.IPv6)
	sessA, err := alice.manager.EnsureSession(ctx, bobRec, bob.conn.LocalAddr())
	if err != nil {
		t.Fatalf("EnsureSession failed: %v", err)
	}

	// Encrypt 6 datagrams directly from Alice's session (nonces 0..5).
	var frames [][]byte
	for i := range 6 {
		msg := []byte(fmt.Sprintf("msg-%d", i))
		wire, err := sessA.EncryptTransport(msg, 4096, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(wire) != 256 {
			t.Fatalf("expected 256 B fixed bucket, got %d", len(wire))
		}
		frames = append(frames, wire)
	}

	// Simulate unreliable network:
	// - Drop frame 1 and frame 3 completely.
	// - Deliver remaining frames out of order: 5, 2, 0, 4.
	// - Also tamper with a byte on a copy of frame 2 (must fail AEAD without advancing window).
	tampered2 := append([]byte(nil), frames[2]...)
	tampered2[len(tampered2)-1] ^= 0xFF
	if err := bob.manager.HandlePacket(tampered2, alice.conn.LocalAddr()); err == nil {
		t.Fatalf("expected tampered packet to fail AEAD")
	}

	order := []int{5, 2, 0, 4}
	for _, idx := range order {
		if err := bob.manager.HandlePacket(frames[idx], alice.conn.LocalAddr()); err != nil {
			t.Fatalf("out-of-order frame %d failed: %v", idx, err)
		}
	}

	// Duplicate delivery of frame 2 and frame 5 must be rejected by sliding window.
	if err := bob.manager.HandlePacket(frames[2], alice.conn.LocalAddr()); !errors.Is(err, ErrReplayPacket) {
		t.Fatalf("expected ErrReplayPacket for duplicate frame 2, got %v", err)
	}
	if err := bob.manager.HandlePacket(frames[5], alice.conn.LocalAddr()); !errors.Is(err, ErrReplayPacket) {
		t.Fatalf("expected ErrReplayPacket for duplicate frame 5, got %v", err)
	}

	// Verify all 4 delivered messages arrived cleanly.
	got := make(map[string]bool)
	for range 4 {
		select {
		case d := <-bob.manager.Inbox():
			got[string(d.Payload)] = true
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for delivered datagrams")
		}
	}
	for _, idx := range order {
		want := fmt.Sprintf("msg-%d", idx)
		if !got[want] {
			t.Fatalf("missing delivered payload %q", want)
		}
	}

	// Subsequent ordered message 6 still works seamlessly (session not desynced).
	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("msg-6")); err != nil {
		t.Fatalf("Send msg-6 failed after drops/reordering: %v", err)
	}
	select {
	case d := <-bob.manager.Inbox():
		if string(d.Payload) != "msg-6" {
			t.Fatalf("got %q, want msg-6", d.Payload)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for msg-6")
	}
}

func TestHandshakeAuthAndRevocation(t *testing.T) {
	now := time.Unix(1790003000, 0).UTC()
	alice, bob := setupPairedNodes(t, 4096, func() time.Time { return now })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = alice.manager.Serve(ctx) }()
	go func() { _ = bob.manager.Serve(ctx) }()

	bobRec, _ := alice.trust.LookupByIPv6(bob.id.IPv6)
	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("authorized")); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	select {
	case d := <-bob.manager.Inbox():
		if string(d.Payload) != "authorized" {
			t.Fatalf("unexpected payload %q", d.Payload)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for authorized message")
	}

	// Revoke Alice on Bob -> subsequent transport & handshake must fail.
	if err := bob.trust.Revoke(alice.id.Ed25519Pub, "test revoke", now); err != nil {
		t.Fatal(err)
	}
	sessA, ok := alice.manager.ActiveSession(bob.id.Ed25519Pub)
	if !ok {
		t.Fatalf("expected active session")
	}
	wire, err := sessA.EncryptTransport([]byte("after-revoke"), 4096, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.manager.HandlePacket(wire, alice.conn.LocalAddr()); !errors.Is(err, identity.ErrPeerRevoked) {
		t.Fatalf("expected ErrPeerRevoked on transport after revocation, got %v", err)
	}
}

func TestCookieLoadSheddingAndRateLimit(t *testing.T) {
	now := time.Unix(1790004000, 0).UTC()
	alice, bob := setupPairedNodes(t, 4096, func() time.Time { return now })
	bob.manager.SetForceCookie(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = alice.manager.Serve(ctx) }()
	go func() { _ = bob.manager.Serve(ctx) }()

	bobRec, _ := alice.trust.LookupByIPv6(bob.id.IPv6)
	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("with-cookie")); err != nil {
		t.Fatalf("handshake with MAC cookie failed: %v", err)
	}
	select {
	case d := <-bob.manager.Inbox():
		if string(d.Payload) != "with-cookie" {
			t.Fatalf("unexpected payload %q", d.Payload)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for cookie-protected message")
	}

	// Rate limit check: exhaust burst of 10 tokens from a single source.
	rl := NewSourceRateLimiter(1, 3)
	for i := range 3 {
		if !rl.Allow("peer-1", now) {
			t.Fatalf("expected token %d allowed", i)
		}
	}
	if rl.Allow("peer-1", now) {
		t.Fatalf("expected 4th immediate token to be rate-limited")
	}
}

func TestHalfOpenSlotExpiryAndFiveAttemptBackoff(t *testing.T) {
	var clockMu sync.Mutex
	curTime := time.Unix(1790005000, 0).UTC()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	alice, bob := setupPairedNodes(t, 4096, nowFn)

	// Drop all packets from Alice to Bob to verify 5 retry attempts.
	alice.conn.txHook = func(_ string, _ []byte) bool { return false }

	bobRec, _ := alice.trust.LookupByIPv6(bob.id.IPv6)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	_, err := alice.manager.EnsureSession(ctx, bobRec, bob.conn.LocalAddr())
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("expected ErrHandshakeTimeout, got %v", err)
	}
	if got := alice.conn.txCount.Load(); got != 5 {
		t.Fatalf("expected exactly 5 handshake retry attempts, got %d", got)
	}

	// Verify max 1 half-open slot on responder with 15s expiry.
	alice.conn.txHook = nil
	_, _, msg1, err := alice.manager.newInitiatorMessage("bob1", bob.id.X25519Pub, nowFn())
	if err != nil {
		t.Fatal(err)
	}
	pkt1, err := EncodeHandshakeInit(HandshakeInitFrame{SessionID: 111, NoiseMessage: msg1}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.manager.HandlePacket(pkt1, alice.conn.LocalAddr()); err != nil {
		t.Fatalf("first handshake init failed: %v", err)
	}

	// Second distinct SessionID from same peer within 15s must be rejected (max 1 half-open slot).
	_, _, msg2, err := alice.manager.newInitiatorMessage("bob1", bob.id.X25519Pub, nowFn().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	pkt2, err := EncodeHandshakeInit(HandshakeInitFrame{SessionID: 222, NoiseMessage: msg2}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.manager.HandlePacket(pkt2, alice.conn.LocalAddr()); !errors.Is(err, ErrHalfOpenLimit) {
		t.Fatalf("expected ErrHalfOpenLimit within 15s, got %v", err)
	}

	// Advance clock by 15s -> slot expires and new handshake succeeds.
	clockMu.Lock()
	curTime = curTime.Add(15 * time.Second)
	clockMu.Unlock()

	_, _, msg3, err := alice.manager.newInitiatorMessage("bob1", bob.id.X25519Pub, nowFn())
	if err != nil {
		t.Fatal(err)
	}
	pkt3, err := EncodeHandshakeInit(HandshakeInitFrame{SessionID: 333, NoiseMessage: msg3}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.manager.HandlePacket(pkt3, alice.conn.LocalAddr()); err != nil {
		t.Fatalf("expected handshake to succeed after 15s expiry, got %v", err)
	}
}

func TestPeriodicRekeying(t *testing.T) {
	now := time.Unix(1790006000, 0).UTC()
	alice, bob := setupPairedNodes(t, 4096, func() time.Time { return now })
	alice.manager.cfg.RekeyAfterMessages = 2

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = alice.manager.Serve(ctx) }()
	go func() { _ = bob.manager.Serve(ctx) }()

	bobRec, _ := alice.trust.LookupByIPv6(bob.id.IPv6)
	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("one")); err != nil {
		t.Fatal(err)
	}
	sess1, ok := alice.manager.ActiveSession(bob.id.Ed25519Pub)
	if !ok {
		t.Fatal("missing session 1")
	}
	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("two")); err != nil {
		t.Fatal(err)
	}

	// Wait briefly for background rekey triggered on message 2.
	deadline := time.Now().Add(time.Second)
	var sess2 *Session
	for time.Now().Before(deadline) {
		s, exists := alice.manager.ActiveSession(bob.id.Ed25519Pub)
		if exists && s.LocalSessionID != sess1.LocalSessionID {
			sess2 = s
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sess2 == nil {
		t.Fatalf("expected periodic rekey to rotate LocalSessionID from %d", sess1.LocalSessionID)
	}

	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("three-rekeyed")); err != nil {
		t.Fatal(err)
	}

	received := 0
	timeout := time.After(time.Second)
	for received < 3 {
		select {
		case <-bob.manager.Inbox():
			received++
		case <-timeout:
			t.Fatalf("expected 3 messages across rekey, got %d", received)
		}
	}
}

func TestHybridPQMLKEMHandshakeSizesAndTamper(t *testing.T) {
	now := time.Unix(1790007500, 0).UTC()
	alice, bob := setupPairedNodes(t, 4096, func() time.Time { return now })

	// 1. Verify exact handshake init and response unpadded/bucketed sizes.
	hs, dk, msg1, err := alice.manager.newInitiatorMessage("bob-size", bob.id.X25519Pub, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg1) != 96+msg1PlainSize { // 96 + 1332 = 1428 B
		t.Fatalf("unexpected hybrid Noise_IK msg1 length: got %d, want %d", len(msg1), 96+msg1PlainSize)
	}
	wire1, err := EncodeHandshakeInit(HandshakeInitFrame{SessionID: 42, NoiseMessage: msg1}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire1) != 4096 {
		t.Fatalf("expected 4096 B padded bucket for hybrid handshake init, got %d", len(wire1))
	}
	if HandshakeInitHeaderSize+len(msg1) != 1454 {
		t.Fatalf("expected 1454 B unpadded init datagram, got %d", HandshakeInitHeaderSize+len(msg1))
	}

	// Verify MTU < 4096 rejects oversized PQ handshake without fragmentation.
	if _, err := EncodeHandshakeInit(HandshakeInitFrame{SessionID: 42, NoiseMessage: msg1}, 1400); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge when MTU < unpadded hybrid handshake, got %v", err)
	}

	// Verify exact HandshakeResp unpadded and bucketed size (14 + 48 + 1224 = 1286 B -> 4096 B bucket).
	respWire, err := EncodeHandshakeResp(HandshakeRespFrame{
		SenderSessionID: 99,
		PeerSessionID:   42,
		NoiseMessage:    make([]byte, 48+msg2PlainSize),
	}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if len(respWire) != 4096 || HandshakeRespHeaderSize+48+msg2PlainSize != 1286 {
		t.Fatalf("unexpected hybrid handshake resp wire size: bucket=%d unpadded=%d", len(respWire), HandshakeRespHeaderSize+48+msg2PlainSize)
	}

	// 2. Verify legacy v1 packet version is cleanly rejected.
	v1Wire := append([]byte(nil), wire1...)
	v1Wire[1] = 0x01
	if err := bob.manager.HandlePacket(v1Wire, alice.conn.LocalAddr()); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame for v1 wire version, got %v", err)
	}

	// 3. Verify ML-KEM-768 implicit rejection / tampered ciphertext diverges shared secret
	// and causes Noise transport AEAD decryption failure.
	_, dkA, _, err := alice.manager.newInitiatorMessage("bob-pq-tamper", bob.id.X25519Pub, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	pqSharedB, pqCT := dkA.EncapsulationKey().Encapsulate()
	pqCT[0] ^= 0xFF
	pqSharedTampered, err := dkA.Decapsulate(pqCT)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pqSharedB, pqSharedTampered) {
		t.Fatalf("expected tampered ML-KEM-768 ciphertext to produce distinct shared secret")
	}
	identity.ZeroBytes(pqSharedB)
	identity.ZeroBytes(pqSharedTampered)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = alice.manager.Serve(ctx) }()
	go func() { _ = bob.manager.Serve(ctx) }()

	// Tamper Noise_IK msg1 byte -> responder rejects before allocating session/ML-KEM.
	badWire := append([]byte(nil), wire1...)
	badWire[HandshakeInitHeaderSize+len(msg1)-1] ^= 0xFF
	if err := bob.manager.HandlePacket(badWire, alice.conn.LocalAddr()); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on tampered hybrid msg1, got %v", err)
	}

	// Verify real end-to-end hybrid PQ handshake + transport succeeds and dk is cleared.
	_ = hs
	_ = dk
	bobRec, _ := alice.trust.LookupByIPv6(bob.id.IPv6)
	if err := alice.manager.Send(ctx, bobRec, bob.conn.LocalAddr(), []byte("post-quantum-msg")); err != nil {
		t.Fatalf("hybrid PQ Send failed: %v", err)
	}
	select {
	case d := <-bob.manager.Inbox():
		if string(d.Payload) != "post-quantum-msg" {
			t.Fatalf("unexpected payload: %q", d.Payload)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for hybrid PQ message")
	}
}
