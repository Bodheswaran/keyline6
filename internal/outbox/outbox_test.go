package outbox_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"keyline6/internal/identity"
	"keyline6/internal/outbox"
	"keyline6/internal/protocol"
)

type simAddr string

func (a simAddr) Network() string { return "sim" }
func (a simAddr) String() string  { return string(a) }

type simPacket struct {
	data []byte
	from net.Addr
}

type simConn struct {
	mu     sync.RWMutex
	addr   simAddr
	hub    *simHub
	rx     chan simPacket
	closed atomic.Bool
	dlUnix atomic.Int64
}

type simHub struct {
	mu    sync.RWMutex
	conns map[string]*simConn
	hook  func(from, to string, data []byte) bool // return false to drop
}

func newSimHub() *simHub {
	return &simHub{conns: make(map[string]*simConn)}
}

func (h *simHub) add(name string) *simConn {
	c := &simConn{
		addr: simAddr(name),
		hub:  h,
		rx:   make(chan simPacket, 256),
	}
	h.mu.Lock()
	h.conns[name] = c
	h.mu.Unlock()
	return c
}

func (h *simHub) rebind(c *simConn, newName string) {
	h.mu.Lock()
	delete(h.conns, string(c.addr))
	c.mu.Lock()
	c.addr = simAddr(newName)
	c.mu.Unlock()
	h.conns[newName] = c
	h.mu.Unlock()
}

func (c *simConn) MTU() uint64 { return 4096 }

func (c *simConn) LocalAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.addr
}

func (c *simConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	dl := c.dlUnix.Load()
	var timer *time.Timer
	var tch <-chan time.Time
	if dl > 0 {
		wait := time.Until(time.Unix(0, dl))
		if wait <= 0 {
			return 0, nil, simTimeoutErr{}
		}
		timer = time.NewTimer(wait)
		tch = timer.C
		defer timer.Stop()
	}
	select {
	case pkt, ok := <-c.rx:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		n := copy(p, pkt.data)
		return n, pkt.from, nil
	case <-tch:
		return 0, nil, simTimeoutErr{}
	}
}

func (c *simConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	from := c.LocalAddr().String()
	to := addr.String()

	c.hub.mu.RLock()
	hook := c.hub.hook
	target := c.hub.conns[to]
	c.hub.mu.RUnlock()

	if hook != nil && !hook(from, to, p) {
		return len(p), nil
	}
	if target == nil || target.closed.Load() {
		return len(p), nil
	}
	cp := append([]byte(nil), p...)
	select {
	case target.rx <- simPacket{data: cp, from: simAddr(from)}:
	default:
	}
	return len(p), nil
}

func (c *simConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	close(c.rx)
	return nil
}

func (c *simConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *simConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *simConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.dlUnix.Store(0)
	} else {
		c.dlUnix.Store(t.UnixNano())
	}
	return nil
}

type simTimeoutErr struct{}

func (simTimeoutErr) Error() string   { return "i/o timeout" }
func (simTimeoutErr) Timeout() bool   { return true }
func (simTimeoutErr) Temporary() bool { return true }

func TestHKDFOutboxPersistenceAndZeroing(t *testing.T) {
	now := time.Unix(1790020000, 0).UTC()
	id, err := identity.GenerateIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()

	peer, err := identity.GenerateIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Zero()

	key, err := outbox.DeriveOutboxKey(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("unexpected key length: %d", len(key))
	}

	path := filepath.Join(t.TempDir(), "outbox.enc")
	store, err := outbox.NewStore(outbox.Config{
		Key:  key,
		Path: path,
		Now:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	id1, err := outbox.NewMsgID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Enqueue(peer.Ed25519Pub, id1, nil, outbox.EncodeDirectText(id1, []byte("secret-msg"))); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkSent(peer.Ed25519Pub, id1); err != nil {
		t.Fatal(err)
	}
	store.Close()

	// Verify 0600 file permissions on Unix.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
		}
	}

	// Wrong key must fail decryption.
	wrongKey := make([]byte, 32)
	wrongKey[0] = 0xAA
	if _, err := outbox.NewStore(outbox.Config{Key: wrongKey, Path: path}); !errors.Is(err, outbox.ErrOutboxCorrupted) {
		t.Fatalf("expected ErrOutboxCorrupted for wrong key, got %v", err)
	}

	// Reload with correct key succeeds.
	reloaded, err := outbox.NewStore(outbox.Config{Key: key, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()

	pending := reloaded.PendingForPeer(peer.Ed25519Pub)
	if len(pending) != 1 || pending[0].MsgID != id1 || pending[0].State != outbox.StateSent {
		t.Fatalf("reloaded outbox mismatch: %+v", pending)
	}

	// Tampered ciphertext must be rejected.
	raw, _ := os.ReadFile(path)
	raw[len(raw)-5] ^= 0xFF
	_ = os.WriteFile(path, raw, 0o600)
	if _, err := outbox.NewStore(outbox.Config{Key: key, Path: path}); !errors.Is(err, outbox.ErrOutboxCorrupted) {
		t.Fatalf("expected ErrOutboxCorrupted for tampered file, got %v", err)
	}
}

func TestOutboxPerPeerCaps(t *testing.T) {
	now := time.Unix(1790020100, 0).UTC()
	id, _ := identity.GenerateIdentity(now)
	peer, _ := identity.GenerateIdentity(now)
	defer id.Zero()
	defer peer.Zero()

	key, _ := outbox.DeriveOutboxKey(id)
	defer identity.ZeroBytes(key)

	store, err := outbox.NewStore(outbox.Config{
		Key:                key,
		MaxMessagesPerPeer: 2,
		MaxBytesPerPeer:    64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	m1, _ := outbox.NewMsgID()
	m2, _ := outbox.NewMsgID()
	m3, _ := outbox.NewMsgID()

	if _, err := store.Enqueue(peer.Ed25519Pub, m1, nil, make([]byte, 20)); err != nil {
		t.Fatal(err)
	}
	// Exceeding byte cap (20 + 50 > 64) fails.
	if _, err := store.Enqueue(peer.Ed25519Pub, m2, nil, make([]byte, 50)); !errors.Is(err, outbox.ErrOutboxByteCap) {
		t.Fatalf("expected ErrOutboxByteCap, got %v", err)
	}
	if _, err := store.Enqueue(peer.Ed25519Pub, m2, nil, make([]byte, 20)); err != nil {
		t.Fatal(err)
	}
	// Exceeding count cap (2/2) fails.
	if _, err := store.Enqueue(peer.Ed25519Pub, m3, nil, make([]byte, 10)); !errors.Is(err, outbox.ErrOutboxCountCap) {
		t.Fatalf("expected ErrOutboxCountCap, got %v", err)
	}
}

func TestOutboxDedupCacheDropAckAndRoaming(t *testing.T) {
	// Bounded ring eviction check.
	cache := outbox.NewDedupCache(2)
	idDummy, _ := identity.GenerateIdentity(time.Unix(1790020200, 0).UTC())
	defer idDummy.Zero()
	a, _ := outbox.NewMsgID()
	b, _ := outbox.NewMsgID()
	c, _ := outbox.NewMsgID()
	if cache.CheckAndMark(idDummy.Ed25519Pub, a) {
		t.Fatal("unexpected dup on a")
	}
	if !cache.CheckAndMark(idDummy.Ed25519Pub, a) {
		t.Fatal("expected dup on a")
	}
	_ = cache.CheckAndMark(idDummy.Ed25519Pub, b)
	_ = cache.CheckAndMark(idDummy.Ed25519Pub, c) // evicts a
	if cache.CheckAndMark(idDummy.Ed25519Pub, a) {
		t.Fatal("expected a to have been evicted from bounded ring")
	}

	// Full simulated Noise_IK + Outbox network:
	now := time.Unix(1790020300, 0).UTC()
	hub := newSimHub()
	connA := hub.add("alice")
	connB := hub.add("bob")

	idA, _ := identity.GenerateIdentity(now)
	idB, _ := identity.GenerateIdentity(now)
	defer idA.Zero()
	defer idB.Zero()

	trustA, _ := identity.NewTrustStore("")
	trustB, _ := identity.NewTrustStore("")
	bobRec, _ := trustA.Pair(idB.Public(), "bob", now)
	_, _ = trustB.Pair(idA.Public(), "alice", now)

	repA, _ := protocol.NewTAI64NStore("")
	repB, _ := protocol.NewTAI64NStore("")

	keyA, _ := outbox.DeriveOutboxKey(idA)
	keyB, _ := outbox.DeriveOutboxKey(idB)
	storeA, _ := outbox.NewStore(outbox.Config{Key: keyA})
	storeB, _ := outbox.NewStore(outbox.Config{Key: keyB})
	defer storeA.Close()
	defer storeB.Close()

	mgrA, _ := protocol.NewManager(protocol.Config{Identity: idA, Trust: trustA, Replay: repA, Conn: connA, RetryBaseDelay: 25 * time.Millisecond})
	mgrB, _ := protocol.NewManager(protocol.Config{Identity: idB, Trust: trustB, Replay: repB, Conn: connB, RetryBaseDelay: 25 * time.Millisecond})
	defer mgrA.Close()
	defer mgrB.Close()

	var delivered [][]byte
	var delivMu sync.Mutex
	ackCh := make(chan outbox.MsgID, 8)

	dispA := &outbox.Dispatcher{
		Store:  storeA,
		Dedup:  outbox.NewDedupCache(64),
		Sender: mgrA,
		OnAck: func(_ identity.PeerRecord, e outbox.Entry) {
			ackCh <- e.MsgID
		},
	}
	dispB := &outbox.Dispatcher{
		Store:  storeB,
		Dedup:  outbox.NewDedupCache(64),
		Sender: mgrB,
		OnDirect: func(m outbox.DirectMessage) {
			delivMu.Lock()
			delivered = append(delivered, m.Body)
			delivMu.Unlock()
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = mgrA.Serve(ctx) }()
	go func() { _ = mgrB.Serve(ctx) }()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case d := <-mgrA.Inbox():
				_ = dispA.HandleIncoming(ctx, d.Peer, d.Addr, d.Payload)
			}
		}
	}()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case d := <-mgrB.Inbox():
				_ = dispB.HandleIncoming(ctx, d.Peer, d.Addr, d.Payload)
			}
		}
	}()

	// Establish Noise_IK session cleanly first, then drop Bob->Alice transport
	// packets (dropping Bob's ACK!) to test duplicate suppression + ACK re-emission.
	entry1, err := dispA.SendDirect(ctx, bobRec, connB.LocalAddr(), []byte("ping-0"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ackCh:
		if got != entry1.MsgID {
			t.Fatalf("unexpected ack msg id")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for initial ack")
	}

	// Now drop ALL Bob->Alice packets (so Bob's ACK for msg2 is dropped!).
	var dropBobToAlice atomic.Bool
	dropBobToAlice.Store(true)
	hub.mu.Lock()
	hub.hook = func(from, to string, _ []byte) bool {
		if dropBobToAlice.Load() && to == "alice" {
			return false
		}
		return true
	}
	hub.mu.Unlock()

	entry2, err := dispA.SendDirect(ctx, bobRec, connB.LocalAddr(), []byte("hello-drop-ack"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	// Bob received it once, but Alice still has entry2 queued/sent because ACK dropped.
	if len(storeA.PendingForPeer(bobRec.Ed25519Pub)) != 1 {
		t.Fatalf("expected 1 unacked entry in Alice outbox")
	}

	// Restore Bob->Alice link AND simulate Bob roaming to a new address!
	dropBobToAlice.Store(false)
	hub.rebind(connB, "bob-roamed")

	// Alice flushes outbox to Bob's new roamed address -> Bob suppresses duplicate
	// app delivery AND re-emits ACK!
	flushed, err := dispA.FlushPeer(ctx, bobRec, connB.LocalAddr())
	if err != nil || flushed != 1 {
		t.Fatalf("FlushPeer failed: sent=%d err=%v", flushed, err)
	}
	select {
	case got := <-ackCh:
		if got != entry2.MsgID {
			t.Fatalf("unexpected ack msg id on re-emit")
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for re-emitted ACK after roaming")
	}

	if len(storeA.PendingForPeer(bobRec.Ed25519Pub)) != 0 {
		t.Fatalf("expected Alice outbox cleared after ACK")
	}

	delivMu.Lock()
	defer delivMu.Unlock()
	if len(delivered) != 2 || !bytes.Equal(delivered[1], []byte("hello-drop-ack")) {
		t.Fatalf("expected duplicate suppressed (2 deliveries total), got %d: %q", len(delivered), delivered)
	}
}
