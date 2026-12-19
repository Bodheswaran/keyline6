package group_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"keyline6/internal/group"
	"keyline6/internal/identity"
	"keyline6/internal/outbox"
	"keyline6/internal/protocol"
)

type simAddr string

func (a simAddr) Network() string { return "sim" }
func (a simAddr) String() string  { return string(a) }

type simPkt struct {
	data []byte
	from net.Addr
}

type simHub struct {
	mu    sync.RWMutex
	conns map[string]*simConn
	drop  map[string]bool
}

type simConn struct {
	addr   simAddr
	hub    *simHub
	rx     chan simPkt
	closed atomic.Bool
	dlUnix atomic.Int64
}

func newSimHub() *simHub {
	return &simHub{
		conns: make(map[string]*simConn),
		drop:  make(map[string]bool),
	}
}

func (h *simHub) add(name string) *simConn {
	c := &simConn{addr: simAddr(name), hub: h, rx: make(chan simPkt, 256)}
	h.mu.Lock()
	h.conns[name] = c
	h.mu.Unlock()
	return c
}

func (h *simHub) setOffline(name string, off bool) {
	h.mu.Lock()
	h.drop[name] = off
	h.mu.Unlock()
}

func (c *simConn) MTU() uint64         { return 4096 }
func (c *simConn) LocalAddr() net.Addr { return c.addr }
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
			return 0, nil, simTimeout{}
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
		return 0, nil, simTimeout{}
	}
}

func (c *simConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	to := addr.String()
	c.hub.mu.RLock()
	offFrom := c.hub.drop[string(c.addr)]
	offTo := c.hub.drop[to]
	target := c.hub.conns[to]
	c.hub.mu.RUnlock()

	if offFrom || offTo || target == nil || target.closed.Load() {
		return len(p), nil
	}
	cp := append([]byte(nil), p...)
	select {
	case target.rx <- simPkt{data: cp, from: c.addr}:
	default:
	}
	return len(p), nil
}

type simTimeout struct{}

func (simTimeout) Error() string   { return "i/o timeout" }
func (simTimeout) Timeout() bool   { return true }
func (simTimeout) Temporary() bool { return true }

type nodeHarness struct {
	name  string
	id    *identity.Identity
	trust *identity.TrustStore
	store *outbox.Store
	dedup *outbox.DedupCache
	proto *protocol.Manager
	disp  *outbox.Dispatcher
	group *group.Manager
	conn  *simConn

	msgs    chan group.GroupMessage
	receipt chan group.Receipt
}

func newNodeHarness(t *testing.T, name string, hub *simHub, now time.Time) *nodeHarness {
	t.Helper()
	id, err := identity.GenerateIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	trust, _ := identity.NewTrustStore("")
	rep, _ := protocol.NewTAI64NStore("")
	key, _ := outbox.DeriveOutboxKey(id)
	store, _ := outbox.NewStore(outbox.Config{Key: key})
	dedup := outbox.NewDedupCache(128)
	conn := hub.add(name)

	pm, err := protocol.NewManager(protocol.Config{
		Identity:       id,
		Trust:          trust,
		Replay:         rep,
		Conn:           conn,
		RetryBaseDelay: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := &nodeHarness{
		name:    name,
		id:      id,
		trust:   trust,
		store:   store,
		dedup:   dedup,
		proto:   pm,
		conn:    conn,
		msgs:    make(chan group.GroupMessage, 32),
		receipt: make(chan group.Receipt, 32),
	}

	gm, err := group.NewManager(group.Config{
		Identity: id,
		Trust:    trust,
		Outbox:   store,
		Dedup:    dedup,
		Sender:   pm,
		Now:      func() time.Time { return now },
		OnGroupMessage: func(m group.GroupMessage) {
			h.msgs <- m
		},
		OnReceipt: func(r group.Receipt) {
			h.receipt <- r
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.group = gm

	h.disp = &outbox.Dispatcher{
		Store:        store,
		Dedup:        dedup,
		Sender:       pm,
		GroupHandler: gm,
		OnAck: func(peer identity.PeerRecord, e outbox.Entry) {
			gm.RecordAck(peer.Ed25519Pub, e.MsgID)
		},
	}

	t.Cleanup(func() {
		pm.Close()
		_ = conn.Close()
		store.Close()
		identity.ZeroBytes(key)
		id.Zero()
	})
	return h
}

func (h *nodeHarness) start(ctx context.Context) {
	go func() { _ = h.proto.Serve(ctx) }()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case d := <-h.proto.Inbox():
				_ = h.disp.HandleIncoming(ctx, d.Peer, d.Addr, d.Payload)
			}
		}
	}()
}

func TestGroupCapsAndRosterSignatures(t *testing.T) {
	now := time.Unix(1790030000, 0).UTC()
	idA, _ := identity.GenerateIdentity(now)
	defer idA.Zero()

	trust, _ := identity.NewTrustStore("")
	key, _ := outbox.DeriveOutboxKey(idA)
	defer identity.ZeroBytes(key)
	store, _ := outbox.NewStore(outbox.Config{Key: key})
	defer store.Close()

	gm, err := group.NewManager(group.Config{
		Identity: idA,
		Trust:    trust,
		Outbox:   store,
		Dedup:    outbox.NewDedupCache(32),
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create 15 allow-listed peers -> total 16 with idA succeeds; 16 peers -> 17 fails.
	var peers15 []ed25519.PublicKey
	for i := range 16 {
		p, _ := identity.GenerateIdentity(now)
		defer p.Zero()
		_, _ = trust.Pair(p.Public(), fmt.Sprintf("p%d", i), now)
		peers15 = append(peers15, p.Ed25519Pub)
	}

	if _, err := gm.CreateGroup(context.Background(), "cap17", peers15, nil); !errors.Is(err, group.ErrGroupTooLarge) {
		t.Fatalf("expected ErrGroupTooLarge for 17 members, got %v", err)
	}

	grp, err := gm.CreateGroup(context.Background(), "cap16", peers15[:15], nil)
	if err != nil {
		t.Fatalf("expected 16-member group creation to pass, got %v", err)
	}
	if len(grp.Members) != 16 {
		t.Fatalf("expected 16 members, got %d", len(grp.Members))
	}

	// Plaintext > 3,400 B must be rejected; 3,400 B fits inside 4096 B bucket.
	oversized := bytes.Repeat([]byte("A"), group.MaxGroupPlaintextBytes+1)
	if _, err := gm.SendText(context.Background(), grp.ID, oversized, nil); !errors.Is(err, group.ErrGroupTextTooLong) {
		t.Fatalf("expected ErrGroupTextTooLong, got %v", err)
	}

	exact3400 := bytes.Repeat([]byte("B"), group.MaxGroupPlaintextBytes)
	wireGroup := outbox.EncodeGroupText(grp.ID, outbox.MsgID{1}, grp.RosterVersion, exact3400)
	reqWire := protocol.TransportHeaderSize + protocol.InnerPlaintextPrefixSize + len(wireGroup) + protocol.AEADTagSize
	bucket, err := protocol.SelectBucket(reqWire, protocol.MaxWireFrameSize)
	if err != nil || bucket != 4096 {
		t.Fatalf("expected 3,400 B group frame to fit in 4,096 B bucket, got (%d, %v)", bucket, err)
	}

	// Untrusted / revoked member must be rejected.
	stranger, _ := identity.GenerateIdentity(now)
	defer stranger.Zero()
	if _, err := gm.CreateGroup(context.Background(), "untrusted", []ed25519.PublicKey{stranger.Ed25519Pub}, nil); !errors.Is(err, group.ErrUnauthorizedMember) {
		t.Fatalf("expected ErrUnauthorizedMember, got %v", err)
	}

	// Tampered "p2pchat-group-roster-v1" signature must fail verification.
	signed, err := group.SignRosterFrame(idA, group.RosterFrame{
		Action:        group.RosterCreate,
		GroupID:       grp.ID,
		GroupName:     "signed",
		RosterVersion: 1,
		Members:       []ed25519.PublicKey{idA.Ed25519Pub},
		TimestampUnix: now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed.Signature[0] ^= 0xFF
	if err := group.VerifyRosterFrame(signed); !errors.Is(err, group.ErrInvalidRosterSig) {
		t.Fatalf("expected ErrInvalidRosterSig on tampered roster sig, got %v", err)
	}
}

func TestGroupPairwiseFanOutReceiptsAndRoaming(t *testing.T) {
	now := time.Unix(1790031000, 0).UTC()
	hub := newSimHub()

	alice := newNodeHarness(t, "alice", hub, now)
	bob := newNodeHarness(t, "bob", hub, now)
	carol := newNodeHarness(t, "carol", hub, now)
	dave := newNodeHarness(t, "dave", hub, now)

	// Pair all nodes pairwise as needed.
	allNodes := []*nodeHarness{alice, bob, carol, dave}
	for _, a := range allNodes {
		for _, b := range allNodes {
			if a == b {
				continue
			}
			_, _ = a.trust.Pair(b.id.Public(), b.name, now)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, n := range allNodes {
		n.start(ctx)
	}

	resolve := func(n *nodeHarness) group.AddrResolver {
		addrMap := map[string]*simConn{
			string(alice.id.Ed25519Pub): alice.conn,
			string(bob.id.Ed25519Pub):   bob.conn,
			string(carol.id.Ed25519Pub): carol.conn,
			string(dave.id.Ed25519Pub):  dave.conn,
		}
		return func(edPub ed25519.PublicKey) (identity.PeerRecord, net.Addr, bool) {
			rec, ok := n.trust.IsAllowed(edPub)
			if !ok {
				return identity.PeerRecord{}, nil, false
			}
			c := addrMap[string(edPub)]
			if c == nil {
				return rec, nil, false
			}
			return rec, c.LocalAddr(), true
		}
	}

	// Create 3-member group (Alice, Bob, Carol).
	grp, err := alice.group.CreateGroup(ctx, "chennai-trichy", []ed25519.PublicKey{bob.id.Ed25519Pub, carol.id.Ed25519Pub}, resolve(alice))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	// Bob & Carol accept invite.
	if _, err := bob.group.AcceptInvite(ctx, grp.ID, resolve(bob)); err != nil {
		t.Fatal(err)
	}
	if _, err := carol.group.AcceptInvite(ctx, grp.ID, resolve(carol)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	// Take Carol offline (simulate cellular blackout) before Alice sends 3,400 B group text.
	hub.setOffline("carol", true)
	payload := bytes.Repeat([]byte("X"), group.MaxGroupPlaintextBytes)

	rec, err := alice.group.SendText(ctx, grp.ID, payload, resolve(alice))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Total != 2 {
		t.Fatalf("expected fan-out total=2 remote members, got %d", rec.Total)
	}

	// Bob receives and ACKs -> receipt converges to [✓ 1/2].
	select {
	case m := <-bob.msgs:
		if !bytes.Equal(m.Body, payload) || m.RosterMismatch {
			t.Fatalf("bob received unexpected group message (mismatch=%v len=%d)", m.RosterMismatch, len(m.Body))
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Bob group message")
	}
	select {
	case r := <-alice.receipt:
		if r.String() != "[✓ 1/2]" {
			t.Fatalf("expected [✓ 1/2], got %s", r.String())
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Bob receipt")
	}

	// Only Carol's copy remains queued in Alice's encrypted outbox!
	if cnt := len(alice.store.PendingForPeer(bob.id.Ed25519Pub)); cnt != 0 {
		t.Fatalf("expected 0 pending for Bob, got %d", cnt)
	}
	if cnt := len(alice.store.PendingForPeer(carol.id.Ed25519Pub)); cnt != 1 {
		t.Fatalf("expected 1 pending for offline Carol, got %d", cnt)
	}

	// Carol comes back online; Alice flushes Carol's queued outbox entry -> [✓ 2/2]!
	hub.setOffline("carol", false)
	carolRec, _ := alice.trust.IsAllowed(carol.id.Ed25519Pub)
	if _, err := alice.disp.FlushPeer(ctx, carolRec, carol.conn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-carol.msgs:
		if !bytes.Equal(m.Body, payload) {
			t.Fatal("carol payload mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Carol group message after reconnect")
	}
	select {
	case r := <-alice.receipt:
		if r.String() != "[✓ 2/2]" {
			t.Fatalf("expected [✓ 2/2], got %s", r.String())
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Carol receipt")
	}

	// RosterMismatch check: take Bob offline while Alice invites Dave (RosterVersion -> 2),
	// then bring Bob back and have Alice send a message -> Bob flags RosterMismatch=true!
	hub.setOffline("bob", true)
	if _, err := alice.group.InviteMember(ctx, grp.ID, dave.id.Ed25519Pub, resolve(alice)); err != nil {
		t.Fatal(err)
	}
	hub.setOffline("bob", false)

	if _, err := alice.group.SendText(ctx, grp.ID, []byte("version-2-check"), resolve(alice)); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-bob.msgs:
		if !m.RosterMismatch || m.RosterVersion != 2 || m.LocalVersion != 1 {
			t.Fatalf("expected RosterMismatch=true (sender=2, local=1), got mismatch=%v sender=%d local=%d",
				m.RosterMismatch, m.RosterVersion, m.LocalVersion)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for RosterMismatch message on Bob")
	}

	// RemoveMember and LeaveGroup check.
	if _, err := alice.group.RemoveMember(ctx, grp.ID, dave.id.Ed25519Pub, resolve(alice)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := carol.group.LeaveGroup(ctx, grp.ID, resolve(carol)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	updatedAlice, _ := alice.group.GetGroup(grp.ID)
	if len(updatedAlice.Members) != 2 {
		t.Fatalf("expected 2 members (alice, bob) after remove+leave, got %d", len(updatedAlice.Members))
	}
}
