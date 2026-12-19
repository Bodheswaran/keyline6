package org

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"keyline6/internal/group"
	"keyline6/internal/identity"
	"keyline6/internal/outbox"
)

type simAddr string

func (a simAddr) Network() string { return "sim" }
func (a simAddr) String() string  { return string(a) }

type simNode struct {
	id      *identity.Identity
	trust   *identity.TrustStore
	store   *outbox.Store
	disp    *outbox.Dispatcher
	eng     *Engine
	mu      sync.Mutex
	msgs    []TopologyMessage
	recvd   map[outbox.MsgID]group.Receipt
}

type simHub struct {
	mu    sync.RWMutex
	nodes map[string]*simNode
}

type simSender struct {
	hub  *simHub
	from *simNode
}

func (s *simSender) Send(ctx context.Context, peer identity.PeerRecord, _ net.Addr, payload []byte) error {
	dstHex := hex.EncodeToString(peer.Ed25519Pub)
	s.hub.mu.RLock()
	dst := s.hub.nodes[dstHex]
	s.hub.mu.RUnlock()
	if dst == nil {
		return errors.New("sim: peer offline")
	}
	rec, ok := dst.trust.IsAllowed(s.from.id.Ed25519Pub)
	if !ok {
		return identity.ErrPeerNotAllowed
	}
	cp := append([]byte(nil), payload...)
	return dst.disp.HandleIncoming(ctx, rec, simAddr(hex.EncodeToString(s.from.id.Ed25519Pub)), cp)
}

func makeTestIdentity(t *testing.T) *identity.Identity {
	t.Helper()
	id, err := identity.GenerateIdentity(time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	t.Cleanup(id.Zero)
	return id
}

func makeMember(t *testing.T, id *identity.Identity, alias string, role Role) OrgMember {
	t.Helper()
	b := id.Public()
	return OrgMember{
		Ed25519Pub:    b.Ed25519Pub,
		X25519Pub:     b.X25519Pub,
		CreatedAtUnix: b.CreatedAtUnix,
		BindingSig:    b.BindingSig,
		Alias:         alias,
		Role:          role,
	}
}

func makeChannelID(seed byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = seed + byte(i)
	}
	return id
}

func setupSignedOrgFixture(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, map[string]*identity.Identity, OrgPolicy) {
	t.Helper()
	adminPub, adminPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	mgr := makeTestIdentity(t)
	emp1 := makeTestIdentity(t)
	emp2 := makeTestIdentity(t)

	relayKey := strings.Repeat("ab", 32)
	p := OrgPolicy{
		Version:       1,
		OrgID:         "acme-sec",
		OrgName:       "Acme Security",
		IssuedAtUnix:  1700000100,
		Relays:        []string{"quic://relay1.acme.internal:9001?key=" + relayKey},
		GroupPassword: "org-closed-overlay-secret",
		Members: []OrgMember{
			makeMember(t, mgr, "alice-mgr", RoleManager),
			makeMember(t, emp1, "bob-emp", RoleEmployee),
			makeMember(t, emp2, "carol-emp", RoleEmployee),
		},
		Channels: []OrgChannel{
			{
				ID:       makeChannelID(0x10),
				Name:     "all",
				Topology: TopologyBroadcast,
			},
			{
				ID:       makeChannelID(0x20),
				Name:     "incidents",
				Topology: TopologyReport,
				Members:  []ed25519.PublicKey{mgr.Ed25519Pub},
			},
			{
				ID:       makeChannelID(0x30),
				Name:     "eng",
				Topology: TopologyTeam,
				Members:  []ed25519.PublicKey{mgr.Ed25519Pub, emp1.Ed25519Pub, emp2.Ed25519Pub},
			},
		},
	}
	signed, err := SignPolicy(adminPriv, p)
	if err != nil {
		t.Fatalf("SignPolicy: %v", err)
	}
	ids := map[string]*identity.Identity{
		"mgr":  mgr,
		"emp1": emp1,
		"emp2": emp2,
	}
	return adminPriv, adminPub, ids, signed
}

func TestOrgPolicySignVerifyTamperAndRollback(t *testing.T) {
	dir := t.TempDir()
	adminPriv, adminPub, _, signed := setupSignedOrgFixture(t)

	if err := VerifyPolicy(signed, adminPub, 0); err != nil {
		t.Fatalf("VerifyPolicy v1 failed: %v", err)
	}

	// Wrong pinned admin key must fail with ErrAdminKeyMismatch.
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPolicy(signed, wrongPub, 0); !errors.Is(err, ErrAdminKeyMismatch) {
		t.Fatalf("expected ErrAdminKeyMismatch, got %v", err)
	}

	// Tampered GroupPassword must invalidate AdminSig.
	tampered := clonePolicy(signed)
	tampered.GroupPassword = "attacker-relay-secret"
	if err := VerifyPolicy(tampered, adminPub, 0); !errors.Is(err, ErrInvalidPolicySig) {
		t.Fatalf("expected ErrInvalidPolicySig on tamper, got %v", err)
	}

	// Anti-rollback version store test across v1 -> v2 -> replay v1.
	vs, err := NewVersionStore(filepath.Join(dir, "org-version.json"))
	if err != nil {
		t.Fatalf("NewVersionStore: %v", err)
	}
	p1Path := filepath.Join(dir, "policy-v1.json")
	if err := SavePolicy(p1Path, signed); err != nil {
		t.Fatalf("SavePolicy v1: %v", err)
	}
	if _, err := LoadAndVerifyPolicy(p1Path, adminPub, vs); err != nil {
		t.Fatalf("LoadAndVerifyPolicy v1: %v", err)
	}

	p2 := clonePolicy(signed)
	p2.Version = 2
	p2Signed, err := SignPolicy(adminPriv, p2)
	if err != nil {
		t.Fatal(err)
	}
	p2Path := filepath.Join(dir, "policy-v2.json")
	if err := SavePolicy(p2Path, p2Signed); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAndVerifyPolicy(p2Path, adminPub, vs); err != nil {
		t.Fatalf("LoadAndVerifyPolicy v2: %v", err)
	}

	// Replaying v1 after v2 is persisted must fail with ErrPolicyRollback.
	if _, err := LoadAndVerifyPolicy(p1Path, adminPub, vs); !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("expected ErrPolicyRollback, got %v", err)
	}
}

func TestResolvePolicyPathLockdown(t *testing.T) {
	pinnedHex := strings.Repeat("cd", 32)
	if _, err := ResolvePolicyPath(true, pinnedHex, "/tmp/attacker.policy"); !errors.Is(err, ErrPolicyOverrideBlock) {
		t.Fatalf("expected ErrPolicyOverrideBlock in pinned orgonly build, got %v", err)
	}
	p, err := ResolvePolicyPath(true, pinnedHex, "")
	if err != nil || p != DefaultSystemPolicyPath() {
		t.Fatalf("expected default system path %q, got %q (err=%v)", DefaultSystemPolicyPath(), p, err)
	}
	custom, err := ResolvePolicyPath(false, "", "/tmp/custom.policy")
	if err != nil || custom != "/tmp/custom.policy" {
		t.Fatalf("expected custom path in unpinned mode, got %q (err=%v)", custom, err)
	}
}

func buildSimNode(t *testing.T, hub *simHub, id *identity.Identity, policy OrgPolicy) *simNode {
	t.Helper()
	dir := t.TempDir()
	trust, err := identity.NewTrustStore(filepath.Join(dir, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := SyncTrustStore(trust, policy, id.Ed25519Pub); err != nil {
		t.Fatal(err)
	}
	okKey, err := outbox.DeriveOutboxKey(id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { identity.ZeroBytes(okKey) })

	store, err := outbox.NewStore(outbox.Config{
		Key:  okKey,
		Path: filepath.Join(dir, "outbox.enc"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)

	sn := &simNode{
		id:    id,
		trust: trust,
		store: store,
		recvd: make(map[outbox.MsgID]group.Receipt),
	}
	sender := &simSender{hub: hub, from: sn}
	dedup := outbox.NewDedupCache(128)

	eng, err := NewEngine(EngineConfig{
		Identity: id,
		Trust:    trust,
		Outbox:   store,
		Dedup:    dedup,
		Sender:   sender,
		Policy:   policy,
		OnMessage: func(tm TopologyMessage) {
			sn.mu.Lock()
			sn.msgs = append(sn.msgs, tm)
			sn.mu.Unlock()
		},
		OnReceipt: func(r group.Receipt) {
			sn.mu.Lock()
			sn.recvd[r.MsgID] = r
			sn.mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sn.eng = eng
	sn.disp = &outbox.Dispatcher{
		Store:         store,
		Dedup:         dedup,
		Sender:        sender,
		OnCustomFrame: eng.HandleIncoming,
		OnAck: func(peer identity.PeerRecord, e outbox.Entry) {
			eng.RecordAck(peer.Ed25519Pub, e.MsgID)
		},
	}

	hub.mu.Lock()
	hub.nodes[hex.EncodeToString(id.Ed25519Pub)] = sn
	hub.mu.Unlock()
	return sn
}

func TestFourTopologiesAndSpoofIsolation(t *testing.T) {
	ctx := context.Background()
	_, _, ids, policy := setupSignedOrgFixture(t)

	hub := &simHub{nodes: make(map[string]*simNode)}
	mgr := buildSimNode(t, hub, ids["mgr"], policy)
	emp1 := buildSimNode(t, hub, ids["emp1"], policy)
	emp2 := buildSimNode(t, hub, ids["emp2"], policy)

	resolveFor := func(n *simNode) group.AddrResolver {
		return func(pub ed25519.PublicKey) (identity.PeerRecord, net.Addr, bool) {
			rec, ok := n.trust.IsAllowed(pub)
			if !ok {
				return identity.PeerRecord{}, nil, false
			}
			return rec, simAddr(hex.EncodeToString(pub)), true
		}
	}

	// 1. 1:1 Direct: emp1 -> emp2
	rDirect, err := emp1.eng.SendDirect(ctx, emp2.id.Ed25519Pub, []byte("hello carol"), resolveFor(emp1))
	if err != nil {
		t.Fatalf("SendDirect: %v", err)
	}
	emp2.mu.Lock()
	if len(emp2.msgs) != 1 || string(emp2.msgs[0].Body) != "hello carol" || emp2.msgs[0].Topology != TopologyDirect {
		emp2.mu.Unlock()
		t.Fatalf("emp2 direct delivery mismatch: %+v", emp2.msgs)
	}
	emp2.mu.Unlock()
	emp1.mu.Lock()
	if emp1.recvd[rDirect.MsgID].Acked != 1 {
		emp1.mu.Unlock()
		t.Fatalf("expected direct ACK 1/1, got %+v", emp1.recvd[rDirect.MsgID])
	}
	emp1.mu.Unlock()

	// 2. 1:N Broadcast: manager -> all; employee broadcast must fail + raw spoof rejected.
	rBcast, err := mgr.eng.SendChannel(ctx, "all", []byte("townhall at 15:00"), resolveFor(mgr))
	if err != nil {
		t.Fatalf("manager SendChannel broadcast: %v", err)
	}
	mgr.mu.Lock()
	if rc := mgr.recvd[rBcast.MsgID]; rc.Acked != 2 || rc.Total != 2 {
		mgr.mu.Unlock()
		t.Fatalf("expected broadcast receipt [2/2], got %+v", rc)
	}
	mgr.mu.Unlock()

	if _, err := emp1.eng.SendChannel(ctx, "all", []byte("fake bcast"), resolveFor(emp1)); !errors.Is(err, ErrRoleForbidden) {
		t.Fatalf("expected ErrRoleForbidden for employee broadcast, got %v", err)
	}
	spoofID, _ := outbox.NewMsgID()
	spoofWire := EncodeOrgFrame(TopologyBroadcast, makeChannelID(0x10), spoofID, policy.Version, []byte("spoofed"))
	emp1RecForEmp2, ok := emp2.trust.IsAllowed(emp1.id.Ed25519Pub)
	if !ok {
		t.Fatal("emp1 should be paired in emp2 trust")
	}
	if err := emp2.eng.HandleIncoming(ctx, emp1RecForEmp2, simAddr("emp1"), spoofWire); !errors.Is(err, ErrRoleForbidden) {
		t.Fatalf("expected receiver ErrRoleForbidden for spoofed broadcast, got %v", err)
	}

	// 3. N:1 Report: emp1 -> incidents -> reaches ONLY manager, never emp2.
	emp2Before := len(emp2.msgs)
	rRep, err := emp1.eng.SendChannel(ctx, "incidents", []byte("phishing email alert"), resolveFor(emp1))
	if err != nil {
		t.Fatalf("emp1 SendChannel report: %v", err)
	}
	emp1.mu.Lock()
	if rc := emp1.recvd[rRep.MsgID]; rc.Acked != 1 || rc.Total != 1 {
		emp1.mu.Unlock()
		t.Fatalf("expected report ACK 1/1 (manager only), got %+v", rc)
	}
	emp1.mu.Unlock()
	if len(emp2.msgs) != emp2Before {
		t.Fatalf("employee peer emp2 must never receive N:1 reports")
	}
	// Even if emp1 injects a raw report frame directly into emp2, emp2 rejects it.
	spoofRepID, _ := outbox.NewMsgID()
	spoofRepWire := EncodeOrgFrame(TopologyReport, makeChannelID(0x20), spoofRepID, policy.Version, []byte("leak"))
	if err := emp2.eng.HandleIncoming(ctx, emp1RecForEmp2, simAddr("emp1"), spoofRepWire); !errors.Is(err, ErrRoleForbidden) {
		t.Fatalf("expected employee to reject TopologyReport, got %v", err)
	}

	// 4. N:N Team: emp1 -> eng -> delivered to mgr & emp2 ([✓ 2/2]), plus >16 member cap rejection.
	rTeam, err := emp1.eng.SendChannel(ctx, "eng", []byte("deploy green"), resolveFor(emp1))
	if err != nil {
		t.Fatalf("emp1 SendChannel team: %v", err)
	}
	emp1.mu.Lock()
	if rc := emp1.recvd[rTeam.MsgID]; rc.Acked != 2 || rc.Total != 2 {
		emp1.mu.Unlock()
		t.Fatalf("expected team ACK 2/2, got %+v", rc)
	}
	emp1.mu.Unlock()

	// Oversized 17-member team rejected fail-closed.
	bigPol := clonePolicy(policy)
	bigTeam := OrgChannel{ID: makeChannelID(0x40), Name: "too-big", Topology: TopologyTeam}
	for i := 0; i < group.MaxGroupMembers+1; i++ {
		bigTeam.Members = append(bigTeam.Members, emp1.id.Ed25519Pub)
	}
	bigPol.Channels = append(bigPol.Channels, bigTeam)
	if err := emp1.eng.UpdatePolicy(bigPol); err != nil {
		t.Fatal(err)
	}
	if _, err := emp1.eng.SendChannel(ctx, "too-big", []byte("hi"), resolveFor(emp1)); !errors.Is(err, group.ErrGroupTooLarge) {
		t.Fatalf("expected ErrGroupTooLarge for 17-member team, got %v", err)
	}
}

func TestInstantRevocationAndByteLimit(t *testing.T) {
	ctx := context.Background()
	adminPriv, _, ids, policy := setupSignedOrgFixture(t)
	hub := &simHub{nodes: make(map[string]*simNode)}
	emp1 := buildSimNode(t, hub, ids["emp1"], policy)
	emp2 := buildSimNode(t, hub, ids["emp2"], policy)

	// 3,401 B exceeds MaxOrgPlaintextBytes single-datagram limit.
	oversize := bytes.Repeat([]byte{'a'}, MaxOrgPlaintextBytes+1)
	if _, err := emp1.eng.SendDirect(ctx, emp2.id.Ed25519Pub, oversize, nil); !errors.Is(err, ErrMessageTooLong) {
		t.Fatalf("expected ErrMessageTooLong, got %v", err)
	}

	// Admin emits policy v2 revoking emp2.
	p2 := clonePolicy(policy)
	p2.Version = 2
	var active []OrgMember
	for _, m := range p2.Members {
		if !bytes.Equal(m.Ed25519Pub, emp2.id.Ed25519Pub) {
			active = append(active, m)
		}
	}
	p2.Members = active
	p2.Revoked = append(p2.Revoked, emp2.id.Ed25519Pub)
	for i := range p2.Channels {
		var keptMembers []ed25519.PublicKey
		for _, mk := range p2.Channels[i].Members {
			if !bytes.Equal(mk, emp2.id.Ed25519Pub) {
				keptMembers = append(keptMembers, mk)
			}
		}
		p2.Channels[i].Members = keptMembers
	}
	signedV2, err := SignPolicy(adminPriv, p2)
	if err != nil {
		t.Fatal(err)
	}

	if err := emp1.eng.UpdatePolicy(signedV2); err != nil {
		t.Fatalf("UpdatePolicy v2: %v", err)
	}
	if !emp1.trust.IsRevoked(emp2.id.Ed25519Pub) {
		t.Fatalf("expected emp2 to be immediately tombstoned in TrustStore")
	}
	if _, allowed := emp1.trust.IsAllowed(emp2.id.Ed25519Pub); allowed {
		t.Fatalf("expected emp2 to be disallowed immediately")
	}
	if _, err := emp1.eng.SendDirect(ctx, emp2.id.Ed25519Pub, []byte("after revoke"), nil); !errors.Is(err, ErrRoleForbidden) {
		t.Fatalf("expected ErrRoleForbidden sending to revoked peer, got %v", err)
	}
}

func TestAutostartZeroShellValidation(t *testing.T) {
	if err := InstallAutostart("", t.TempDir()); err == nil {
		t.Fatalf("expected empty exePath validation error")
	}
	// Read-only status query must work cleanly without panicking or mutating state.
	_, _ = AutostartStatus()
}
