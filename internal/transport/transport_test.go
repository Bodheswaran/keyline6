package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	iwt "github.com/Arceliar/ironwood/types"

	"keyline6/internal/identity"
	"keyline6/internal/protocol"
)

func TestRelayURIValidationAndNormalization(t *testing.T) {
	id, err := identity.GenerateIdentity(time.Unix(1790010000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	keyHex := hex.EncodeToString(id.Ed25519Pub)

	validURI := fmt.Sprintf("quic://relay-a.example.net:9001?key=%s", keyHex)
	norm, pub, err := NormalizeRelayURI(validURI, DefaultMaxBackoff)
	if err != nil {
		t.Fatalf("NormalizeRelayURI failed: %v", err)
	}
	if !bytes.Equal(pub, id.Ed25519Pub) {
		t.Fatalf("pinned public key mismatch")
	}
	if !strings.Contains(norm, "maxbackoff=30s") {
		t.Fatalf("expected ?maxbackoff=30s in normalized URI, got %q", norm)
	}

	// Custom valid maxbackoff >= 5s preserved.
	customURI := fmt.Sprintf("quic://198.51.100.2:9001?key=%s&maxbackoff=15s", keyHex)
	normCustom, _, err := NormalizeRelayURI(customURI, DefaultMaxBackoff)
	if err != nil {
		t.Fatalf("expected valid custom maxbackoff to pass: %v", err)
	}
	if !strings.Contains(normCustom, "maxbackoff=15s") {
		t.Fatalf("expected custom maxbackoff=15s preserved, got %q", normCustom)
	}

	// Reject < 5s maxbackoff.
	if _, _, err := NormalizeRelayURI(validURI, 2*time.Second); !errors.Is(err, ErrInvalidMaxBackoff) {
		t.Fatalf("expected ErrInvalidMaxBackoff, got %v", err)
	}

	badURIs := []string{
		"",
		fmt.Sprintf("tcp://198.51.100.2:9001?key=%s", keyHex),
		fmt.Sprintf("tls://198.51.100.2:9001?key=%s", keyHex),
		fmt.Sprintf("wss://198.51.100.2:9001?key=%s", keyHex),
		"quic://198.51.100.2:9001",
		"quic://198.51.100.2:9001?key=abcd",
		fmt.Sprintf("quic://198.51.100.2?key=%s", keyHex),
	}
	for _, raw := range badURIs {
		if _, _, err := ValidateRelayURI(raw); err == nil {
			t.Fatalf("expected error for invalid URI %q", raw)
		}
	}
}

func TestIPv6ToAllowListedAddrResolution(t *testing.T) {
	now := time.Unix(1790010100, 0).UTC()
	localID, err := identity.GenerateIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	defer localID.Zero()

	alice, err := identity.GenerateIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()

	stranger, err := identity.GenerateIdentity(now)
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Zero()

	trust, err := identity.NewTrustStore("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trust.Pair(alice.Public(), "alice", now); err != nil {
		t.Fatal(err)
	}

	node, err := NewNode(Config{
		Identity:        localID,
		Trust:           trust,
		ListenAddresses: []string{},
		LANDemo:         false,
		// Supply a local dummy listener URI only to satisfy non-empty mode check;
		// use an ephemeral QUIC loopback listener.
		Relays: []string{fmt.Sprintf("quic://127.0.0.1:19999?key=%s", hex.EncodeToString(alice.Ed25519Pub))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = node.Close(ctx)
	}()

	addr, rec, err := node.ResolveIPv6(alice.IPv6)
	if err != nil {
		t.Fatalf("ResolveIPv6 failed for paired peer: %v", err)
	}
	if !bytes.Equal([]byte(addr), alice.Ed25519Pub) || rec.Alias != "alice" {
		t.Fatalf("resolved addr/record mismatch")
	}

	// Unpaired valid 200::/7 IPv6 must be rejected.
	if _, _, err := node.ResolveIPv6(stranger.IPv6); !errors.Is(err, ErrUnverifiedPeer) {
		t.Fatalf("expected ErrUnverifiedPeer for unpaired IPv6, got %v", err)
	}

	// Non-200::/7 IPv6 must be rejected.
	if _, _, err := node.ResolveIPv6(net.ParseIP("fe80::1")); !errors.Is(err, ErrUnverifiedPeer) {
		t.Fatalf("expected ErrUnverifiedPeer for link-local IPv6, got %v", err)
	}

	// Revoking Alice must block subsequent IPv6 resolution.
	if err := trust.Revoke(alice.Ed25519Pub, "revoked", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := node.ResolveIPv6(alice.IPv6); !errors.Is(err, ErrUnverifiedPeer) {
		t.Fatalf("expected ErrUnverifiedPeer after revocation, got %v", err)
	}
}

func TestLoopbackQUICRelayNoiseIKAndIsolation(t *testing.T) {
	now := time.Unix(1790010200, 0).UTC()
	groupSecret := "keyline6-chennai-trichy-test-group-secret"

	relayID, _ := identity.GenerateIdentity(now)
	aliceID, _ := identity.GenerateIdentity(now)
	bobID, _ := identity.GenerateIdentity(now)
	eveID, _ := identity.GenerateIdentity(now)     // allowed on relay, wrong GroupPassword
	malloryID, _ := identity.GenerateIdentity(now) // NOT in relay AllowedPublicKeys
	t.Cleanup(func() {
		relayID.Zero()
		aliceID.Zero()
		bobID.Zero()
		eveID.Zero()
		malloryID.Zero()
	})

	relayTrust, _ := identity.NewTrustStore("")
	relayNode, err := NewNode(Config{
		Identity:        relayID,
		Trust:           relayTrust,
		GroupPassword:   groupSecret,
		ListenAddresses: []string{"quic://127.0.0.1:0"},
		AllowedPublicKeys: []ed25519.PublicKey{
			aliceID.Ed25519Pub,
			bobID.Ed25519Pub,
			eveID.Ed25519Pub,
		},
	})
	if err != nil {
		t.Fatalf("start relay node failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = relayNode.Close(ctx)
	}()

	listenAddrs := relayNode.ListenAddrs()
	if len(listenAddrs) != 1 {
		t.Fatalf("expected 1 bound listener addr, got %d", len(listenAddrs))
	}
	relayURI := fmt.Sprintf("quic://%s?key=%s", listenAddrs[0].String(), hex.EncodeToString(relayID.Ed25519Pub))

	aliceTrust, _ := identity.NewTrustStore("")
	bobTrust, _ := identity.NewTrustStore("")
	_, _ = aliceTrust.Pair(bobID.Public(), "bob", now)
	_, _ = bobTrust.Pair(aliceID.Public(), "alice", now)

	aliceNode, err := NewNode(Config{
		Identity:        aliceID,
		Trust:           aliceTrust,
		Relays:          []string{relayURI},
		GroupPassword:   groupSecret,
		MonitorInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start alice node failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = aliceNode.Close(ctx)
	}()

	bobNode, err := NewNode(Config{
		Identity:        bobID,
		Trust:           bobTrust,
		Relays:          []string{relayURI},
		GroupPassword:   groupSecret,
		MonitorInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start bob node failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = bobNode.Close(ctx)
	}()

	// Wait until both Alice and Bob report Relay A Up and Yggdrasil tree/bloom converges.
	waitRelayUp(t, aliceNode, 5*time.Second)
	waitRelayUp(t, bobNode, 5*time.Second)
	waitTreeConverged(t, aliceNode, bobNode, 10*time.Second)

	// Run real Noise_IK protocol Manager over embedded yggdrasil-go PacketConn.
	repA, _ := protocol.NewTAI64NStore("")
	repB, _ := protocol.NewTAI64NStore("")
	mgrA, err := protocol.NewManager(protocol.Config{
		Identity:       aliceID,
		Trust:          aliceTrust,
		Replay:         repA,
		Conn:           aliceNode.PacketConn(),
		RetryBaseDelay: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgrA.Close()

	mgrB, err := protocol.NewManager(protocol.Config{
		Identity:       bobID,
		Trust:          bobTrust,
		Replay:         repB,
		Conn:           bobNode.PacketConn(),
		RetryBaseDelay: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgrB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() { _ = mgrA.Serve(ctx) }()
	go func() { _ = mgrB.Serve(ctx) }()

	bobAddr, bobRec, err := aliceNode.ResolveIPv6(bobID.IPv6)
	if err != nil {
		t.Fatalf("ResolveIPv6 bob failed: %v", err)
	}

	wantMsg := []byte("Chennai-to-Trichy QUIC + Noise_IK datagram check")
	if err := mgrA.Send(ctx, bobRec, bobAddr, wantMsg); err != nil {
		t.Fatalf("Noise_IK Send over Yggdrasil QUIC PacketConn failed: %v", err)
	}

	select {
	case d := <-mgrB.Inbox():
		if !bytes.Equal(d.Payload, wantMsg) {
			t.Fatalf("received payload mismatch: %q != %q", d.Payload, wantMsg)
		}
		if !bytes.Equal(d.Peer.Ed25519Pub, aliceID.Ed25519Pub) {
			t.Fatalf("authenticated sender Ed25519 mismatch")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Noise_IK message across loopback QUIC relay")
	}

	// Verify AllowedPublicKeys blocks Mallory (not in relay AllowedPublicKeys).
	malloryTrust, _ := identity.NewTrustStore("")
	malloryNode, err := NewNode(Config{
		Identity:        malloryID,
		Trust:           malloryTrust,
		Relays:          []string{relayURI},
		GroupPassword:   groupSecret,
		MonitorInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Second)
		defer ccancel()
		_ = malloryNode.Close(cctx)
	}()

	time.Sleep(500 * time.Millisecond)
	for _, st := range malloryNode.RelayStatuses() {
		if st.Up {
			t.Fatalf("expected Mallory to be blocked by relay AllowedPublicKeys, but link came Up")
		}
	}

	// Verify GroupPassword isolates Eve (allowed to peer with relay, wrong GroupPassword).
	eveTrust, _ := identity.NewTrustStore("")
	eveNode, err := NewNode(Config{
		Identity:        eveID,
		Trust:           eveTrust,
		Relays:          []string{relayURI},
		GroupPassword:   "wrong-group-password",
		MonitorInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), time.Second)
		defer ccancel()
		_ = eveNode.Close(cctx)
	}()
	waitRelayUp(t, eveNode, 5*time.Second)

	// Eve sends a raw PacketConn datagram toward Bob's Ed25519 key; Bob must NOT receive it
	// because Ironwood encrypted session derives from GroupPassword.
	bobRawAddr := iwt.Addr(append(ed25519.PublicKey(nil), bobID.Ed25519Pub...))
	_, _ = eveNode.PacketConn().WriteTo([]byte("K\x01\x04\x00probe"), bobRawAddr)

	// Confirm Bob's manager receives nothing from Eve and Alice<->Bob stays clean.
	select {
	case extra := <-mgrB.Inbox():
		t.Fatalf("unexpected message received from GroupPassword-isolated Eve: %v", extra)
	case <-time.After(400 * time.Millisecond):
	}
}

func waitRelayUp(t *testing.T, node *Node, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, st := range node.RelayStatuses() {
			if st.Up {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("relay did not come Up within %s: %+v", timeout, node.RelayStatuses())
}

func waitTreeConverged(t *testing.T, a, b *Node, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		// Leaf nodes see self + parent relay in GetTree(); allow bloom propagation after tree links up.
		if len(a.Core().GetTree()) > 1 && len(b.Core().GetTree()) > 1 {
			time.Sleep(2500 * time.Millisecond)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("yggdrasil tree did not converge within %s", timeout)
}
