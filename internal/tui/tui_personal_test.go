//go:build !orgonly

package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/identity"
)

func TestQuickConnectWelcomeModalPrefillAndTabCycle(t *testing.T) {
	now := time.Unix(1790040300, 0).UTC()
	alice, _ := identity.GenerateIdentity(now)
	bob, _ := identity.GenerateIdentity(now)
	defer alice.Zero()
	defer bob.Zero()

	pairCode, err := identity.FormatPairingCode(alice.Public())
	if err != nil {
		t.Fatal(err)
	}

	m := NewModel(Config{
		LocalIPv6:        alice.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(alice.Ed25519Pub),
		LocalPairCode:    pairCode,
		LocalPairFile:    "my-pair.txt",
		UseASCII:         true,
	})

	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(100, 24)

	// Welcome quick-connect box renders when no peers paired.
	Draw(scr, m.Snapshot())
	if !strings.Contains(simScreenText(scr), "Quick Connect") {
		t.Fatalf("expected Quick Connect welcome guide on empty state")
	}

	// [F2] opens unwrapped full-width pairing modal.
	handleKeyEvent(scr, m, tcell.NewEventKey(tcell.KeyF2, 0, tcell.ModNone))
	if !m.Snapshot().PairModal {
		t.Fatalf("expected [F2] to open PairModal")
	}
	Draw(scr, m.Snapshot())
	if !strings.Contains(simScreenText(scr), "YOUR KEYLINE6 PAIRING CODE") {
		t.Fatalf("expected pairing modal text on screen")
	}

	// [F3] closes modal and prefills "/pair " in composer.
	handleKeyEvent(scr, m, tcell.NewEventKey(tcell.KeyF3, 0, tcell.ModNone))
	snap := m.Snapshot()
	if snap.PairModal || snap.Composer != "/pair " {
		t.Fatalf("expected [F3] to close modal and prefill '/pair ', got modal=%v composer=%q", snap.PairModal, snap.Composer)
	}

	// [Tab] cycles between peers and groups.
	m.UpdatePeers([]PeerSummary{{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String()}})
	m.UpdateGroups([]GroupSummary{{ID: [16]byte{1}, Name: "room1", MemberCount: 2}})
	if lbl := m.CycleTarget(); !strings.Contains(lbl, "#room1") {
		t.Fatalf("expected Tab cycle from peer 0 to #room1, got %q", lbl)
	}
	if lbl := m.CycleTarget(); !strings.Contains(lbl, "bob") {
		t.Fatalf("expected Tab cycle back to bob, got %q", lbl)
	}
}
