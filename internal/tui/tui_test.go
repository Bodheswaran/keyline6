package tui

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/identity"
	"keyline6/internal/outbox"
	"keyline6/internal/transport"
)

func simScreenText(s tcell.SimulationScreen) string {
	w, h := s.Size()
	var b strings.Builder
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			str, _, _ := s.Get(x, y)
			if str == "" {
				b.WriteByte(' ')
			} else {
				b.WriteString(str)
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func TestTUIRenderFourPanesASCIIAndNoColor(t *testing.T) {
	now := time.Unix(1790040000, 0).UTC()
	alice, _ := identity.GenerateIdentity(now)
	defer alice.Zero()

	m := NewModel(Config{
		LocalIPv6:        alice.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(alice.Ed25519Pub),
		KeystoreBackend:  "file-0600",
		NotifyMode:       "cli-visual",
		NoColor:          true,
		UseASCII:         true,
	})
	m.UpdateRelays([]transport.RelayStatus{
		{Label: "Relay A", Up: true},
		{Label: "Relay B", Up: false},
	})
	m.UpdatePeers([]PeerSummary{
		{Ed25519Pub: alice.Ed25519Pub, Alias: "alice", IPv6: alice.IPv6.String(), Connected: true},
	})
	// Untrusted ANSI + bidi input must be stripped before render.
	m.AddIncomingMessage("alice\x1b[31m", alice.Ed25519Pub, "hi\x1b[2J\u202e!", outbox.MsgID{1}, true)
	m.AddBanner(BannerClockSkew, "peer time delta +6m0s")

	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(132, 24)

	Draw(scr, m.Snapshot())
	rendered := simScreenText(scr)

	for _, want := range []string{
		"KeyLine6",
		"Relay A:UP Relay B:DOWN",
		"[PQ: X25519+ML-KEM-768]",
		"CONTACTS",
		"#GROUPS",
		"[Roster mismatch",
		"CLOCK SKEW",
		"0/3500B",
		"hi!",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("missing %q in rendered TUI:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "\x1b") || strings.Contains(rendered, "\u202e") {
		t.Fatalf("sanitization failed: escape or bidi rune leaked into screen")
	}
	if PeerColor(alice.Ed25519Pub, true) != tcell.ColorDefault {
		t.Fatalf("expected ColorDefault under --no-color")
	}
	if PeerColor(alice.Ed25519Pub, false) != PeerColor(alice.Ed25519Pub, false) {
		t.Fatalf("expected deterministic Ed25519 peer color")
	}
}

func TestByteCounterAndFailurePromptKeys(t *testing.T) {
	now := time.Unix(1790040100, 0).UTC()
	bob, _ := identity.GenerateIdentity(now)
	defer bob.Zero()

	retryCalled := 0
	shouldFail := true
	m := NewModel(Config{
		LocalIPv6:        bob.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(bob.Ed25519Pub),
		Actions: Actions{
			SendDirect: func(_ ed25519.PublicKey, _ string) (SendDirectResult, error) {
				if shouldFail {
					return SendDirectResult{MsgID: outbox.MsgID{8}, Badge: "[Queued]"}, errors.New("relay unreachable")
				}
				return SendDirectResult{MsgID: outbox.MsgID{9}, Badge: "[Sent]"}, nil
			},
			RetryLast: func(_ FailedDraft) error {
				retryCalled++
				if shouldFail {
					return errors.New("still unreachable")
				}
				return nil
			},
		},
	})
	m.UpdatePeers([]PeerSummary{{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String()}})
	m.UpdateGroups([]GroupSummary{{ID: [16]byte{1}, Name: "team", MemberCount: 2}})

	// 1:1 limit is 3500 B.
	if m.ActiveByteLimit() != 3500 {
		t.Fatalf("expected 3500 B limit, got %d", m.ActiveByteLimit())
	}
	if !m.SetComposer(strings.Repeat("a", 3500)) {
		t.Fatal("expected 3500 B composer allowed")
	}
	if m.AppendRune('é') { // 2-byte UTF-8 rune pushes past 3500
		t.Fatal("expected composer to block exceeding 3500 UTF-8 bytes")
	}

	// Switch to group -> limit becomes 3400 B.
	m.SelectGroup(0)
	if m.ActiveByteLimit() != 3400 {
		t.Fatalf("expected 3400 B group limit, got %d", m.ActiveByteLimit())
	}
	m.SelectPeer(0)

	// Send fails -> triggers [R]/[Q]/[S] prompt.
	m.SetComposer("hello bob")
	m.SubmitComposer()
	if m.Snapshot().Failed == nil {
		t.Fatal("expected FailedDraft prompt active")
	}

	// [R] Retry Now while still failing keeps prompt; when recovered, clears prompt!
	if !m.HandleFailurePromptKey('R') || retryCalled != 1 {
		t.Fatal("expected [R] to invoke RetryLast")
	}
	shouldFail = false
	if !m.HandleFailurePromptKey('r') || retryCalled != 2 || m.Snapshot().Failed != nil {
		t.Fatal("expected [r] retry success to clear FailedDraft")
	}

	// Test [Q] Queue & Wait and [S] Start Over.
	shouldFail = true
	m.SetComposer("queued msg")
	m.SubmitComposer()
	if !m.HandleFailurePromptKey('Q') || m.Snapshot().Failed != nil {
		t.Fatal("expected [Q] to queue and clear FailedDraft")
	}

	m.SetComposer("discard me")
	m.SubmitComposer()
	if !m.HandleFailurePromptKey('S') || m.Snapshot().Failed != nil || m.Snapshot().Composer != "" {
		t.Fatal("expected [S] to discard draft and clear prompt")
	}
}

func TestPlainModeSlashCommandsAndRAMClear(t *testing.T) {
	now := time.Unix(1790040200, 0).UTC()
	alice, _ := identity.GenerateIdentity(now)
	defer alice.Zero()

	var cmds []string
	m := NewModel(Config{
		LocalIPv6:        alice.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(alice.Ed25519Pub),
		KeystoreBackend:  "file-0600",
		NotifyMode:       "cli-visual",
		Plain:            true,
		Actions: Actions{
			Connect:       func(t string) (string, error) { cmds = append(cmds, "connect:"+t); return "connected", nil },
			ShowLocalPair: func() (string, error) { cmds = append(cmds, "pair-local"); return "uri", nil },
			PairPeer:      func(u, a string) (string, error) { cmds = append(cmds, "pair:"+a); return "paired", nil },
			RetryNetwork:  func() string { cmds = append(cmds, "retry"); return "retried" },
			GroupCmd:      func(a []string) (string, error) { cmds = append(cmds, "group:"+a[0]); return "ok", nil },
			OutboxSummary: func() string { cmds = append(cmds, "outbox"); return "0 queued" },
			RevokePeer:    func(t, _ string) (string, error) { cmds = append(cmds, "revoke:"+t); return "revoked", nil },
			RotateIdentity: func(ok bool) (string, error) {
				if !ok {
					return "", errors.New("declined")
				}
				cmds = append(cmds, "rotate-ok")
				return "rotated", nil
			},
			ToggleNotify:  func(a string) string { cmds = append(cmds, "notify:"+a); return "off" },
			PeersSummary:  func() string { cmds = append(cmds, "peers"); return "1 peer" },
			StatusSummary: func() string { cmds = append(cmds, "status"); return "ok" },
		},
	})

	input := strings.Join([]string{
		"/connect alice",
		"/pair",
		"/pair keyline6://pair?x=1 alice",
		"/retry",
		"/startover",
		"/group create team",
		"/outbox",
		"/revoke alice",
		"/rotate",
		"Y",
		"/notify off",
		"/peers",
		"/status",
		"/clear",
		"/quit",
	}, "\n") + "\n"

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := RunPlain(ctx, m, strings.NewReader(input), &out); err != nil {
		t.Fatalf("RunPlain failed: %v", err)
	}

	for _, expected := range []string{
		"connect:alice", "pair-local", "pair:alice", "retry", "group:create",
		"outbox", "revoke:alice", "rotate-ok", "notify:off", "peers", "status",
	} {
		found := false
		for _, got := range cmds {
			if got == expected {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("slash command action %q was not invoked (got %v)", expected, cmds)
		}
	}

	// RAM-only history must be wiped after /clear + RunPlain exit.
	if len(m.Snapshot().Transcript) != 0 {
		t.Fatalf("expected RAM-only transcript wiped on exit")
	}
}

func TestTUIPolishFixes(t *testing.T) {
	now := time.Unix(1790040400, 0).UTC()
	alice, _ := identity.GenerateIdentity(now)
	bob, _ := identity.GenerateIdentity(now)
	defer alice.Zero()
	defer bob.Zero()

	// 3. Default alias dedup: peer-<key4> -> [peer#<key4>], custom alias -> [alice#<key4>].
	key4 := hex.EncodeToString(alice.Ed25519Pub[:2])
	if got := FormatPeerTag("peer-"+key4, alice.Ed25519Pub); got != "[peer#"+key4+"]" {
		t.Fatalf("expected [peer#%s], got %q", key4, got)
	}
	if got := FormatPeerTag("alice", alice.Ed25519Pub); got != "[alice#"+key4+"]" {
		t.Fatalf("expected [alice#%s], got %q", key4, got)
	}

	m := NewModel(Config{
		LocalIPv6:        alice.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(alice.Ed25519Pub),
		UseASCII:         true,
		Actions: Actions{
			SendDirect: func(_ ed25519.PublicKey, _ string) (SendDirectResult, error) {
				return SendDirectResult{MsgID: outbox.MsgID{7}, Badge: "[Sent]"}, nil
			},
		},
	})

	// 4. Symmetric Connected Noise_IK session banner on transition false -> true (once).
	m.UpdatePeers([]PeerSummary{
		{Ed25519Pub: alice.Ed25519Pub, Alias: "peer-" + key4, IPv6: alice.IPv6.String(), Connected: false},
		{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String(), Connected: false},
	})
	m.UpdatePeers([]PeerSummary{
		{Ed25519Pub: alice.Ed25519Pub, Alias: "peer-" + key4, IPv6: alice.IPv6.String(), Connected: true},
		{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String(), Connected: false},
	})
	m.UpdatePeers([]PeerSummary{
		{Ed25519Pub: alice.Ed25519Pub, Alias: "peer-" + key4, IPv6: alice.IPv6.String(), Connected: true},
		{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String(), Connected: false},
	})
	connCount := 0
	for _, e := range m.Snapshot().Transcript {
		if strings.Contains(e.Body, "Connected Noise_IK session with [peer#"+key4+"] [PQ: X25519+ML-KEM-768]") {
			connCount++
		}
	}
	if connCount != 1 {
		t.Fatalf("expected exactly 1 symmetric Connected Noise_IK banner, got %d", connCount)
	}

	// 1. Focus check + unread increment only for background peer.
	if !m.IsFocusedPeer(alice.Ed25519Pub) || m.IsFocusedPeer(bob.Ed25519Pub) {
		t.Fatalf("unexpected focus state")
	}
	m.AddIncomingMessage("bob", bob.Ed25519Pub, "bg msg", outbox.MsgID{2}, false)
	if m.Snapshot().Peers[1].Unread != 1 || m.Snapshot().Peers[0].Unread != 0 {
		t.Fatalf("expected bob unread=1, alice unread=0, got %+v", m.Snapshot().Peers)
	}

	// 2. Outgoing [Sent] -> [✓] live badge update.
	m.SetComposer("ping alice")
	m.SubmitComposer()
	m.UpdateReceipt(outbox.MsgID{7}, "[✓]")
	foundBadge := false
	for _, e := range m.Snapshot().Transcript {
		if e.MsgID == (outbox.MsgID{7}) && e.Receipt == "[✓]" {
			foundBadge = true
		}
	}
	if !foundBadge {
		t.Fatalf("expected [✓] delivery badge updated in place")
	}

	// 5. Pinned row-0 top bar (200::/7, Relay, Outbox, RAM-ONLY) & narrow /quit never clipped.
	m.SetOutboxCount(3)
	m.UpdateRelays([]transport.RelayStatus{{Label: "Relay A", Up: true}})
	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(56, 20)
	Draw(scr, m.Snapshot())
	lines := strings.Split(simScreenText(scr), "\n")
	row0 := lines[0]
	for _, want := range []string{alice.IPv6.String()[:4], "Relay A:UP", "Outbox:3", "RAM-ONLY"} {
		if !strings.Contains(row0, want) {
			t.Fatalf("row 0 missing %q in narrow 56-col render: %q", want, row0)
		}
	}
	if !strings.Contains(simScreenText(scr), "/quit") {
		t.Fatalf("expected /quit unclipped on narrow 56-col terminal:\n%s", simScreenText(scr))
	}
}

func TestUpdatePeersPreservesSelectionAcrossReordering(t *testing.T) {
	now := time.Unix(1790040500, 0).UTC()
	alice, _ := identity.GenerateIdentity(now)
	bob, _ := identity.GenerateIdentity(now.Add(time.Second))
	defer alice.Zero()
	defer bob.Zero()

	m := NewModel(Config{UseASCII: true})
	pA := PeerSummary{Ed25519Pub: alice.Ed25519Pub, Alias: "alice", IPv6: alice.IPv6.String()}
	pB := PeerSummary{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String()}
	m.UpdatePeers([]PeerSummary{pA, pB})
	m.SelectPeer(1) // select bob
	if !m.IsFocusedPeer(bob.Ed25519Pub) {
		t.Fatal("expected bob focused")
	}
	// Simulate Go map shuffle reversing slice order on next 250ms poll.
	m.UpdatePeers([]PeerSummary{pB, pA})
	if !m.IsFocusedPeer(bob.Ed25519Pub) || m.Snapshot().ActiveIdx != 0 {
		t.Fatalf("expected bob selection preserved at idx 0 across reorder, got idx=%d", m.Snapshot().ActiveIdx)
	}
}
