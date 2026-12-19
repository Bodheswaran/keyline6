//go:build !orgonly

package tui

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/identity"
	"keyline6/internal/outbox"
)

func TestMouseRunRailScrollToolbarAndPopups(t *testing.T) {
	now := time.Unix(1790050000, 0).UTC()
	alice, _ := identity.GenerateIdentity(now)
	bob, _ := identity.GenerateIdentity(now)
	carol, _ := identity.GenerateIdentity(now)
	defer alice.Zero()
	defer bob.Zero()
	defer carol.Zero()

	pairCode, err := identity.FormatPairingCode(alice.Public())
	if err != nil {
		t.Fatal(err)
	}

	var (
		pairedURI   string
		pairedAlias string
		groupArgs   []string
		retryNetCnt int32
		retryMsgCnt int32
		shouldFail  atomic.Bool
	)
	shouldFail.Store(true)

	m := NewModel(Config{
		LocalIPv6:        alice.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(alice.Ed25519Pub),
		LocalPairCode:    pairCode,
		LocalPairFile:    "my-pair.txt",
		UseASCII:         true,
		Actions: Actions{
			PairPeer: func(uri, alias string) (string, error) {
				pairedURI = uri
				pairedAlias = alias
				return "Paired " + alias, nil
			},
			GroupCmd: func(args []string) (string, error) {
				groupArgs = append([]string(nil), args...)
				return "Created #" + args[1], nil
			},
			OutboxDetails: func() []string {
				return []string{"Pending entries: 1 across 1 peer(s)", "[bob#0001] | msg=deadbeef | state=queued | attempts=1 | 256B"}
			},
			RetryNetwork: func() string {
				atomic.AddInt32(&retryNetCnt, 1)
				return "Retried network"
			},
			SendDirect: func(_ ed25519.PublicKey, _ string) (SendDirectResult, error) {
				if shouldFail.Load() {
					return SendDirectResult{MsgID: outbox.MsgID{5}, Badge: "[Queued]"}, errors.New("offline")
				}
				return SendDirectResult{MsgID: outbox.MsgID{6}, Badge: "[Sent]"}, nil
			},
			RetryLast: func(_ FailedDraft) error {
				atomic.AddInt32(&retryMsgCnt, 1)
				if shouldFail.Load() {
					return errors.New("still offline")
				}
				return nil
			},
		},
	})
	m.UpdatePeers([]PeerSummary{
		{Ed25519Pub: bob.Ed25519Pub, Alias: "bob", IPv6: bob.IPv6.String(), Connected: true},
		{Ed25519Pub: carol.Ed25519Pub, Alias: "carol", IPv6: carol.IPv6.String(), Connected: true},
	})
	m.UpdateGroups([]GroupSummary{
		{ID: [16]byte{1}, Name: "team", MemberCount: 2},
		{ID: [16]byte{2}, Name: "ops", MemberCount: 3},
	})
	for i := 0; i < 25; i++ {
		m.AddIncomingMessage("bob", bob.Ed25519Pub, fmt.Sprintf("history-line-%02d", i), outbox.MsgID{byte(i + 10)}, false)
	}

	scr := tcell.NewSimulationScreen("UTF-8")
	scr.SetSize(100, 26)
	redrawTick := make(chan time.Time, 16)
	redraw := func() {
		redrawTick <- time.Now()
		time.Sleep(15 * time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, scr, m, redrawTick)
	}()

	waitUntil(t, 2*time.Second, func() bool {
		return len(m.Layout().hitboxes) > 0
	}, "initial layout ready")
	time.Sleep(15 * time.Millisecond)

	// 1. Click contact "carol" and group "#ops" in left rail.
	cx, cy := findTextCoords(t, scr, FormatPeerTag("carol", carol.Ed25519Pub))
	clickAt(scr, cx, cy)
	waitUntil(t, time.Second, func() bool {
		s := m.Snapshot()
		return s.ActiveKind == targetPeer && s.ActiveIdx == 1
	}, "select carol by mouse click")

	gx, gy := findTextCoords(t, scr, "#ops")
	clickAt(scr, gx, gy)
	waitUntil(t, time.Second, func() bool {
		s := m.Snapshot()
		return s.ActiveKind == targetGroup && s.ActiveIdx == 1
	}, "select #ops by mouse click")

	// 2. Click CONTACTS (Ctrl+B) header to toggle sidebar closed, then [+Contacts] to reopen.
	hx, hy := findTextCoords(t, scr, "CONTACTS (Ctrl+B)")
	clickAt(scr, hx, hy)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().RailHidden }, "sidebar collapse")
	time.Sleep(15 * time.Millisecond)
	rx, ry := findTextCoords(t, scr, "[+Contacts]")
	clickAt(scr, rx, ry)
	waitUntil(t, time.Second, func() bool { return !m.Snapshot().RailHidden }, "sidebar reopen")

	// 3. Mouse-wheel scroll up and down over transcript.
	scr.InjectMouse(50, 10, tcell.WheelUp, tcell.ModNone)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ScrollOff > 0 }, "wheel scroll up")
	scr.InjectMouse(50, 10, tcell.WheelDown, tcell.ModNone)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ScrollOff == 0 }, "wheel scroll down")
	time.Sleep(15 * time.Millisecond)

	// 4. Preserve main composer draft across [My Code] open & outside click dismiss.
	m.SetComposer("keep my draft")
	mx, my := findTextCoords(t, scr, "[My Code]")
	clickAt(scr, mx, my)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalMyCode }, "open [My Code]")
	time.Sleep(15 * time.Millisecond)
	if !strings.Contains(simScreenText(scr), alice.IPv6.String()) {
		t.Fatalf("expected IPv6 in [My Code] modal:\n%s", simScreenText(scr))
	}
	clickAt(scr, 0, 0) // outside modal rect
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalNone }, "close [My Code] on outside click")
	if got := m.Snapshot().Composer; got != "keep my draft" {
		t.Fatalf("expected composer draft preserved, got %q", got)
	}
	time.Sleep(15 * time.Millisecond)

	// 5. Click [+ Pair], type Pairing Code + sanitized Alias, click [Confirm].
	px, py := findTextCoords(t, scr, "[+ Pair]")
	clickAt(scr, px, py)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalPair }, "open [+ Pair]")
	for _, r := range "kl6:democode" {
		scr.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
	scr.InjectKey(tcell.KeyTab, 0, tcell.ModNone)
	for _, r := range "dave" {
		scr.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ModalPairAlias == "dave" }, "pair modal inputs typed")
	time.Sleep(15 * time.Millisecond)
	cfx, cfy := findTextCoords(t, scr, "[Confirm]")
	clickAt(scr, cfx, cfy)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalNone && pairedURI == "kl6:democode" && pairedAlias == "dave" }, "pair submit")
	if got := m.Snapshot().Composer; got != "keep my draft" {
		t.Fatalf("expected draft preserved after pair modal, got %q", got)
	}
	time.Sleep(15 * time.Millisecond)

	// 6. Click [+ Group], enter name, toggle bob via click, click [Create].
	gpx, gpy := findTextCoords(t, scr, "[+ Group]")
	clickAt(scr, gpx, gpy)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalGroup }, "open [+ Group]")
	for _, r := range "alpha" {
		scr.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ModalGroupName == "alpha" }, "group name typed")
	time.Sleep(15 * time.Millisecond)
	btx, bty := findTextCoords(t, scr, "[ ] "+FormatPeerTag("bob", bob.Ed25519Pub))
	clickAt(scr, btx, bty)
	waitUntil(t, time.Second, func() bool { return len(m.Snapshot().ModalGroupSelected) == 1 }, "bob toggled [x]")
	time.Sleep(15 * time.Millisecond)
	crx, cry := findTextCoords(t, scr, "[Create]")
	clickAt(scr, crx, cry)
	waitUntil(t, time.Second, func() bool {
		return m.Snapshot().ActiveModal == ModalNone && len(groupArgs) == 3 && groupArgs[0] == "create" && groupArgs[1] == "alpha"
	}, "group modal create")
	time.Sleep(15 * time.Millisecond)

	// 7. Click [Outbox], verify details, click [Retry All], click [Close].
	obx, oby := findTextCoords(t, scr, "[Outbox]")
	clickAt(scr, obx, oby)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalOutbox }, "open [Outbox]")
	time.Sleep(15 * time.Millisecond)
	if !strings.Contains(simScreenText(scr), "deadbeef") {
		t.Fatalf("expected outbox entry details in [Outbox] modal:\n%s", simScreenText(scr))
	}
	rax, ray := findTextCoords(t, scr, "[Retry All]")
	clickAt(scr, rax, ray)
	waitUntil(t, time.Second, func() bool { return atomic.LoadInt32(&retryNetCnt) == 1 }, "outbox [Retry All]")
	time.Sleep(15 * time.Millisecond)
	clx, cly := findTextCoords(t, scr, "[Close]")
	clickAt(scr, clx, cly)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().ActiveModal == ModalNone }, "outbox [Close]")
	time.Sleep(15 * time.Millisecond)

	// 8. Clickable [R] Retry Now / [Q] Queue & Wait / [S] Start Over delivery failure buttons.
	m.SelectPeer(0)
	m.SetComposer("msg-fail")
	m.SubmitComposer()
	redraw()
	rnx, rny := findTextCoords(t, scr, "[R] Retry Now")
	clickAt(scr, rnx, rny)
	waitUntil(t, time.Second, func() bool { return atomic.LoadInt32(&retryMsgCnt) == 1 }, "click [R] Retry Now")
	time.Sleep(15 * time.Millisecond)
	qwx, qwy := findTextCoords(t, scr, "[Q] Queue & Wait")
	clickAt(scr, qwx, qwy)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().Failed == nil }, "click [Q] Queue & Wait")

	m.SetComposer("msg-discard")
	m.SubmitComposer()
	redraw()
	sox, soy := findTextCoords(t, scr, "[S] Start Over")
	clickAt(scr, sox, soy)
	waitUntil(t, time.Second, func() bool { return m.Snapshot().Failed == nil && m.Snapshot().Composer == "" }, "click [S] Start Over")
	time.Sleep(15 * time.Millisecond)

	// 9. Click [Retry] and [Quit] on footer toolbar -> clean exit + RAM wipe.
	rtx, rty := findTextCoords(t, scr, "[Retry]")
	clickAt(scr, rtx, rty)
	waitUntil(t, time.Second, func() bool { return atomic.LoadInt32(&retryNetCnt) == 2 }, "toolbar [Retry]")
	time.Sleep(15 * time.Millisecond)

	qtx, qty := findTextCoords(t, scr, "[Quit]")
	clickAt(scr, qtx, qty)
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("Run exited with error: %v", runErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for toolbar [Quit] to exit Run")
	}
	if len(m.Snapshot().Transcript) != 0 {
		t.Fatalf("expected RAM-only transcript cleared on [Quit]")
	}
}

func TestGroupModal16MemberCapAndCancelEsc(t *testing.T) {
	now := time.Unix(1790050100, 0).UTC()
	var peers []PeerSummary
	for i := 0; i < 16; i++ {
		id, _ := identity.GenerateIdentity(now.Add(time.Duration(i) * time.Second))
		defer id.Zero()
		peers = append(peers, PeerSummary{
			Ed25519Pub: id.Ed25519Pub,
			Alias:      fmt.Sprintf("p%02d", i),
			IPv6:       id.IPv6.String(),
		})
	}
	m := NewModel(Config{UseASCII: true})
	m.UpdatePeers(peers)
	m.SetComposer("stay safe")
	if !m.OpenModal(ModalGroup) {
		t.Fatal("expected ModalGroup to open in personal mode")
	}
	for i := 0; i < 15; i++ {
		if !m.ModalToggleGroupMember(i) {
			t.Fatalf("expected selecting peer %d within 16-member cap", i)
		}
	}
	if m.ModalToggleGroupMember(15) {
		t.Fatal("expected 16th selected peer (17th total with self) to be rejected")
	}
	if !strings.Contains(m.Snapshot().ModalError, "16") {
		t.Fatalf("expected 16-member cap error banner, got %q", m.Snapshot().ModalError)
	}
	// Esc closes modal and preserves main composer draft.
	handleKeyEvent(nil, m, tcell.NewEventKey(tcell.KeyEscape, 0, tcell.ModNone))
	snap := m.Snapshot()
	if snap.ActiveModal != ModalNone || snap.Composer != "stay safe" {
		t.Fatalf("expected Esc close preserving draft, got modal=%v composer=%q", snap.ActiveModal, snap.Composer)
	}
}
