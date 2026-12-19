//go:build orgonly

package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/identity"
)

func TestOrgOnlyToolbarAndModalLockdown(t *testing.T) {
	now := time.Unix(1790050300, 0).UTC()
	id, _ := identity.GenerateIdentity(now)
	defer id.Zero()

	m := NewModel(Config{
		LocalIPv6:        id.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(id.Ed25519Pub),
		OrgBadge:         "ORG:acme v1 [employee]",
		UseASCII:         true,
	})
	m.UpdateGroups([]GroupSummary{
		{ID: [16]byte{0x10}, Name: "all", MemberCount: 5, RosterVersion: 1},
	})

	if m.OpenModal(ModalPair) {
		t.Fatal("ModalPair must be blocked under -tags orgonly")
	}
	if m.OpenModal(ModalGroup) {
		t.Fatal("ModalGroup must be blocked under -tags orgonly")
	}
	if m.Snapshot().ActiveModal != ModalNone {
		t.Fatalf("expected ActiveModal == ModalNone when blocked")
	}

	scr := tcell.NewSimulationScreen("UTF-8")
	scr.SetSize(100, 24)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	redrawTick := make(chan time.Time, 8)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, scr, m, redrawTick)
	}()

	waitUntil(t, 2*time.Second, func() bool {
		return len(m.Layout().hitboxes) > 0
	}, "orgonly toolbar render")
	time.Sleep(15 * time.Millisecond)

	screenTxt := simScreenText(scr)
	for _, want := range []string{"[My Code]", "[Outbox]", "[Retry]", "[Logout]", "#all"} {
		if !strings.Contains(screenTxt, want) {
			t.Fatalf("missing %q in orgonly screen:\n%s", want, screenTxt)
		}
	}
	for _, forbidden := range []string{"[+ Pair]", "[+ Group]", "[Quit]"} {
		if strings.Contains(screenTxt, forbidden) {
			t.Fatalf("forbidden button %q must be absent in orgonly mode:\n%s", forbidden, screenTxt)
		}
	}

	// Click #all channel in left rail.
	cx, cy := findTextCoords(t, scr, "#all")
	clickAt(scr, cx, cy)
	waitUntil(t, time.Second, func() bool {
		s := m.Snapshot()
		return s.ActiveKind == targetGroup && s.ActiveIdx == 0
	}, "click org channel #all")

	// Click [Logout] to exit cleanly.
	lx, ly := findTextCoords(t, scr, "[Logout]")
	clickAt(scr, lx, ly)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("orgonly Run failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for [Logout] exit")
	}
}
