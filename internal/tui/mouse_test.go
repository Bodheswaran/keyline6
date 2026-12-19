package tui

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/identity"
)

func findTextCoords(t *testing.T, scr tcell.SimulationScreen, needle string) (int, int) {
	t.Helper()
	w, h := scr.Size()
	for y := h - 1; y >= 0; y-- {
		var row strings.Builder
		for x := 0; x < w; x++ {
			str, _, _ := scr.Get(x, y)
			if str == "" {
				row.WriteByte(' ')
			} else {
				row.WriteString(str)
			}
		}
		if idx := strings.Index(row.String(), needle); idx >= 0 {
			return len([]rune(row.String()[:idx])), y
		}
	}
	t.Fatalf("could not find %q on SimulationScreen:\n%s", needle, simScreenText(scr))
	return 0, 0
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func clickAt(scr tcell.SimulationScreen, x, y int) {
	scr.InjectMouse(x, y, tcell.Button1, tcell.ModNone)
	scr.InjectMouse(x, y, tcell.ButtonNone, tcell.ModNone)
}

func TestNoMouseFlagAllowsKeyboardExit(t *testing.T) {
	now := time.Unix(1790050200, 0).UTC()
	id, _ := identity.GenerateIdentity(now)
	defer id.Zero()

	m := NewModel(Config{
		LocalIPv6:        id.IPv6.String(),
		LocalFingerprint: identity.ShortFingerprint(id.Ed25519Pub),
		NoMouse:          true,
		UseASCII:         true,
	})
	scr := tcell.NewSimulationScreen("UTF-8")
	scr.SetSize(90, 24)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, scr, m, make(chan time.Time))
	}()

	waitUntil(t, 2*time.Second, func() bool { return len(m.Layout().hitboxes) > 0 }, "NoMouse initial draw")
	time.Sleep(15 * time.Millisecond)
	if !strings.Contains(simScreenText(scr), "KeyLine6") {
		t.Fatalf("expected KeyLine6 rendered in NoMouse mode")
	}
	scr.InjectKey(tcell.KeyCtrlC, 0, tcell.ModCtrl)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("NoMouse Run failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Ctrl+C exit in NoMouse mode")
	}
	_ = hex.EncodeToString(id.Ed25519Pub)
}
