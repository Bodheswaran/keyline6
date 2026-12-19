package notify

import (
	"testing"
)

func TestCLIVisualNotifierSanitizesAndToggles(t *testing.T) {
	var gotTitle, gotBody string
	calls := 0
	n := New(Options{
		CLIOnly: true,
		Enabled: true,
		OnVisualAlert: func(title, body string) {
			calls++
			gotTitle = title
			gotBody = body
		},
	})
	if n.Mode() != "cli-visual" {
		t.Fatalf("expected cli-visual mode, got %q", n.Mode())
	}
	if err := n.Notify("\x1b[31mAlice\x1b[0m\a", "hi\u202e\r\nsecret"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || gotTitle != "Alice" || gotBody != "hi secret" {
		t.Fatalf("unexpected alert output calls=%d title=%q body=%q", calls, gotTitle, gotBody)
	}

	// Disable notifications via toggle (/notify off).
	n.SetEnabled(false)
	if err := n.Notify("Alice", "ignored"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("expected no alert while disabled, got %d calls", calls)
	}

	// Focused active conversation must suppress duplicate alert.
	n.SetEnabled(true)
	if err := NotifyIfBackground(n, true, "Alice", "suppressed"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("expected focused conversation to suppress alert, got %d calls", calls)
	}
	if err := NotifyIfBackground(n, false, "Alice", "background"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("expected background conversation to emit alert, got %d calls", calls)
	}
}

func TestPlatformNotifierSafeFallback(t *testing.T) {
	calls := 0
	n := New(Options{
		AppID:   "KeyLine6-Test",
		CLIOnly: false,
		Enabled: true,
		OnVisualAlert: func(_, _ string) {
			calls++
		},
	})
	// Must never panic or error even without an AUMID shortcut / D-Bus daemon.
	if err := n.Notify("Test", "Body"); err != nil {
		t.Fatalf("platform notifier returned error instead of graceful fallback: %v", err)
	}
}
