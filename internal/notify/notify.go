// Package notify provides optional, zero-shell desktop and in-terminal visual
// notifications, sanitizing all untrusted inputs before display.
package notify

import (
	"sync/atomic"

	"keyline6/internal/sanitize"
)

// Notifier delivers sanitized alerts for incoming messages or system events.
type Notifier interface {
	Notify(title, body string) error
	Mode() string
	Enabled() bool
	SetEnabled(enabled bool)
}

// Options configures Notifier construction.
type Options struct {
	AppID         string
	CLIOnly       bool
	Enabled       bool
	OnVisualAlert func(title, body string)
}

// CLIVisualNotifier is the zero-unsafe, zero-HKCU baseline notifier that emits
// sanitized in-terminal visual alerts.
type CLIVisualNotifier struct {
	enabled atomic.Bool
	onAlert func(title, body string)
}

// NewCLIVisualNotifier returns an in-terminal visual alert notifier.
func NewCLIVisualNotifier(enabled bool, onAlert func(title, body string)) *CLIVisualNotifier {
	n := &CLIVisualNotifier{onAlert: onAlert}
	n.enabled.Store(enabled)
	return n
}

func (n *CLIVisualNotifier) Mode() string { return "cli-visual" }

func (n *CLIVisualNotifier) Enabled() bool { return n.enabled.Load() }

func (n *CLIVisualNotifier) SetEnabled(enabled bool) { n.enabled.Store(enabled) }

func (n *CLIVisualNotifier) Notify(title, body string) error {
	if !n.enabled.Load() {
		return nil
	}
	cleanTitle := sanitize.SanitizeSingleLine(title)
	cleanBody := sanitize.SanitizeSingleLine(body)
	if n.onAlert != nil {
		n.onAlert(cleanTitle, cleanBody)
	}
	return nil
}

// NotifyIfBackground invokes n.Notify only when focused is false, preventing
// duplicate in-terminal alert banners for the currently active conversation.
func NotifyIfBackground(n Notifier, focused bool, title, body string) error {
	if n == nil || focused {
		return nil
	}
	return n.Notify(title, body)
}

// New constructs the requested Notifier. When CLIOnly is true, no OS COM or
// D-Bus adapters are initialized.
func New(opts Options) Notifier {
	if opts.AppID == "" {
		opts.AppID = "KeyLine6"
	}
	if opts.CLIOnly {
		return NewCLIVisualNotifier(opts.Enabled, opts.OnVisualAlert)
	}
	return newPlatformNotifier(opts)
}
