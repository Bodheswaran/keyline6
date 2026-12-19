//go:build linux && !clionly

package notify

import (
	"sync/atomic"

	"github.com/godbus/dbus/v5"

	"keyline6/internal/sanitize"
)

const (
	dbusNotifyDest = "org.freedesktop.Notifications"
	dbusNotifyPath = dbus.ObjectPath("/org/freedesktop/Notifications")
)

type dbusNotifier struct {
	appID    string
	enabled  atomic.Bool
	fallback *CLIVisualNotifier
}

func newPlatformNotifier(opts Options) Notifier {
	n := &dbusNotifier{
		appID:    opts.AppID,
		fallback: NewCLIVisualNotifier(opts.Enabled, opts.OnVisualAlert),
	}
	n.enabled.Store(opts.Enabled)
	return n
}

func (n *dbusNotifier) Mode() string { return "linux-dbus" }

func (n *dbusNotifier) Enabled() bool { return n.enabled.Load() }

func (n *dbusNotifier) SetEnabled(enabled bool) {
	n.enabled.Store(enabled)
	n.fallback.SetEnabled(enabled)
}

func (n *dbusNotifier) Notify(title, body string) error {
	if !n.enabled.Load() {
		return nil
	}
	cleanTitle := sanitize.SanitizeSingleLine(title)
	cleanBody := sanitize.SanitizeSingleLine(body)

	conn, err := dbus.SessionBus()
	if err != nil {
		return n.fallback.Notify(cleanTitle, cleanBody)
	}
	defer func() { _ = conn.Close() }()

	obj := conn.Object(dbusNotifyDest, dbusNotifyPath)
	call := obj.Call(
		"org.freedesktop.Notifications.Notify",
		0,
		n.appID,
		uint32(0),
		"",
		cleanTitle,
		cleanBody,
		[]string{},
		map[string]dbus.Variant{},
		int32(5000),
	)
	if call.Err != nil {
		return n.fallback.Notify(cleanTitle, cleanBody)
	}
	return nil
}
