//go:build clionly || (!windows && !linux)

package notify

func newPlatformNotifier(opts Options) Notifier {
	return NewCLIVisualNotifier(opts.Enabled, opts.OnVisualAlert)
}
