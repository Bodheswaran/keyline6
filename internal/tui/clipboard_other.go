//go:build !windows

package tui

import "errors"

func copyToSystemClipboard(_ string) error {
	return errors.New("system clipboard via OSC 52 only")
}
