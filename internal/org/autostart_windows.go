//go:build windows

package org

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const (
	winRunKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	winRunValName = "KeyLine6Org"
)

// InstallAutostart registers a user-scoped HKCU Run entry launching keyline6-org
// in Locked-Standby mode (zero Admin rights, zero os/exec).
func InstallAutostart(exePath, dataDir string) error {
	if exePath == "" {
		return errors.New("org: executable path required")
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf("%q", absExe)
	if dataDir != "" {
		if absDir, err := filepath.Abs(dataDir); err == nil {
			cmd = fmt.Sprintf("%q --data-dir %q", absExe, absDir)
		}
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, winRunKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU Run key: %w", err)
	}
	defer func() { _ = k.Close() }()
	return k.SetStringValue(winRunValName, cmd)
}

// RemoveAutostart deletes the user-scoped HKCU Run entry.
func RemoveAutostart() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, winRunKeyPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = k.Close() }()
	err = k.DeleteValue(winRunValName)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

// AutostartStatus reports whether the HKCU Run entry is currently configured.
func AutostartStatus() (bool, string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winRunKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false, ""
	}
	defer func() { _ = k.Close() }()
	val, _, err := k.GetStringValue(winRunValName)
	if err != nil {
		return false, ""
	}
	return true, val
}
