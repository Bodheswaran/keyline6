//go:build linux

package org

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func linuxAutostartPaths() (desktopPath, servicePath, wantsLink string, err error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return "", "", "", errors.New("org: unable to resolve XDG config dir")
	}
	desktopPath = filepath.Join(cfgDir, "autostart", "keyline6-org.desktop")
	servicePath = filepath.Join(cfgDir, "systemd", "user", "keyline6-org.service")
	wantsLink = filepath.Join(cfgDir, "systemd", "user", "default.target.wants", "keyline6-org.service")
	return desktopPath, servicePath, wantsLink, nil
}

// InstallAutostart writes a user-scoped XDG autostart .desktop entry and
// systemd --user unit + symlink directly via Go stdlib (zero os/exec, zero root).
func InstallAutostart(exePath, dataDir string) error {
	if exePath == "" {
		return errors.New("org: executable path required")
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return err
	}
	execLine := absExe
	if dataDir != "" {
		if absDir, err := filepath.Abs(dataDir); err == nil {
			execLine = fmt.Sprintf("%s --data-dir %s", absExe, absDir)
		}
	}

	desktopPath, servicePath, wantsLink, err := linuxAutostartPaths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(desktopPath), 0o700); err != nil {
		return err
	}
	desktop := fmt.Sprintf("[Desktop Entry]\nType=Application\nName=KeyLine6 Org\nExec=%s\nTerminal=true\nX-GNOME-Autostart-enabled=true\n", execLine)
	if err := os.WriteFile(desktopPath, []byte(desktop), 0o600); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(servicePath), 0o700); err != nil {
		return err
	}
	unit := fmt.Sprintf("[Unit]\nDescription=KeyLine6 Organization Messenger (Locked-Standby)\n\n[Service]\nExecStart=%s --plain\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n", execLine)
	if err := os.WriteFile(servicePath, []byte(unit), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(wantsLink), 0o700); err != nil {
		return err
	}
	_ = os.Remove(wantsLink)
	return os.Symlink(servicePath, wantsLink)
}

// RemoveAutostart removes user-scoped XDG autostart and systemd --user entries.
func RemoveAutostart() error {
	desktopPath, servicePath, wantsLink, err := linuxAutostartPaths()
	if err != nil {
		return err
	}
	for _, p := range []string{desktopPath, wantsLink, servicePath} {
		if rmErr := os.Remove(p); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return rmErr
		}
	}
	return nil
}

// AutostartStatus reports whether the XDG autostart file exists.
func AutostartStatus() (bool, string) {
	desktopPath, _, _, err := linuxAutostartPaths()
	if err != nil {
		return false, ""
	}
	if _, err := os.Stat(desktopPath); err != nil {
		return false, ""
	}
	return true, desktopPath
}
