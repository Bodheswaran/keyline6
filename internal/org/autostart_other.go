//go:build !windows && !linux

package org

import "errors"

func InstallAutostart(_, _ string) error { return errors.New("org: autostart unsupported on this OS") }
func RemoveAutostart() error           { return nil }
func AutostartStatus() (bool, string)  { return false, "" }
