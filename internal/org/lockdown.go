package org

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
)

// PinnedAdminPubHex can be set at build time via:
//   -ldflags "-X keyline6/internal/org.PinnedAdminPubHex=<64-hex-ed25519-pub>"
// When non-empty in an orgonly build, KeyLine6 fails closed to that exact
// Admin public key and blocks any --org-policy file path override.
var PinnedAdminPubHex string

// DefaultSystemPolicyPath returns the read-only admin-owned OS location for
// org-lock.policy.
func DefaultSystemPolicyPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(`C:\Program Files\KeyLine6`, "org-lock.policy")
	}
	return "/etc/keyline6/org-lock.policy"
}

// ParsePinnedAdminKey decodes a 64-hex Ed25519 organization root public key.
func ParsePinnedAdminKey(hexKey string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(hexKey)
	if trimmed == "" {
		return nil, nil
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid pinned admin public key hex", ErrInvalidPolicy)
	}
	return ed25519.PublicKey(raw), nil
}

// ResolvePolicyPath enforces Layer 1 & Layer 2 lockdown rules:
// When pinnedHex is compiled into an orgonly binary, overridePath is rejected
// so employees cannot point the client at a self-signed policy file.
func ResolvePolicyPath(orgOnly bool, pinnedHex string, overridePath string) (string, error) {
	if orgOnly && strings.TrimSpace(pinnedHex) != "" && strings.TrimSpace(overridePath) != "" {
		return "", ErrPolicyOverrideBlock
	}
	if strings.TrimSpace(overridePath) != "" {
		return overridePath, nil
	}
	return DefaultSystemPolicyPath(), nil
}
