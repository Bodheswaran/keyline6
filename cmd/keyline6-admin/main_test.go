package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keyline6/internal/identity"
	"keyline6/internal/org"
)

func TestAdminCLIEndToEndProvisioning(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "org-admin.key.enc")
	policyPath := filepath.Join(dir, "org-lock.policy")
	relayConfPath := filepath.Join(dir, "relay-yggdrasil.conf")

	t.Setenv("ADMIN_PASS", "correct-horse-battery-staple")

	relayURI := "quic://relay1.acme.internal:9001?key=" + strings.Repeat("ab", 32)
	if err := cmdInitOrg([]string{
		"--out-key", keyPath,
		"--out-policy", policyPath,
		"--org-id", "acme-corp",
		"--org-name", "Acme Corp",
		"--relay", relayURI,
		"--group-password", "closed-org-secret",
		"--passphrase-env", "ADMIN_PASS",
	}); err != nil {
		t.Fatalf("cmdInitOrg: %v", err)
	}

	mgr, err := identity.GenerateIdentity(time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Zero()
	emp, err := identity.GenerateIdentity(time.Unix(1700000001, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	defer emp.Zero()

	writeToken := func(name string, id *identity.Identity) string {
		p := filepath.Join(dir, name)
		tok, err := identity.FormatPairingCode(id.Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return "@" + p
	}
	mgrToken := writeToken("mgr.txt", mgr)
	empToken := writeToken("emp.txt", emp)

	if err := cmdEnroll([]string{
		"--admin-key", keyPath,
		"--policy", policyPath,
		"--member", mgrToken,
		"--alias", "alice",
		"--role", "manager",
		"--passphrase-env", "ADMIN_PASS",
	}); err != nil {
		t.Fatalf("cmdEnroll mgr: %v", err)
	}
	if err := cmdEnroll([]string{
		"--admin-key", keyPath,
		"--policy", policyPath,
		"--member", empToken,
		"--alias", "bob",
		"--role", "employee",
		"--passphrase-env", "ADMIN_PASS",
	}); err != nil {
		t.Fatalf("cmdEnroll emp: %v", err)
	}
	if err := cmdAddChannel([]string{
		"--admin-key", keyPath,
		"--policy", policyPath,
		"--name", "eng",
		"--topology", "team",
		"--members", "alice,bob",
		"--passphrase-env", "ADMIN_PASS",
	}); err != nil {
		t.Fatalf("cmdAddChannel: %v", err)
	}
	if err := cmdRevoke([]string{
		"--admin-key", keyPath,
		"--policy", policyPath,
		"--target", "bob",
		"--passphrase-env", "ADMIN_PASS",
	}); err != nil {
		t.Fatalf("cmdRevoke: %v", err)
	}
	if err := cmdExportRelayConf([]string{
		"--policy", policyPath,
		"--out", relayConfPath,
	}); err != nil {
		t.Fatalf("cmdExportRelayConf: %v", err)
	}
	p, err := org.LoadAndVerifyPolicy(policyPath, nil, nil)
	if err != nil {
		t.Fatalf("LoadAndVerifyPolicy: %v", err)
	}
	if p.Version != 5 || len(p.Members) != 1 || len(p.Revoked) != 1 {
		t.Fatalf("unexpected policy state: v=%d members=%d revoked=%d", p.Version, len(p.Members), len(p.Revoked))
	}
	if err := cmdVerify([]string{"--policy", policyPath}); err != nil {
		t.Fatalf("cmdVerify: %v", err)
	}
}
