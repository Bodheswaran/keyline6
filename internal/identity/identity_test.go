package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGenerateIdentityAndNoiseBinding(t *testing.T) {
	now := time.Unix(1790000000, 0).UTC()
	id, err := GenerateIdentity(now)
	if err != nil {
		t.Fatalf("GenerateIdentity failed: %v", err)
	}
	defer id.Zero()

	if len(id.Ed25519Pub) != ed25519.PublicKeySize {
		t.Fatalf("unexpected ed25519 pub size: %d", len(id.Ed25519Pub))
	}
	if len(id.IPv6) != net.IPv6len || id.IPv6[0]&0xFE != 0x02 {
		t.Fatalf("derived IPv6 %v is not in 200::/7", id.IPv6)
	}

	bundle := id.Public()
	if err := VerifyNoiseBinding(bundle); err != nil {
		t.Fatalf("VerifyNoiseBinding failed on valid bundle: %v", err)
	}

	// Tamper with X25519 key -> must fail binding verification.
	tampered := bundle
	tampered.X25519Pub[0] ^= 0xFF
	if err := VerifyNoiseBinding(tampered); !errors.Is(err, ErrInvalidBindingSig) {
		t.Fatalf("expected ErrInvalidBindingSig on tampered x25519 key, got %v", err)
	}

	// Tamper with timestamp -> must fail binding verification.
	tamperedTS := bundle
	tamperedTS.CreatedAtUnix++
	if err := VerifyNoiseBinding(tamperedTS); !errors.Is(err, ErrInvalidBindingSig) {
		t.Fatalf("expected ErrInvalidBindingSig on tampered timestamp, got %v", err)
	}

	// Zero X25519 key -> must be rejected.
	zeroX := bundle
	zeroX.X25519Pub = [32]byte{}
	if err := VerifyNoiseBinding(zeroX); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength for zero x25519 key, got %v", err)
	}
}

func TestWrapUnwrapIdentityAndZeroing(t *testing.T) {
	now := time.Unix(1790000100, 0).UTC()
	id, err := GenerateIdentity(now)
	if err != nil {
		t.Fatalf("GenerateIdentity failed: %v", err)
	}

	pass := []byte("correct-horse-battery-staple-42")
	blob, err := WrapIdentity(id, pass)
	if err != nil {
		t.Fatalf("WrapIdentity failed: %v", err)
	}

	// Wrong passphrase must fail.
	if _, err := UnwrapIdentity(blob, []byte("wrong-passphrase")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed, got %v", err)
	}

	// Empty passphrase must fail.
	if _, err := UnwrapIdentity(blob, nil); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("expected ErrEmptyPassphrase, got %v", err)
	}

	// Correct passphrase restores identical keys and IPv6.
	restored, err := UnwrapIdentity(blob, pass)
	if err != nil {
		t.Fatalf("UnwrapIdentity failed: %v", err)
	}
	defer restored.Zero()

	if !bytes.Equal(id.Ed25519Pub, restored.Ed25519Pub) {
		t.Fatalf("restored Ed25519Pub mismatch")
	}
	if !bytes.Equal(id.Ed25519Priv, restored.Ed25519Priv) {
		t.Fatalf("restored Ed25519Priv mismatch")
	}
	if id.X25519Priv != restored.X25519Priv || id.X25519Pub != restored.X25519Pub {
		t.Fatalf("restored X25519 keypair mismatch")
	}
	if !id.IPv6.Equal(restored.IPv6) {
		t.Fatalf("restored IPv6 mismatch: %v != %v", id.IPv6, restored.IPv6)
	}

	// Verify Zero() wipes private key buffers.
	id.Zero()
	if !isAllZero(id.Ed25519Priv) || !isAllZero(id.X25519Priv[:]) {
		t.Fatalf("Identity.Zero did not clear private key buffers")
	}
}

func TestKeyStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root.key")

	id, err := GenerateIdentity(time.Unix(1790000200, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateIdentity failed: %v", err)
	}
	defer id.Zero()

	pass := []byte("keystore-secret-passphrase")
	blob, err := WrapIdentity(id, pass)
	if err != nil {
		t.Fatalf("WrapIdentity failed: %v", err)
	}

	// Test FileKeyStore explicitly.
	fStore := &FileKeyStore{Path: path}
	if err := fStore.Save(blob); err != nil {
		t.Fatalf("FileKeyStore.Save failed: %v", err)
	}
	loaded, err := fStore.Load()
	if err != nil {
		t.Fatalf("FileKeyStore.Load failed: %v", err)
	}
	if !bytes.Equal(blob, loaded) {
		t.Fatalf("FileKeyStore round-trip mismatch")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat failed: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 file mode, got %o", info.Mode().Perm())
		}
	}

	// Test platform AutoKeyStore (Windows DPAPI / Linux Secret Service or 0600 fallback).
	autoPath := filepath.Join(dir, "auto.key")
	pStore := AutoKeyStore("keyline6-test", "unit-test", autoPath)
	if err := pStore.Save(blob); err != nil {
		t.Fatalf("AutoKeyStore(%s).Save failed: %v", pStore.Backend(), err)
	}
	pLoaded, err := pStore.Load()
	if err != nil {
		t.Fatalf("AutoKeyStore(%s).Load failed: %v", pStore.Backend(), err)
	}
	if !bytes.Equal(blob, pLoaded) {
		t.Fatalf("AutoKeyStore(%s) round-trip mismatch", pStore.Backend())
	}
	if err := pStore.Delete(); err != nil {
		t.Fatalf("AutoKeyStore(%s).Delete failed: %v", pStore.Backend(), err)
	}
}

func TestPairingURIAndQR(t *testing.T) {
	id, err := GenerateIdentity(time.Unix(1790000300, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateIdentity failed: %v", err)
	}
	defer id.Zero()

	uri, err := FormatPairingURI(id.Public())
	if err != nil {
		t.Fatalf("FormatPairingURI failed: %v", err)
	}
	parsed, err := ParsePairingURI(uri)
	if err != nil {
		t.Fatalf("ParsePairingURI failed: %v", err)
	}
	if !bytes.Equal(parsed.Ed25519Pub, id.Ed25519Pub) || parsed.X25519Pub != id.X25519Pub {
		t.Fatalf("parsed pairing bundle mismatch")
	}

	// Tampered URI must fail verification.
	if _, err := ParsePairingURI(uri + "00"); err == nil {
		t.Fatalf("expected error on tampered pairing URI")
	}

	// Compact kl6: code & wrapped multiline paste must verify cleanly.
	code, err := FormatPairingCode(id.Public())
	if err != nil {
		t.Fatalf("FormatPairingCode failed: %v", err)
	}
	wrapped := code[:40] + "\n  " + code[40:100] + "\r\n" + code[100:]
	parsedCompact, err := ParsePairingURI(wrapped)
	if err != nil {
		t.Fatalf("ParsePairingURI(compact wrapped) failed: %v", err)
	}
	if !bytes.Equal(parsedCompact.Ed25519Pub, id.Ed25519Pub) || parsedCompact.X25519Pub != id.X25519Pub {
		t.Fatalf("compact pairing code bundle mismatch")
	}
	if _, err := ParsePairingURI(code[:len(code)-4] + "AAAA"); err == nil {
		t.Fatalf("expected error on tampered compact pairing code")
	}

	qrASCII, err := RenderPairingQR(uri, true)
	if err != nil {
		t.Fatalf("RenderPairingQR ASCII failed: %v", err)
	}
	if !strings.Contains(qrASCII, "##") {
		t.Fatalf("expected ASCII QR blocks")
	}
	qrUTF8, err := RenderPairingQR(uri, false)
	if err != nil {
		t.Fatalf("RenderPairingQR UTF8 failed: %v", err)
	}
	if !strings.Contains(qrUTF8, "██") {
		t.Fatalf("expected UTF8 QR blocks")
	}

	fp := Fingerprint(id.Ed25519Pub)
	if len(strings.Split(fp, "-")) != 16 {
		t.Fatalf("unexpected fingerprint format: %s", fp)
	}
}

func TestTrustStorePairAuthorizeRevokeAndRotate(t *testing.T) {
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.json")

	alice, err := GenerateIdentity(time.Unix(1790000400, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateIdentity alice failed: %v", err)
	}
	defer alice.Zero()

	bob, err := GenerateIdentity(time.Unix(1790000405, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateIdentity bob failed: %v", err)
	}
	defer bob.Zero()

	store, err := NewTrustStore(trustPath)
	if err != nil {
		t.Fatalf("NewTrustStore failed: %v", err)
	}

	// Unpaired peer must be denied.
	if _, err := store.Authorize(alice.Ed25519Pub, alice.X25519Pub); !errors.Is(err, ErrPeerNotAllowed) {
		t.Fatalf("expected ErrPeerNotAllowed, got %v", err)
	}

	// Pair Alice.
	rec, err := store.Pair(alice.Public(), "alice", time.Unix(1790000410, 0).UTC())
	if err != nil {
		t.Fatalf("Pair failed: %v", err)
	}
	if rec.IPv6 != alice.IPv6.String() {
		t.Fatalf("unexpected stored IPv6: %s != %s", rec.IPv6, alice.IPv6)
	}

	// Valid Authorize passes.
	if _, err := store.Authorize(alice.Ed25519Pub, alice.X25519Pub); err != nil {
		t.Fatalf("Authorize failed: %v", err)
	}

	// Matching Ed25519 with wrong X25519 static key must fail.
	if _, err := store.Authorize(alice.Ed25519Pub, bob.X25519Pub); !errors.Is(err, ErrPeerKeyMismatch) {
		t.Fatalf("expected ErrPeerKeyMismatch, got %v", err)
	}

	// Rotation requires explicit interactive confirmation.
	if _, _, err := RotateIdentity(alice, nil, time.Unix(1790000500, 0).UTC()); !errors.Is(err, ErrRotationNotConfirmed) {
		t.Fatalf("expected ErrRotationNotConfirmed with nil confirm, got %v", err)
	}
	if _, _, err := RotateIdentity(alice, func(string) (bool, error) { return false, nil }, time.Unix(1790000500, 0).UTC()); !errors.Is(err, ErrRotationNotConfirmed) {
		t.Fatalf("expected ErrRotationNotConfirmed when user declines, got %v", err)
	}

	aliceNew, proof, err := RotateIdentity(alice, func(prompt string) (bool, error) {
		if !strings.Contains(prompt, ShortFingerprint(alice.Ed25519Pub)) {
			t.Fatalf("confirmation prompt missing fingerprint: %s", prompt)
		}
		return true, nil
	}, time.Unix(1790000500, 0).UTC())
	if err != nil {
		t.Fatalf("RotateIdentity failed: %v", err)
	}
	defer aliceNew.Zero()

	// Tampered rotation proof must fail.
	badProof := *proof
	badProof.CrossSig[0] ^= 0xFF
	if _, err := store.ApplyRotation(&badProof, time.Unix(1790000505, 0).UTC()); !errors.Is(err, ErrInvalidRotationSig) {
		t.Fatalf("expected ErrInvalidRotationSig, got %v", err)
	}

	// Valid rotation tombstones old key and promotes new key with alias preserved.
	rotatedRec, err := store.ApplyRotation(proof, time.Unix(1790000505, 0).UTC())
	if err != nil {
		t.Fatalf("ApplyRotation failed: %v", err)
	}
	if rotatedRec.Alias != "alice" {
		t.Fatalf("expected alias 'alice' preserved, got %q", rotatedRec.Alias)
	}
	if !store.IsRevoked(alice.Ed25519Pub) {
		t.Fatalf("expected old key to be tombstoned after rotation")
	}
	if _, err := store.Authorize(alice.Ed25519Pub, alice.X25519Pub); !errors.Is(err, ErrPeerRevoked) {
		t.Fatalf("expected ErrPeerRevoked for rotated old key, got %v", err)
	}
	if _, err := store.Authorize(aliceNew.Ed25519Pub, aliceNew.X25519Pub); err != nil {
		t.Fatalf("Authorize failed for new rotated key: %v", err)
	}

	// Explicit /revoke permanently tombstones aliceNew and prevents re-pairing.
	if err := store.Revoke(aliceNew.Ed25519Pub, "device compromised", time.Unix(1790000600, 0).UTC()); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if _, err := store.Pair(aliceNew.Public(), "alice-again", time.Unix(1790000605, 0).UTC()); !errors.Is(err, ErrPeerRevoked) {
		t.Fatalf("expected ErrPeerRevoked on re-pair of revoked key, got %v", err)
	}

	// Reload from disk and verify tombstone & allow-list persistence.
	reloaded, err := NewTrustStore(trustPath)
	if err != nil {
		t.Fatalf("NewTrustStore reload failed: %v", err)
	}
	if !reloaded.IsRevoked(aliceNew.Ed25519Pub) {
		t.Fatalf("revoked tombstone not persisted on reload")
	}
	if len(reloaded.ListAllowed()) != 0 {
		t.Fatalf("expected 0 allowed peers after revocation, got %d", len(reloaded.ListAllowed()))
	}
}

func TestTrustStoreConcurrency(t *testing.T) {
	store, err := NewTrustStore("")
	if err != nil {
		t.Fatalf("NewTrustStore failed: %v", err)
	}

	peer, err := GenerateIdentity(time.Unix(1790000700, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateIdentity failed: %v", err)
	}
	defer peer.Zero()

	if _, err := store.Pair(peer.Public(), "concurrent", time.Unix(1790000701, 0).UTC()); err != nil {
		t.Fatalf("Pair failed: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				_, _ = store.Authorize(peer.Ed25519Pub, peer.X25519Pub)
				_ = store.ListAllowed()
				_, _ = store.LookupByIPv6(peer.IPv6)
			}
		}()
	}
	wg.Wait()
}
