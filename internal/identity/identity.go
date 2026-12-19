// Package identity manages KeyLine6 cryptographic identities, domain-separated
// X25519 binding and key-rotation signatures, passphrase-wrapped key storage,
// OOB pairing, and peer trust/revocation lists.
package identity

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
)

const (
	// NoiseBindingDomain is the domain separation prefix for binding an Ed25519
	// root identity to its Noise_IK X25519 static key.
	NoiseBindingDomain = "p2pchat-noise-binding-v1"

	// KeyRotateDomain is the domain separation prefix for cross-signing a key
	// rotation from an old Ed25519 root key to a new Ed25519/X25519 identity.
	KeyRotateDomain = "p2pchat-key-rotate-v1"
)

var (
	ErrInvalidKeyLength     = errors.New("identity: invalid key length")
	ErrInvalidTimestamp     = errors.New("identity: timestamp must be positive")
	ErrInvalidBindingSig    = errors.New("identity: invalid noise binding signature")
	ErrInvalidRotationSig   = errors.New("identity: invalid key rotation signature")
	ErrRotationNotConfirmed = errors.New("identity: key rotation requires explicit user confirmation")
	ErrSameRotationKey      = errors.New("identity: rotation target key must differ from current key")
	ErrInvalidDerivedIPv6   = errors.New("identity: derived IPv6 address outside 200::/7")
)

// ConfirmFunc asks the user to confirm a sensitive operation such as /rotate.
type ConfirmFunc func(prompt string) (bool, error)

// PublicBundle holds the public identity material advertised during /pair and
// Noise_IK authentication.
type PublicBundle struct {
	Ed25519Pub    ed25519.PublicKey
	X25519Pub     [32]byte
	CreatedAtUnix int64
	BindingSig    [ed25519.SignatureSize]byte
}

// Identity holds the unlocked local root Ed25519 keypair, the dedicated
// X25519 Noise_IK static keypair, and their signed binding bundle.
type Identity struct {
	Ed25519Priv   ed25519.PrivateKey
	Ed25519Pub    ed25519.PublicKey
	X25519Priv    [32]byte
	X25519Pub     [32]byte
	CreatedAtUnix int64
	BindingSig    [ed25519.SignatureSize]byte
	IPv6          net.IP
}

// RotationProof attests that an old Ed25519 root key authorized rotation to a
// new PublicBundle using the domain-separated KeyRotateDomain transcript.
type RotationProof struct {
	OldEd25519Pub ed25519.PublicKey
	NewBundle     PublicBundle
	RotatedAtUnix int64
	CrossSig      [ed25519.SignatureSize]byte
}

// GenerateIdentity creates a new Ed25519 root keypair, derives its 200::/7
// Yggdrasil IPv6 address, generates an X25519 Noise_IK static keypair, and signs
// the domain-separated binding transcript.
func GenerateIdentity(now time.Time) (*Identity, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	createdAt := now.Unix()
	if createdAt <= 0 {
		return nil, ErrInvalidTimestamp
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		ZeroBytes(priv)
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	defer ZeroBytes(xKey.Bytes())

	var xPriv, xPub [32]byte
	copy(xPriv[:], xKey.Bytes())
	copy(xPub[:], xKey.PublicKey().Bytes())

	return buildIdentity(priv, pub, xPriv, xPub, createdAt)
}

func buildIdentity(
	edPriv ed25519.PrivateKey,
	edPub ed25519.PublicKey,
	xPriv [32]byte,
	xPub [32]byte,
	createdAt int64,
) (*Identity, error) {
	if len(edPriv) != ed25519.PrivateKeySize || len(edPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidKeyLength
	}
	if createdAt <= 0 {
		return nil, ErrInvalidTimestamp
	}
	if _, err := ecdh.X25519().NewPublicKey(xPub[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeyLength, err)
	}
	ip, err := DeriveIPv6(edPub)
	if err != nil {
		return nil, err
	}

	transcript, err := BindingTranscript(edPub, xPub, createdAt)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(edPriv, transcript)

	id := &Identity{
		Ed25519Priv:   append(ed25519.PrivateKey(nil), edPriv...),
		Ed25519Pub:    append(ed25519.PublicKey(nil), edPub...),
		X25519Priv:    xPriv,
		X25519Pub:     xPub,
		CreatedAtUnix: createdAt,
		IPv6:          ip,
	}
	copy(id.BindingSig[:], sig)
	return id, nil
}

func reconstructIdentity(
	edPriv ed25519.PrivateKey,
	edPub ed25519.PublicKey,
	xPriv [32]byte,
	createdAt int64,
	sig [ed25519.SignatureSize]byte,
	ip net.IP,
) (*Identity, error) {
	xKey, err := ecdh.X25519().NewPrivateKey(xPriv[:])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid stored x25519 private key: %v", ErrInvalidKeyLength, err)
	}
	var xPub [32]byte
	copy(xPub[:], xKey.PublicKey().Bytes())

	id := &Identity{
		Ed25519Priv:   append(ed25519.PrivateKey(nil), edPriv...),
		Ed25519Pub:    append(ed25519.PublicKey(nil), edPub...),
		X25519Priv:    xPriv,
		X25519Pub:     xPub,
		CreatedAtUnix: createdAt,
		BindingSig:    sig,
		IPv6:          ip,
	}
	return id, nil
}

// Public returns the shareable public bundle for this identity.
func (id *Identity) Public() PublicBundle {
	return PublicBundle{
		Ed25519Pub:    append(ed25519.PublicKey(nil), id.Ed25519Pub...),
		X25519Pub:     id.X25519Pub,
		CreatedAtUnix: id.CreatedAtUnix,
		BindingSig:    id.BindingSig,
	}
}

// Zero wipes all private key material held in memory.
func (id *Identity) Zero() {
	if id == nil {
		return
	}
	ZeroBytes(id.Ed25519Priv)
	ZeroBytes(id.X25519Priv[:])
}

// ZeroBytes overwrites b with zeros.
func ZeroBytes(b []byte) {
	clear(b)
}

// DeriveIPv6 computes the Yggdrasil 200::/7 IPv6 address from an Ed25519 public key.
func DeriveIPv6(edPub ed25519.PublicKey) (net.IP, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidKeyLength
	}
	addr := address.AddrForKey(edPub)
	if addr == nil || !addr.IsValid() {
		return nil, ErrInvalidDerivedIPv6
	}
	ip := make(net.IP, net.IPv6len)
	copy(ip, addr[:])
	// Verify 200::/7 prefix explicitly (0x02 or 0x03 in first byte).
	if ip[0]&0xFE != 0x02 {
		return nil, ErrInvalidDerivedIPv6
	}
	return ip, nil
}

// BindingTranscript constructs the exact signed transcript:
// "p2pchat-noise-binding-v1" || ed25519_pub || x25519_pub || created_at_unix.
func BindingTranscript(edPub ed25519.PublicKey, xPub [32]byte, createdAtUnix int64) ([]byte, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidKeyLength
	}
	if createdAtUnix <= 0 {
		return nil, ErrInvalidTimestamp
	}
	buf := make([]byte, 0, len(NoiseBindingDomain)+ed25519.PublicKeySize+32+8)
	buf = append(buf, NoiseBindingDomain...)
	buf = append(buf, edPub...)
	buf = append(buf, xPub[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(createdAtUnix))
	return buf, nil
}

// VerifyNoiseBinding checks that b has valid key material and a valid Ed25519
// signature over the NoiseBindingDomain transcript.
func VerifyNoiseBinding(b PublicBundle) error {
	if len(b.Ed25519Pub) != ed25519.PublicKeySize {
		return ErrInvalidKeyLength
	}
	if _, err := ecdh.X25519().NewPublicKey(b.X25519Pub[:]); err != nil {
		return fmt.Errorf("%w: invalid x25519 public key: %v", ErrInvalidKeyLength, err)
	}
	if isAllZero(b.X25519Pub[:]) {
		return fmt.Errorf("%w: zero x25519 public key", ErrInvalidKeyLength)
	}
	transcript, err := BindingTranscript(b.Ed25519Pub, b.X25519Pub, b.CreatedAtUnix)
	if err != nil {
		return err
	}
	if !ed25519.Verify(b.Ed25519Pub, transcript, b.BindingSig[:]) {
		return ErrInvalidBindingSig
	}
	return nil
}

// RotationTranscript constructs the cross-signature transcript:
// "p2pchat-key-rotate-v1" || old_ed25519_pub || new_ed25519_pub || new_x25519_pub || rotated_at_unix.
func RotationTranscript(
	oldEdPub ed25519.PublicKey,
	newEdPub ed25519.PublicKey,
	newXPub [32]byte,
	rotatedAtUnix int64,
) ([]byte, error) {
	if len(oldEdPub) != ed25519.PublicKeySize || len(newEdPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidKeyLength
	}
	if bytes.Equal(oldEdPub, newEdPub) {
		return nil, ErrSameRotationKey
	}
	if rotatedAtUnix <= 0 {
		return nil, ErrInvalidTimestamp
	}
	buf := make([]byte, 0, len(KeyRotateDomain)+ed25519.PublicKeySize*2+32+8)
	buf = append(buf, KeyRotateDomain...)
	buf = append(buf, oldEdPub...)
	buf = append(buf, newEdPub...)
	buf = append(buf, newXPub[:]...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(rotatedAtUnix))
	return buf, nil
}

// RotateIdentity generates a replacement Identity and a signed RotationProof
// after obtaining mandatory interactive confirmation from confirm.
func RotateIdentity(current *Identity, confirm ConfirmFunc, now time.Time) (*Identity, *RotationProof, error) {
	if current == nil || len(current.Ed25519Priv) != ed25519.PrivateKeySize || len(current.Ed25519Pub) != ed25519.PublicKeySize {
		return nil, nil, ErrInvalidKeyLength
	}
	if confirm == nil {
		return nil, nil, ErrRotationNotConfirmed
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	prompt := fmt.Sprintf(
		"Confirm permanent root key rotation from %s (Yggdrasil %s)? Peers must accept the signed rotation proof.",
		ShortFingerprint(current.Ed25519Pub),
		current.IPv6.String(),
	)
	ok, err := confirm(prompt)
	if err != nil {
		return nil, nil, fmt.Errorf("rotation confirmation failed: %w", err)
	}
	if !ok {
		return nil, nil, ErrRotationNotConfirmed
	}

	next, err := GenerateIdentity(now)
	if err != nil {
		return nil, nil, err
	}
	transcript, err := RotationTranscript(current.Ed25519Pub, next.Ed25519Pub, next.X25519Pub, next.CreatedAtUnix)
	if err != nil {
		next.Zero()
		return nil, nil, err
	}
	crossSig := ed25519.Sign(current.Ed25519Priv, transcript)

	proof := &RotationProof{
		OldEd25519Pub: append(ed25519.PublicKey(nil), current.Ed25519Pub...),
		NewBundle:     next.Public(),
		RotatedAtUnix: next.CreatedAtUnix,
	}
	copy(proof.CrossSig[:], crossSig)
	return next, proof, nil
}

// VerifyRotationProof verifies both the new identity's Noise binding and the
// old root key's domain-separated cross-signature.
func VerifyRotationProof(proof *RotationProof) error {
	if proof == nil {
		return ErrInvalidRotationSig
	}
	if err := VerifyNoiseBinding(proof.NewBundle); err != nil {
		return err
	}
	transcript, err := RotationTranscript(
		proof.OldEd25519Pub,
		proof.NewBundle.Ed25519Pub,
		proof.NewBundle.X25519Pub,
		proof.RotatedAtUnix,
	)
	if err != nil {
		return err
	}
	if !ed25519.Verify(proof.OldEd25519Pub, transcript, proof.CrossSig[:]) {
		return ErrInvalidRotationSig
	}
	return nil
}

// Fingerprint returns a grouped uppercase SHA-256 fingerprint for OOB checks.
func Fingerprint(edPub ed25519.PublicKey) string {
	sum := sha256.Sum256(edPub)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts [16]string
	for i := range 16 {
		parts[i] = h[i*4 : (i+1)*4]
	}
	return strings.Join(parts[:], "-")
}

// ShortFingerprint returns the first 16 hex characters of the SHA-256
// fingerprint for compact display.
func ShortFingerprint(edPub ed25519.PublicKey) string {
	sum := sha256.Sum256(edPub)
	return strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
