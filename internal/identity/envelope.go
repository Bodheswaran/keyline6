package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	envelopeVersion = 1
	envelopeAAD     = "keyline6-root-wrap-v1"

	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = chacha20poly1305.KeySize
	argonSaltLen        = 16

	// Plaintext layout: ed25519_seed (32) || x25519_priv (32) || created_at (8) || binding_sig (64)
	wrappedPlaintextLen = ed25519.SeedSize + 32 + 8 + ed25519.SignatureSize
)

var (
	ErrEmptyPassphrase   = errors.New("identity: passphrase cannot be empty")
	ErrInvalidEnvelope   = errors.New("identity: invalid encrypted key envelope")
	ErrDecryptionFailed  = errors.New("identity: passphrase incorrect or key blob corrupted")
)

// Envelope is the Argon2id + ChaCha20-Poly1305 encrypted root key blob stored
// inside OS key storage or a 0600 fallback file.
type Envelope struct {
	Version    uint8  `json:"version"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	MemoryKiB  uint32 `json:"memory_kib"`
	Threads    uint8  `json:"threads"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// WrapIdentity encrypts an Identity using Argon2id + ChaCha20-Poly1305.
func WrapIdentity(id *Identity, passphrase []byte) ([]byte, error) {
	if id == nil || len(id.Ed25519Priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKeyLength
	}
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}

	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate kdf salt: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate aead nonce: %w", err)
	}

	key := argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer ZeroBytes(key)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("init aead: %w", err)
	}

	plaintext := make([]byte, wrappedPlaintextLen)
	defer ZeroBytes(plaintext)

	copy(plaintext[0:32], id.Ed25519Priv.Seed())
	copy(plaintext[32:64], id.X25519Priv[:])
	binary.BigEndian.PutUint64(plaintext[64:72], uint64(id.CreatedAtUnix))
	copy(plaintext[72:136], id.BindingSig[:])

	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(envelopeAAD))
	env := Envelope{
		Version:    envelopeVersion,
		KDF:        "argon2id",
		Time:       argonTime,
		MemoryKiB:  argonMemory,
		Threads:    argonThreads,
		Salt:       salt,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}
	return json.Marshal(env)
}

// UnwrapIdentity decrypts a serialized Envelope and verifies the reconstructed
// Identity's Noise binding signature.
func UnwrapIdentity(blob []byte, passphrase []byte) (*Identity, error) {
	if len(passphrase) == 0 {
		return nil, ErrEmptyPassphrase
	}
	var env Envelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if env.Version != envelopeVersion || env.KDF != "argon2id" ||
		env.Time == 0 || env.MemoryKiB == 0 || env.Threads == 0 ||
		len(env.Salt) != argonSaltLen || len(env.Nonce) != chacha20poly1305.NonceSize {
		return nil, ErrInvalidEnvelope
	}

	key := argon2.IDKey(passphrase, env.Salt, env.Time, env.MemoryKiB, env.Threads, argonKeyLen)
	defer ZeroBytes(key)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("init aead: %w", err)
	}

	plaintext, err := aead.Open(nil, env.Nonce, env.Ciphertext, []byte(envelopeAAD))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	defer ZeroBytes(plaintext)

	if len(plaintext) != wrappedPlaintextLen {
		return nil, ErrInvalidEnvelope
	}

	edPriv := ed25519.NewKeyFromSeed(plaintext[0:32])
	defer ZeroBytes(edPriv)
	edPub := edPriv.Public().(ed25519.PublicKey)

	var xPriv [32]byte
	defer ZeroBytes(xPriv[:])
	copy(xPriv[:], plaintext[32:64])

	createdAt := int64(binary.BigEndian.Uint64(plaintext[64:72]))
	var sig [ed25519.SignatureSize]byte
	copy(sig[:], plaintext[72:136])

	ip, err := DeriveIPv6(edPub)
	if err != nil {
		return nil, err
	}

	// Derive X25519 public key from stored private scalar via stdlib crypto/ecdh
	// and verify the persisted Noise binding signature matches.
	id, err := reconstructIdentity(edPriv, edPub, xPriv, createdAt, sig, ip)
	if err != nil {
		return nil, err
	}
	if err := VerifyNoiseBinding(id.Public()); err != nil {
		id.Zero()
		return nil, err
	}
	return id, nil
}
