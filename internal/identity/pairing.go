package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	// CompactPairingPrefix marks compact base64url-encoded 136-byte pairing codes.
	CompactPairingPrefix = "kl6:"
	compactBundleLen     = ed25519.PublicKeySize + 32 + 8 + ed25519.SignatureSize
)

var (
	ErrInvalidPairingURI = errors.New("identity: invalid pairing URI")
)

// FormatPairingCode encodes a verified PublicBundle into a compact,
// punctuation-free token (kl6:<base64url>) carrying the exact same Ed25519,
// X25519, timestamp, and "p2pchat-noise-binding-v1" signature as FormatPairingURI.
func FormatPairingCode(b PublicBundle) (string, error) {
	if err := VerifyNoiseBinding(b); err != nil {
		return "", err
	}
	raw := make([]byte, compactBundleLen)
	copy(raw[0:32], b.Ed25519Pub)
	copy(raw[32:64], b.X25519Pub[:])
	binary.BigEndian.PutUint64(raw[64:72], uint64(b.CreatedAtUnix))
	copy(raw[72:136], b.BindingSig[:])
	return CompactPairingPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// FormatPairingURI encodes a verified PublicBundle into an OOB pairing URI.
func FormatPairingURI(b PublicBundle) (string, error) {
	if err := VerifyNoiseBinding(b); err != nil {
		return "", err
	}
	u := url.URL{
		Scheme: "keyline6",
		Host:   "pair",
	}
	q := u.Query()
	q.Set("ed", hex.EncodeToString(b.Ed25519Pub))
	q.Set("x", hex.EncodeToString(b.X25519Pub[:]))
	q.Set("ts", strconv.FormatInt(b.CreatedAtUnix, 10))
	q.Set("sig", hex.EncodeToString(b.BindingSig[:]))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ParsePairingURI decodes and cryptographically verifies either a
// keyline6://pair?... URI or a compact kl6:... pairing code, stripping
// terminal line-wrap whitespace automatically.
func ParsePairingURI(raw string) (PublicBundle, error) {
	var zero PublicBundle
	cleaned := stripWhitespace(raw)
	if cleaned == "" {
		return zero, ErrInvalidPairingURI
	}
	if strings.HasPrefix(cleaned, CompactPairingPrefix) {
		return parseCompactCode(strings.TrimPrefix(cleaned, CompactPairingPrefix))
	}

	u, err := url.Parse(cleaned)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrInvalidPairingURI, err)
	}
	if u.Scheme != "keyline6" || u.Host != "pair" {
		return zero, fmt.Errorf("%w: unexpected scheme or host", ErrInvalidPairingURI)
	}
	q := u.Query()
	edBytes, err := hex.DecodeString(q.Get("ed"))
	if err != nil || len(edBytes) != ed25519.PublicKeySize {
		return zero, fmt.Errorf("%w: invalid ed25519 key", ErrInvalidPairingURI)
	}
	xBytes, err := hex.DecodeString(q.Get("x"))
	if err != nil || len(xBytes) != 32 {
		return zero, fmt.Errorf("%w: invalid x25519 key", ErrInvalidPairingURI)
	}
	ts, err := strconv.ParseInt(q.Get("ts"), 10, 64)
	if err != nil || ts <= 0 {
		return zero, fmt.Errorf("%w: invalid timestamp", ErrInvalidPairingURI)
	}
	sigBytes, err := hex.DecodeString(q.Get("sig"))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return zero, fmt.Errorf("%w: invalid signature", ErrInvalidPairingURI)
	}

	var bundle PublicBundle
	bundle.Ed25519Pub = ed25519.PublicKey(edBytes)
	copy(bundle.X25519Pub[:], xBytes)
	bundle.CreatedAtUnix = ts
	copy(bundle.BindingSig[:], sigBytes)

	if err := VerifyNoiseBinding(bundle); err != nil {
		return zero, err
	}
	return bundle, nil
}

func parseCompactCode(encoded string) (PublicBundle, error) {
	var zero PublicBundle
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != compactBundleLen {
		return zero, fmt.Errorf("%w: invalid compact pairing code", ErrInvalidPairingURI)
	}
	var bundle PublicBundle
	bundle.Ed25519Pub = append(ed25519.PublicKey(nil), raw[0:32]...)
	copy(bundle.X25519Pub[:], raw[32:64])
	bundle.CreatedAtUnix = int64(binary.BigEndian.Uint64(raw[64:72]))
	copy(bundle.BindingSig[:], raw[72:136])
	if err := VerifyNoiseBinding(bundle); err != nil {
		return zero, err
	}
	return bundle, nil
}

func stripWhitespace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, s)
}

// RenderPairingQR renders a terminal QR code for uri. When asciiOnly is true,
// it uses plain ASCII blocks suitable for legacy cmd.exe consoles.
func RenderPairingQR(uri string, asciiOnly bool) (string, error) {
	if strings.TrimSpace(uri) == "" {
		return "", ErrInvalidPairingURI
	}
	qr, err := qrcode.New(uri, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("generate qr code: %w", err)
	}
	bitmap := qr.Bitmap()
	dark := "██"
	light := "  "
	if asciiOnly {
		dark = "##"
	}

	var b strings.Builder
	for _, row := range bitmap {
		for _, cell := range row {
			if cell {
				b.WriteString(dark)
			} else {
				b.WriteString(light)
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}
