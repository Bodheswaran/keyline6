package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	WireMagic   byte = 'K' // 0x4B
	WireVersion byte = 0x02 // v2: Hybrid Post-Quantum Noise_IK (X25519 + ML-KEM-768)

	// MaxWireFrameSize is the hard single-datagram upper bound enforced by Rules.md.
	MaxWireFrameSize = 4096

	// AEADTagSize is the ChaCha20-Poly1305 authentication tag length.
	AEADTagSize = 16

	// TransportHeaderSize: Magic(1) + Ver(1) + Type(1) + Flags(1) + SessionID(4) + Nonce(8).
	TransportHeaderSize = 16

	// HandshakeInitHeaderSize: Magic(1) + Ver(1) + Type(1) + Flags(1) + SessionID(4) + Cookie(16) + NoiseLen(2).
	HandshakeInitHeaderSize = 26

	// HandshakeRespHeaderSize: Magic(1) + Ver(1) + Type(1) + Flags(1) + SenderSessionID(4) + PeerSessionID(4) + NoiseLen(2).
	HandshakeRespHeaderSize = 14

	// CookieReplyHeaderSize: Magic(1) + Ver(1) + Type(1) + Flags(1) + PeerSessionID(4) + Cookie(16).
	CookieReplyHeaderSize = 24

	// InnerPlaintextPrefixSize is the 2-byte plaintext length header inside encrypted payloads.
	InnerPlaintextPrefixSize = 2

	// MaxTransportPlaintextSize is the maximum application payload fitting inside a 4096 B bucket:
	// 4096 - TransportHeaderSize(16) - AEADTagSize(16) - InnerPlaintextPrefixSize(2) = 4062.
	MaxTransportPlaintextSize = MaxWireFrameSize - TransportHeaderSize - AEADTagSize - InnerPlaintextPrefixSize
)

// PacketType identifies the KeyLine6 wire datagram kind.
type PacketType byte

const (
	PacketHandshakeInit PacketType = 0x01
	PacketHandshakeResp PacketType = 0x02
	PacketCookieReply   PacketType = 0x03
	PacketTransport     PacketType = 0x04
)

// FixedBuckets defines the only wire datagram sizes permitted on the wire.
var FixedBuckets = [3]int{256, 1024, 4096}

var (
	ErrInvalidFrame     = errors.New("protocol: invalid wire frame")
	ErrMessageTooLarge  = errors.New("protocol: payload exceeds single-datagram bucket or MTU limit")
	ErrInvalidPadding   = errors.New("protocol: invalid padded plaintext framing")
)

// SelectBucket returns the smallest fixed bucket (256, 1024, 4096) that holds
// requiredWireBytes and does not exceed min(MaxWireFrameSize, mtu).
func SelectBucket(requiredWireBytes, mtu int) (int, error) {
	limit := MaxWireFrameSize
	if mtu > 0 && mtu < limit {
		limit = mtu
	}
	if requiredWireBytes > limit {
		return 0, fmt.Errorf("%w: need %d bytes, limit %d", ErrMessageTooLarge, requiredWireBytes, limit)
	}
	for _, b := range FixedBuckets {
		if requiredWireBytes <= b && b <= limit {
			return b, nil
		}
	}
	return 0, fmt.Errorf("%w: no fixed bucket <= %d holds %d bytes", ErrMessageTooLarge, limit, requiredWireBytes)
}

// ValidateWireSize verifies that wireLen is a permitted fixed bucket within MTU.
func ValidateWireSize(wireLen, mtu int) error {
	limit := MaxWireFrameSize
	if mtu > 0 && mtu < limit {
		limit = mtu
	}
	if wireLen > limit {
		return fmt.Errorf("%w: frame %d exceeds limit %d", ErrMessageTooLarge, wireLen, limit)
	}
	for _, b := range FixedBuckets {
		if wireLen == b {
			return nil
		}
	}
	return fmt.Errorf("%w: non-bucket wire size %d", ErrInvalidFrame, wireLen)
}

// PadPlaintext packs msg into a fixed-size plaintext block of length targetPlainLen
// (`2 + len(msg) + randomPad`), which when encrypted with 16B AEAD + 16B header
// equals the exact fixed wire bucket.
func PadPlaintext(msg []byte, targetPlainLen int) ([]byte, error) {
	if targetPlainLen < InnerPlaintextPrefixSize+len(msg) || len(msg) > 0xFFFF {
		return nil, ErrMessageTooLarge
	}
	out := make([]byte, targetPlainLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(msg)))
	copy(out[2:2+len(msg)], msg)
	pad := out[2+len(msg):]
	if len(pad) > 0 {
		if _, err := rand.Read(pad); err != nil {
			return nil, fmt.Errorf("pad random bytes: %w", err)
		}
	}
	return out, nil
}

// UnpadPlaintext extracts the exact plaintext message from an AEAD-decrypted
// padded block.
func UnpadPlaintext(block []byte) ([]byte, error) {
	if len(block) < InnerPlaintextPrefixSize {
		return nil, ErrInvalidPadding
	}
	msgLen := int(binary.BigEndian.Uint16(block[0:2]))
	if InnerPlaintextPrefixSize+msgLen > len(block) {
		return nil, ErrInvalidPadding
	}
	out := make([]byte, msgLen)
	copy(out, block[2:2+msgLen])
	return out, nil
}

// HandshakeInitFrame is the parsed PacketHandshakeInit datagram.
type HandshakeInitFrame struct {
	Flags        byte
	SessionID    uint32
	Cookie       [CookieSize]byte
	NoiseMessage []byte
}

// EncodeHandshakeInit serializes and bucket-pads a PacketHandshakeInit datagram.
func EncodeHandshakeInit(f HandshakeInitFrame, mtu int) ([]byte, error) {
	if len(f.NoiseMessage) > 0xFFFF {
		return nil, ErrMessageTooLarge
	}
	req := HandshakeInitHeaderSize + len(f.NoiseMessage)
	bucket, err := SelectBucket(req, mtu)
	if err != nil {
		return nil, err
	}
	out := make([]byte, bucket)
	out[0] = WireMagic
	out[1] = WireVersion
	out[2] = byte(PacketHandshakeInit)
	out[3] = f.Flags
	binary.BigEndian.PutUint32(out[4:8], f.SessionID)
	copy(out[8:24], f.Cookie[:])
	binary.BigEndian.PutUint16(out[24:26], uint16(len(f.NoiseMessage)))
	copy(out[26:], f.NoiseMessage)
	return out, nil
}

// HandshakeRespFrame is the parsed PacketHandshakeResp datagram.
type HandshakeRespFrame struct {
	Flags           byte
	SenderSessionID uint32
	PeerSessionID   uint32
	NoiseMessage    []byte
}

// EncodeHandshakeResp serializes and bucket-pads a PacketHandshakeResp datagram.
func EncodeHandshakeResp(f HandshakeRespFrame, mtu int) ([]byte, error) {
	if len(f.NoiseMessage) > 0xFFFF {
		return nil, ErrMessageTooLarge
	}
	req := HandshakeRespHeaderSize + len(f.NoiseMessage)
	bucket, err := SelectBucket(req, mtu)
	if err != nil {
		return nil, err
	}
	out := make([]byte, bucket)
	out[0] = WireMagic
	out[1] = WireVersion
	out[2] = byte(PacketHandshakeResp)
	out[3] = f.Flags
	binary.BigEndian.PutUint32(out[4:8], f.SenderSessionID)
	binary.BigEndian.PutUint32(out[8:12], f.PeerSessionID)
	binary.BigEndian.PutUint16(out[12:14], uint16(len(f.NoiseMessage)))
	copy(out[14:], f.NoiseMessage)
	return out, nil
}

// CookieReplyFrame is the parsed PacketCookieReply datagram.
type CookieReplyFrame struct {
	Flags         byte
	PeerSessionID uint32
	Cookie        [CookieSize]byte
}

// EncodeCookieReply serializes and bucket-pads a PacketCookieReply datagram.
func EncodeCookieReply(f CookieReplyFrame, mtu int) ([]byte, error) {
	bucket, err := SelectBucket(CookieReplyHeaderSize, mtu)
	if err != nil {
		return nil, err
	}
	out := make([]byte, bucket)
	out[0] = WireMagic
	out[1] = WireVersion
	out[2] = byte(PacketCookieReply)
	out[3] = f.Flags
	binary.BigEndian.PutUint32(out[4:8], f.PeerSessionID)
	copy(out[8:24], f.Cookie[:])
	return out, nil
}

// TransportHeader is the 16-byte authenticated header of a PacketTransport datagram.
type TransportHeader struct {
	Flags     byte
	SessionID uint32
	Nonce     uint64
}

// EncodeTransportHeader writes the 16-byte transport header (used as Noise AEAD AD).
func EncodeTransportHeader(h TransportHeader) [TransportHeaderSize]byte {
	var hdr [TransportHeaderSize]byte
	hdr[0] = WireMagic
	hdr[1] = WireVersion
	hdr[2] = byte(PacketTransport)
	hdr[3] = h.Flags
	binary.BigEndian.PutUint32(hdr[4:8], h.SessionID)
	binary.BigEndian.PutUint64(hdr[8:16], h.Nonce)
	return hdr
}

// DecodePacketType validates the common wire preamble, bucket size, and returns
// the PacketType.
func DecodePacketType(pkt []byte, mtu int) (PacketType, error) {
	if err := ValidateWireSize(len(pkt), mtu); err != nil {
		return 0, err
	}
	if pkt[0] != WireMagic || pkt[1] != WireVersion {
		return 0, fmt.Errorf("%w: bad magic or version", ErrInvalidFrame)
	}
	pt := PacketType(pkt[2])
	switch pt {
	case PacketHandshakeInit, PacketHandshakeResp, PacketCookieReply, PacketTransport:
		return pt, nil
	default:
		return 0, fmt.Errorf("%w: unknown packet type 0x%02x", ErrInvalidFrame, pkt[2])
	}
}

// DecodeHandshakeInit parses a validated PacketHandshakeInit frame.
func DecodeHandshakeInit(pkt []byte) (HandshakeInitFrame, error) {
	if len(pkt) < HandshakeInitHeaderSize || PacketType(pkt[2]) != PacketHandshakeInit {
		return HandshakeInitFrame{}, ErrInvalidFrame
	}
	nLen := int(binary.BigEndian.Uint16(pkt[24:26]))
	if nLen == 0 || HandshakeInitHeaderSize+nLen > len(pkt) {
		return HandshakeInitFrame{}, fmt.Errorf("%w: invalid noise init length %d", ErrInvalidFrame, nLen)
	}
	var f HandshakeInitFrame
	f.Flags = pkt[3]
	f.SessionID = binary.BigEndian.Uint32(pkt[4:8])
	copy(f.Cookie[:], pkt[8:24])
	f.NoiseMessage = make([]byte, nLen)
	copy(f.NoiseMessage, pkt[26:26+nLen])
	return f, nil
}

// DecodeHandshakeResp parses a validated PacketHandshakeResp frame.
func DecodeHandshakeResp(pkt []byte) (HandshakeRespFrame, error) {
	if len(pkt) < HandshakeRespHeaderSize || PacketType(pkt[2]) != PacketHandshakeResp {
		return HandshakeRespFrame{}, ErrInvalidFrame
	}
	nLen := int(binary.BigEndian.Uint16(pkt[12:14]))
	if nLen == 0 || HandshakeRespHeaderSize+nLen > len(pkt) {
		return HandshakeRespFrame{}, fmt.Errorf("%w: invalid noise resp length %d", ErrInvalidFrame, nLen)
	}
	f := HandshakeRespFrame{
		Flags:           pkt[3],
		SenderSessionID: binary.BigEndian.Uint32(pkt[4:8]),
		PeerSessionID:   binary.BigEndian.Uint32(pkt[8:12]),
		NoiseMessage:    make([]byte, nLen),
	}
	copy(f.NoiseMessage, pkt[14:14+nLen])
	return f, nil
}

// DecodeCookieReply parses a validated PacketCookieReply frame.
func DecodeCookieReply(pkt []byte) (CookieReplyFrame, error) {
	if len(pkt) < CookieReplyHeaderSize || PacketType(pkt[2]) != PacketCookieReply {
		return CookieReplyFrame{}, ErrInvalidFrame
	}
	var f CookieReplyFrame
	f.Flags = pkt[3]
	f.PeerSessionID = binary.BigEndian.Uint32(pkt[4:8])
	copy(f.Cookie[:], pkt[8:24])
	return f, nil
}

// DecodeTransport parses a validated PacketTransport frame into its header
// (16 B AD) and ciphertext slice.
func DecodeTransport(pkt []byte) (TransportHeader, []byte, []byte, error) {
	if len(pkt) < TransportHeaderSize+AEADTagSize+InnerPlaintextPrefixSize || PacketType(pkt[2]) != PacketTransport {
		return TransportHeader{}, nil, nil, ErrInvalidFrame
	}
	hdr := TransportHeader{
		Flags:     pkt[3],
		SessionID: binary.BigEndian.Uint32(pkt[4:8]),
		Nonce:     binary.BigEndian.Uint64(pkt[8:16]),
	}
	return hdr, pkt[:TransportHeaderSize], pkt[TransportHeaderSize:], nil
}
