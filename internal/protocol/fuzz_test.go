package protocol

import (
	"net"
	"testing"
	"time"

	"keyline6/internal/identity"
)

func FuzzFrameDecode(f *testing.F) {
	f.Add(make([]byte, 256))
	f.Add(make([]byte, 1024))
	f.Add(make([]byte, 4096))
	f.Add([]byte("K\x01\x04\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		pt, err := DecodePacketType(data, MaxWireFrameSize)
		if err != nil {
			return
		}
		switch pt {
		case PacketHandshakeInit:
			_, _ = DecodeHandshakeInit(data)
		case PacketHandshakeResp:
			_, _ = DecodeHandshakeResp(data)
		case PacketCookieReply:
			_, _ = DecodeCookieReply(data)
		case PacketTransport:
			_, _, _, _ = DecodeTransport(data)
		}
		_, _ = UnpadPlaintext(data)
	})
}

func FuzzNoiseHandshakePacket(f *testing.F) {
	now := time.Unix(1790007000, 0).UTC()
	id, err := identity.GenerateIdentity(now)
	if err != nil {
		f.Fatal(err)
	}
	defer id.Zero()

	trust, err := identity.NewTrustStore("")
	if err != nil {
		f.Fatal(err)
	}
	replay, err := NewTAI64NStore("")
	if err != nil {
		f.Fatal(err)
	}
	mgr, err := NewManager(Config{
		Identity: id,
		Trust:    trust,
		Replay:   replay,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		f.Fatal(err)
	}
	defer mgr.Close()

	// Seed with valid-bucket v2 hybrid PQ handshake-shaped prefix.
	seed := make([]byte, 4096)
	seed[0] = WireMagic
	seed[1] = WireVersion
	seed[2] = byte(PacketHandshakeInit)
	f.Add(seed)
	f.Add(make([]byte, 1024))
	f.Add(make([]byte, 256))

	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_ = mgr.HandlePacket(pkt, src)
	})
}
