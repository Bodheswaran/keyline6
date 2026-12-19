// Package group implements KeyLine6 serverless pairwise private groups
// (hard-capped at 16 allow-listed members, ~3,400 B plaintext single-datagram
// budget, live [✓ x/y] receipts, and signed "p2pchat-group-roster-v1" control frames).
package group

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"keyline6/internal/identity"
	"keyline6/internal/outbox"
)

const (
	// RosterDomain is the domain separation prefix for Ed25519-signed group
	// roster control frames.
	RosterDomain = "p2pchat-group-roster-v1"

	// MaxGroupMembers is the hard cap on members in a serverless pairwise group.
	MaxGroupMembers = 16

	// MaxGroupPlaintextBytes caps group message bodies so FrameGroupText plus
	// Noise_IK transport overhead fits inside a single 4,096 B padded datagram.
	MaxGroupPlaintextBytes = 3400

	// MaxGroupNameBytes bounds the UTF-8 group name in control frames.
	MaxGroupNameBytes = 64
)

var (
	ErrGroupTooLarge      = errors.New("group: member count exceeds hard cap of 16")
	ErrGroupTextTooLong   = errors.New("group: message exceeds 3,400 byte single-datagram limit")
	ErrInvalidRosterFrame = errors.New("group: invalid roster control frame")
	ErrInvalidRosterSig   = errors.New("group: invalid p2pchat-group-roster-v1 signature")
	ErrUnauthorizedMember = errors.New("group: member or actor is not allow-listed or is revoked")
	ErrGroupNotFound      = errors.New("group: unknown group ID")
	ErrNotGroupMember     = errors.New("group: peer is not a member of this group")
)

// RosterAction identifies a group roster control operation.
type RosterAction uint8

const (
	RosterCreate RosterAction = 1
	RosterInvite RosterAction = 2
	RosterAccept RosterAction = 3
	RosterRemove RosterAction = 4
	RosterLeave  RosterAction = 5
)

// RosterFrame is a signed group membership/control update.
type RosterFrame struct {
	Action           RosterAction
	GroupID          [16]byte
	GroupName        string
	RosterVersion    uint32
	ActorEd25519Pub  ed25519.PublicKey
	TargetEd25519Pub ed25519.PublicKey
	Members          []ed25519.PublicKey
	TimestampUnix    int64
	Signature        [ed25519.SignatureSize]byte
}

func canonicalMembers(members []ed25519.PublicKey) ([]ed25519.PublicKey, error) {
	if len(members) > MaxGroupMembers {
		return nil, ErrGroupTooLarge
	}
	seen := make(map[string]struct{}, len(members))
	out := make([]ed25519.PublicKey, 0, len(members))
	for _, m := range members {
		if len(m) != ed25519.PublicKeySize {
			return nil, identity.ErrInvalidKeyLength
		}
		k := string(m)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, append(ed25519.PublicKey(nil), m...))
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i], out[j]) < 0
	})
	return out, nil
}

// RosterTranscript builds the canonical byte sequence signed with
// RosterDomain ("p2pchat-group-roster-v1").
func RosterTranscript(f RosterFrame) ([]byte, error) {
	if f.Action < RosterCreate || f.Action > RosterLeave {
		return nil, ErrInvalidRosterFrame
	}
	if len(f.GroupName) > MaxGroupNameBytes {
		return nil, ErrInvalidRosterFrame
	}
	if len(f.ActorEd25519Pub) != ed25519.PublicKeySize {
		return nil, identity.ErrInvalidKeyLength
	}
	if len(f.TargetEd25519Pub) != 0 && len(f.TargetEd25519Pub) != ed25519.PublicKeySize {
		return nil, identity.ErrInvalidKeyLength
	}
	if f.RosterVersion == 0 || f.TimestampUnix <= 0 {
		return nil, ErrInvalidRosterFrame
	}
	members, err := canonicalMembers(f.Members)
	if err != nil {
		return nil, err
	}
	if len(members) == 0 && f.Action != RosterLeave {
		return nil, ErrInvalidRosterFrame
	}

	buf := make([]byte, 0, 128+len(members)*ed25519.PublicKeySize)
	buf = append(buf, RosterDomain...)
	buf = append(buf, byte(f.Action))
	buf = append(buf, f.GroupID[:]...)
	buf = binary.BigEndian.AppendUint32(buf, f.RosterVersion)
	buf = binary.BigEndian.AppendUint64(buf, uint64(f.TimestampUnix))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(f.GroupName)))
	buf = append(buf, f.GroupName...)
	buf = append(buf, f.ActorEd25519Pub...)
	if len(f.TargetEd25519Pub) == ed25519.PublicKeySize {
		buf = append(buf, 1)
		buf = append(buf, f.TargetEd25519Pub...)
	} else {
		buf = append(buf, 0)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(members)))
	for _, m := range members {
		buf = append(buf, m...)
	}
	return buf, nil
}

// SignRosterFrame canonicalizes Members and signs RosterTranscript with id's
// Ed25519 root key.
func SignRosterFrame(id *identity.Identity, f RosterFrame) (RosterFrame, error) {
	if id == nil || len(id.Ed25519Priv) != ed25519.PrivateKeySize {
		return RosterFrame{}, identity.ErrInvalidKeyLength
	}
	members, err := canonicalMembers(f.Members)
	if err != nil {
		return RosterFrame{}, err
	}
	f.Members = members
	f.ActorEd25519Pub = append(ed25519.PublicKey(nil), id.Ed25519Pub...)

	transcript, err := RosterTranscript(f)
	if err != nil {
		return RosterFrame{}, err
	}
	sig := ed25519.Sign(id.Ed25519Priv, transcript)
	copy(f.Signature[:], sig)
	return f, nil
}

// VerifyRosterFrame checks structure, caps, and Ed25519 signature over
// RosterDomain.
func VerifyRosterFrame(f RosterFrame) error {
	transcript, err := RosterTranscript(f)
	if err != nil {
		return err
	}
	if !ed25519.Verify(f.ActorEd25519Pub, transcript, f.Signature[:]) {
		return ErrInvalidRosterSig
	}
	return nil
}

// EncodeRosterFrame serializes a signed RosterFrame prefixed by FrameGroupRoster.
func EncodeRosterFrame(f RosterFrame) ([]byte, error) {
	if err := VerifyRosterFrame(f); err != nil {
		return nil, err
	}
	members, err := canonicalMembers(f.Members)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, 128+len(members)*ed25519.PublicKeySize+ed25519.SignatureSize)
	out = append(out, byte(outbox.FrameGroupRoster))
	out = append(out, byte(f.Action))
	out = append(out, f.GroupID[:]...)
	out = binary.BigEndian.AppendUint32(out, f.RosterVersion)
	out = binary.BigEndian.AppendUint64(out, uint64(f.TimestampUnix))
	out = binary.BigEndian.AppendUint16(out, uint16(len(f.GroupName)))
	out = append(out, f.GroupName...)
	out = append(out, f.ActorEd25519Pub...)
	if len(f.TargetEd25519Pub) == ed25519.PublicKeySize {
		out = append(out, 1)
		out = append(out, f.TargetEd25519Pub...)
	} else {
		out = append(out, 0)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(members)))
	for _, m := range members {
		out = append(out, m...)
	}
	out = append(out, f.Signature[:]...)
	return out, nil
}

// DecodeRosterFrame decodes and verifies a FrameGroupRoster payload.
func DecodeRosterFrame(raw []byte) (RosterFrame, error) {
	var f RosterFrame
	// Minimum size: type(1) + action(1) + gid(16) + ver(4) + ts(8) + nameLen(2) + actor(32) + hasTarget(1) + mCount(2) + sig(64) = 131
	if len(raw) < 131 || outbox.FrameType(raw[0]) != outbox.FrameGroupRoster {
		return f, ErrInvalidRosterFrame
	}
	pos := 1
	f.Action = RosterAction(raw[pos])
	pos++
	copy(f.GroupID[:], raw[pos:pos+16])
	pos += 16
	f.RosterVersion = binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	f.TimestampUnix = int64(binary.BigEndian.Uint64(raw[pos : pos+8]))
	pos += 8

	nameLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if nameLen > MaxGroupNameBytes || pos+nameLen+ed25519.PublicKeySize+1 > len(raw) {
		return RosterFrame{}, ErrInvalidRosterFrame
	}
	f.GroupName = string(raw[pos : pos+nameLen])
	pos += nameLen

	f.ActorEd25519Pub = append(ed25519.PublicKey(nil), raw[pos:pos+ed25519.PublicKeySize]...)
	pos += ed25519.PublicKeySize

	hasTarget := raw[pos]
	pos++
	switch hasTarget {
	case 0:
	case 1:
		if pos+ed25519.PublicKeySize+2 > len(raw) {
			return RosterFrame{}, ErrInvalidRosterFrame
		}
		f.TargetEd25519Pub = append(ed25519.PublicKey(nil), raw[pos:pos+ed25519.PublicKeySize]...)
		pos += ed25519.PublicKeySize
	default:
		return RosterFrame{}, ErrInvalidRosterFrame
	}

	if pos+2 > len(raw) {
		return RosterFrame{}, ErrInvalidRosterFrame
	}
	mCount := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if mCount > MaxGroupMembers || pos+mCount*ed25519.PublicKeySize+ed25519.SignatureSize != len(raw) {
		return RosterFrame{}, fmt.Errorf("%w: invalid member count or frame length", ErrGroupTooLarge)
	}
	f.Members = make([]ed25519.PublicKey, mCount)
	for i := range mCount {
		f.Members[i] = append(ed25519.PublicKey(nil), raw[pos:pos+ed25519.PublicKeySize]...)
		pos += ed25519.PublicKeySize
	}
	copy(f.Signature[:], raw[pos:pos+ed25519.SignatureSize])

	if err := VerifyRosterFrame(f); err != nil {
		return RosterFrame{}, err
	}
	return f, nil
}
