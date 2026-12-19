package org

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"

	"keyline6/internal/group"
	"keyline6/internal/identity"
	"keyline6/internal/outbox"
)

const (
	// FrameOrgMessage identifies role-enforced organization topology datagrams
	// routed via outbox.Dispatcher.OnCustomFrame.
	FrameOrgMessage outbox.FrameType = 0x20

	// MaxOrgPlaintextBytes matches group.MaxGroupPlaintextBytes (3,400 B) so
	// every org datagram fits inside a single 4,096 B padded bucket.
	MaxOrgPlaintextBytes = group.MaxGroupPlaintextBytes
)

var (
	ErrInvalidOrgFrame = errors.New("org: invalid organization topology frame")
	ErrMessageTooLong  = errors.New("org: payload exceeds 3,400 B single-datagram limit")
)

// TopologyMessage is a verified, deduplicated message delivered to the org UI.
type TopologyMessage struct {
	Topology      TopologyKind
	ChannelID     [16]byte
	ChannelName   string
	MsgID         outbox.MsgID
	PolicyVersion uint64
	Sender        OrgMember
	Body          []byte
}

// EngineConfig configures the role-enforced TopologyEngine.
type EngineConfig struct {
	Identity  *identity.Identity
	Trust     *identity.TrustStore
	Outbox    *outbox.Store
	Dedup     *outbox.DedupCache
	Sender    outbox.Sender
	Policy    OrgPolicy
	OnMessage func(TopologyMessage)
	OnReceipt func(group.Receipt)
}

type orgReceiptTrack struct {
	channelID  [16]byte
	msgID      outbox.MsgID
	total      int
	ackedPeers map[string]bool
}

// Engine enforces the 4 organization communication topologies (direct,
// broadcast, report, team) against a verified OrgPolicy.
type Engine struct {
	cfg      EngineConfig
	mu       sync.RWMutex
	policy   OrgPolicy
	receipts map[outbox.MsgID]*orgReceiptTrack
}

// NewEngine initializes a role-enforced organization TopologyEngine.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Identity == nil || cfg.Trust == nil || cfg.Outbox == nil || cfg.Dedup == nil {
		return nil, errors.New("org: identity, trust, outbox, and dedup are required")
	}
	return &Engine{
		cfg:      cfg,
		policy:   clonePolicy(cfg.Policy),
		receipts: make(map[outbox.MsgID]*orgReceiptTrack),
	}, nil
}

// UpdatePolicy hot-swaps the verified policy after passing anti-rollback and
// signature validation and syncs TrustStore immediately (fail-closed).
func (e *Engine) UpdatePolicy(p OrgPolicy) error {
	if err := SyncTrustStore(e.cfg.Trust, p, e.cfg.Identity.Ed25519Pub); err != nil {
		return err
	}
	e.mu.Lock()
	e.policy = clonePolicy(p)
	e.mu.Unlock()
	return nil
}

// Policy returns a copy of the active verified OrgPolicy.
func (e *Engine) Policy() OrgPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return clonePolicy(e.policy)
}

// SendChannel transmits a role-enforced message on a named OrgPolicy channel:
//   - broadcast (1:N): requires local role == manager or admin; fans out to all active org members.
//   - report    (N:1): any enrolled member; sends strictly to manager/admin key(s) only.
//   - team      (N:N): requires local membership in the <=16-member team channel.
//   - direct    (1:1): sends to the peer specified in channel or use SendDirect.
func (e *Engine) SendChannel(ctx context.Context, channelName string, body []byte, resolve group.AddrResolver) (group.Receipt, error) {
	if len(body) > MaxOrgPlaintextBytes {
		return group.Receipt{}, ErrMessageTooLong
	}

	e.mu.RLock()
	p := e.policy
	e.mu.RUnlock()

	localMember, ok := p.MemberRole(e.cfg.Identity.Ed25519Pub)
	if !ok {
		return group.Receipt{}, ErrRoleForbidden
	}
	ch, ok := p.FindChannel(channelName)
	if !ok {
		return group.Receipt{}, ErrUnknownChannel
	}

	var targets []ed25519.PublicKey
	switch ch.Topology {
	case TopologyBroadcast:
		if localMember.Role != RoleManager && localMember.Role != RoleAdmin {
			return group.Receipt{}, fmt.Errorf("%w: role %q cannot send 1:N broadcast", ErrRoleForbidden, localMember.Role)
		}
		for _, m := range p.Members {
			if !bytes.Equal(m.Ed25519Pub, e.cfg.Identity.Ed25519Pub) {
				targets = append(targets, m.Ed25519Pub)
			}
		}

	case TopologyReport:
		// Many:1 upward reporting: send strictly to designated manager/admin key(s)
		// (explicit channel managers if listed, otherwise all org managers/admins).
		if len(ch.Members) > 0 {
			for _, mk := range ch.Members {
				if bytes.Equal(mk, e.cfg.Identity.Ed25519Pub) {
					continue
				}
				if m, ok := p.MemberRole(mk); ok && (m.Role == RoleManager || m.Role == RoleAdmin) {
					targets = append(targets, mk)
				}
			}
		} else {
			for _, m := range p.Members {
				if bytes.Equal(m.Ed25519Pub, e.cfg.Identity.Ed25519Pub) {
					continue
				}
				if m.Role == RoleManager || m.Role == RoleAdmin {
					targets = append(targets, m.Ed25519Pub)
				}
			}
		}
		if len(targets) == 0 {
			return group.Receipt{}, fmt.Errorf("%w: no active manager target for report channel", ErrRoleForbidden)
		}

	case TopologyTeam:
		if len(ch.Members) > group.MaxGroupMembers {
			return group.Receipt{}, group.ErrGroupTooLarge
		}
		isMember := false
		for _, mk := range ch.Members {
			if bytes.Equal(mk, e.cfg.Identity.Ed25519Pub) {
				isMember = true
				continue
			}
			targets = append(targets, mk)
		}
		if !isMember {
			return group.Receipt{}, fmt.Errorf("%w: local user not enrolled in team %q", ErrRoleForbidden, ch.Name)
		}

	case TopologyDirect:
		for _, mk := range ch.Members {
			if !bytes.Equal(mk, e.cfg.Identity.Ed25519Pub) {
				targets = append(targets, mk)
			}
		}

	default:
		return group.Receipt{}, ErrInvalidOrgFrame
	}

	return e.fanOut(ctx, ch.Topology, ch.ID, p.Version, targets, body, resolve)
}

// SendDirect sends a policy-permitted 1:1 message between two enrolled org members.
func (e *Engine) SendDirect(ctx context.Context, peerPub ed25519.PublicKey, body []byte, resolve group.AddrResolver) (group.Receipt, error) {
	if len(body) > MaxOrgPlaintextBytes {
		return group.Receipt{}, ErrMessageTooLong
	}
	e.mu.RLock()
	p := e.policy
	e.mu.RUnlock()

	if _, ok := p.MemberRole(e.cfg.Identity.Ed25519Pub); !ok {
		return group.Receipt{}, ErrRoleForbidden
	}
	if _, ok := p.MemberRole(peerPub); !ok {
		return group.Receipt{}, ErrRoleForbidden
	}
	return e.fanOut(ctx, TopologyDirect, [16]byte{}, p.Version, []ed25519.PublicKey{peerPub}, body, resolve)
}

func (e *Engine) fanOut(
	ctx context.Context,
	topo TopologyKind,
	chID [16]byte,
	policyVer uint64,
	targets []ed25519.PublicKey,
	body []byte,
	resolve group.AddrResolver,
) (group.Receipt, error) {
	msgID, err := outbox.NewMsgID()
	if err != nil {
		return group.Receipt{}, err
	}
	wire := EncodeOrgFrame(topo, chID, msgID, policyVer, body)

	tr := &orgReceiptTrack{
		channelID:  chID,
		msgID:      msgID,
		total:      len(targets),
		ackedPeers: make(map[string]bool, len(targets)),
	}
	e.mu.Lock()
	e.receipts[msgID] = tr
	e.mu.Unlock()

	chCopy := chID
	for _, dst := range targets {
		if _, ok := e.cfg.Trust.IsAllowed(dst); !ok {
			return group.Receipt{}, identity.ErrPeerNotAllowed
		}
		if _, err := e.cfg.Outbox.Enqueue(dst, msgID, &chCopy, wire); err != nil {
			return group.Receipt{}, err
		}
		if resolve != nil && e.cfg.Sender != nil {
			if rec, addr, online := resolve(dst); online && addr != nil {
				if err := e.cfg.Sender.Send(ctx, rec, addr, wire); err == nil {
					_ = e.cfg.Outbox.MarkSent(dst, msgID)
				}
			}
		}
	}

	return group.Receipt{
		GroupID:    chID,
		MsgID:      msgID,
		Acked:      0,
		Total:      len(targets),
		AckedPeers: map[string]bool{},
	}, nil
}

// RecordAck updates [✓ x/y] receipts when an org peer ACKs msgID.
func (e *Engine) RecordAck(peerPub ed25519.PublicKey, msgID outbox.MsgID) (group.Receipt, bool) {
	peerHex := hex.EncodeToString(peerPub)

	e.mu.Lock()
	tr, ok := e.receipts[msgID]
	if !ok {
		e.mu.Unlock()
		return group.Receipt{}, false
	}
	tr.ackedPeers[peerHex] = true
	acked := make(map[string]bool, len(tr.ackedPeers))
	for k, v := range tr.ackedPeers {
		acked[k] = v
	}
	rec := group.Receipt{
		GroupID:    tr.channelID,
		MsgID:      tr.msgID,
		Acked:      len(acked),
		Total:      tr.total,
		AckedPeers: acked,
	}
	e.mu.Unlock()

	if e.cfg.OnReceipt != nil {
		e.cfg.OnReceipt(rec)
	}
	return rec, true
}

// HandleIncoming validates role permissions against the signed OrgPolicy,
// suppresses duplicates while re-emitting ACKs, and delivers verified frames.
func (e *Engine) HandleIncoming(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, raw []byte) error {
	topo, chID, msgID, policyVer, body, err := DecodeOrgFrame(raw)
	if err != nil {
		return err
	}
	if len(body) > MaxOrgPlaintextBytes {
		return ErrMessageTooLong
	}

	e.mu.RLock()
	p := e.policy
	e.mu.RUnlock()

	senderMember, ok := p.MemberRole(peer.Ed25519Pub)
	if !ok {
		return ErrRoleForbidden
	}
	localMember, ok := p.MemberRole(e.cfg.Identity.Ed25519Pub)
	if !ok {
		return ErrRoleForbidden
	}

	var chName string
	switch topo {
	case TopologyDirect:
		chName = senderMember.Alias
	case TopologyBroadcast:
		// Cryptographic role check: only manager or admin may emit 1:N broadcasts.
		if senderMember.Role != RoleManager && senderMember.Role != RoleAdmin {
			return fmt.Errorf("%w: rejecting spoofed broadcast from role %q", ErrRoleForbidden, senderMember.Role)
		}
		ch, ok := findChannelByID(&p, chID)
		if !ok || ch.Topology != TopologyBroadcast {
			return ErrUnknownChannel
		}
		chName = ch.Name
	case TopologyReport:
		// Only managers/admins (or designated channel targets) receive upward reports.
		if localMember.Role != RoleManager && localMember.Role != RoleAdmin {
			return fmt.Errorf("%w: employee cannot receive peer reports", ErrRoleForbidden)
		}
		ch, ok := findChannelByID(&p, chID)
		if !ok || ch.Topology != TopologyReport {
			return ErrUnknownChannel
		}
		chName = ch.Name
	case TopologyTeam:
		ch, ok := findChannelByID(&p, chID)
		if !ok || ch.Topology != TopologyTeam {
			return ErrUnknownChannel
		}
		if !containsPub(ch.Members, peer.Ed25519Pub) || !containsPub(ch.Members, e.cfg.Identity.Ed25519Pub) {
			return ErrRoleForbidden
		}
		chName = ch.Name
	default:
		return ErrInvalidOrgFrame
	}

	if e.cfg.Sender != nil && peerAddr != nil {
		_ = e.cfg.Sender.Send(ctx, peer, peerAddr, outbox.EncodeAck(msgID))
	}
	if e.cfg.Dedup.CheckAndMark(peer.Ed25519Pub, msgID) {
		return nil
	}
	if e.cfg.OnMessage != nil {
		e.cfg.OnMessage(TopologyMessage{
			Topology:      topo,
			ChannelID:     chID,
			ChannelName:   chName,
			MsgID:         msgID,
			PolicyVersion: policyVer,
			Sender:        senderMember,
			Body:          body,
		})
	}
	return nil
}

// EncodeOrgFrame encodes FrameOrgMessage:
// Type(1) || TopoCode(1) || ChannelID(16) || MsgID(16) || PolicyVer(8) || Body.
func EncodeOrgFrame(topo TopologyKind, chID [16]byte, msgID outbox.MsgID, policyVer uint64, body []byte) []byte {
	out := make([]byte, 1+1+16+16+8+len(body))
	out[0] = byte(FrameOrgMessage)
	out[1] = topoCode(topo)
	copy(out[2:18], chID[:])
	copy(out[18:34], msgID[:])
	binary.BigEndian.PutUint64(out[34:42], policyVer)
	copy(out[42:], body)
	return out
}

// DecodeOrgFrame parses a FrameOrgMessage payload.
func DecodeOrgFrame(raw []byte) (topo TopologyKind, chID [16]byte, msgID outbox.MsgID, policyVer uint64, body []byte, err error) {
	if len(raw) < 42 || outbox.FrameType(raw[0]) != FrameOrgMessage {
		return "", chID, msgID, 0, nil, ErrInvalidOrgFrame
	}
	topo = codeToTopo(raw[1])
	if !topo.Valid() {
		return "", chID, msgID, 0, nil, ErrInvalidOrgFrame
	}
	copy(chID[:], raw[2:18])
	copy(msgID[:], raw[18:34])
	policyVer = binary.BigEndian.Uint64(raw[34:42])
	body = append([]byte(nil), raw[42:]...)
	return topo, chID, msgID, policyVer, body, nil
}

func topoCode(t TopologyKind) byte {
	switch t {
	case TopologyDirect:
		return 1
	case TopologyBroadcast:
		return 2
	case TopologyReport:
		return 3
	case TopologyTeam:
		return 4
	default:
		return 0
	}
}

func codeToTopo(b byte) TopologyKind {
	switch b {
	case 1:
		return TopologyDirect
	case 2:
		return TopologyBroadcast
	case 3:
		return TopologyReport
	case 4:
		return TopologyTeam
	default:
		return ""
	}
}

func findChannelByID(p *OrgPolicy, id [16]byte) (OrgChannel, bool) {
	for _, ch := range p.Channels {
		if ch.ID == id {
			return ch, true
		}
	}
	return OrgChannel{}, false
}

func containsPub(list []ed25519.PublicKey, target ed25519.PublicKey) bool {
	for _, k := range list {
		if bytes.Equal(k, target) {
			return true
		}
	}
	return false
}
