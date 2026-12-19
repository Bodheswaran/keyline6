package group

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"keyline6/internal/identity"
	"keyline6/internal/outbox"
)

// AddrResolver resolves a trusted peer's Ed25519 public key to its transport
// net.Addr (e.g., ironwood types.Addr or test address). Returning nil addr
// indicates the peer is currently offline so its outbox copy remains queued.
type AddrResolver func(edPub ed25519.PublicKey) (identity.PeerRecord, net.Addr, bool)

// Group holds the current roster state for a serverless private group.
type Group struct {
	ID            [16]byte
	Name          string
	Creator       ed25519.PublicKey
	RosterVersion uint32
	Members       []ed25519.PublicKey
	Accepted      map[string]bool
}

// Receipt tracks pairwise member ACKs for a single group message.
type Receipt struct {
	GroupID    [16]byte
	MsgID      outbox.MsgID
	Acked      int
	Total      int
	AckedPeers map[string]bool
}

// String renders the live receipt badge "[✓ x/y]".
func (r Receipt) String() string {
	return fmt.Sprintf("[✓ %d/%d]", r.Acked, r.Total)
}

// GroupMessage is a deduplicated group message delivered to the application.
type GroupMessage struct {
	GroupID        [16]byte
	MsgID          outbox.MsgID
	Sender         identity.PeerRecord
	RosterVersion  uint32
	LocalVersion   uint32
	RosterMismatch bool
	Body           []byte
}

// Config configures a GroupManager.
type Config struct {
	Identity       *identity.Identity
	Trust          *identity.TrustStore
	Outbox         *outbox.Store
	Dedup          *outbox.DedupCache
	Sender         outbox.Sender
	Now            func() time.Time
	OnGroupMessage func(GroupMessage)
	OnReceipt      func(Receipt)
	OnRosterUpdate func(Group, RosterFrame)
}

type receiptTrack struct {
	groupID    [16]byte
	msgID      outbox.MsgID
	total      int
	ackedPeers map[string]bool
}

// Manager coordinates serverless pairwise group fan-out, signed roster updates,
// receipt aggregation, and RosterMismatch detection.
type Manager struct {
	cfg      Config
	mu       sync.RWMutex
	groups   map[[16]byte]*Group
	receipts map[outbox.MsgID]*receiptTrack
}

// NewManager creates a group Manager.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Identity == nil || cfg.Trust == nil || cfg.Outbox == nil || cfg.Dedup == nil {
		return nil, errors.New("group: identity, trust, outbox, and dedup are required")
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Manager{
		cfg:      cfg,
		groups:   make(map[[16]byte]*Group),
		receipts: make(map[outbox.MsgID]*receiptTrack),
	}, nil
}

// CreateGroup creates a new group capped at 16 allow-listed members and fans out
// the signed GROUP_CREATE control frame.
func (m *Manager) CreateGroup(ctx context.Context, name string, peerKeys []ed25519.PublicKey, resolve AddrResolver) (Group, error) {
	if len(name) > MaxGroupNameBytes {
		return Group{}, ErrInvalidRosterFrame
	}
	if err := m.validateAllowListedMembers(peerKeys); err != nil {
		return Group{}, err
	}
	all := make([]ed25519.PublicKey, 0, len(peerKeys)+1)
	all = append(all, m.cfg.Identity.Ed25519Pub)
	all = append(all, peerKeys...)
	members, err := canonicalMembers(all)
	if err != nil {
		return Group{}, err
	}

	var gid [16]byte
	if _, err := rand.Read(gid[:]); err != nil {
		return Group{}, err
	}

	frame, err := SignRosterFrame(m.cfg.Identity, RosterFrame{
		Action:        RosterCreate,
		GroupID:       gid,
		GroupName:     name,
		RosterVersion: 1,
		Members:       members,
		TimestampUnix: m.cfg.Now().Unix(),
	})
	if err != nil {
		return Group{}, err
	}
	wire, err := EncodeRosterFrame(frame)
	if err != nil {
		return Group{}, err
	}

	g := &Group{
		ID:            gid,
		Name:          name,
		Creator:       append(ed25519.PublicKey(nil), m.cfg.Identity.Ed25519Pub...),
		RosterVersion: 1,
		Members:       members,
		Accepted: map[string]bool{
			hex.EncodeToString(m.cfg.Identity.Ed25519Pub): true,
		},
	}

	m.mu.Lock()
	m.groups[gid] = g
	snap := cloneGroup(g)
	m.mu.Unlock()

	m.fanOutControl(ctx, g.Members, gid, wire, resolve)
	return snap, nil
}

// InviteMember adds a new allow-listed peer to the group (<= 16 members) and
// fans out a signed GROUP_INVITE roster frame.
func (m *Manager) InviteMember(ctx context.Context, groupID [16]byte, member ed25519.PublicKey, resolve AddrResolver) (Group, error) {
	if err := m.validateAllowListedMembers([]ed25519.PublicKey{member}); err != nil {
		return Group{}, err
	}
	m.mu.Lock()
	g, ok := m.groups[groupID]
	if !ok {
		m.mu.Unlock()
		return Group{}, ErrGroupNotFound
	}
	if !containsKey(g.Members, m.cfg.Identity.Ed25519Pub) {
		m.mu.Unlock()
		return Group{}, ErrNotGroupMember
	}
	nextMembers, err := canonicalMembers(append(append([]ed25519.PublicKey(nil), g.Members...), member))
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	nextVer := g.RosterVersion + 1
	frame, err := SignRosterFrame(m.cfg.Identity, RosterFrame{
		Action:           RosterInvite,
		GroupID:          groupID,
		GroupName:        g.Name,
		RosterVersion:    nextVer,
		TargetEd25519Pub: append(ed25519.PublicKey(nil), member...),
		Members:          nextMembers,
		TimestampUnix:    m.cfg.Now().Unix(),
	})
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	wire, err := EncodeRosterFrame(frame)
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	g.RosterVersion = nextVer
	g.Members = nextMembers
	snap := cloneGroup(g)
	m.mu.Unlock()

	m.fanOutControl(ctx, snap.Members, groupID, wire, resolve)
	return snap, nil
}

// AcceptInvite marks the local node as accepted and notifies peers via
// GROUP_ACCEPT.
func (m *Manager) AcceptInvite(ctx context.Context, groupID [16]byte, resolve AddrResolver) (Group, error) {
	m.mu.Lock()
	g, ok := m.groups[groupID]
	if !ok {
		m.mu.Unlock()
		return Group{}, ErrGroupNotFound
	}
	if !containsKey(g.Members, m.cfg.Identity.Ed25519Pub) {
		m.mu.Unlock()
		return Group{}, ErrNotGroupMember
	}
	frame, err := SignRosterFrame(m.cfg.Identity, RosterFrame{
		Action:           RosterAccept,
		GroupID:          groupID,
		GroupName:        g.Name,
		RosterVersion:    g.RosterVersion,
		TargetEd25519Pub: append(ed25519.PublicKey(nil), m.cfg.Identity.Ed25519Pub...),
		Members:          g.Members,
		TimestampUnix:    m.cfg.Now().Unix(),
	})
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	wire, err := EncodeRosterFrame(frame)
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	g.Accepted[hex.EncodeToString(m.cfg.Identity.Ed25519Pub)] = true
	snap := cloneGroup(g)
	m.mu.Unlock()

	m.fanOutControl(ctx, snap.Members, groupID, wire, resolve)
	return snap, nil
}

// RemoveMember removes target from the group and notifies remaining + removed peers.
func (m *Manager) RemoveMember(ctx context.Context, groupID [16]byte, target ed25519.PublicKey, resolve AddrResolver) (Group, error) {
	if len(target) != ed25519.PublicKeySize {
		return Group{}, identity.ErrInvalidKeyLength
	}
	m.mu.Lock()
	g, ok := m.groups[groupID]
	if !ok {
		m.mu.Unlock()
		return Group{}, ErrGroupNotFound
	}
	if !containsKey(g.Members, m.cfg.Identity.Ed25519Pub) {
		m.mu.Unlock()
		return Group{}, ErrNotGroupMember
	}
	oldMembers := append([]ed25519.PublicKey(nil), g.Members...)
	nextMembers := removeKey(g.Members, target)
	nextVer := g.RosterVersion + 1
	frame, err := SignRosterFrame(m.cfg.Identity, RosterFrame{
		Action:           RosterRemove,
		GroupID:          groupID,
		GroupName:        g.Name,
		RosterVersion:    nextVer,
		TargetEd25519Pub: append(ed25519.PublicKey(nil), target...),
		Members:          nextMembers,
		TimestampUnix:    m.cfg.Now().Unix(),
	})
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	wire, err := EncodeRosterFrame(frame)
	if err != nil {
		m.mu.Unlock()
		return Group{}, err
	}
	g.RosterVersion = nextVer
	g.Members = nextMembers
	delete(g.Accepted, hex.EncodeToString(target))
	snap := cloneGroup(g)
	m.mu.Unlock()

	m.fanOutControl(ctx, oldMembers, groupID, wire, resolve)
	return snap, nil
}

// LeaveGroup removes the local node and notifies group peers via GROUP_LEAVE.
func (m *Manager) LeaveGroup(ctx context.Context, groupID [16]byte, resolve AddrResolver) error {
	m.mu.Lock()
	g, ok := m.groups[groupID]
	if !ok {
		m.mu.Unlock()
		return ErrGroupNotFound
	}
	oldMembers := append([]ed25519.PublicKey(nil), g.Members...)
	nextMembers := removeKey(g.Members, m.cfg.Identity.Ed25519Pub)
	nextVer := g.RosterVersion + 1
	frame, err := SignRosterFrame(m.cfg.Identity, RosterFrame{
		Action:           RosterLeave,
		GroupID:          groupID,
		GroupName:        g.Name,
		RosterVersion:    nextVer,
		TargetEd25519Pub: append(ed25519.PublicKey(nil), m.cfg.Identity.Ed25519Pub...),
		Members:          nextMembers,
		TimestampUnix:    m.cfg.Now().Unix(),
	})
	if err != nil {
		m.mu.Unlock()
		return err
	}
	wire, err := EncodeRosterFrame(frame)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	g.RosterVersion = nextVer
	g.Members = nextMembers
	delete(g.Accepted, hex.EncodeToString(m.cfg.Identity.Ed25519Pub))
	m.mu.Unlock()

	m.fanOutControl(ctx, oldMembers, groupID, wire, resolve)
	return nil
}

// SendText enforces the 3,400 B plaintext cap, enqueues a pairwise copy for
// each remote group member in the encrypted outbox, sends immediately to online
// peers (leaving offline peers' copies queued), and returns initial [✓ 0/y].
func (m *Manager) SendText(ctx context.Context, groupID [16]byte, body []byte, resolve AddrResolver) (Receipt, error) {
	if len(body) > MaxGroupPlaintextBytes {
		return Receipt{}, ErrGroupTextTooLong
	}

	m.mu.RLock()
	g, ok := m.groups[groupID]
	if !ok {
		m.mu.RUnlock()
		return Receipt{}, ErrGroupNotFound
	}
	if !containsKey(g.Members, m.cfg.Identity.Ed25519Pub) {
		m.mu.RUnlock()
		return Receipt{}, ErrNotGroupMember
	}
	ver := g.RosterVersion
	remotes := m.remoteMembersLocked(g)
	m.mu.RUnlock()

	if err := m.validateAllowListedMembers(remotes); err != nil {
		return Receipt{}, err
	}

	msgID, err := outbox.NewMsgID()
	if err != nil {
		return Receipt{}, err
	}
	wire := outbox.EncodeGroupText(groupID, msgID, ver, body)

	track := &receiptTrack{
		groupID:    groupID,
		msgID:      msgID,
		total:      len(remotes),
		ackedPeers: make(map[string]bool, len(remotes)),
	}
	m.mu.Lock()
	m.receipts[msgID] = track
	m.mu.Unlock()

	gidCopy := groupID
	for _, memberPub := range remotes {
		if _, err := m.cfg.Outbox.Enqueue(memberPub, msgID, &gidCopy, wire); err != nil {
			return Receipt{}, err
		}
		if resolve != nil && m.cfg.Sender != nil {
			if rec, addr, online := resolve(memberPub); online && addr != nil {
				if err := m.cfg.Sender.Send(ctx, rec, addr, wire); err == nil {
					_ = m.cfg.Outbox.MarkSent(memberPub, msgID)
				}
			}
		}
	}

	return Receipt{
		GroupID:    groupID,
		MsgID:      msgID,
		Acked:      0,
		Total:      len(remotes),
		AckedPeers: map[string]bool{},
	}, nil
}

// RecordAck updates [✓ x/y] receipt aggregation when a peer ACKs a message.
func (m *Manager) RecordAck(peerEdPub ed25519.PublicKey, msgID outbox.MsgID) (Receipt, bool) {
	peerHex := hex.EncodeToString(peerEdPub)

	m.mu.Lock()
	tr, ok := m.receipts[msgID]
	if !ok {
		m.mu.Unlock()
		return Receipt{}, false
	}
	if !tr.ackedPeers[peerHex] {
		tr.ackedPeers[peerHex] = true
	}
	ackedCopy := make(map[string]bool, len(tr.ackedPeers))
	for k, v := range tr.ackedPeers {
		ackedCopy[k] = v
	}
	rec := Receipt{
		GroupID:    tr.groupID,
		MsgID:      tr.msgID,
		Acked:      len(ackedCopy),
		Total:      tr.total,
		AckedPeers: ackedCopy,
	}
	m.mu.Unlock()

	if m.cfg.OnReceipt != nil {
		m.cfg.OnReceipt(rec)
	}
	return rec, true
}

// Receipt returns the latest [✓ x/y] snapshot for msgID.
func (m *Manager) Receipt(msgID outbox.MsgID) (Receipt, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tr, ok := m.receipts[msgID]
	if !ok {
		return Receipt{}, false
	}
	ackedCopy := make(map[string]bool, len(tr.ackedPeers))
	for k, v := range tr.ackedPeers {
		ackedCopy[k] = v
	}
	return Receipt{
		GroupID:    tr.groupID,
		MsgID:      tr.msgID,
		Acked:      len(ackedCopy),
		Total:      tr.total,
		AckedPeers: ackedCopy,
	}, true
}

// GetGroup returns a copy of a known group by ID.
func (m *Manager) GetGroup(groupID [16]byte) (Group, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.groups[groupID]
	if !ok {
		return Group{}, false
	}
	return cloneGroup(g), true
}

// HandleGroupText processes an incoming FrameGroupText datagram, emits an ACK
// even on duplicate delivery, checks RosterMismatch, and suppresses duplicate
// application delivery.
func (m *Manager) HandleGroupText(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, raw []byte) error {
	if _, ok := m.cfg.Trust.IsAllowed(peer.Ed25519Pub); !ok {
		return ErrUnauthorizedMember
	}
	groupID, msgID, senderVer, body, err := outbox.DecodeGroupText(raw)
	if err != nil {
		return err
	}
	if len(body) > MaxGroupPlaintextBytes {
		return ErrGroupTextTooLong
	}

	m.mu.RLock()
	g, ok := m.groups[groupID]
	var localVer uint32
	isMember := false
	if ok {
		localVer = g.RosterVersion
		isMember = containsKey(g.Members, peer.Ed25519Pub)
	}
	m.mu.RUnlock()

	if !ok {
		return ErrGroupNotFound
	}
	if !isMember {
		return ErrNotGroupMember
	}

	if m.cfg.Sender != nil && peerAddr != nil {
		_ = m.cfg.Sender.Send(ctx, peer, peerAddr, outbox.EncodeAck(msgID))
	}

	if m.cfg.Dedup.CheckAndMark(peer.Ed25519Pub, msgID) {
		return nil
	}

	msg := GroupMessage{
		GroupID:        groupID,
		MsgID:          msgID,
		Sender:         peer,
		RosterVersion:  senderVer,
		LocalVersion:   localVer,
		RosterMismatch: senderVer != localVer,
		Body:           body,
	}
	if m.cfg.OnGroupMessage != nil {
		m.cfg.OnGroupMessage(msg)
	}
	return nil
}

// HandleGroupRoster verifies and applies a signed "p2pchat-group-roster-v1"
// control frame from an allow-listed peer.
func (m *Manager) HandleGroupRoster(_ context.Context, peer identity.PeerRecord, _ net.Addr, raw []byte) error {
	frame, err := DecodeRosterFrame(raw)
	if err != nil {
		return err
	}
	if _, ok := m.cfg.Trust.IsAllowed(peer.Ed25519Pub); !ok {
		return ErrUnauthorizedMember
	}
	if !bytes.Equal(frame.ActorEd25519Pub, peer.Ed25519Pub) {
		return ErrInvalidRosterSig
	}
	if err := m.validateAllowListedMembers(frame.Members); err != nil {
		return err
	}
	if len(frame.TargetEd25519Pub) == ed25519.PublicKeySize && frame.Action != RosterRemove && frame.Action != RosterLeave {
		if err := m.validateAllowListedMembers([]ed25519.PublicKey{frame.TargetEd25519Pub}); err != nil {
			return err
		}
	}

	m.mu.Lock()
	g, exists := m.groups[frame.GroupID]
	switch frame.Action {
	case RosterCreate:
		if !containsKey(frame.Members, m.cfg.Identity.Ed25519Pub) {
			m.mu.Unlock()
			return ErrNotGroupMember
		}
		if exists && g.RosterVersion >= frame.RosterVersion {
			m.mu.Unlock()
			return nil
		}
		g = &Group{
			ID:            frame.GroupID,
			Name:          frame.GroupName,
			Creator:       append(ed25519.PublicKey(nil), frame.ActorEd25519Pub...),
			RosterVersion: frame.RosterVersion,
			Members:       frame.Members,
			Accepted: map[string]bool{
				hex.EncodeToString(frame.ActorEd25519Pub): true,
			},
		}
		m.groups[frame.GroupID] = g

	case RosterInvite:
		if !exists {
			if !containsKey(frame.Members, m.cfg.Identity.Ed25519Pub) {
				m.mu.Unlock()
				return ErrGroupNotFound
			}
			g = &Group{
				ID:            frame.GroupID,
				Name:          frame.GroupName,
				Creator:       append(ed25519.PublicKey(nil), frame.ActorEd25519Pub...),
				RosterVersion: frame.RosterVersion,
				Members:       frame.Members,
				Accepted:      map[string]bool{hex.EncodeToString(frame.ActorEd25519Pub): true},
			}
			m.groups[frame.GroupID] = g
			break
		}
		if !containsKey(g.Members, frame.ActorEd25519Pub) {
			m.mu.Unlock()
			return ErrNotGroupMember
		}
		if frame.RosterVersion <= g.RosterVersion {
			m.mu.Unlock()
			return nil
		}
		g.RosterVersion = frame.RosterVersion
		g.Members = frame.Members

	case RosterAccept:
		if !exists {
			m.mu.Unlock()
			return ErrGroupNotFound
		}
		if !containsKey(g.Members, frame.ActorEd25519Pub) || !bytes.Equal(frame.ActorEd25519Pub, frame.TargetEd25519Pub) {
			m.mu.Unlock()
			return ErrNotGroupMember
		}
		g.Accepted[hex.EncodeToString(frame.ActorEd25519Pub)] = true

	case RosterRemove:
		if !exists {
			m.mu.Unlock()
			return ErrGroupNotFound
		}
		if !containsKey(g.Members, frame.ActorEd25519Pub) {
			m.mu.Unlock()
			return ErrNotGroupMember
		}
		if frame.RosterVersion <= g.RosterVersion {
			m.mu.Unlock()
			return nil
		}
		g.RosterVersion = frame.RosterVersion
		g.Members = frame.Members
		if len(frame.TargetEd25519Pub) == ed25519.PublicKeySize {
			delete(g.Accepted, hex.EncodeToString(frame.TargetEd25519Pub))
		}

	case RosterLeave:
		if !exists {
			m.mu.Unlock()
			return ErrGroupNotFound
		}
		if !containsKey(g.Members, frame.ActorEd25519Pub) || !bytes.Equal(frame.ActorEd25519Pub, frame.TargetEd25519Pub) {
			m.mu.Unlock()
			return ErrNotGroupMember
		}
		if frame.RosterVersion <= g.RosterVersion {
			m.mu.Unlock()
			return nil
		}
		g.RosterVersion = frame.RosterVersion
		g.Members = frame.Members
		delete(g.Accepted, hex.EncodeToString(frame.ActorEd25519Pub))

	default:
		m.mu.Unlock()
		return ErrInvalidRosterFrame
	}
	snap := cloneGroup(g)
	m.mu.Unlock()

	if m.cfg.OnRosterUpdate != nil {
		m.cfg.OnRosterUpdate(snap, frame)
	}
	return nil
}

func (m *Manager) fanOutControl(ctx context.Context, members []ed25519.PublicKey, gid [16]byte, wire []byte, resolve AddrResolver) {
	if m.cfg.Sender == nil || resolve == nil {
		return
	}
	for _, member := range members {
		if bytes.Equal(member, m.cfg.Identity.Ed25519Pub) {
			continue
		}
		if rec, addr, online := resolve(member); online && addr != nil {
			_ = m.cfg.Sender.Send(ctx, rec, addr, wire)
		}
	}
}

func (m *Manager) validateAllowListedMembers(keys []ed25519.PublicKey) error {
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return identity.ErrInvalidKeyLength
		}
		if bytes.Equal(k, m.cfg.Identity.Ed25519Pub) {
			continue
		}
		if m.cfg.Trust.IsRevoked(k) {
			return ErrUnauthorizedMember
		}
		if _, ok := m.cfg.Trust.IsAllowed(k); !ok {
			return ErrUnauthorizedMember
		}
	}
	return nil
}

func (m *Manager) remoteMembersLocked(g *Group) []ed25519.PublicKey {
	out := make([]ed25519.PublicKey, 0, len(g.Members))
	for _, k := range g.Members {
		if !bytes.Equal(k, m.cfg.Identity.Ed25519Pub) {
			out = append(out, k)
		}
	}
	return out
}

func containsKey(list []ed25519.PublicKey, target ed25519.PublicKey) bool {
	for _, k := range list {
		if bytes.Equal(k, target) {
			return true
		}
	}
	return false
}

func removeKey(list []ed25519.PublicKey, target ed25519.PublicKey) []ed25519.PublicKey {
	out := make([]ed25519.PublicKey, 0, len(list))
	for _, k := range list {
		if !bytes.Equal(k, target) {
			out = append(out, append(ed25519.PublicKey(nil), k...))
		}
	}
	return out
}

func cloneGroup(g *Group) Group {
	members := make([]ed25519.PublicKey, len(g.Members))
	for i, m := range g.Members {
		members[i] = append(ed25519.PublicKey(nil), m...)
	}
	acc := make(map[string]bool, len(g.Accepted))
	for k, v := range g.Accepted {
		acc[k] = v
	}
	return Group{
		ID:            g.ID,
		Name:          g.Name,
		Creator:       append(ed25519.PublicKey(nil), g.Creator...),
		RosterVersion: g.RosterVersion,
		Members:       members,
		Accepted:      acc,
	}
}
