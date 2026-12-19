package outbox

import (
	"context"
	"net"

	"keyline6/internal/identity"
)

// Sender abstracts protocol.Manager's authenticated transport send.
type Sender interface {
	Send(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, payload []byte) error
}

// DirectMessage is a deduplicated direct message delivered to the app layer.
type DirectMessage struct {
	Peer  identity.PeerRecord
	MsgID MsgID
	Body  []byte
}

// GroupFrameHandler processes incoming FrameGroupText and FrameGroupRoster frames.
type GroupFrameHandler interface {
	HandleGroupText(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, raw []byte) error
	HandleGroupRoster(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, raw []byte) error
}

// Dispatcher coordinates encrypted outbox queuing, ACK handling, duplicate
// suppression (with ACK re-emission), and flush-on-reconnect.
type Dispatcher struct {
	Store         *Store
	Dedup         *DedupCache
	Sender        Sender
	GroupHandler  GroupFrameHandler
	OnDirect      func(DirectMessage)
	OnAck         func(peer identity.PeerRecord, entry Entry)
	OnCustomFrame func(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, payload []byte) error
}

// SendDirect enqueues a direct text message in the encrypted outbox, attempts
// immediate delivery, and transitions it to StateSent upon transport write.
func (d *Dispatcher) SendDirect(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, body []byte) (Entry, error) {
	msgID, err := NewMsgID()
	if err != nil {
		return Entry{}, err
	}
	wire := EncodeDirectText(msgID, body)
	entry, err := d.Store.Enqueue(peer.Ed25519Pub, msgID, nil, wire)
	if err != nil {
		return Entry{}, err
	}
	if d.Sender != nil && peerAddr != nil {
		if err := d.Sender.Send(ctx, peer, peerAddr, wire); err == nil {
			_ = d.Store.MarkSent(peer.Ed25519Pub, msgID)
			entry.State = StateSent
			entry.Attempts = 1
		} else {
			return entry, err
		}
	}
	return entry, nil
}

// FlushPeer attempts to re-send all unacknowledged outbox entries for peer.
func (d *Dispatcher) FlushPeer(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr) (sent int, err error) {
	if d.Sender == nil || peerAddr == nil {
		return 0, nil
	}
	pending := d.Store.PendingForPeer(peer.Ed25519Pub)
	for _, entry := range pending {
		if sendErr := d.Sender.Send(ctx, peer, peerAddr, entry.WirePayload); sendErr != nil {
			return sent, sendErr
		}
		_ = d.Store.MarkSent(peer.Ed25519Pub, entry.MsgID)
		sent++
	}
	return sent, nil
}

// HandleIncoming processes an authenticated Noise_IK application payload.
func (d *Dispatcher) HandleIncoming(ctx context.Context, peer identity.PeerRecord, peerAddr net.Addr, payload []byte) error {
	if len(payload) == 0 {
		return ErrInvalidAppFrame
	}
	switch FrameType(payload[0]) {
	case FrameDirectText:
		msgID, body, err := DecodeDirectText(payload)
		if err != nil {
			return err
		}
		// Always re-emit ACK even if duplicate (e.g. previous ACK was dropped).
		if d.Sender != nil && peerAddr != nil {
			_ = d.Sender.Send(ctx, peer, peerAddr, EncodeAck(msgID))
		}
		if d.Dedup != nil && d.Dedup.CheckAndMark(peer.Ed25519Pub, msgID) {
			return nil
		}
		if d.OnDirect != nil {
			d.OnDirect(DirectMessage{
				Peer:  peer,
				MsgID: msgID,
				Body:  body,
			})
		}
		return nil

	case FrameAck:
		msgID, err := DecodeAck(payload)
		if err != nil {
			return err
		}
		removed, found, err := d.Store.Ack(peer.Ed25519Pub, msgID)
		if err != nil {
			return err
		}
		if found && d.OnAck != nil {
			d.OnAck(peer, removed)
		}
		return nil

	case FrameGroupText:
		if d.GroupHandler == nil {
			return ErrInvalidAppFrame
		}
		return d.GroupHandler.HandleGroupText(ctx, peer, peerAddr, payload)

	case FrameGroupRoster:
		if d.GroupHandler == nil {
			return ErrInvalidAppFrame
		}
		return d.GroupHandler.HandleGroupRoster(ctx, peer, peerAddr, payload)

	default:
		if d.OnCustomFrame != nil {
			return d.OnCustomFrame(ctx, peer, peerAddr, payload)
		}
		return ErrInvalidAppFrame
	}
}
