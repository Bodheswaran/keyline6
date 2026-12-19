package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sync"
	"time"

	iwt "github.com/Arceliar/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"

	"keyline6/internal/identity"
)

var (
	ErrIdentityMismatch = errors.New("transport: yggdrasil core identity does not match root Ed25519/IPv6")
	ErrUnverifiedPeer   = errors.New("transport: target peer or 200::/7 IPv6 is not allow-listed")
	ErrRelayRequired    = errors.New("transport: at least one private relay or --lan-demo mode is required")
)

// RelayStatus reports live link state for a configured private relay.
type RelayStatus struct {
	Label     string
	URI       string
	PinnedKey string
	Up        bool
	Uptime    time.Duration
	Latency   time.Duration
	LastError string
}

// Config configures an embedded Yggdrasil core.Core PacketConn transport.
type Config struct {
	Identity          *identity.Identity
	Trust             *identity.TrustStore
	Relays            []string
	GroupPassword     string
	LANDemo           bool
	MaxBackoff        time.Duration
	ListenAddresses   []string
	AllowedPublicKeys []ed25519.PublicKey
	MonitorInterval   time.Duration
	Logger            core.Logger
	OnRelayStatus     func([]RelayStatus)
}

type relayTarget struct {
	label     string
	uri       string
	pinnedHex string
	pinnedKey ed25519.PublicKey
}

// Node wraps an embedded yggdrasil-go core.Core instance exposing net.PacketConn
// directly with zero TUN/TAP, zero netstack, and strict allow-listed addressing.
type Node struct {
	core      *core.Core
	multicast *multicast.Multicast
	trust     *identity.TrustStore
	relays    []relayTarget
	listeners []*core.Listener

	mu       sync.RWMutex
	statuses []RelayStatus
	statusCh chan []RelayStatus

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewNode instantiates an embedded yggdrasil-go v0.5.15 core.Core node using
// cfg.Identity's Ed25519 root key and starts the non-intrusive relay monitor.
func NewNode(cfg Config) (*Node, error) {
	if cfg.Identity == nil || cfg.Trust == nil {
		return nil, errors.New("transport: identity and trust store are required")
	}
	if len(cfg.Relays) == 0 && !cfg.LANDemo && len(cfg.ListenAddresses) == 0 {
		return nil, ErrRelayRequired
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = DefaultMaxBackoff
	}
	if cfg.MonitorInterval <= 0 {
		cfg.MonitorInterval = time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = discardLogger{}
	}

	var targets []relayTarget
	opts := []core.SetupOption{
		core.NodeInfoPrivacy(true),
	}
	if cfg.GroupPassword != "" {
		opts = append(opts, core.GroupPassword(cfg.GroupPassword))
	}

	for i, rawURI := range cfg.Relays {
		normURI, pub, err := NormalizeRelayURI(rawURI, cfg.MaxBackoff)
		if err != nil {
			return nil, fmt.Errorf("relay[%d]: %w", i, err)
		}
		label := fmt.Sprintf("Relay %c", 'A'+i)
		targets = append(targets, relayTarget{
			label:     label,
			uri:       normURI,
			pinnedHex: hex.EncodeToString(pub),
			pinnedKey: pub,
		})
		opts = append(opts, core.Peer{URI: normURI})
	}
	var listenURLs []*url.URL
	for _, la := range cfg.ListenAddresses {
		u, err := url.Parse(la)
		if err != nil || u.Scheme != "quic" {
			return nil, fmt.Errorf("%w: listener %q must use quic://", ErrInvalidRelayURI, la)
		}
		listenURLs = append(listenURLs, u)
	}
	for _, ak := range cfg.AllowedPublicKeys {
		if len(ak) != ed25519.PublicKeySize {
			return nil, identity.ErrInvalidKeyLength
		}
		opts = append(opts, core.AllowedPublicKey(append(ed25519.PublicKey(nil), ak...)))
	}

	cert, err := buildNodeCertificate(cfg.Identity.Ed25519Priv)
	if err != nil {
		return nil, err
	}

	c, err := core.New(cert, logger, opts...)
	if err != nil {
		return nil, fmt.Errorf("start yggdrasil core: %w", err)
	}

	// Assert Yggdrasil core's public key and 200::/7 IPv6 address match our root identity.
	if !bytes.Equal(c.PublicKey(), cfg.Identity.Ed25519Pub) || !c.Address().Equal(cfg.Identity.IPv6) {
		c.Stop()
		return nil, ErrIdentityMismatch
	}

	var listeners []*core.Listener
	for _, lu := range listenURLs {
		ln, lErr := c.Listen(lu, "")
		if lErr != nil {
			for _, prev := range listeners {
				prev.Cancel()
			}
			c.Stop()
			return nil, fmt.Errorf("start listener %q: %w", lu.String(), lErr)
		}
		listeners = append(listeners, ln)
	}

	var mc *multicast.Multicast
	if cfg.LANDemo {
		mc, err = multicast.New(
			c,
			logger,
			multicast.MulticastInterface{
				Regex:    regexp.MustCompile(".*"),
				Beacon:   true,
				Listen:   true,
				Password: cfg.GroupPassword,
			},
		)
		if err != nil {
			c.Stop()
			return nil, fmt.Errorf("start lan-demo multicast: %w", err)
		}
	}

	initStatuses := make([]RelayStatus, len(targets))
	for i, t := range targets {
		initStatuses[i] = RelayStatus{
			Label:     t.label,
			URI:       t.uri,
			PinnedKey: t.pinnedHex,
		}
	}

	n := &Node{
		core:      c,
		multicast: mc,
		trust:     cfg.Trust,
		relays:    targets,
		listeners: listeners,
		statuses:  initStatuses,
		statusCh:  make(chan []RelayStatus, 16),
		stopCh:    make(chan struct{}),
	}

	if len(targets) > 0 {
		n.wg.Add(1)
		go n.monitorLoop(cfg.MonitorInterval, cfg.OnRelayStatus)
	}
	return n, nil
}

func buildNodeCertificate(edPriv ed25519.PrivateKey) (*tls.Certificate, error) {
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, identity.ErrInvalidKeyLength
	}
	nc := &config.NodeConfig{
		PrivateKey: config.KeyBytes(append(ed25519.PrivateKey(nil), edPriv...)),
	}
	defer identity.ZeroBytes(nc.PrivateKey)

	if err := nc.GenerateSelfSignedCertificate(); err != nil {
		return nil, fmt.Errorf("generate yggdrasil tls cert: %w", err)
	}
	return nc.Certificate, nil
}

// ListenAddrs returns the bound addresses of any configured QUIC listeners.
func (n *Node) ListenAddrs() []net.Addr {
	out := make([]net.Addr, 0, len(n.listeners))
	for _, ln := range n.listeners {
		out = append(out, ln.Addr())
	}
	return out
}

// PacketConn exposes core.Core directly as a net.PacketConn.
func (n *Node) PacketConn() net.PacketConn {
	return n.core
}

// Core returns the underlying embedded yggdrasil-go core.Core instance.
func (n *Node) Core() *core.Core {
	return n.core
}

// Address returns the node's derived 200::/7 Yggdrasil IPv6 address.
func (n *Node) Address() net.IP {
	return n.core.Address()
}

// PublicKey returns the node's Ed25519 public key.
func (n *Node) PublicKey() ed25519.PublicKey {
	return n.core.PublicKey()
}

// MTU returns the underlying Ironwood session MTU.
func (n *Node) MTU() uint64 {
	return n.core.MTU()
}

// ResolvePeerAddr verifies peer authorization in TrustStore and returns the
// ironwood types.Addr for PacketConn.WriteTo.
func (n *Node) ResolvePeerAddr(edPub ed25519.PublicKey, xPub [32]byte) (iwt.Addr, identity.PeerRecord, error) {
	rec, err := n.trust.Authorize(edPub, xPub)
	if err != nil {
		return nil, identity.PeerRecord{}, err
	}
	addr := iwt.Addr(append(ed25519.PublicKey(nil), rec.Ed25519Pub...))
	return addr, rec, nil
}

// ResolveIPv6 maps a 200::/7 IPv6 address strictly to an allow-listed
// PeerRecord and its ironwood types.Addr. Unpaired or revoked IPv6 addresses
// are always rejected.
func (n *Node) ResolveIPv6(ip net.IP) (iwt.Addr, identity.PeerRecord, error) {
	if len(ip) != net.IPv6len || ip[0]&0xFE != 0x02 {
		return nil, identity.PeerRecord{}, ErrUnverifiedPeer
	}
	rec, ok := n.trust.LookupByIPv6(ip)
	if !ok {
		return nil, identity.PeerRecord{}, ErrUnverifiedPeer
	}
	if _, err := n.trust.Authorize(rec.Ed25519Pub, rec.X25519Pub); err != nil {
		return nil, identity.PeerRecord{}, err
	}
	derived, err := identity.DeriveIPv6(rec.Ed25519Pub)
	if err != nil || !derived.Equal(ip) {
		return nil, identity.PeerRecord{}, ErrUnverifiedPeer
	}
	addr := iwt.Addr(append(ed25519.PublicKey(nil), rec.Ed25519Pub...))
	return addr, rec, nil
}

// RetryNow kicks yggdrasil-go's built-in link actor to reconnect peers
// immediately (e.g., on cellular/Wi-Fi roaming or /retry) without overriding
// core.Core's internal backoff schedule.
func (n *Node) RetryNow() {
	n.core.RetryPeersNow()
}

// RelayStatuses returns the latest snapshot of Relay A / Relay B status.
func (n *Node) RelayStatuses() []RelayStatus {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]RelayStatus, len(n.statuses))
	copy(out, n.statuses)
	return out
}

// StatusUpdates emits relay status snapshots whenever state changes.
func (n *Node) StatusUpdates() <-chan []RelayStatus {
	return n.statusCh
}

func (n *Node) monitorLoop(interval time.Duration, cb func([]RelayStatus)) {
	defer n.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	n.pollRelayStatus(cb)
	for {
		select {
		case <-n.stopCh:
			return
		case <-ticker.C:
			n.pollRelayStatus(cb)
		}
	}
}

func (n *Node) pollRelayStatus(cb func([]RelayStatus)) {
	peers := n.core.GetPeers()
	byKey := make(map[string]core.PeerInfo, len(peers))
	byURI := make(map[string]core.PeerInfo, len(peers))
	for _, p := range peers {
		if len(p.Key) == ed25519.PublicKeySize {
			byKey[hex.EncodeToString(p.Key)] = p
		}
		if p.URI != "" {
			byURI[p.URI] = p
		}
	}

	next := make([]RelayStatus, len(n.relays))
	for i, target := range n.relays {
		st := RelayStatus{
			Label:     target.label,
			URI:       target.uri,
			PinnedKey: target.pinnedHex,
		}
		info, found := byURI[target.uri]
		if !found {
			info, found = byKey[target.pinnedHex]
		}
		if found {
			st.Up = info.Up
			st.Uptime = info.Uptime
			st.Latency = info.Latency
			if info.LastError != nil {
				st.LastError = info.LastError.Error()
			}
		}
		next[i] = st
	}

	n.mu.Lock()
	changed := len(n.statuses) != len(next)
	if !changed {
		for i := range next {
			if n.statuses[i].Up != next[i].Up || n.statuses[i].LastError != next[i].LastError {
				changed = true
				break
			}
		}
	}
	n.statuses = next
	n.mu.Unlock()

	if changed {
		snap := make([]RelayStatus, len(next))
		copy(snap, next)
		if cb != nil {
			cb(snap)
		}
		select {
		case n.statusCh <- snap:
		default:
		}
	}
}

// Close shuts down the monitor, optional multicast module, and embedded core.
func (n *Node) Close(ctx context.Context) error {
	n.stopOnce.Do(func() {
		close(n.stopCh)
	})
	done := make(chan struct{})
	go func() {
		n.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	var mcErr error
	if n.multicast != nil {
		mcErr = n.multicast.Stop()
	}
	for _, ln := range n.listeners {
		ln.Cancel()
	}
	n.core.Stop()
	return mcErr
}

type discardLogger struct{}

func (discardLogger) Printf(string, ...any)  {}
func (discardLogger) Println(...any)         {}
func (discardLogger) Infof(string, ...any)   {}
func (discardLogger) Infoln(...any)          {}
func (discardLogger) Warnf(string, ...any)   {}
func (discardLogger) Warnln(...any)          {}
func (discardLogger) Errorf(string, ...any)  {}
func (discardLogger) Errorln(...any)         {}
func (discardLogger) Debugf(string, ...any)  {}
func (discardLogger) Debugln(...any)         {}
func (discardLogger) Traceln(...any)         {}
