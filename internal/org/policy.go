// Package org implements KeyLine6's signed "p2pchat-org-policy-v1" engine,
// role-enforced communication topologies (1:1, 1:N, N:1, N:N), orgonly
// lockdown containment, and zero-shell user-scoped autostart.
package org

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"keyline6/internal/group"
	"keyline6/internal/identity"
	"keyline6/internal/transport"
)

const (
	// OrgPolicyDomain is the domain separation prefix for Ed25519-signed
	// organization policy manifests.
	OrgPolicyDomain = "p2pchat-org-policy-v1"
)

// Role defines an enrolled organization member's privilege level.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleManager  Role = "manager"
	RoleEmployee Role = "employee"
)

// TopologyKind defines the four role-enforced communication topologies.
type TopologyKind string

const (
	TopologyDirect    TopologyKind = "direct"    // 1:1 Employee <-> Employee
	TopologyBroadcast TopologyKind = "broadcast" // 1:N Manager/Admin -> Employees
	TopologyReport    TopologyKind = "report"    // N:1 Employees -> Manager(s)
	TopologyTeam      TopologyKind = "team"      // N:N Scoped pairwise group (<= 16)
)

var (
	ErrInvalidPolicy       = errors.New("org: invalid organization policy")
	ErrInvalidPolicySig    = errors.New("org: invalid p2pchat-org-policy-v1 admin signature")
	ErrAdminKeyMismatch    = errors.New("org: policy admin key does not match pinned organization key")
	ErrPolicyRollback      = errors.New("org: policy version rollback rejected")
	ErrOrgLockdown         = errors.New("org: action disabled in organization lockdown mode")
	ErrRoleForbidden       = errors.New("org: sender role not authorized for this topology")
	ErrUnknownChannel      = errors.New("org: unknown organization channel")
	ErrPolicyOverrideBlock = errors.New("org: policy path override disabled in pinned orgonly build")
)

// OrgMember describes an enrolled organization member and their verified
// Ed25519+X25519 public bundle.
type OrgMember struct {
	Ed25519Pub    ed25519.PublicKey           `json:"ed25519_pub"`
	X25519Pub     [32]byte                    `json:"x25519_pub"`
	CreatedAtUnix int64                       `json:"created_at_unix"`
	BindingSig    [ed25519.SignatureSize]byte `json:"binding_sig"`
	Alias         string                      `json:"alias"`
	Role          Role                        `json:"role"`
}

// PublicBundle converts OrgMember to an identity.PublicBundle.
func (m OrgMember) PublicBundle() identity.PublicBundle {
	return identity.PublicBundle{
		Ed25519Pub:    append(ed25519.PublicKey(nil), m.Ed25519Pub...),
		X25519Pub:     m.X25519Pub,
		CreatedAtUnix: m.CreatedAtUnix,
		BindingSig:    m.BindingSig,
	}
}

// OrgChannel defines an admin-provisioned communication channel.
type OrgChannel struct {
	ID       [16]byte            `json:"id"`
	Name     string              `json:"name"`
	Topology TopologyKind        `json:"topology"`
	Members  []ed25519.PublicKey `json:"members,omitempty"`
}

// OrgPolicy is a signed organization manifest issued by cmd/keyline6-admin.
type OrgPolicy struct {
	Version       uint64                        `json:"version"`
	OrgID         string                        `json:"org_id"`
	OrgName       string                        `json:"org_name"`
	IssuedAtUnix  int64                         `json:"issued_at_unix"`
	AdminPub      ed25519.PublicKey             `json:"admin_pub"`
	Relays        []string                      `json:"relays"`
	GroupPassword string                        `json:"group_password"`
	Members       []OrgMember                   `json:"members"`
	Revoked       []ed25519.PublicKey           `json:"revoked,omitempty"`
	Channels      []OrgChannel                  `json:"channels,omitempty"`
	AdminSig      [ed25519.SignatureSize]byte   `json:"admin_sig"`
}

// Valid reports whether r is a supported Role.
func (r Role) Valid() bool {
	return r == RoleAdmin || r == RoleManager || r == RoleEmployee
}

// Valid reports whether t is a supported TopologyKind.
func (t TopologyKind) Valid() bool {
	return t == TopologyDirect || t == TopologyBroadcast || t == TopologyReport || t == TopologyTeam
}

// Canonicalize sorts policy slices deterministically prior to signing/verifying.
func (p *OrgPolicy) Canonicalize() {
	sort.Strings(p.Relays)
	sort.Slice(p.Members, func(i, j int) bool {
		return bytes.Compare(p.Members[i].Ed25519Pub, p.Members[j].Ed25519Pub) < 0
	})
	sort.Slice(p.Revoked, func(i, j int) bool {
		return bytes.Compare(p.Revoked[i], p.Revoked[j]) < 0
	})
	for i := range p.Channels {
		sort.Slice(p.Channels[i].Members, func(a, b int) bool {
			return bytes.Compare(p.Channels[i].Members[a], p.Channels[i].Members[b]) < 0
		})
	}
	sort.Slice(p.Channels, func(i, j int) bool {
		return p.Channels[i].Name < p.Channels[j].Name
	})
}

// PolicyTranscript constructs the canonical signed byte transcript for OrgPolicy
// prefixed with OrgPolicyDomain ("p2pchat-org-policy-v1").
func PolicyTranscript(p OrgPolicy) ([]byte, error) {
	if p.Version == 0 || strings.TrimSpace(p.OrgID) == "" || strings.TrimSpace(p.OrgName) == "" || p.IssuedAtUnix <= 0 {
		return nil, ErrInvalidPolicy
	}
	if len(p.AdminPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPolicy
	}
	if len(p.Relays) == 0 || strings.TrimSpace(p.GroupPassword) == "" {
		return nil, fmt.Errorf("%w: org relays and group password are required", ErrInvalidPolicy)
	}
	for _, r := range p.Relays {
		if _, _, err := transport.ValidateRelayURI(r); err != nil {
			return nil, fmt.Errorf("%w: relay %q: %v", ErrInvalidPolicy, r, err)
		}
	}

	cp := clonePolicy(p)
	cp.Canonicalize()

	revokedSet := make(map[string]struct{}, len(cp.Revoked))
	for _, rk := range cp.Revoked {
		if len(rk) != ed25519.PublicKeySize {
			return nil, ErrInvalidPolicy
		}
		revokedSet[string(rk)] = struct{}{}
	}

	memberSet := make(map[string]OrgMember, len(cp.Members))
	for _, m := range cp.Members {
		if !m.Role.Valid() || len(m.Ed25519Pub) != ed25519.PublicKeySize {
			return nil, ErrInvalidPolicy
		}
		if err := identity.VerifyNoiseBinding(m.PublicBundle()); err != nil {
			return nil, fmt.Errorf("%w: member %s invalid binding: %v", ErrInvalidPolicy, m.Alias, err)
		}
		if _, rev := revokedSet[string(m.Ed25519Pub)]; rev {
			return nil, fmt.Errorf("%w: revoked key cannot remain in active members", ErrInvalidPolicy)
		}
		memberSet[string(m.Ed25519Pub)] = m
	}

	for _, ch := range cp.Channels {
		if !ch.Topology.Valid() || strings.TrimSpace(ch.Name) == "" {
			return nil, ErrInvalidPolicy
		}
		if ch.Topology == TopologyTeam && len(ch.Members) > group.MaxGroupMembers {
			return nil, fmt.Errorf("%w: team %q exceeds %d member cap", ErrInvalidPolicy, ch.Name, group.MaxGroupMembers)
		}
		for _, mk := range ch.Members {
			if _, ok := memberSet[string(mk)]; !ok {
				return nil, fmt.Errorf("%w: channel %q references non-enrolled key", ErrInvalidPolicy, ch.Name)
			}
		}
	}

	buf := make([]byte, 0, 1024)
	buf = append(buf, OrgPolicyDomain...)
	buf = binary.BigEndian.AppendUint64(buf, cp.Version)
	buf = appendStr(buf, cp.OrgID)
	buf = appendStr(buf, cp.OrgName)
	buf = binary.BigEndian.AppendUint64(buf, uint64(cp.IssuedAtUnix))
	buf = append(buf, cp.AdminPub...)
	buf = appendStr(buf, cp.GroupPassword)

	buf = binary.BigEndian.AppendUint32(buf, uint32(len(cp.Relays)))
	for _, r := range cp.Relays {
		buf = appendStr(buf, r)
	}

	buf = binary.BigEndian.AppendUint32(buf, uint32(len(cp.Members)))
	for _, m := range cp.Members {
		buf = append(buf, m.Ed25519Pub...)
		buf = append(buf, m.X25519Pub[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(m.CreatedAtUnix))
		buf = append(buf, m.BindingSig[:]...)
		buf = appendStr(buf, m.Alias)
		buf = appendStr(buf, string(m.Role))
	}

	buf = binary.BigEndian.AppendUint32(buf, uint32(len(cp.Revoked)))
	for _, rk := range cp.Revoked {
		buf = append(buf, rk...)
	}

	buf = binary.BigEndian.AppendUint32(buf, uint32(len(cp.Channels)))
	for _, ch := range cp.Channels {
		buf = append(buf, ch.ID[:]...)
		buf = appendStr(buf, ch.Name)
		buf = appendStr(buf, string(ch.Topology))
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(ch.Members)))
		for _, mk := range ch.Members {
			buf = append(buf, mk...)
		}
	}
	return buf, nil
}

// SignPolicy signs p using the offline Organization Root Ed25519 private key.
func SignPolicy(adminPriv ed25519.PrivateKey, p OrgPolicy) (OrgPolicy, error) {
	if len(adminPriv) != ed25519.PrivateKeySize {
		return OrgPolicy{}, identity.ErrInvalidKeyLength
	}
	p.AdminPub = append(ed25519.PublicKey(nil), adminPriv.Public().(ed25519.PublicKey)...)
	p.Canonicalize()
	transcript, err := PolicyTranscript(p)
	if err != nil {
		return OrgPolicy{}, err
	}
	sig := ed25519.Sign(adminPriv, transcript)
	copy(p.AdminSig[:], sig)
	return p, nil
}

// VerifyPolicy validates the policy structure, checks pinnedAdminPub (when
// non-empty), verifies the Ed25519 AdminSig, and checks anti-rollback version.
func VerifyPolicy(p OrgPolicy, pinnedAdminPub ed25519.PublicKey, minVersion uint64) error {
	if len(pinnedAdminPub) > 0 {
		if len(pinnedAdminPub) != ed25519.PublicKeySize || !bytes.Equal(p.AdminPub, pinnedAdminPub) {
			return ErrAdminKeyMismatch
		}
	}
	transcript, err := PolicyTranscript(p)
	if err != nil {
		return err
	}
	if !ed25519.Verify(p.AdminPub, transcript, p.AdminSig[:]) {
		return ErrInvalidPolicySig
	}
	if p.Version < minVersion {
		return fmt.Errorf("%w: policy version %d < stored version %d", ErrPolicyRollback, p.Version, minVersion)
	}
	return nil
}

// LoadAndVerifyPolicy reads an org-lock.policy JSON file, verifies it against
// pinnedAdminPub and anti-rollback version, and updates the version store.
func LoadAndVerifyPolicy(policyPath string, pinnedAdminPub ed25519.PublicKey, versionStore *VersionStore) (OrgPolicy, error) {
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return OrgPolicy{}, fmt.Errorf("read org policy %q: %w", policyPath, err)
	}
	var p OrgPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return OrgPolicy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	var minVer uint64
	if versionStore != nil {
		minVer = versionStore.Get(p.OrgID)
	}
	if err := VerifyPolicy(p, pinnedAdminPub, minVer); err != nil {
		return OrgPolicy{}, err
	}
	if versionStore != nil && p.Version > minVer {
		if err := versionStore.Set(p.OrgID, p.Version); err != nil {
			return OrgPolicy{}, err
		}
	}
	return p, nil
}

// SavePolicy writes a verified signed OrgPolicy atomically (0644 for read-only
// IT deployment or 0600 if sensitive).
func SavePolicy(path string, p OrgPolicy) error {
	if err := VerifyPolicy(p, nil, 0); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return identity.WriteAtomic0600(path, data)
}

// SyncTrustStore enforces a fail-closed allow-list on trust: all policy
// revocations are tombstoned, any non-policy peer is removed/revoked, and
// enrolled org peers are added with their verified bundles.
func SyncTrustStore(trust *identity.TrustStore, p OrgPolicy, localPub ed25519.PublicKey) error {
	if trust == nil {
		return errors.New("org: trust store required")
	}
	active := make(map[string]OrgMember, len(p.Members))
	for _, m := range p.Members {
		active[hex.EncodeToString(m.Ed25519Pub)] = m
	}
	for _, rk := range p.Revoked {
		if err := trust.Revoke(rk, "org-policy-revoked", nowUTC()); err != nil {
			return err
		}
	}
	for _, existing := range trust.ListAllowed() {
		idHex := hex.EncodeToString(existing.Ed25519Pub)
		if _, ok := active[idHex]; !ok {
			if err := trust.Revoke(existing.Ed25519Pub, "removed-from-org-policy", nowUTC()); err != nil {
				return err
			}
		}
	}
	for _, m := range p.Members {
		if bytes.Equal(m.Ed25519Pub, localPub) {
			continue
		}
		if _, err := trust.Pair(m.PublicBundle(), m.Alias, nowUTC()); err != nil {
			return fmt.Errorf("sync org member %s: %w", m.Alias, err)
		}
	}
	return nil
}

// MemberRole looks up edPub's active Role in p.
func (p *OrgPolicy) MemberRole(edPub ed25519.PublicKey) (OrgMember, bool) {
	for _, m := range p.Members {
		if bytes.Equal(m.Ed25519Pub, edPub) {
			return m, true
		}
	}
	return OrgMember{}, false
}

// FindChannel locates an OrgChannel by name.
func (p *OrgPolicy) FindChannel(name string) (OrgChannel, bool) {
	for _, ch := range p.Channels {
		if strings.EqualFold(ch.Name, name) {
			return ch, true
		}
	}
	return OrgChannel{}, false
}

// NewChannelID generates a random 16-byte channel identifier.
func NewChannelID() ([16]byte, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return [16]byte{}, err
	}
	return id, nil
}

// VersionStore persists highest seen PolicyVersion per OrgID atomically to
// prevent policy rollback attacks across restarts.
type VersionStore struct {
	path     string
	versions map[string]uint64
}

type versionDisk struct {
	Version int               `json:"version"`
	Orgs    map[string]uint64 `json:"orgs"`
}

func NewVersionStore(path string) (*VersionStore, error) {
	vs := &VersionStore{
		path:     path,
		versions: make(map[string]uint64),
	}
	if path == "" {
		return vs, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return vs, nil
		}
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: got %o", identity.ErrInsecureFileMode, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var disk versionDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return nil, err
	}
	if disk.Orgs != nil {
		vs.versions = disk.Orgs
	}
	return vs, nil
}

func (s *VersionStore) Get(orgID string) uint64 {
	return s.versions[orgID]
}

func (s *VersionStore) Set(orgID string, ver uint64) error {
	s.versions[orgID] = ver
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(versionDisk{Version: 1, Orgs: s.versions}, "", "  ")
	if err != nil {
		return err
	}
	return identity.WriteAtomic0600(s.path, data)
}

func nowUTC() time.Time { return time.Now().UTC() }

func appendStr(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, s...)
}

func clonePolicy(p OrgPolicy) OrgPolicy {
	cp := p
	cp.AdminPub = append(ed25519.PublicKey(nil), p.AdminPub...)
	cp.Relays = append([]string(nil), p.Relays...)
	cp.Members = make([]OrgMember, len(p.Members))
	for i, m := range p.Members {
		cp.Members[i] = m
		cp.Members[i].Ed25519Pub = append(ed25519.PublicKey(nil), m.Ed25519Pub...)
	}
	cp.Revoked = make([]ed25519.PublicKey, len(p.Revoked))
	for i, rk := range p.Revoked {
		cp.Revoked[i] = append(ed25519.PublicKey(nil), rk...)
	}
	cp.Channels = make([]OrgChannel, len(p.Channels))
	for i, ch := range p.Channels {
		cp.Channels[i] = ch
		cp.Channels[i].Members = make([]ed25519.PublicKey, len(ch.Members))
		for j, mk := range ch.Members {
			cp.Channels[i].Members[j] = append(ed25519.PublicKey(nil), mk...)
		}
	}
	return cp
}
