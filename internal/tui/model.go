package tui

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"keyline6/internal/outbox"
	"keyline6/internal/sanitize"
	"keyline6/internal/transport"
)

type targetKind int

const (
	targetNone targetKind = iota
	targetPeer
	targetGroup
)

// Model holds all thread-safe RAM-only TUI state, composer input, active
// selection, failure prompt, and slash-command dispatch.
type Model struct {
	mu  sync.Mutex
	cfg Config

	relays         []transport.RelayStatus
	peers          []PeerSummary
	groups         []GroupSummary
	knownConnected map[string]bool

	activeKind         targetKind
	activeIdx          int
	railHidden         bool
	scrollOff          int
	composer           string
	failed             *FailedDraft
	confirmRot         bool
	activeModal        ModalKind
	pairCopied         string
	modalPairCode      string
	modalPairAlias     string
	modalPairField     int
	modalGroupName     string
	modalGroupSelected map[string]bool
	modalGroupCursor   int
	modalGroupField    int
	modalOutboxLines   []string
	modalError         string
	lastLayout         uiLayout
	outboxCount        int
	topAlert           string
	transcript         []TranscriptEntry
	quitReq            bool
	notifyState        string
}

// NewModel creates a RAM-only TUI Model.
func NewModel(cfg Config) *Model {
	if !cfg.UseASCII {
		cfg.UseASCII = DetectASCIIFallback()
	}
	if buildOrgOnly {
		cfg.OrgOnly = true
	}
	return &Model{
		cfg:                cfg,
		knownConnected:     make(map[string]bool),
		notifyState:        cfg.NotifyMode,
		modalGroupSelected: make(map[string]bool),
	}
}

// Snapshot returns a thread-safe copy of UI state for rendering or testing.
type Snapshot struct {
	Cfg                Config
	Relays             []transport.RelayStatus
	Peers              []PeerSummary
	Groups             []GroupSummary
	ActiveKind         targetKind
	ActiveIdx          int
	RailHidden         bool
	ScrollOff          int
	Composer           string
	ByteLimit          int
	ByteCount          int
	Failed             *FailedDraft
	ConfirmRot         bool
	ActiveModal        ModalKind
	PairModal          bool
	PairCopied         string
	ModalPairCode      string
	ModalPairAlias     string
	ModalPairField     int
	ModalGroupName     string
	ModalGroupSelected map[string]bool
	ModalGroupCursor   int
	ModalGroupField    int
	ModalOutboxLines   []string
	ModalError         string
	OutboxCount        int
	TopAlert           string
	Transcript         []TranscriptEntry
	NotifyState        string
	QuitReq            bool
}

func (m *Model) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	limit := m.currentByteLimitLocked()
	var failedCopy *FailedDraft
	if m.failed != nil {
		cp := *m.failed
		failedCopy = &cp
	}
	selCopy := make(map[string]bool, len(m.modalGroupSelected))
	for k, v := range m.modalGroupSelected {
		if v {
			selCopy[k] = true
		}
	}
	return Snapshot{
		Cfg:                m.cfg,
		Relays:             append([]transport.RelayStatus(nil), m.relays...),
		Peers:              append([]PeerSummary(nil), m.peers...),
		Groups:             append([]GroupSummary(nil), m.groups...),
		ActiveKind:         m.activeKind,
		ActiveIdx:          m.activeIdx,
		RailHidden:         m.railHidden,
		ScrollOff:          m.scrollOff,
		Composer:           m.composer,
		ByteLimit:          limit,
		ByteCount:          len(m.composer),
		Failed:             failedCopy,
		ConfirmRot:         m.confirmRot,
		ActiveModal:        m.activeModal,
		PairModal:          m.activeModal == ModalMyCode,
		PairCopied:         m.pairCopied,
		ModalPairCode:      m.modalPairCode,
		ModalPairAlias:     m.modalPairAlias,
		ModalPairField:     m.modalPairField,
		ModalGroupName:     m.modalGroupName,
		ModalGroupSelected: selCopy,
		ModalGroupCursor:   m.modalGroupCursor,
		ModalGroupField:    m.modalGroupField,
		ModalOutboxLines:   append([]string(nil), m.modalOutboxLines...),
		ModalError:         m.modalError,
		OutboxCount:        m.outboxCount,
		TopAlert:           m.topAlert,
		Transcript:         append([]TranscriptEntry(nil), m.transcript...),
		NotifyState:        m.notifyState,
		QuitReq:            m.quitReq,
	}
}

func (m *Model) currentByteLimitLocked() int {
	if m.activeKind == targetGroup {
		return MaxGroupBytes
	}
	return MaxDirectBytes
}

// ActiveByteLimit returns 3500 for 1:1 chats and 3400 for group chats.
func (m *Model) ActiveByteLimit() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.currentByteLimitLocked()
}

// SetComposer sets composer text if within byte limit (used in tests/paste).
func (m *Model) SetComposer(s string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(s) > m.currentByteLimitLocked() {
		return false
	}
	m.composer = s
	return true
}

// SetOutboxCount updates the top status bar's encrypted outbox counter.
func (m *Model) SetOutboxCount(n int) {
	m.mu.Lock()
	if n < 0 {
		n = 0
	}
	m.outboxCount = n
	m.mu.Unlock()
}

// SetTopAlert displays a brief background-activity indicator in the top bar.
func (m *Model) SetTopAlert(alert string) {
	m.mu.Lock()
	m.topAlert = sanitize.SanitizeSingleLine(alert)
	m.mu.Unlock()
}

// IsFocusedPeer reports whether peerPub is the currently active 1:1 chat.
func (m *Model) IsFocusedPeer(peerPub ed25519.PublicKey) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeKind != targetPeer || m.activeIdx < 0 || m.activeIdx >= len(m.peers) {
		return false
	}
	return bytes.Equal(m.peers[m.activeIdx].Ed25519Pub, peerPub)
}

// IsFocusedGroup reports whether groupID is the currently active group chat.
func (m *Model) IsFocusedGroup(groupID [16]byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeKind != targetGroup || m.activeIdx < 0 || m.activeIdx >= len(m.groups) {
		return false
	}
	return m.groups[m.activeIdx].ID == groupID
}

// SetPairModal opens or closes the unwrapped Quick-Pair overlay.
func (m *Model) SetPairModal(open bool, statusNote string) {
	m.mu.Lock()
	if open {
		m.activeModal = ModalMyCode
		m.pairCopied = statusNote
		m.modalError = ""
	} else if m.activeModal == ModalMyCode {
		m.activeModal = ModalNone
		m.modalError = ""
	}
	m.mu.Unlock()
}

// PrefillComposer replaces composer text (used by [F3] Paste Peer Code).
func (m *Model) PrefillComposer(prefix string) {
	m.mu.Lock()
	m.activeModal = ModalNone
	m.modalError = ""
	m.composer = prefix
	m.mu.Unlock()
}

// OpenModal opens a popup dialog while enforcing orgonly lockdown rules.
// Main composer text is always preserved untouched.
func (m *Model) OpenModal(kind ModalKind) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if (m.cfg.OrgOnly || m.cfg.OrgBadge != "") && (kind == ModalPair || kind == ModalGroup) {
		m.transcript = append(m.transcript, TranscriptEntry{
			Timestamp: time.Now().Format("15:04:05"),
			Banner:    BannerInfo,
			Body:      "Blocked in keyline6-org lockdown mode.",
		})
		m.scrollOff = 0
		return false
	}
	m.activeModal = kind
	m.modalError = ""
	switch kind {
	case ModalPair:
		m.modalPairCode = ""
		m.modalPairAlias = ""
		m.modalPairField = 0
	case ModalGroup:
		m.modalGroupName = ""
		m.modalGroupSelected = make(map[string]bool)
		m.modalGroupCursor = 0
		m.modalGroupField = 0
	case ModalOutbox:
		m.refreshOutboxModalLocked()
	}
	return true
}

func (m *Model) refreshOutboxModalLocked() {
	detailsFn := m.cfg.Actions.OutboxDetails
	sumFn := m.cfg.Actions.OutboxSummary
	count := m.outboxCount
	m.mu.Unlock()
	var lines []string
	if detailsFn != nil {
		lines = detailsFn()
	} else if sumFn != nil {
		lines = []string{sumFn()}
	} else {
		lines = []string{fmt.Sprintf("Encrypted outbox pending entries: %d", count)}
	}
	if len(lines) == 0 {
		lines = []string{"Outbox empty (0 pending entries)."}
	}
	m.mu.Lock()
	m.modalOutboxLines = lines
}

// RetryOutboxModal triggers RetryNetwork and refreshes ModalOutbox lines.
func (m *Model) RetryOutboxModal() {
	m.mu.Lock()
	retryFn := m.cfg.Actions.RetryNetwork
	m.mu.Unlock()
	if retryFn != nil {
		res := retryFn()
		m.AddBanner(BannerInfo, res)
	}
	m.mu.Lock()
	if m.activeModal == ModalOutbox {
		m.refreshOutboxModalLocked()
	}
	m.mu.Unlock()
}

// CloseModal dismisses any open modal without altering composer draft text.
func (m *Model) CloseModal() {
	m.mu.Lock()
	m.activeModal = ModalNone
	m.modalError = ""
	m.mu.Unlock()
}

// SetLayout stores the latest rendered hitbox geometry for mouse event mapping.
func (m *Model) SetLayout(l uiLayout) {
	m.mu.Lock()
	m.lastLayout = l
	m.mu.Unlock()
}

// Layout returns a copy of the latest rendered hitbox geometry.
func (m *Model) Layout() uiLayout {
	m.mu.Lock()
	defer m.mu.Unlock()
	return uiLayout{
		modalRect: m.lastLayout.modalRect,
		hasModal:  m.lastLayout.hasModal,
		hitboxes:  append([]hitbox(nil), m.lastLayout.hitboxes...),
		chatRect:  m.lastLayout.chatRect,
	}
}

// ModalSwitchField cycles focus between fields in the active popup modal.
func (m *Model) ModalSwitchField(next bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.activeModal {
	case ModalPair:
		m.modalPairField = (m.modalPairField + 1) % 2
	case ModalGroup:
		if len(m.peers) > 0 {
			m.modalGroupField = (m.modalGroupField + 1) % 2
		}
	}
}

// ModalSetField focuses a specific field index inside an open modal.
func (m *Model) ModalSetField(idx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.activeModal {
	case ModalPair:
		if idx == 0 || idx == 1 {
			m.modalPairField = idx
		}
	case ModalGroup:
		if idx == 0 || idx == 1 {
			m.modalGroupField = idx
		}
	}
}

// ModalMoveCursor moves selection cursor inside ModalGroup's contact list.
func (m *Model) ModalMoveCursor(delta int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeModal != ModalGroup || len(m.peers) == 0 {
		return
	}
	m.modalGroupCursor += delta
	if m.modalGroupCursor < 0 {
		m.modalGroupCursor = 0
	}
	if m.modalGroupCursor >= len(m.peers) {
		m.modalGroupCursor = len(m.peers) - 1
	}
}

// ModalToggleGroupMember toggles contact selection in ModalGroup, enforcing the
// <= 16 total member cap (up to 15 peers + local user).
func (m *Model) ModalToggleGroupMember(idx int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.activeModal != ModalGroup || idx < 0 || idx >= len(m.peers) {
		return false
	}
	keyHex := hex.EncodeToString(m.peers[idx].Ed25519Pub)
	if m.modalGroupSelected == nil {
		m.modalGroupSelected = make(map[string]bool)
	}
	if m.modalGroupSelected[keyHex] {
		delete(m.modalGroupSelected, keyHex)
		m.modalError = ""
		return true
	}
	// Local user is 1 member; allow at most 15 peers (16 total).
	if len(m.modalGroupSelected) >= 15 {
		m.modalError = "Max 16 members allowed (including you)"
		return false
	}
	m.modalGroupSelected[keyHex] = true
	m.modalError = ""
	return true
}

// ModalAppendRune appends a printable rune to the active modal input field.
func (m *Model) ModalAppendRune(r rune) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r < 0x20 || r == 0x7f {
		return
	}
	switch m.activeModal {
	case ModalPair:
		if m.modalPairField == 0 {
			if len(m.modalPairCode) < 512 {
				m.modalPairCode += string(r)
			}
		} else {
			if len(m.modalPairAlias) < 32 {
				m.modalPairAlias += string(r)
			}
		}
		m.modalError = ""
	case ModalGroup:
		if m.modalGroupField == 0 {
			if len(m.modalGroupName) < 32 {
				m.modalGroupName += string(r)
			}
			m.modalError = ""
		} else if r == ' ' {
			idx := m.modalGroupCursor
			m.mu.Unlock()
			m.ModalToggleGroupMember(idx)
			m.mu.Lock()
		}
	}
}

// ModalBackspace deletes the last UTF-8 rune in the focused modal text field.
func (m *Model) ModalBackspace() {
	m.mu.Lock()
	defer m.mu.Unlock()
	trimLast := func(s string) string {
		if s == "" {
			return s
		}
		_, sz := utf8.DecodeLastRuneInString(s)
		return s[:len(s)-sz]
	}
	switch m.activeModal {
	case ModalPair:
		if m.modalPairField == 0 {
			m.modalPairCode = trimLast(m.modalPairCode)
		} else {
			m.modalPairAlias = trimLast(m.modalPairAlias)
		}
		m.modalError = ""
	case ModalGroup:
		if m.modalGroupField == 0 {
			m.modalGroupName = trimLast(m.modalGroupName)
			m.modalError = ""
		}
	}
}

// SubmitPairModal sanitizes inputs and invokes Actions.PairPeer (blocked in OrgOnly).
func (m *Model) SubmitPairModal() bool {
	m.mu.Lock()
	if m.cfg.OrgOnly || m.cfg.OrgBadge != "" {
		m.activeModal = ModalNone
		m.mu.Unlock()
		return false
	}
	code := sanitize.SanitizeSingleLine(strings.TrimSpace(m.modalPairCode))
	alias := sanitize.SanitizeSingleLine(strings.TrimSpace(m.modalPairAlias))
	pairFn := m.cfg.Actions.PairPeer
	if code == "" {
		m.modalError = "Pairing Code is required"
		m.mu.Unlock()
		return false
	}
	m.mu.Unlock()

	if pairFn == nil {
		m.CloseModal()
		return true
	}
	res, err := pairFn(code, alias)
	if err != nil {
		m.mu.Lock()
		m.modalError = sanitize.SanitizeSingleLine(err.Error())
		m.mu.Unlock()
		return false
	}
	m.CloseModal()
	m.AddBanner(BannerInfo, res)
	return true
}

// SubmitGroupModal validates sanitized name + selected members (<=16) and invokes /group create.
func (m *Model) SubmitGroupModal() bool {
	m.mu.Lock()
	if m.cfg.OrgOnly || m.cfg.OrgBadge != "" {
		m.activeModal = ModalNone
		m.mu.Unlock()
		return false
	}
	name := sanitize.SanitizeSingleLine(strings.TrimSpace(m.modalGroupName))
	if name == "" {
		m.modalError = "Group Name is required"
		m.mu.Unlock()
		return false
	}
	if len(m.modalGroupSelected) > 15 {
		m.modalError = "Max 16 members allowed (including you)"
		m.mu.Unlock()
		return false
	}
	args := []string{"create", name}
	for _, p := range m.peers {
		kHex := hex.EncodeToString(p.Ed25519Pub)
		if m.modalGroupSelected[kHex] {
			args = append(args, kHex)
		}
	}
	groupFn := m.cfg.Actions.GroupCmd
	m.mu.Unlock()

	if groupFn == nil {
		m.CloseModal()
		return true
	}
	res, err := groupFn(args)
	if err != nil {
		m.mu.Lock()
		m.modalError = sanitize.SanitizeSingleLine(err.Error())
		m.mu.Unlock()
		return false
	}
	m.CloseModal()
	m.AddBanner(BannerInfo, res)
	return true
}

// CycleTarget cycles through Contacts and #Groups cleanly on [Tab], returning
// the newly selected peer alias/key if a peer was selected.
func (m *Model) CycleTarget() string {
	m.mu.Lock()
	totalPeers := len(m.peers)
	totalGroups := len(m.groups)
	if totalPeers == 0 && totalGroups == 0 {
		m.mu.Unlock()
		return ""
	}
	var label string
	var connectTarget string
	switch m.activeKind {
	case targetNone:
		if totalPeers > 0 {
			m.activeKind = targetPeer
			m.activeIdx = 0
			m.peers[0].Unread = 0
			label = FormatPeerTag(m.peers[0].Alias, m.peers[0].Ed25519Pub)
			connectTarget = m.peers[0].IPv6
		} else {
			m.activeKind = targetGroup
			m.activeIdx = 0
			m.groups[0].Unread = 0
			label = "#" + sanitize.SanitizeSingleLine(m.groups[0].Name)
		}
	case targetPeer:
		if m.activeIdx+1 < totalPeers {
			m.activeIdx++
			m.peers[m.activeIdx].Unread = 0
			label = FormatPeerTag(m.peers[m.activeIdx].Alias, m.peers[m.activeIdx].Ed25519Pub)
			connectTarget = m.peers[m.activeIdx].IPv6
		} else if totalGroups > 0 {
			m.activeKind = targetGroup
			m.activeIdx = 0
			m.groups[0].Unread = 0
			label = "#" + sanitize.SanitizeSingleLine(m.groups[0].Name)
		} else {
			m.activeIdx = 0
			m.peers[0].Unread = 0
			label = FormatPeerTag(m.peers[0].Alias, m.peers[0].Ed25519Pub)
			connectTarget = m.peers[0].IPv6
		}
	case targetGroup:
		if m.activeIdx+1 < totalGroups {
			m.activeIdx++
			m.groups[m.activeIdx].Unread = 0
			label = "#" + sanitize.SanitizeSingleLine(m.groups[m.activeIdx].Name)
		} else if totalPeers > 0 {
			m.activeKind = targetPeer
			m.activeIdx = 0
			m.peers[0].Unread = 0
			label = FormatPeerTag(m.peers[0].Alias, m.peers[0].Ed25519Pub)
			connectTarget = m.peers[0].IPv6
		} else {
			m.activeIdx = 0
			m.groups[0].Unread = 0
			label = "#" + sanitize.SanitizeSingleLine(m.groups[0].Name)
		}
	}
	connectFn := m.cfg.Actions.Connect
	m.mu.Unlock()

	if connectTarget != "" && connectFn != nil {
		go func() {
			_, _ = connectFn(connectTarget)
		}()
	}
	return label
}

// AppendRune appends a printable rune to the composer if UTF-8 byte count
// stays within the 3500 B / 3400 B limit.
func (m *Model) AppendRune(r rune) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := utf8.RuneLen(r)
	if n < 0 || len(m.composer)+n > m.currentByteLimitLocked() {
		return false
	}
	m.composer += string(r)
	return true
}

// Backspace deletes the last UTF-8 rune in the composer.
func (m *Model) Backspace() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.composer == "" {
		return
	}
	_, size := utf8.DecodeLastRuneInString(m.composer)
	m.composer = m.composer[:len(m.composer)-size]
}

// ToggleRail collapses or expands the left Contacts/#Groups rail.
func (m *Model) ToggleRail() {
	m.mu.Lock()
	m.railHidden = !m.railHidden
	m.mu.Unlock()
}

// Scroll adjusts RAM transcript scroll offset.
func (m *Model) Scroll(delta int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scrollOff += delta
	if m.scrollOff < 0 {
		m.scrollOff = 0
	}
	if m.scrollOff >= len(m.transcript) && len(m.transcript) > 0 {
		m.scrollOff = len(m.transcript) - 1
	}
}

// UpdateRelays updates Relay A / Relay B status bar items.
func (m *Model) UpdateRelays(relays []transport.RelayStatus) {
	m.mu.Lock()
	m.relays = append([]transport.RelayStatus(nil), relays...)
	m.mu.Unlock()
}

// UpdatePeers replaces the Contacts list, preserves unread counts and the
// currently selected peer across list reordering, selects an initial peer if
// none is active, and logs symmetric Noise_IK session banners.
func (m *Model) UpdatePeers(peers []PeerSummary) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var selectedPub ed25519.PublicKey
	if m.activeKind == targetPeer && m.activeIdx >= 0 && m.activeIdx < len(m.peers) {
		selectedPub = append(ed25519.PublicKey(nil), m.peers[m.activeIdx].Ed25519Pub...)
	}

	unreadByHex := make(map[string]int, len(m.peers))
	for _, old := range m.peers {
		unreadByHex[hex.EncodeToString(old.Ed25519Pub)] = old.Unread
	}

	next := make([]PeerSummary, len(peers))
	var newlyConnected []string
	for i, p := range peers {
		k := hex.EncodeToString(p.Ed25519Pub)
		if p.Unread == 0 {
			p.Unread = unreadByHex[k]
		}
		next[i] = p
		wasConn := m.knownConnected[k]
		if p.Connected && !wasConn {
			newlyConnected = append(newlyConnected, FormatPeerTag(p.Alias, p.Ed25519Pub))
		}
		m.knownConnected[k] = p.Connected
	}
	m.peers = next
	if len(selectedPub) > 0 && m.activeKind == targetPeer {
		matched := false
		for i, p := range m.peers {
			if bytes.Equal(p.Ed25519Pub, selectedPub) {
				m.activeIdx = i
				matched = true
				break
			}
		}
		if !matched {
			if len(m.peers) > 0 {
				m.activeIdx = 0
			} else {
				m.activeKind = targetNone
				m.activeIdx = 0
			}
		}
	} else if m.activeKind == targetNone && len(m.peers) > 0 {
		m.activeKind = targetPeer
		m.activeIdx = 0
	}
	for _, tag := range newlyConnected {
		m.transcript = append(m.transcript, TranscriptEntry{
			Timestamp: time.Now().Format("15:04:05"),
			Banner:    BannerInfo,
			Body:      "Connected Noise_IK session with " + tag + " [PQ: X25519+ML-KEM-768]",
		})
	}
}

// UpdateGroups replaces the #Groups list while preserving the selected group ID.
func (m *Model) UpdateGroups(groups []GroupSummary) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var selectedID [16]byte
	hasSelected := m.activeKind == targetGroup && m.activeIdx >= 0 && m.activeIdx < len(m.groups)
	if hasSelected {
		selectedID = m.groups[m.activeIdx].ID
	}
	m.groups = append([]GroupSummary(nil), groups...)
	if hasSelected {
		matched := false
		for i, g := range m.groups {
			if g.ID == selectedID {
				m.activeIdx = i
				matched = true
				break
			}
		}
		if !matched {
			if len(m.groups) > 0 {
				m.activeIdx = 0
			} else {
				m.activeKind = targetNone
				m.activeIdx = 0
			}
		}
	}
}

// SelectPeer selects a peer by index or Ed25519 key.
func (m *Model) SelectPeer(idx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if idx >= 0 && idx < len(m.peers) {
		m.activeKind = targetPeer
		m.activeIdx = idx
		m.peers[idx].Unread = 0
	}
}

// SelectGroup selects a group by index.
func (m *Model) SelectGroup(idx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if idx >= 0 && idx < len(m.groups) {
		m.activeKind = targetGroup
		m.activeIdx = idx
		m.groups[idx].Unread = 0
	}
}

// AddIncomingMessage sanitizes untrusted peer text and appends it to RAM-only history.
// When the sender is not the currently focused chat, increments their unread badge.
func (m *Model) AddIncomingMessage(alias string, senderPub ed25519.PublicKey, body string, msgID outbox.MsgID, rosterMismatch bool) {
	cleanBody := sanitize.SanitizeMessage(body)
	tag := FormatPeerTag(alias, senderPub)

	m.mu.Lock()
	defer m.mu.Unlock()
	focused := m.activeKind == targetPeer && m.activeIdx >= 0 && m.activeIdx < len(m.peers) &&
		bytes.Equal(m.peers[m.activeIdx].Ed25519Pub, senderPub)
	if !focused {
		for i := range m.peers {
			if bytes.Equal(m.peers[i].Ed25519Pub, senderPub) {
				m.peers[i].Unread++
				break
			}
		}
	} else {
		m.topAlert = ""
	}
	m.transcript = append(m.transcript, TranscriptEntry{
		Timestamp:      time.Now().Format("15:04:05"),
		SenderTag:      tag,
		SenderPub:      append(ed25519.PublicKey(nil), senderPub...),
		Body:           cleanBody,
		MsgID:          msgID,
		RosterMismatch: rosterMismatch,
	})
	m.scrollOff = 0
}

// AddIncomingGroupMessage sanitizes an incoming group message, updates group
// unread badges if unfocused, and appends it to RAM-only history.
func (m *Model) AddIncomingGroupMessage(groupID [16]byte, alias string, senderPub ed25519.PublicKey, body string, msgID outbox.MsgID, rosterMismatch bool) {
	cleanBody := sanitize.SanitizeMessage(body)
	tag := FormatPeerTag(alias, senderPub)

	m.mu.Lock()
	defer m.mu.Unlock()
	focused := m.activeKind == targetGroup && m.activeIdx >= 0 && m.activeIdx < len(m.groups) &&
		m.groups[m.activeIdx].ID == groupID
	if !focused {
		for i := range m.groups {
			if m.groups[i].ID == groupID {
				m.groups[i].Unread++
				break
			}
		}
	} else {
		m.topAlert = ""
	}
	m.transcript = append(m.transcript, TranscriptEntry{
		Timestamp:      time.Now().Format("15:04:05"),
		SenderTag:      tag,
		SenderPub:      append(ed25519.PublicKey(nil), senderPub...),
		Body:           cleanBody,
		MsgID:          msgID,
		RosterMismatch: rosterMismatch,
	})
	m.scrollOff = 0
}

// AddBanner appends a sanitized security or informational banner in RAM.
func (m *Model) AddBanner(kind BannerKind, text string) {
	clean := sanitize.SanitizeMessage(text)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.transcript = append(m.transcript, TranscriptEntry{
		Timestamp: time.Now().Format("15:04:05"),
		Banner:    kind,
		Body:      clean,
	})
	m.scrollOff = 0
}

// AddOutgoingMessage appends an outgoing message entry with an updatable
// delivery/receipt badge (used by organization slash channels).
func (m *Model) AddOutgoingMessage(targetLabel, body string, msgID outbox.MsgID, badge string) {
	cleanTarget := sanitize.SanitizeSingleLine(targetLabel)
	cleanBody := sanitize.SanitizeMessage(body)
	cleanBadge := sanitize.SanitizeSingleLine(badge)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.transcript = append(m.transcript, TranscriptEntry{
		Timestamp: time.Now().Format("15:04:05"),
		SenderTag: "you -> " + cleanTarget,
		Body:      cleanBody,
		MsgID:     msgID,
		Receipt:   cleanBadge,
		Outgoing:  true,
	})
	m.scrollOff = 0
}

// UpdateReceipt updates the live [✓ x/y] badge on a matching outgoing MsgID.
func (m *Model) UpdateReceipt(msgID outbox.MsgID, badge string) {
	cleanBadge := sanitize.SanitizeSingleLine(badge)
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.transcript) - 1; i >= 0; i-- {
		if m.transcript[i].MsgID == msgID {
			m.transcript[i].Receipt = cleanBadge
			break
		}
	}
}

// ClearHistory wipes RAM-only transcript entries.
func (m *Model) ClearHistory() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.transcript {
		m.transcript[i].Body = ""
	}
	m.transcript = nil
	m.scrollOff = 0
}

// HandleFailurePromptKey handles [R], [Q], or [S] when a send failure prompt is active.
// Returns true if the key was consumed by an active prompt.
func (m *Model) HandleFailurePromptKey(r rune) bool {
	m.mu.Lock()
	if m.confirmRot {
		switch r {
		case 'y', 'Y':
			m.confirmRot = false
			fn := m.cfg.Actions.RotateIdentity
			m.mu.Unlock()
			if fn != nil {
				msg, err := fn(true)
				if err != nil {
					m.AddBanner(BannerInfo, fmt.Sprintf("Rotate failed: %v", err))
				} else {
					m.AddBanner(BannerInfo, msg)
				}
			}
			return true
		case 'n', 'N':
			m.confirmRot = false
			m.mu.Unlock()
			m.AddBanner(BannerInfo, "Key rotation cancelled.")
			return true
		}
		m.mu.Unlock()
		return false
	}

	if m.failed == nil {
		m.mu.Unlock()
		return false
	}
	draft := *m.failed
	switch r {
	case 'r', 'R':
		retryFn := m.cfg.Actions.RetryLast
		m.mu.Unlock()
		if retryFn != nil {
			if err := retryFn(draft); err != nil {
				m.AddBanner(BannerInfo, fmt.Sprintf("Retry failed: %v", err))
				return true
			}
		}
		m.mu.Lock()
		m.failed = nil
		if !draft.IsGroup && !draft.MsgID.IsZero() {
			m.transcript = append(m.transcript, TranscriptEntry{
				Timestamp: time.Now().Format("15:04:05"),
				SenderTag: "you -> " + draft.TargetLabel,
				Body:      sanitize.SanitizeMessage(draft.Body),
				MsgID:     draft.MsgID,
				Receipt:   "[Sent]",
				Outgoing:  true,
			})
		}
		m.mu.Unlock()
		return true

	case 'q', 'Q':
		m.failed = nil
		if !draft.IsGroup && !draft.MsgID.IsZero() {
			m.transcript = append(m.transcript, TranscriptEntry{
				Timestamp: time.Now().Format("15:04:05"),
				SenderTag: "you -> " + draft.TargetLabel,
				Body:      sanitize.SanitizeMessage(draft.Body),
				MsgID:     draft.MsgID,
				Receipt:   "[Queued]",
				Outgoing:  true,
			})
		}
		m.mu.Unlock()
		return true

	case 's', 'S':
		m.failed = nil
		m.composer = ""
		m.mu.Unlock()
		m.AddBanner(BannerInfo, "Draft discarded (/startover).")
		return true
	}
	m.mu.Unlock()
	return false
}

// SubmitLine processes either the current composer text or an explicit input line
// (used by both Enter in TUI and line input in --plain mode).
func (m *Model) SubmitLine(line string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "/") {
		m.executeSlash(trimmed)
		return
	}

	m.mu.Lock()
	kind := m.activeKind
	idx := m.activeIdx
	var peer PeerSummary
	var grp GroupSummary
	if kind == targetPeer && idx >= 0 && idx < len(m.peers) {
		peer = m.peers[idx]
	} else if kind == targetGroup && idx >= 0 && idx < len(m.groups) {
		grp = m.groups[idx]
	}
	limit := m.currentByteLimitLocked()
	actions := m.cfg.Actions
	m.mu.Unlock()

	if len(line) > limit {
		m.AddBanner(BannerInfo, fmt.Sprintf("Message exceeds %d B single-datagram limit (%d B).", limit, len(line)))
		return
	}

	switch kind {
	case targetPeer:
		if actions.SendDirect == nil {
			m.AddBanner(BannerInfo, "No transport wired for 1:1 send.")
			return
		}
		res, err := actions.SendDirect(peer.Ed25519Pub, line)
		if err != nil {
			m.handleSendError(FailedDraft{
				TargetLabel: FormatPeerTag(peer.Alias, peer.Ed25519Pub),
				Body:        line,
				ErrText:     err.Error(),
				MsgID:       res.MsgID,
				PeerPub:     peer.Ed25519Pub,
			}, err)
			return
		}
		badge := res.Badge
		if badge == "" {
			badge = "[Sent]"
		}
		m.mu.Lock()
		m.transcript = append(m.transcript, TranscriptEntry{
			Timestamp: time.Now().Format("15:04:05"),
			SenderTag: "you -> " + FormatPeerTag(peer.Alias, peer.Ed25519Pub),
			Body:      sanitize.SanitizeMessage(line),
			MsgID:     res.MsgID,
			Receipt:   badge,
			Outgoing:  true,
		})
		m.mu.Unlock()

	case targetGroup:
		if actions.SendGroup == nil {
			m.AddBanner(BannerInfo, "No transport wired for group send.")
			return
		}
		msgID, badge, err := actions.SendGroup(grp.ID, line)
		if err != nil {
			m.handleSendError(FailedDraft{
				TargetLabel: "#" + sanitize.SanitizeSingleLine(grp.Name),
				Body:        line,
				ErrText:     err.Error(),
				IsGroup:     true,
				GroupID:     grp.ID,
			}, err)
			return
		}
		m.mu.Lock()
		m.transcript = append(m.transcript, TranscriptEntry{
			Timestamp: time.Now().Format("15:04:05"),
			SenderTag: "you -> #" + sanitize.SanitizeSingleLine(grp.Name),
			Body:      sanitize.SanitizeMessage(line),
			MsgID:     msgID,
			Receipt:   badge,
			Outgoing:  true,
		})
		m.mu.Unlock()

	default:
		m.AddBanner(BannerInfo, "Select a peer or group with /connect or /group first.")
	}
}

func (m *Model) handleSendError(draft FailedDraft, err error) {
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "skew"):
		m.AddBanner(BannerClockSkew, err.Error())
	case strings.Contains(lower, "revoked"):
		m.AddBanner(BannerRevoked, err.Error())
	default:
		m.mu.Lock()
		m.failed = &draft
		m.mu.Unlock()
		m.AddBanner(BannerInfo, fmt.Sprintf("Delivery unreachable (%v) — [R] Retry Now / [Q] Queue & Wait / [S] Start Over", err))
	}
}

// SubmitComposer submits the active composer buffer and clears it.
func (m *Model) SubmitComposer() {
	m.mu.Lock()
	text := m.composer
	m.composer = ""
	m.mu.Unlock()
	m.SubmitLine(text)
}

func (m *Model) executeSlash(raw string) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return
	}
	cmd := strings.ToLower(fields[0])
	args := fields[1:]

	m.mu.Lock()
	actions := m.cfg.Actions
	m.mu.Unlock()

	switch cmd {
	case "/connect":
		if len(args) == 0 {
			m.AddBanner(BannerInfo, "Usage: /connect <alias|200::/7|key-hex>")
			return
		}
		if actions.Connect != nil {
			res, err := actions.Connect(args[0])
			if err != nil {
				m.AddBanner(BannerInfo, fmt.Sprintf("/connect failed: %v", err))
			} else {
				m.AddBanner(BannerInfo, res)
			}
			return
		}
		// Local peer selection fallback by alias or IPv6.
		m.mu.Lock()
		for i, p := range m.peers {
			if strings.EqualFold(p.Alias, args[0]) || strings.EqualFold(p.IPv6, args[0]) {
				m.activeKind = targetPeer
				m.activeIdx = i
				m.mu.Unlock()
				m.AddBanner(BannerInfo, fmt.Sprintf("Switched to %s", FormatPeerTag(p.Alias, p.Ed25519Pub)))
				return
			}
		}
		m.mu.Unlock()
		m.AddBanner(BannerInfo, "Peer not found in allow-list.")

	case "/pair":
		if len(args) == 0 {
			if !m.cfg.Plain && m.cfg.LocalPairCode != "" {
				statusNote := "Press Ctrl+C or copy from my-pair.txt"
				if err := copyToSystemClipboard(m.cfg.LocalPairCode); err == nil {
					statusNote = "COPIED TO CLIPBOARD! Paste in friend's terminal with [F3] + Ctrl+V"
				}
				m.SetPairModal(true, statusNote)
				return
			}
			if actions.ShowLocalPair != nil {
				out, err := actions.ShowLocalPair()
				if err != nil {
					m.AddBanner(BannerInfo, fmt.Sprintf("/pair error: %v", err))
				} else {
					m.AddBanner(BannerInfo, out)
				}
			} else {
				m.AddBanner(BannerInfo, "Usage: /pair <kl6:...|keyline6://pair?...|@file> [alias]")
			}
			return
		}
		// Allow wrapping/spaces in pasted URI if last token isn't an alias, or
		// treat explicit 2-arg `/pair <code> <alias>` cleanly.
		codeOrURI := args[0]
		alias := ""
		if len(args) == 2 {
			alias = args[1]
		} else if len(args) > 2 {
			// If user pasted a wrapped URI with spaces inside it, rejoin prefix before optional alias.
			last := args[len(args)-1]
			if strings.Contains(last, "=") || strings.HasPrefix(last, "kl6:") || strings.HasPrefix(last, "keyline6://") {
				codeOrURI = strings.Join(args, "")
			} else {
				codeOrURI = strings.Join(args[:len(args)-1], "")
				alias = last
			}
		}
		if actions.PairPeer != nil {
			out, err := actions.PairPeer(codeOrURI, alias)
			if err != nil {
				m.AddBanner(BannerInfo, fmt.Sprintf("/pair failed: %v", err))
			} else {
				m.AddBanner(BannerInfo, out)
			}
		}

	case "/retry":
		if m.HandleFailurePromptKey('r') {
			return
		}
		if actions.RetryNetwork != nil {
			m.AddBanner(BannerInfo, actions.RetryNetwork())
		} else {
			m.AddBanner(BannerInfo, "Triggered peer reconnect.")
		}

	case "/startover":
		m.mu.Lock()
		m.failed = nil
		m.composer = ""
		m.mu.Unlock()
		m.AddBanner(BannerInfo, "Composer cleared (/startover).")

	case "/group":
		if len(args) == 0 {
			m.AddBanner(BannerInfo, "Usage: /group <create|invite|accept|remove|leave|use> ...")
			return
		}
		if strings.EqualFold(args[0], "use") && len(args) >= 2 {
			m.mu.Lock()
			for i, g := range m.groups {
				if strings.EqualFold(g.Name, args[1]) {
					m.activeKind = targetGroup
					m.activeIdx = i
					m.mu.Unlock()
					m.AddBanner(BannerInfo, fmt.Sprintf("Active group: #%s", sanitize.SanitizeSingleLine(g.Name)))
					return
				}
			}
			m.mu.Unlock()
		}
		if actions.GroupCmd != nil {
			out, err := actions.GroupCmd(args)
			if err != nil {
				m.AddBanner(BannerInfo, fmt.Sprintf("/group error: %v", err))
			} else {
				m.AddBanner(BannerInfo, out)
			}
		}

	case "/outbox":
		if actions.OutboxSummary != nil {
			m.AddBanner(BannerInfo, actions.OutboxSummary())
		} else {
			m.AddBanner(BannerInfo, "Outbox empty.")
		}

	case "/revoke":
		if len(args) == 0 {
			m.AddBanner(BannerInfo, "Usage: /revoke <alias|key-hex> [reason]")
			return
		}
		reason := "manual revoke"
		if len(args) > 1 {
			reason = strings.Join(args[1:], " ")
		}
		if actions.RevokePeer != nil {
			out, err := actions.RevokePeer(args[0], reason)
			if err != nil {
				m.AddBanner(BannerInfo, fmt.Sprintf("/revoke failed: %v", err))
			} else {
				m.AddBanner(BannerRevoked, out)
			}
		}

	case "/rotate":
		m.mu.Lock()
		m.confirmRot = true
		m.mu.Unlock()
		m.AddBanner(BannerInfo, "Confirm permanent key rotation? Press [Y] to confirm or [N] to cancel.")

	case "/notify":
		arg := "status"
		if len(args) > 0 {
			arg = args[0]
		}
		if actions.ToggleNotify != nil {
			res := actions.ToggleNotify(arg)
			m.mu.Lock()
			m.notifyState = res
			m.mu.Unlock()
			m.AddBanner(BannerInfo, "Notifications: "+res)
		}

	case "/peers":
		if actions.PeersSummary != nil {
			m.AddBanner(BannerInfo, actions.PeersSummary())
		} else {
			m.mu.Lock()
			var lines []string
			for _, p := range m.peers {
				lines = append(lines, fmt.Sprintf("%s %s connected=%v", FormatPeerTag(p.Alias, p.Ed25519Pub), p.IPv6, p.Connected))
			}
			m.mu.Unlock()
			if len(lines) == 0 {
				m.AddBanner(BannerInfo, "No paired peers.")
			} else {
				m.AddBanner(BannerInfo, strings.Join(lines, "\n"))
			}
		}

	case "/status":
		if actions.StatusSummary != nil {
			m.AddBanner(BannerInfo, actions.StatusSummary())
		} else {
			m.mu.Lock()
			s := fmt.Sprintf("IPv6=%s FP=%s Store=%s %s",
				m.cfg.LocalIPv6, m.cfg.LocalFingerprint, m.cfg.KeystoreBackend, RelayBarText(m.relays, m.cfg.LANDemo))
			m.mu.Unlock()
			m.AddBanner(BannerInfo, s)
		}

	case "/clear":
		m.ClearHistory()

	case "/quit":
		m.mu.Lock()
		m.quitReq = true
		m.mu.Unlock()

	default:
		if actions.CustomSlash != nil {
			handled, out, err := actions.CustomSlash(cmd, args)
			if handled {
				if err != nil {
					m.AddBanner(BannerInfo, fmt.Sprintf("%s failed: %v", cmd, err))
				} else if out != "" {
					m.AddBanner(BannerInfo, out)
				}
				return
			}
		}
		m.AddBanner(BannerInfo, fmt.Sprintf("Unknown command %q. Available: /connect /pair /retry /startover /group /outbox /revoke /rotate /notify /peers /status /clear /quit", cmd))
	}
}

// SelectByPub selects a peer in the rail by Ed25519 key if present.
func (m *Model) SelectByPub(pub ed25519.PublicKey) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, p := range m.peers {
		if bytes.Equal(p.Ed25519Pub, pub) {
			m.activeKind = targetPeer
			m.activeIdx = i
			m.peers[i].Unread = 0
			m.topAlert = ""
			return true
		}
	}
	return false
}
