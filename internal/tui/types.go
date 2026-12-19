// Package tui implements KeyLine6's 4-pane cross-platform terminal UI over
// tcell/v2 with legacy cmd.exe ASCII/VT fallback, RAM-only transcript,
// deterministic Ed25519 peer colors, --no-color, and --plain headless mode.
package tui

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/outbox"
	"keyline6/internal/sanitize"
	"keyline6/internal/transport"
)

const (
	MaxDirectBytes = 3500
	MaxGroupBytes  = 3400
)

// BannerKind tags high-visibility security and state alerts in the transcript.
type BannerKind string

const (
	BannerNone           BannerKind = ""
	BannerClockSkew      BannerKind = "CLOCK SKEW"
	BannerRevoked        BannerKind = "REVOKED"
	BannerRosterMismatch BannerKind = "ROSTER MISMATCH"
	BannerInfo           BannerKind = "INFO"
)

// PeerSummary represents an allow-listed peer shown in the left Contacts rail.
type PeerSummary struct {
	Ed25519Pub ed25519.PublicKey
	Alias      string
	IPv6       string
	Connected  bool
	Unread     int
}

// GroupSummary represents a private group shown in the left #Groups rail.
type GroupSummary struct {
	ID            [16]byte
	Name          string
	MemberCount   int
	RosterVersion uint32
	Unread        int
}

// TranscriptEntry is stored strictly in RAM for the active session only.
type TranscriptEntry struct {
	Timestamp      string
	SenderTag      string
	SenderPub      ed25519.PublicKey
	Body           string
	Banner         BannerKind
	MsgID          outbox.MsgID
	Receipt        string
	RosterMismatch bool
	Outgoing       bool
}

// FailedDraft holds an unsent/unreachable message awaiting [R]/[Q]/[S] choice.
type FailedDraft struct {
	TargetLabel string
	Body        string
	ErrText     string
	MsgID       outbox.MsgID
	IsGroup     bool
	GroupID     [16]byte
	PeerPub     ed25519.PublicKey
}

// SendDirectResult reports the outbox MsgID and initial delivery badge ([Sent] / [Queued]).
type SendDirectResult struct {
	MsgID outbox.MsgID
	Badge string
}

// ModalKind identifies active CMD-style popup dialogs.
type ModalKind int

const (
	ModalNone ModalKind = iota
	ModalMyCode
	ModalPair
	ModalGroup
	ModalOutbox
)

// Actions bridges TUI commands and message sends to backend packages.
type Actions struct {
	Connect        func(target string) (string, error)
	ShowLocalPair  func() (string, error)
	PairPeer       func(uri, alias string) (string, error)
	SendDirect     func(peerPub ed25519.PublicKey, text string) (SendDirectResult, error)
	SendGroup      func(groupID [16]byte, text string) (outbox.MsgID, string, error)
	RetryLast      func(draft FailedDraft) error
	RetryNetwork   func() string
	GroupCmd       func(args []string) (string, error)
	OutboxSummary  func() string
	OutboxDetails  func() []string
	RevokePeer     func(target, reason string) (string, error)
	RotateIdentity func(confirmed bool) (string, error)
	ToggleNotify   func(arg string) string
	PeersSummary   func() string
	StatusSummary  func() string
	CustomSlash    func(cmd string, args []string) (handled bool, out string, err error)
}

// Config configures the TUI Model and Renderer.
type Config struct {
	LocalIPv6        string
	LocalFingerprint string
	LocalPairCode    string
	LocalPairFile    string
	OrgBadge         string
	OrgOnly          bool
	KeystoreBackend  string
	NotifyMode       string
	NoColor          bool
	NoMouse          bool
	UseASCII         bool
	Plain            bool
	CLIOnly          bool
	LANDemo          bool
	Actions          Actions
}

// DetectASCIIFallback checks whether legacy Windows console (cmd.exe without
// Windows Terminal / modern VT host) should prefer ASCII box borders.
func DetectASCIIFallback() bool {
	if runtime.GOOS != "windows" {
		return false
	}
	if os.Getenv("WT_SESSION") != "" || os.Getenv("ConEmuANSI") == "ON" || os.Getenv("TERM_PROGRAM") != "" {
		return false
	}
	return true
}

// FormatPeerTag formats a sanitized [Alias#key4] tag for accessibility and
// colorblind redundancy, normalizing default aliases to [peer#key4].
func FormatPeerTag(alias string, edPub ed25519.PublicKey) string {
	cleanAlias := sanitize.SanitizeSingleLine(alias)
	key4 := "0000"
	if len(edPub) >= 2 {
		key4 = hex.EncodeToString(edPub[:2])
	}
	if cleanAlias == "" ||
		strings.EqualFold(cleanAlias, "peer-"+key4) ||
		strings.EqualFold(cleanAlias, "peer#"+key4) {
		cleanAlias = "peer"
	} else {
		suffix := "#" + key4
		if len(cleanAlias) > len(suffix) && strings.EqualFold(cleanAlias[len(cleanAlias)-len(suffix):], suffix) {
			cleanAlias = cleanAlias[:len(cleanAlias)-len(suffix)]
		}
	}
	return fmt.Sprintf("[%s#%s]", cleanAlias, key4)
}

var peerPalette = []tcell.Color{
	tcell.ColorTeal,
	tcell.ColorGreen,
	tcell.ColorYellow,
	tcell.ColorBlue,
	tcell.ColorFuchsia,
	tcell.ColorAqua,
	tcell.ColorOlive,
	tcell.ColorSilver,
}

// PeerColor deterministically maps an Ed25519 public key to a terminal color.
func PeerColor(edPub ed25519.PublicKey, noColor bool) tcell.Color {
	if noColor || len(edPub) == 0 {
		return tcell.ColorDefault
	}
	sum := sha256.Sum256(edPub)
	return peerPalette[int(sum[0])%len(peerPalette)]
}

// RelayBarText renders Relay A / Relay B status for the top status bar.
func RelayBarText(relays []transport.RelayStatus, lanDemo bool) string {
	if len(relays) == 0 {
		if lanDemo {
			return "LAN-DEMO"
		}
		return "Relays: none"
	}
	parts := make([]string, 0, len(relays))
	for _, r := range relays {
		state := "DOWN"
		if r.Up {
			state = "UP"
		}
		parts = append(parts, fmt.Sprintf("%s:%s", r.Label, state))
	}
	return strings.Join(parts, " ")
}
