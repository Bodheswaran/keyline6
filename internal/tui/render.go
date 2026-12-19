package tui

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/sanitize"
)

type boxChars struct {
	h, v, tl, tr, bl, br, teeT, teeB, teeL, teeR, cross rune
}

var unicodeBox = boxChars{
	h: '─', v: '│', tl: '┌', tr: '┐', bl: '└', br: '┘',
	teeT: '┬', teeB: '┴', teeL: '├', teeR: '┤', cross: '┼',
}

var asciiBox = boxChars{
	h: '-', v: '|', tl: '+', tr: '+', bl: '+', br: '+',
	teeT: '+', teeB: '+', teeL: '+', teeR: '+', cross: '+',
}

// Draw renders the 4-pane split UI onto screen:
//  1. Top Identity & Relay A/B status bar
//  2. Collapsible Left Contacts & #Groups rail
//  3. Center RAM-only scrollable transcript
//  4. Locked bottom composer, unreachable prompt & clickable action toolbar
func Draw(screen tcell.Screen, snap Snapshot) {
	_ = drawFrame(screen, snap)
}

// DrawModel renders m onto screen and records exact hitbox geometry on m.
func DrawModel(screen tcell.Screen, m *Model) {
	layout := drawFrame(screen, m.Snapshot())
	m.SetLayout(layout)
}

func drawFrame(screen tcell.Screen, snap Snapshot) uiLayout {
	var layout uiLayout
	screen.Clear()
	w, h := screen.Size()
	if w < 20 || h < 8 {
		putText(screen, 0, 0, w, "Terminal too small", tcell.StyleDefault)
		screen.Show()
		return layout
	}

	box := unicodeBox
	if snap.Cfg.UseASCII {
		box = asciiBox
	}

	baseStyle := tcell.StyleDefault
	headerStyle := baseStyle.Bold(true)
	if !snap.Cfg.NoColor {
		headerStyle = baseStyle.Foreground(tcell.ColorAqua).Bold(true)
	}

	// 1. Pinned Row-0 Status Bar (own 200::/7 IPv6, relay status, outbox count, RAM-ONLY)
	topLine := formatTopStatusBar(snap, w)
	putText(screen, 0, 0, w, topLine, headerStyle)
	drawHLine(screen, 0, 1, w, box.h, baseStyle)

	// Layout coordinates
	bottomHeight := 4
	if snap.Failed != nil || snap.ConfirmRot {
		bottomHeight = 5
	}
	if h < 11 && bottomHeight > 3 {
		bottomHeight = 3
	}
	midTop := 2
	midBottom := h - bottomHeight - 1 // horizontal divider row
	if midBottom <= midTop+1 {
		midBottom = midTop + 2
	}

	railWidth := 0
	if !snap.RailHidden && w >= 60 {
		railWidth = 24
		if w < 80 {
			railWidth = 20
		}
	}

	// 2. Left Contacts & #Groups Rail (collapsible)
	chatLeft := 0
	if railWidth > 0 {
		screen.SetContent(railWidth, 1, box.teeT, nil, baseStyle)
		for y := midTop; y < midBottom; y++ {
			screen.SetContent(railWidth, y, box.v, nil, baseStyle)
		}
		screen.SetContent(railWidth, midBottom, box.teeB, nil, baseStyle)
		drawLeftRail(screen, snap, 0, midTop, railWidth, midBottom-midTop, &layout)
		chatLeft = railWidth + 1
	} else if w >= 60 {
		btnStyle := baseStyle.Bold(true)
		if !snap.Cfg.NoColor {
			btnStyle = btnStyle.Foreground(tcell.ColorAqua)
		}
		drawButton(screen, 1, 1, w-1, "[+Contacts]", btnStyle, &layout, hitToggleRail, 0, 0)
	}

	// 3. Center RAM-only Scrollable Transcript
	chatWidth := w - chatLeft
	layout.chatRect = rect{x1: chatLeft, y1: midTop, x2: w - 1, y2: midBottom - 1}
	drawTranscript(screen, snap, chatLeft, midTop, chatWidth, midBottom-midTop)

	// Divider above composer
	drawHLine(screen, 0, midBottom, w, box.h, baseStyle)
	if railWidth > 0 {
		screen.SetContent(railWidth, midBottom, box.teeB, nil, baseStyle)
	}

	// 4. Locked Bottom Composer & Action Toolbar
	drawComposer(screen, snap, midBottom+1, w, bottomHeight, &layout)

	if snap.ActiveModal != ModalNone {
		drawActiveModal(screen, snap, box, w, h, &layout)
	}
	screen.Show()
	return layout
}

func drawLeftRail(screen tcell.Screen, snap Snapshot, x, y, w, h int, layout *uiLayout) {
	if h <= 0 || w <= 2 {
		return
	}
	row := y
	putText(screen, x, row, w, " CONTACTS (Ctrl+B)", tcell.StyleDefault.Bold(true))
	if layout != nil {
		layout.add(hitToggleRail, 0, 0, x, x+w-1, row)
	}
	row++
	for i, p := range snap.Peers {
		if row >= y+h-1 {
			break
		}
		prefix := "  "
		if snap.ActiveKind == targetPeer && snap.ActiveIdx == i {
			prefix = "> "
		}
		st := PeerColor(p.Ed25519Pub, snap.Cfg.NoColor)
		style := tcell.StyleDefault.Foreground(st)
		if snap.ActiveKind == targetPeer && snap.ActiveIdx == i {
			style = style.Bold(true)
		}
		label := prefix + FormatPeerTag(p.Alias, p.Ed25519Pub)
		if p.Unread > 0 {
			label = fmt.Sprintf("%s (%d)", label, p.Unread)
		}
		putText(screen, x, row, w, label, style)
		if layout != nil {
			layout.add(hitSelectPeer, i, 0, x, x+w-1, row)
		}
		row++
	}
	if row < y+h {
		putText(screen, x, row, w, " #GROUPS", tcell.StyleDefault.Bold(true))
		row++
	}
	for i, g := range snap.Groups {
		if row >= y+h {
			break
		}
		prefix := "  #"
		if snap.ActiveKind == targetGroup && snap.ActiveIdx == i {
			prefix = "> #"
		}
		label := fmt.Sprintf("%s%s (%d)", prefix, sanitize.SanitizeSingleLine(g.Name), g.MemberCount)
		if g.Unread > 0 {
			label = fmt.Sprintf("%s [%d]", label, g.Unread)
		}
		putText(screen, x, row, w, label, tcell.StyleDefault)
		if layout != nil {
			layout.add(hitSelectGroup, i, 0, x, x+w-1, row)
		}
		row++
	}
}

func drawTranscript(screen tcell.Screen, snap Snapshot, x, y, w, h int) {
	if h <= 0 || w <= 0 {
		return
	}
	if len(snap.Transcript) == 0 && len(snap.Peers) == 0 {
		welcome := []string{
			"Welcome to KeyLine6 — End-to-End Encrypted P2P Messenger",
			"",
			"Quick Connect (2 easy steps):",
			"  1. Press [F2] (or /pair) to copy YOUR pairing code to clipboard.",
			"  2. On friend's terminal, press [F3] -> Ctrl+V -> Enter (auto-connects!).",
			"  3. Do the reverse once so both allow-lists trust each other.",
			"",
			"Shortcuts: [F2] My Code  [F3] Paste Code  [Tab] Switch Chat  [Ctrl+B] Sidebar",
		}
		if snap.Cfg.LocalPairFile != "" {
			welcome = append(welcome, "Local shortcut: /pair @<other-data-dir>\\my-pair.txt <name>")
		}
		row := y
		for _, line := range welcome {
			if row >= y+h {
				break
			}
			for _, part := range wrapText(line, w) {
				if row >= y+h {
					break
				}
				putText(screen, x, row, w, part, tcell.StyleDefault)
				row++
			}
		}
		return
	}
	var lines []renderedLine
	for _, e := range snap.Transcript {
		style := tcell.StyleDefault
		if e.Banner == BannerClockSkew || e.Banner == BannerRevoked {
			if !snap.Cfg.NoColor {
				style = style.Foreground(tcell.ColorRed).Bold(true)
			} else {
				style = style.Bold(true)
			}
			for _, part := range wrapText(fmt.Sprintf("[%s] !! %s: %s", e.Timestamp, e.Banner, e.Body), w) {
				lines = append(lines, renderedLine{text: part, style: style})
			}
			continue
		}
		if e.Banner == BannerInfo {
			for _, part := range wrapText(fmt.Sprintf("[%s] * %s", e.Timestamp, e.Body), w) {
				lines = append(lines, renderedLine{text: part, style: style})
			}
			continue
		}
		if e.RosterMismatch {
			warnStyle := tcell.StyleDefault.Bold(true)
			if !snap.Cfg.NoColor {
				warnStyle = warnStyle.Foreground(tcell.ColorYellow)
			}
			lines = append(lines, renderedLine{text: "[Roster mismatch — verify members]", style: warnStyle})
		}

		msgStyle := tcell.StyleDefault
		if !e.Outgoing {
			msgStyle = msgStyle.Foreground(PeerColor(e.SenderPub, snap.Cfg.NoColor))
		}
		prefix := fmt.Sprintf("[%s] %s: ", e.Timestamp, e.SenderTag)
		suffix := ""
		if e.Receipt != "" {
			suffix = " " + e.Receipt
		}
		for _, part := range wrapText(prefix+e.Body+suffix, w) {
			lines = append(lines, renderedLine{text: part, style: msgStyle})
		}
	}

	total := len(lines)
	end := total - snap.ScrollOff
	if end < 0 {
		end = 0
	}
	start := end - h
	if start < 0 {
		start = 0
	}
	row := y
	for i := start; i < end && row < y+h; i++ {
		putText(screen, x, row, w, lines[i].text, lines[i].style)
		row++
	}
}

func drawComposer(screen tcell.Screen, snap Snapshot, topY, w, height int, layout *uiLayout) {
	row := topY
	if snap.ConfirmRot {
		warn := tcell.StyleDefault.Bold(true)
		if !snap.Cfg.NoColor {
			warn = warn.Foreground(tcell.ColorYellow)
		}
		putText(screen, 0, row, w, " ROTATE IDENTITY? Press ", warn)
		cx := 24
		cx = drawButton(screen, cx, row, w, "[Y] Confirm", warn, layout, hitRotateKey, 0, 'Y')
		putText(screen, cx, row, w-cx, " / ", warn)
		cx += 3
		drawButton(screen, cx, row, w, "[N] Cancel", warn, layout, hitRotateKey, 0, 'N')
		row++
	} else if snap.Failed != nil {
		alert := tcell.StyleDefault.Bold(true)
		if !snap.Cfg.NoColor {
			alert = alert.Foreground(tcell.ColorRed)
		}
		putText(screen, 0, row, w, " UNREACHABLE: ", alert)
		cx := 14
		cx = drawButton(screen, cx, row, w, "[R] Retry Now", alert, layout, hitFailureKey, 0, 'R')
		putText(screen, cx, row, w-cx, " / ", alert)
		cx += 3
		cx = drawButton(screen, cx, row, w, "[Q] Queue & Wait", alert, layout, hitFailureKey, 0, 'Q')
		putText(screen, cx, row, w-cx, " / ", alert)
		cx += 3
		drawButton(screen, cx, row, w, "[S] Start Over", alert, layout, hitFailureKey, 0, 'S')
		row++
	}

	targetName := "(none)"
	switch snap.ActiveKind {
	case targetPeer:
		if snap.ActiveIdx >= 0 && snap.ActiveIdx < len(snap.Peers) {
			p := snap.Peers[snap.ActiveIdx]
			targetName = FormatPeerTag(p.Alias, p.Ed25519Pub)
		}
	case targetGroup:
		if snap.ActiveIdx >= 0 && snap.ActiveIdx < len(snap.Groups) {
			targetName = "#" + sanitize.SanitizeSingleLine(snap.Groups[snap.ActiveIdx].Name)
		}
	}

	meta := formatComposerBar(targetName, snap.ByteCount, snap.ByteLimit, w)
	putText(screen, 0, row, w, meta, tcell.StyleDefault)
	row++

	prompt := "> " + snap.Composer
	putText(screen, 0, row, w, prompt, tcell.StyleDefault)
	cursorX := len(prompt)
	if cursorX >= w {
		cursorX = w - 1
	}
	screen.ShowCursor(cursorX, row)

	if row+1 < topY+height {
		drawActionToolbar(screen, snap, row+1, w, layout)
	}
}

type renderedLine struct {
	text  string
	style tcell.Style
}

func formatTopStatusBar(snap Snapshot, width int) string {
	relays := RelayBarText(snap.Relays, snap.Cfg.LANDemo)
	pqFull := "[PQ: X25519+ML-KEM-768]"
	pqShort := "[PQ:ML-KEM]"
	outboxStr := fmt.Sprintf("Outbox:%d", snap.OutboxCount)
	ramStr := "RAM-ONLY"
	alertPart := ""
	if snap.TopAlert != "" {
		alertPart = " | Alert:" + snap.TopAlert
	}

	orgPart := ""
	if snap.Cfg.OrgBadge != "" {
		orgPart = " | " + snap.Cfg.OrgBadge
	}
	full := fmt.Sprintf(" KeyLine6%s | %s | %s | %s | %s | %s%s",
		orgPart, snap.Cfg.LocalIPv6, relays, pqFull, outboxStr, ramStr, alertPart)
	if len([]rune(full)) <= width {
		return full
	}

	shortIP := shortenIPv6(snap.Cfg.LocalIPv6, 16)
	compactPQ := fmt.Sprintf(" KL6 | %s | %s | %s | %s | %s",
		shortIP, relays, pqShort, outboxStr, ramStr)
	if len([]rune(compactPQ)) <= width {
		return compactPQ
	}
	compact := fmt.Sprintf(" KL6 | %s | %s | %s | %s",
		shortIP, relays, outboxStr, ramStr)
	if len([]rune(compact)) <= width {
		return compact
	}
	shortIP = shortenIPv6(snap.Cfg.LocalIPv6, 11)
	compact2 := fmt.Sprintf(" KL6 | %s | %s | %s | %s",
		shortIP, relays, outboxStr, ramStr)
	if len([]rune(compact2)) <= width {
		return compact2
	}
	return fmt.Sprintf(" KL6 | %s | %s | %s", shortIP, outboxStr, ramStr)
}

func shortenIPv6(ip string, maxLen int) string {
	if len(ip) <= maxLen {
		return ip
	}
	if maxLen <= 12 {
		return ip[:5] + ".." + ip[len(ip)-4:]
	}
	return ip[:9] + ".." + ip[len(ip)-5:]
}

func formatComposerBar(targetName string, byteCount, byteLimit, width int) string {
	left := fmt.Sprintf(" To:%s %d/%dB", targetName, byteCount, byteLimit)
	hints := []string{
		" | [F2]Code [F3]Pair [Tab]Next [Ctrl+B]Rail /quit",
		" | [F2] [F3] [Tab] /quit",
		" | /quit",
	}
	for _, h := range hints {
		if len([]rune(left))+len([]rune(h)) <= width {
			return left + h
		}
	}
	// Extreme narrow fallback: pin /quit on the right so it is never clipped.
	quitTag := " /quit"
	if width <= len(quitTag) {
		return quitTag
	}
	maxLeft := width - len(quitTag)
	runes := []rune(left)
	if len(runes) > maxLeft {
		left = string(runes[:maxLeft])
	}
	return left + quitTag
}

func drawHLine(screen tcell.Screen, x, y, w int, ch rune, style tcell.Style) {
	for i := 0; i < w; i++ {
		screen.SetContent(x+i, y, ch, nil, style)
	}
}

func putText(screen tcell.Screen, x, y, maxW int, s string, style tcell.Style) {
	if maxW <= 0 {
		return
	}
	col := 0
	for _, r := range s {
		if col >= maxW {
			break
		}
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		screen.SetContent(x+col, y, r, nil, style)
		col++
	}
}

func wrapText(s string, width int) []string {
	if width <= 1 {
		return []string{s}
	}
	var out []string
	for _, rawLine := range strings.Split(s, "\n") {
		if rawLine == "" {
			out = append(out, "")
			continue
		}
		runes := []rune(rawLine)
		for len(runes) > 0 {
			n := width
			if len(runes) < n {
				n = len(runes)
			}
			out = append(out, string(runes[:n]))
			runes = runes[n:]
		}
	}
	return out
}

// Run executes the interactive tcell TUI loop until /quit, Ctrl+C, or ctx cancel.
func Run(ctx context.Context, screen tcell.Screen, m *Model, redrawTicker <-chan time.Time) error {
	if err := screen.Init(); err != nil {
		return err
	}
	noMouse := m.Snapshot().Cfg.NoMouse
	if !noMouse {
		screen.EnableMouse(tcell.MouseButtonEvents)
	}
	defer func() {
		if !noMouse {
			screen.DisableMouse()
		}
		screen.Fini()
		m.ClearHistory()
	}()

	evCh := make(chan tcell.Event, 32)
	quitCh := make(chan struct{})
	go screen.ChannelEvents(evCh, quitCh)
	defer close(quitCh)

	if redrawTicker == nil {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		redrawTicker = t.C
	}

	DrawModel(screen, m)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-redrawTicker:
			DrawModel(screen, m)
		case ev, ok := <-evCh:
			if !ok || ev == nil {
				return nil
			}
			switch e := ev.(type) {
			case *tcell.EventResize:
				screen.Sync()
			case *tcell.EventMouse:
				redraw, quit := HandleMouseEvent(screen, m, e)
				if quit {
					return nil
				}
				if !redraw {
					continue
				}
			case *tcell.EventKey:
				if handleKeyEvent(screen, m, e) {
					return nil
				}
			}
			DrawModel(screen, m)
		}
	}
}

func handleKeyEvent(screen tcell.Screen, m *Model, e *tcell.EventKey) bool {
	snap := m.Snapshot()
	if snap.ActiveModal != ModalNone {
		return handleModalKeyEvent(screen, m, snap, e)
	}

	switch e.Key() {
	case tcell.KeyCtrlC:
		return true
	case tcell.KeyCtrlB:
		m.ToggleRail()
	case tcell.KeyTab:
		if lbl := m.CycleTarget(); lbl != "" {
			m.AddBanner(BannerInfo, "Switched chat to "+lbl)
		}
	case tcell.KeyF2:
		openMyCodeModal(screen, m, snap)
	case tcell.KeyF3:
		if !(snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "") {
			m.PrefillComposer("/pair ")
		}
	case tcell.KeyPgUp:
		m.Scroll(5)
	case tcell.KeyPgDn:
		m.Scroll(-5)
	case tcell.KeyBackspace, tcell.KeyBackspace2:
		m.Backspace()
	case tcell.KeyEnter:
		m.SubmitComposer()
	case tcell.KeyRune:
		r := e.Rune()
		if !m.HandleFailurePromptKey(r) {
			m.AppendRune(r)
		}
	}
	return m.Snapshot().QuitReq
}

// RunPlain runs KeyLine6 in headless --plain line mode without tcell alt-screen.
func RunPlain(ctx context.Context, m *Model, r io.Reader, w io.Writer) error {
	defer m.ClearHistory()
	_, _ = fmt.Fprintf(w, "KeyLine6 (--plain) | %s | FP:%s\n", m.cfg.LocalIPv6, m.cfg.LocalFingerprint)

	lines := make(chan string, 16)
	scanErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			lines <- sc.Text()
		}
		scanErr <- sc.Err()
		close(lines)
	}()

	lastPrinted := 0
	flushTranscript := func() {
		snap := m.Snapshot()
		for i := lastPrinted; i < len(snap.Transcript); i++ {
			e := snap.Transcript[i]
			if e.Banner != BannerNone {
				_, _ = fmt.Fprintf(w, "[%s] [%s] %s\n", e.Timestamp, e.Banner, e.Body)
				continue
			}
			if e.RosterMismatch {
				_, _ = fmt.Fprintln(w, "[Roster mismatch — verify members]")
			}
			if e.Receipt != "" {
				_, _ = fmt.Fprintf(w, "[%s] %s: %s %s\n", e.Timestamp, e.SenderTag, e.Body, e.Receipt)
			} else {
				_, _ = fmt.Fprintf(w, "[%s] %s: %s\n", e.Timestamp, e.SenderTag, e.Body)
			}
		}
		lastPrinted = len(snap.Transcript)
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		flushTranscript()
		if m.Snapshot().QuitReq {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case line, ok := <-lines:
			if !ok {
				flushTranscript()
				return <-scanErr
			}
			trimmed := strings.TrimSpace(line)
			if len(trimmed) == 1 {
				if m.HandleFailurePromptKey(rune(trimmed[0])) {
					flushTranscript()
					continue
				}
			}
			m.SubmitLine(line)
			flushTranscript()
			if m.Snapshot().QuitReq {
				return nil
			}
		}
	}
}
