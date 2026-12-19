package tui

import (
	"encoding/hex"
	"fmt"

	"github.com/gdamore/tcell/v2"

	"keyline6/internal/sanitize"
)

type hitKind int

const (
	hitNone hitKind = iota
	hitToggleRail
	hitSelectPeer
	hitSelectGroup
	hitFailureKey
	hitRotateKey
	hitToolbarMyCode
	hitToolbarPair
	hitToolbarGroup
	hitToolbarOutbox
	hitToolbarRetry
	hitToolbarQuit
	hitModalClose
	hitModalPaste
	hitModalPairField
	hitModalPairConfirm
	hitModalPairCancel
	hitModalGroupField
	hitModalGroupMember
	hitModalGroupCreate
	hitModalGroupCancel
	hitModalOutboxRetry
)

type rect struct {
	x1, y1, x2, y2 int
}

func (r rect) contains(x, y int) bool {
	return x >= r.x1 && x <= r.x2 && y >= r.y1 && y <= r.y2
}

type hitbox struct {
	kind hitKind
	idx  int
	ch   rune
	x1   int
	x2   int
	y    int
}

type uiLayout struct {
	hasModal  bool
	modalRect rect
	chatRect  rect
	hitboxes  []hitbox
}

func (l *uiLayout) add(kind hitKind, idx int, ch rune, x1, x2, y int) {
	if x2 < x1 {
		return
	}
	l.hitboxes = append(l.hitboxes, hitbox{
		kind: kind,
		idx:  idx,
		ch:   ch,
		x1:   x1,
		x2:   x2,
		y:    y,
	})
}

func (l *uiLayout) hitAt(x, y int) (hitbox, bool) {
	// Search in reverse so later-drawn (topmost) widgets win.
	for i := len(l.hitboxes) - 1; i >= 0; i-- {
		hb := l.hitboxes[i]
		if hb.y == y && x >= hb.x1 && x <= hb.x2 {
			return hb, true
		}
	}
	return hitbox{}, false
}

func drawButton(screen tcell.Screen, x, y, maxX int, label string, style tcell.Style, layout *uiLayout, kind hitKind, idx int, ch rune) int {
	if x >= maxX {
		return x
	}
	runes := []rune(label)
	avail := maxX - x
	if len(runes) > avail {
		runes = runes[:avail]
	}
	if len(runes) == 0 {
		return x
	}
	for i, r := range runes {
		screen.SetContent(x+i, y, r, nil, style)
	}
	if layout != nil {
		layout.add(kind, idx, ch, x, x+len(runes)-1, y)
	}
	return x + len(runes)
}

func drawActionToolbar(screen tcell.Screen, snap Snapshot, y, w int, layout *uiLayout) {
	if y < 0 || w <= 0 {
		return
	}
	btnStyle := tcell.StyleDefault.Bold(true)
	if !snap.Cfg.NoColor {
		btnStyle = btnStyle.Foreground(tcell.ColorAqua)
	}
	quitStyle := tcell.StyleDefault.Bold(true)
	if !snap.Cfg.NoColor {
		quitStyle = quitStyle.Foreground(tcell.ColorYellow)
	}

	type btnSpec struct {
		label string
		kind  hitKind
		style tcell.Style
	}
	var specs []btnSpec
	if snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "" {
		specs = []btnSpec{
			{label: "[My Code]", kind: hitToolbarMyCode, style: btnStyle},
			{label: "[Outbox]", kind: hitToolbarOutbox, style: btnStyle},
			{label: "[Retry]", kind: hitToolbarRetry, style: btnStyle},
			{label: "[Logout]", kind: hitToolbarQuit, style: quitStyle},
		}
	} else {
		specs = []btnSpec{
			{label: "[My Code]", kind: hitToolbarMyCode, style: btnStyle},
			{label: "[+ Pair]", kind: hitToolbarPair, style: btnStyle},
			{label: "[+ Group]", kind: hitToolbarGroup, style: btnStyle},
			{label: "[Outbox]", kind: hitToolbarOutbox, style: btnStyle},
			{label: "[Retry]", kind: hitToolbarRetry, style: btnStyle},
			{label: "[Quit]", kind: hitToolbarQuit, style: quitStyle},
		}
	}

	totalLen := 0
	for _, s := range specs {
		totalLen += len([]rune(s.label))
	}
	gap := 0
	x := 0
	if totalLen+len(specs) <= w {
		gap = 1
		x = 1
	} else if totalLen+len(specs)-1 <= w {
		gap = 1
	}

	for i, s := range specs {
		if x >= w {
			break
		}
		x = drawButton(screen, x, y, w, s.label, s.style, layout, s.kind, i, 0)
		if i < len(specs)-1 {
			x += gap
		}
	}
}

func drawActiveModal(screen tcell.Screen, snap Snapshot, box boxChars, w, h int, layout *uiLayout) {
	switch snap.ActiveModal {
	case ModalMyCode:
		drawMyCodeModal(screen, snap, box, w, h, layout)
	case ModalPair:
		drawPairInputModal(screen, snap, box, w, h, layout)
	case ModalGroup:
		drawGroupCreateModal(screen, snap, box, w, h, layout)
	case ModalOutbox:
		drawOutboxModal(screen, snap, box, w, h, layout)
	}
}

func drawModalFrame(screen tcell.Screen, box boxChars, noColor bool, left, top, modalW, modalH int, title string, layout *uiLayout) {
	style := tcell.StyleDefault
	borderStyle := style.Bold(true)
	if !noColor {
		borderStyle = style.Foreground(tcell.ColorAqua).Bold(true)
	}
	for y := top; y < top+modalH; y++ {
		for x := left; x < left+modalW; x++ {
			screen.SetContent(x, y, ' ', nil, style)
		}
	}
	screen.SetContent(left, top, box.tl, nil, borderStyle)
	drawHLine(screen, left+1, top, modalW-2, box.h, borderStyle)
	screen.SetContent(left+modalW-1, top, box.tr, nil, borderStyle)
	if title != "" && modalW > 6 {
		t := " " + title + " "
		if len([]rune(t)) < modalW-4 {
			putText(screen, left+2, top, modalW-4, t, borderStyle)
		}
	}
	for y := top + 1; y < top+modalH-1; y++ {
		screen.SetContent(left, y, box.v, nil, borderStyle)
		screen.SetContent(left+modalW-1, y, box.v, nil, borderStyle)
	}
	bot := top + modalH - 1
	screen.SetContent(left, bot, box.bl, nil, borderStyle)
	drawHLine(screen, left+1, bot, modalW-2, box.h, borderStyle)
	screen.SetContent(left+modalW-1, bot, box.br, nil, borderStyle)

	if layout != nil {
		layout.hasModal = true
		layout.modalRect = rect{x1: left, y1: top, x2: left + modalW - 1, y2: top + modalH - 1}
	}
}

func modalBounds(w, h, prefW, prefH int) (left, top, modalW, modalH int) {
	modalW = prefW
	if modalW > w-2 {
		modalW = w - 2
	}
	if modalW < 30 {
		modalW = w
	}
	modalH = prefH
	if modalH > h-2 {
		modalH = h - 2
	}
	if modalH < 6 {
		modalH = h
	}
	left = (w - modalW) / 2
	top = (h - modalH) / 2
	if left < 0 {
		left = 0
	}
	if top < 0 {
		top = 0
	}
	return left, top, modalW, modalH
}

func modalButtonStyles(noColor bool) (primary, secondary, focus, errStyle tcell.Style) {
	primary = tcell.StyleDefault.Bold(true)
	secondary = tcell.StyleDefault.Bold(true)
	focus = tcell.StyleDefault.Bold(true)
	errStyle = tcell.StyleDefault.Bold(true)
	if !noColor {
		primary = primary.Foreground(tcell.ColorGreen)
		secondary = secondary.Foreground(tcell.ColorYellow)
		focus = focus.Foreground(tcell.ColorAqua)
		errStyle = errStyle.Foreground(tcell.ColorRed)
	}
	return
}

func drawMyCodeModal(screen tcell.Screen, snap Snapshot, box boxChars, w, h int, layout *uiLayout) {
	modalW := w - 4
	if modalW < 36 {
		modalW = w
	}
	left := (w - modalW) / 2
	top := 3
	if h < 14 {
		top = 1
	}
	innerW := modalW - 4

	var lines []string
	if snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "" {
		lines = []string{
			"KEYLINE6 ORGANIZATION IDENTITY",
			"IPv6:        " + snap.Cfg.LocalIPv6,
			"Fingerprint: " + snap.Cfg.LocalFingerprint,
			"",
			"Org enrollment is managed by signed Admin org-lock.policy.",
			"External ad-hoc /pair is disabled in keyline6-org.",
		}
	} else {
		wrappedCode := wrapText(snap.Cfg.LocalPairCode, innerW)
		lines = []string{
			"YOUR KEYLINE6 PAIRING CODE (Public Ed25519 + X25519 Binding)",
			"IPv6:        " + snap.Cfg.LocalIPv6,
			snap.PairCopied,
			"",
		}
		lines = append(lines, wrappedCode...)
		lines = append(lines, "", "Fingerprint: "+snap.Cfg.LocalFingerprint)
		if snap.Cfg.LocalPairFile != "" {
			lines = append(lines, "Saved file:  "+snap.Cfg.LocalPairFile)
		}
	}

	modalH := len(lines) + 4
	if top+modalH > h {
		modalH = h - top
	}
	if modalH < 5 {
		return
	}
	drawModalFrame(screen, box, snap.Cfg.NoColor, left, top, modalW, modalH, "My Code", layout)
	for i := 0; i < modalH-4 && i < len(lines); i++ {
		putText(screen, left+2, top+1+i, innerW, lines[i], tcell.StyleDefault)
	}

	_, sec, focus, _ := modalButtonStyles(snap.Cfg.NoColor)
	btnY := top + modalH - 2
	bx := drawButton(screen, left+2, btnY, left+modalW-2, "[Close]", sec, layout, hitModalClose, 0, 0)
	if !(snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "") && bx+2 < left+modalW-2 {
		drawButton(screen, bx+2, btnY, left+modalW-2, "[F3 Paste Friend]", focus, layout, hitModalPaste, 0, 0)
	}
	screen.HideCursor()
}

func drawPairInputModal(screen tcell.Screen, snap Snapshot, box boxChars, w, h int, layout *uiLayout) {
	left, top, modalW, modalH := modalBounds(w, h, 72, 11)
	innerW := modalW - 4
	drawModalFrame(screen, box, snap.Cfg.NoColor, left, top, modalW, modalH, "+ Pair Contact", layout)

	pri, sec, focus, errStyle := modalButtonStyles(snap.Cfg.NoColor)
	fieldW := innerW - 15
	if fieldW < 10 {
		fieldW = innerW
	}

	codeY := top + 2
	codeStyle := tcell.StyleDefault
	codePrefix := "  Pairing Code: "
	if snap.ModalPairField == 0 {
		codeStyle = focus
		codePrefix = "> Pairing Code: "
	}
	cleanCode := sanitize.SanitizeSingleLine(snap.ModalPairCode)
	dispCode := tailRunes(cleanCode, fieldW-2)
	putText(screen, left+2, codeY, innerW, fmt.Sprintf("%s[%s]", codePrefix, dispCode), codeStyle)
	layout.add(hitModalPairField, 0, 0, left+2, left+modalW-3, codeY)

	aliasY := top + 4
	aliasStyle := tcell.StyleDefault
	aliasPrefix := "  Alias (opt):  "
	if snap.ModalPairField == 1 {
		aliasStyle = focus
		aliasPrefix = "> Alias (opt):  "
	}
	cleanAlias := sanitize.SanitizeSingleLine(snap.ModalPairAlias)
	dispAlias := tailRunes(cleanAlias, fieldW-2)
	putText(screen, left+2, aliasY, innerW, fmt.Sprintf("%s[%s]", aliasPrefix, dispAlias), aliasStyle)
	layout.add(hitModalPairField, 1, 0, left+2, left+modalW-3, aliasY)

	putText(screen, left+2, top+5, innerW, "Tip: Tab switches field | Enter confirms | Esc cancels", tcell.StyleDefault)
	if snap.ModalError != "" && modalH > 8 {
		putText(screen, left+2, top+modalH-4, innerW, "! "+snap.ModalError, errStyle)
	}

	btnY := top + modalH - 2
	bx := drawButton(screen, left+2, btnY, left+modalW-2, "[Confirm]", pri, layout, hitModalPairConfirm, 0, 0)
	drawButton(screen, bx+2, btnY, left+modalW-2, "[Cancel]", sec, layout, hitModalPairCancel, 0, 0)

	if snap.ModalPairField == 0 {
		cx := left + 2 + len([]rune(codePrefix)) + 1 + len([]rune(dispCode))
		if cx < left+modalW-2 {
			screen.ShowCursor(cx, codeY)
		}
	} else {
		cx := left + 2 + len([]rune(aliasPrefix)) + 1 + len([]rune(dispAlias))
		if cx < left+modalW-2 {
			screen.ShowCursor(cx, aliasY)
		}
	}
}

func drawGroupCreateModal(screen tcell.Screen, snap Snapshot, box boxChars, w, h int, layout *uiLayout) {
	listH := len(snap.Peers)
	if listH < 1 {
		listH = 1
	}
	if listH > 7 {
		listH = 7
	}
	left, top, modalW, modalH := modalBounds(w, h, 68, 9+listH)
	innerW := modalW - 4
	drawModalFrame(screen, box, snap.Cfg.NoColor, left, top, modalW, modalH, "+ New Group (max 16)", layout)

	pri, sec, focus, errStyle := modalButtonStyles(snap.Cfg.NoColor)
	nameY := top + 2
	nameStyle := tcell.StyleDefault
	namePrefix := "  Group Name: "
	if snap.ModalGroupField == 0 {
		nameStyle = focus
		namePrefix = "> Group Name: "
	}
	cleanName := sanitize.SanitizeSingleLine(snap.ModalGroupName)
	putText(screen, left+2, nameY, innerW, fmt.Sprintf("%s[%s]", namePrefix, cleanName), nameStyle)
	layout.add(hitModalGroupField, 0, 0, left+2, left+modalW-3, nameY)

	selCount := len(snap.ModalGroupSelected)
	putText(screen, left+2, top+4, innerW, fmt.Sprintf("Click contacts to add (%d/15 peers, max 16 total):", selCount), tcell.StyleDefault)

	listTop := top + 5
	maxRows := modalH - 8
	if len(snap.Peers) == 0 && maxRows > 0 {
		putText(screen, left+2, listTop, innerW, "  (No paired contacts yet — use [+ Pair] first)", tcell.StyleDefault)
	}
	for i := 0; i < len(snap.Peers) && i < maxRows; i++ {
		p := snap.Peers[i]
		mark := "[ ]"
		if snap.ModalGroupSelected[hex.EncodeToString(p.Ed25519Pub)] {
			mark = "[x]"
		}
		prefix := "  "
		rowStyle := tcell.StyleDefault
		if snap.ModalGroupField == 1 && snap.ModalGroupCursor == i {
			prefix = "> "
			rowStyle = focus
		}
		rowY := listTop + i
		putText(screen, left+2, rowY, innerW, fmt.Sprintf("%s%s %s", prefix, mark, FormatPeerTag(p.Alias, p.Ed25519Pub)), rowStyle)
		layout.add(hitModalGroupMember, i, 0, left+2, left+modalW-3, rowY)
	}

	if snap.ModalError != "" {
		putText(screen, left+2, top+modalH-3, innerW, "! "+snap.ModalError, errStyle)
	}

	btnY := top + modalH - 2
	bx := drawButton(screen, left+2, btnY, left+modalW-2, "[Create]", pri, layout, hitModalGroupCreate, 0, 0)
	drawButton(screen, bx+2, btnY, left+modalW-2, "[Cancel]", sec, layout, hitModalGroupCancel, 0, 0)

	if snap.ModalGroupField == 0 {
		cx := left + 2 + len([]rune(namePrefix)) + 1 + len([]rune(cleanName))
		if cx < left+modalW-2 {
			screen.ShowCursor(cx, nameY)
		}
	} else {
		screen.HideCursor()
	}
}

func drawOutboxModal(screen tcell.Screen, snap Snapshot, box boxChars, w, h int, layout *uiLayout) {
	lines := snap.ModalOutboxLines
	if len(lines) == 0 {
		lines = []string{fmt.Sprintf("Encrypted outbox pending entries: %d", snap.OutboxCount)}
	}
	maxShow := 10
	if len(lines) < maxShow {
		maxShow = len(lines)
	}
	left, top, modalW, modalH := modalBounds(w, h, 76, 6+maxShow)
	innerW := modalW - 4
	drawModalFrame(screen, box, snap.Cfg.NoColor, left, top, modalW, modalH, "Encrypted Outbox", layout)

	pri, sec, _, _ := modalButtonStyles(snap.Cfg.NoColor)
	for i := 0; i < modalH-4 && i < len(lines); i++ {
		putText(screen, left+2, top+2+i, innerW, sanitize.SanitizeSingleLine(lines[i]), tcell.StyleDefault)
	}

	btnY := top + modalH - 2
	bx := drawButton(screen, left+2, btnY, left+modalW-2, "[Retry All]", pri, layout, hitModalOutboxRetry, 0, 0)
	drawButton(screen, bx+2, btnY, left+modalW-2, "[Close]", sec, layout, hitModalClose, 0, 0)
	screen.HideCursor()
}

func handleModalKeyEvent(screen tcell.Screen, m *Model, snap Snapshot, e *tcell.EventKey) bool {
	switch e.Key() {
	case tcell.KeyCtrlC:
		return true
	case tcell.KeyEscape:
		m.CloseModal()
		return false
	}

	switch snap.ActiveModal {
	case ModalMyCode:
		switch e.Key() {
		case tcell.KeyEnter:
			m.CloseModal()
		case tcell.KeyF3:
			if !(snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "") {
				m.PrefillComposer("/pair ")
			}
		case tcell.KeyRune:
			if e.Rune() == 'q' || e.Rune() == 'Q' {
				m.CloseModal()
			}
		}
	case ModalOutbox:
		switch e.Key() {
		case tcell.KeyEnter:
			m.CloseModal()
		case tcell.KeyRune:
			if e.Rune() == 'r' || e.Rune() == 'R' {
				m.RetryOutboxModal()
			} else if e.Rune() == 'q' || e.Rune() == 'Q' {
				m.CloseModal()
			}
		}
	case ModalPair:
		switch e.Key() {
		case tcell.KeyTab, tcell.KeyBacktab, tcell.KeyDown, tcell.KeyUp:
			m.ModalSwitchField(true)
		case tcell.KeyEnter:
			m.SubmitPairModal()
		case tcell.KeyBackspace, tcell.KeyBackspace2:
			m.ModalBackspace()
		case tcell.KeyRune:
			m.ModalAppendRune(e.Rune())
		}
	case ModalGroup:
		switch e.Key() {
		case tcell.KeyTab, tcell.KeyBacktab:
			m.ModalSwitchField(true)
		case tcell.KeyUp:
			if snap.ModalGroupField == 1 {
				m.ModalMoveCursor(-1)
			} else {
				m.ModalSetField(1)
			}
		case tcell.KeyDown:
			if snap.ModalGroupField == 0 {
				m.ModalSetField(1)
			} else {
				m.ModalMoveCursor(1)
			}
		case tcell.KeyEnter:
			m.SubmitGroupModal()
		case tcell.KeyBackspace, tcell.KeyBackspace2:
			m.ModalBackspace()
		case tcell.KeyRune:
			m.ModalAppendRune(e.Rune())
		}
	}
	return false
}

// HandleMouseEvent routes synthetic or live tcell mouse events using the latest
// rendered hitbox layout. Returns (needsRedraw, shouldQuit).
func HandleMouseEvent(screen tcell.Screen, m *Model, e *tcell.EventMouse) (bool, bool) {
	if e == nil || m == nil {
		return false, false
	}
	btn := e.Buttons()
	mx, my := e.Position()
	snap := m.Snapshot()
	layout := m.Layout()

	// Scroll wheel over chat transcript (when no modal blocks it).
	if btn&tcell.WheelUp != 0 {
		if snap.ActiveModal == ModalNone {
			m.Scroll(3)
			return true, false
		}
		return false, false
	}
	if btn&tcell.WheelDown != 0 {
		if snap.ActiveModal == ModalNone {
			m.Scroll(-3)
			return true, false
		}
		return false, false
	}

	// Only act on left mouse button press; ignore release / hover motion.
	if btn&tcell.Button1 == 0 {
		return false, false
	}

	if snap.ActiveModal != ModalNone {
		if layout.hasModal && !layout.modalRect.contains(mx, my) {
			m.CloseModal()
			return true, false
		}
		hb, ok := layout.hitAt(mx, my)
		if !ok {
			return false, false
		}
		switch hb.kind {
		case hitModalClose, hitModalPairCancel, hitModalGroupCancel:
			m.CloseModal()
		case hitModalPaste:
			if !(snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "") {
				m.PrefillComposer("/pair ")
			}
		case hitModalPairField:
			m.ModalSetField(hb.idx)
		case hitModalPairConfirm:
			m.SubmitPairModal()
		case hitModalGroupField:
			m.ModalSetField(0)
		case hitModalGroupMember:
			m.ModalSetField(1)
			m.ModalToggleGroupMember(hb.idx)
		case hitModalGroupCreate:
			m.SubmitGroupModal()
		case hitModalOutboxRetry:
			m.RetryOutboxModal()
		}
		return true, m.Snapshot().QuitReq
	}

	hb, ok := layout.hitAt(mx, my)
	if !ok {
		return false, false
	}
	switch hb.kind {
	case hitToggleRail:
		m.ToggleRail()
	case hitSelectPeer:
		m.SelectPeer(hb.idx)
		if hb.idx >= 0 && hb.idx < len(snap.Peers) && !snap.Peers[hb.idx].Connected && snap.Cfg.Actions.Connect != nil {
			p := snap.Peers[hb.idx]
			target := p.IPv6
			tag := FormatPeerTag(p.Alias, p.Ed25519Pub)
			m.AddBanner(BannerInfo, "Connecting to "+tag+"...")
			go func() {
				if msg, err := snap.Cfg.Actions.Connect(target); err != nil {
					m.AddBanner(BannerInfo, fmt.Sprintf("Connect %s failed: %v", tag, err))
				} else if msg != "" {
					m.AddBanner(BannerInfo, msg)
				}
			}()
		}
	case hitSelectGroup:
		m.SelectGroup(hb.idx)
	case hitFailureKey, hitRotateKey:
		m.HandleFailurePromptKey(hb.ch)
	case hitToolbarMyCode:
		openMyCodeModal(screen, m, snap)
	case hitToolbarPair:
		m.OpenModal(ModalPair)
	case hitToolbarGroup:
		m.OpenModal(ModalGroup)
	case hitToolbarOutbox:
		m.OpenModal(ModalOutbox)
	case hitToolbarRetry:
		m.SubmitLine("/retry")
	case hitToolbarQuit:
		m.SubmitLine("/quit")
	}
	return true, m.Snapshot().QuitReq
}

func openMyCodeModal(screen tcell.Screen, m *Model, snap Snapshot) {
	if !(snap.Cfg.OrgOnly || snap.Cfg.OrgBadge != "") && snap.Cfg.LocalPairCode != "" {
		if screen != nil {
			screen.SetClipboard([]byte(snap.Cfg.LocalPairCode))
		}
		note := "Copied via terminal (OSC 52) / see my-pair.txt"
		if err := copyToSystemClipboard(snap.Cfg.LocalPairCode); err == nil {
			note = "COPIED TO CLIPBOARD! Paste in friend's terminal with [F3] + Ctrl+V"
		}
		m.SetPairModal(true, note)
		return
	}
	m.OpenModal(ModalMyCode)
}

func tailRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[len(r)-max:])
}
