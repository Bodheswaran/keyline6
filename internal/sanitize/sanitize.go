// Package sanitize strips ANSI escape sequences, control characters, bells,
// carriage returns, and Unicode bidirectional override characters from untrusted
// peer input before rendering or desktop notification.
package sanitize

import (
	"strings"
	"unicode/utf8"
)

// SanitizeMessage removes dangerous terminal escapes, C0/C1 controls (except
// '\n'), carriage returns, bells, and Unicode bidi overrides/isolates while
// preserving printable UTF-8 text and line breaks.
func SanitizeMessage(s string) string {
	return sanitize(s, true)
}

// SanitizeSingleLine strips the same dangerous sequences as SanitizeMessage and
// also folds newlines/tabs into single spaces for aliases, group names, and
// notification summaries.
func SanitizeSingleLine(s string) string {
	return sanitize(s, false)
}

func sanitize(s string, allowNewline bool) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] == 0x1B { // ESC
			i = skipEscapeSequence(s, i+1)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// Invalid UTF-8 byte: drop deterministically.
			i++
			continue
		}
		i += size

		// 8-bit C1 string/CSI/OSC/DCS/SOS/PM/APC introducers.
		switch r {
		case 0x9B: // CSI
			i = skipCSI(s, i)
			continue
		case 0x90, 0x98, 0x9D, 0x9E, 0x9F: // DCS, SOS, OSC, PM, APC
			i = skipStringTerminated(s, i)
			continue
		}

		// Strip C0 (0x00..0x1F), DEL (0x7F), and C1 (0x80..0x9F).
		if r < 0x20 {
			if r == '\n' && allowNewline {
				b.WriteByte('\n')
			} else if (r == '\n' || r == '\t') && !allowNewline {
				b.WriteByte(' ')
			}
			// All other C0 (including \r, \a, \b, \x1b, \x00) stripped.
			continue
		}
		if r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			continue
		}

		// Strip Unicode bidirectional control characters (Trojan Source / spoofing).
		if isBidiControl(r) {
			continue
		}

		b.WriteRune(r)
	}
	return b.String()
}

func isBidiControl(r rune) bool {
	return r == 0x061C || // Arabic Letter Mark
		r == 0x200E || // LRM
		r == 0x200F || // RLM
		(r >= 0x202A && r <= 0x202E) || // LRE, RLE, PDF, LRO, RLO
		(r >= 0x2066 && r <= 0x2069) // LRI, RLI, FSI, PDI
}

func skipEscapeSequence(s string, i int) int {
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[': // CSI: ESC [
		return skipCSI(s, i+1)
	case ']', 'P', 'X', '^', '_': // OSC, DCS, SOS, PM, APC
		return skipStringTerminated(s, i+1)
	default:
		// 2+ byte Fe/Fp/nF sequences: skip optional intermediates (0x20..0x2F) + final byte (0x30..0x7E).
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2F {
			i++
		}
		if i < len(s) && s[i] >= 0x30 && s[i] <= 0x7E {
			i++
		}
		return i
	}
}

func skipCSI(s string, i int) int {
	for i < len(s) {
		c := s[i]
		if c >= 0x40 && c <= 0x7E {
			return i + 1
		}
		if c == 0x1B {
			return i
		}
		if (c >= 0x30 && c <= 0x3F) || (c >= 0x20 && c <= 0x2F) {
			i++
			continue
		}
		// Malformed CSI byte: stop consuming so printable text isn't swallowed arbitrarily,
		// or consume single malformed byte.
		return i + 1
	}
	return i
}

func skipStringTerminated(s string, i int) int {
	for i < len(s) {
		if s[i] == 0x07 { // BEL terminates OSC
			return i + 1
		}
		if s[i] == 0x1B {
			if i+1 < len(s) && s[i+1] == '\\' { // ST = ESC \
				return i + 2
			}
			return i
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9C { // 8-bit ST
			return i + size
		}
		i += size
	}
	return i
}
