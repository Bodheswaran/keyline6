package sanitize

import (
	"strings"
	"testing"
)

func TestSanitizeMessage(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "Hello Chennai -> Trichy!", "Hello Chennai -> Trichy!"},
		{"newline_preserved", "line1\nline2", "line1\nline2"},
		{"csi_color_and_clear", "\x1b[31mred\x1b[0m \x1b[2Jok", "red ok"},
		{"osc_title_bel", "\x1b]0;pwned title\x07safe", "safe"},
		{"osc_hyperlink_st", "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\", "click"},
		{"dcs_apc_pm_sos", "\x1bP123\x1b\\\x1b_apc\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\clean", "clean"},
		{"c1_8bit_csi_osc", "\u009b31mhi\u009d0;title\u009c!", "hi!"},
		{"c0_cr_bell_del", "a\rb\ac\x00d\x7fe", "abcde"},
		{"bidi_overrides", "user\u202eabc\u202c\u2066xyz\u2069\u200e\u200f\u061c", "userabcxyz"},
		{"esc_reset", "\x1bcreset", "reset"},
		{"invalid_utf8", "hi\xff\xfe!", "hi!"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeMessage(tc.in)
			if got != tc.want {
				t.Fatalf("SanitizeMessage(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSanitizeSingleLine(t *testing.T) {
	in := "alice\n\t\x1b[31m#1234\x1b[0m\u202e\r\a"
	got := SanitizeSingleLine(in)
	if strings.ContainsAny(got, "\n\r\t\a\x1b") {
		t.Fatalf("single line retained control chars: %q", got)
	}
	if got != "alice  #1234" {
		t.Fatalf("got %q, want %q", got, "alice  #1234")
	}
}

func FuzzSanitize(f *testing.F) {
	f.Add("hello world")
	f.Add("\x1b[31mred\x1b[0m\x1b]0;title\x07\u202eabc\r\n")
	f.Add("\u009b2J\u009d8;;http://x\u009c\x1bPtest\x1b\\")
	f.Add("\xff\xfe\x00\x07\x1b")

	f.Fuzz(func(t *testing.T, s string) {
		msg := SanitizeMessage(s)
		line := SanitizeSingleLine(s)
		for _, r := range msg {
			if (r < 0x20 && r != '\n') || r == 0x7F || (r >= 0x80 && r <= 0x9F) || isBidiControl(r) {
				t.Fatalf("SanitizeMessage leaked forbidden rune %U in %q", r, msg)
			}
		}
		for _, r := range line {
			if r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) || isBidiControl(r) {
				t.Fatalf("SanitizeSingleLine leaked forbidden rune %U in %q", r, line)
			}
		}
	})
}
