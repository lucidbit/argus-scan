package safe

import (
	"strings"
	"testing"
)

func TestMaskBeforeDisplay(t *testing.T) {
	for raw, want := range map[string]string{
		"/hook/%67hp_" + strings.Repeat("a1B2c3D4e5", 3):               "[redacted encoded credential]",
		"/o?api_key=EXAMPLEkey12345&page=2":                            "/o?api_key=EXAM...&page=2",
		"/r/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh": "/r/eyJh...",
		"/search?q=token&key=1":                                        "/search?q=token&key=1",
		"/hook/ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "?x=1":        "/hook/ghp_...?x=1",
		"/?%74oken=abcdefgh12345678&pwd=abcdefgh":                      "/?%74oken=abcd...&pwd=abcd...",
		"Mozilla/5.0 (X11) café 日本 Ω":                                  "Mozilla/5.0 (X11) café 日本 Ω",
		"x\x1b[31m\u202e\u200b\u009b2J":                                `x\x1b[31m\u202e\u200b\x9b2J`,
	} {
		if got := Text(raw); got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestDecodeAndFormat(t *testing.T) {
	if got := Decode("a+%62%3D%2B%zz", true); got != "a b=+%zz" {
		t.Error(got)
	}
	if Count(1234567) != "1,234,567" || Limit("abc日Ω", 4) != "abc日" {
		t.Error("formatting")
	}
}
