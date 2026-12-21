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

// The prefilter must admit every text the secret pattern matches.
func TestSecretPrefilter(t *testing.T) {
	const pattern = `\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+|\b(?:glpat-|ghp_|gho_|github_pat_|xox[abp]-|sk-|AKIA|ASIA|AIza)[\w-]{8,}`
	if secretValue.String() != pattern {
		t.Fatal("secretValue changed. Update secretLiterals and maySecret to match")
	}
	for _, literal := range secretLiterals {
		for _, text := range []string{literal, "x" + literal + "y", "/a/b?c=" + literal + "12345678"} {
			if !maySecret(text) {
				t.Errorf("maySecret misses %q", text)
			}
		}
	}
	for _, text := range []string{
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"/x?key=AKIAIOSFODNN7EXAMPLE", "Bearer ghp_abcdefghijklmnopqrstuvwxyz0123456789", "xoxb-12345678-abcdefgh", "sk-proj-abcdefghijklmnop",
	} {
		if !secretValue.MatchString(text) || !maySecret(text) {
			t.Errorf("%q: pattern %v, prefilter %v", text, secretValue.MatchString(text), maySecret(text))
		}
	}
	for _, text := range []string{"", "ey", "/products/1?page=2", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "AKI", "eYJ"} {
		if maySecret(text) && secretValue.MatchString(text) {
			t.Errorf("%q", text)
		}
	}
	if maySecret("/products/1?page=2") || maySecret("Mozilla/5.0 (Windows NT 10.0; Win64; x64)") {
		t.Error("prefilter admits ordinary text")
	}
}

// referenceRedact is Redact without the literal prefilter.
func referenceRedact(s string) string {
	if strings.ContainsAny(s, "?&") {
		s = param.ReplaceAllStringFunc(s, func(pair string) string {
			k, v, _ := strings.Cut(pair, "=")
			if secretParam.MatchString(Decode(k[1:], false)) && v != "" {
				if len(v) < 8 || !tokenChars.MatchString(Decode(v, false)) {
					return k + "=[redacted]"
				}
				return k + "=" + Limit(v, 4) + "..."
			}
			return pair
		})
	}
	s = secretValue.ReplaceAllStringFunc(s, func(v string) string { return Limit(v, 4) + "..." })
	if strings.Contains(s, "%") {
		if decoded := Decode(s, false); decoded != s && secretValue.MatchString(decoded) {
			return "[redacted encoded credential]"
		}
	}
	return s
}

func TestRedactMatchesReference(t *testing.T) {
	parts := []string{"/api", "?", "&", "token=", "abc", "eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "AKIA", "IOSFODNN7EXAMPLE",
		"%41KIA", "%65yJ", "ghp_", "0123456789abcdef", "xoxb-", "sk-", "page=2", " ", "Mozilla/5.0", "%2F", "password=hunter2", "sid=", "~"}
	for n := 0; n < 20000; n++ {
		var b strings.Builder
		for k := n; k > 0; k /= len(parts) {
			b.WriteString(parts[k%len(parts)])
		}
		if s := b.String(); Redact(s) != referenceRedact(s) {
			t.Fatalf("%q: %q, want %q", s, Redact(s), referenceRedact(s))
		}
	}
}
