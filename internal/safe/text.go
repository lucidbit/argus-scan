// Package safe prepares untrusted values for use in reports and diagnostics.
package safe

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

func Printable(s string) string {
	var out strings.Builder
	from := 0
	for i, r := range s {
		if r >= 32 && r < 127 {
			continue
		}
		if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) && r != '\u2028' && r != '\u2029' {
			continue
		}
		out.WriteString(s[from:i])
		if r <= 255 {
			fmt.Fprintf(&out, `\x%02x`, r)
		} else {
			fmt.Fprintf(&out, `\u%04x`, r)
		}
		from = i + utf8.RuneLen(r)
	}
	if from == 0 {
		return s
	}
	out.WriteString(s[from:])
	return out.String()
}

// Decode follows access-log percent encoding. A literal or invalid percent
// must not prevent decoding the rest of the field.
func Decode(s string, plus bool) string {
	if plus {
		s = strings.ReplaceAll(s, "+", " ")
	}
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if a, z := hex(s[i+1]), hex(s[i+2]); a < 16 && z < 16 {
				b.WriteByte(a*16 + z)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return strings.ToValidUTF8(b.String(), "\uFFFD")
}

func hex(b byte) byte {
	switch {
	case '0' <= b && b <= '9':
		return b - '0'
	case 'a' <= b && b <= 'f':
		return 10 + b - 'a'
	case 'A' <= b && b <= 'F':
		return 10 + b - 'A'
	}
	return 16
}

var (
	secretParam = regexp.MustCompile(`(?i)(?:^|[_-])(?:token|secret|password|passwd|pwd|jwt|signature|session(?:_?id)?)$|^(?:api[_-]?key|apikey|access[_-]?key|auth|sid)$`)
	tokenChars  = regexp.MustCompile(`^[\w.~+/=:-]{8,}$`)
	secretValue = regexp.MustCompile(`\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+|\b(?:glpat-|ghp_|gho_|github_pat_|xox[abp]-|sk-|AKIA|ASIA|AIza)[\w-]{8,}`)
	param       = regexp.MustCompile(`[?&][^=&#?"\s]+=([^&#"\s]*)`)
	// Every secretValue match contains one of these literals. Testing for
	// them first skips the expression on ordinary text.
	secretLiterals = []string{"eyJ", "glpat-", "ghp_", "gho_", "github_pat_", "xox", "sk-", "AKIA", "ASIA", "AIza"}
)

// maySecret reports whether s contains one of secretLiterals, in one pass.
func maySecret(s string) bool {
	for i := 0; i+3 <= len(s); i++ {
		switch t := s[i:]; s[i] {
		case 'e':
			if strings.HasPrefix(t, "eyJ") {
				return true
			}
		case 'g':
			if strings.HasPrefix(t, "glpat-") || strings.HasPrefix(t, "ghp_") || strings.HasPrefix(t, "gho_") || strings.HasPrefix(t, "github_pat_") {
				return true
			}
		case 'x':
			if strings.HasPrefix(t, "xox") {
				return true
			}
		case 's':
			if strings.HasPrefix(t, "sk-") {
				return true
			}
		case 'A':
			if strings.HasPrefix(t, "AKIA") || strings.HasPrefix(t, "ASIA") || strings.HasPrefix(t, "AIza") {
				return true
			}
		}
	}
	return false
}

func Token(name, value string) bool {
	return secretParam.MatchString(name) && tokenChars.MatchString(value)
}

func Tokens(path string) []string { return secretValue.FindAllString(Decode(path, false), -1) }
func Mask(value string) string {
	return fmt.Sprintf("%s... (%d characters)", Limit(value, 4), utf8.RuneCountInString(value))
}

// Redact removes recognizable tokens before truncation or formatting.
func Redact(s string) string {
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
	if maySecret(s) {
		s = secretValue.ReplaceAllStringFunc(s, func(v string) string { return Limit(v, 4) + "..." })
	}
	if strings.Contains(s, "%") {
		// Percent-encoding can conceal a token prefix. Do not emit a
		// decoded copy of unrelated path text or its control characters.
		if decoded := Decode(s, false); decoded != s && maySecret(decoded) && secretValue.MatchString(decoded) {
			return "[redacted encoded credential]"
		}
	}
	return s
}

func Text(s string) string { return Redact(Printable(strings.ToValidUTF8(s, "\uFFFD"))) }

func Limit(s string, n int) string {
	if len(s) <= n || utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func Count(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
