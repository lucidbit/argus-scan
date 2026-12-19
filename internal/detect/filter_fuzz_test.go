package detect

import (
	"testing"

	"github.com/lucidbit/argus-scan/internal/prefilter"
)

// No attack rule's filter discards a text the rule matches.
func FuzzTargetFilters(f *testing.F) {
	for _, s := range []string{
		"/ping?host=127.0.0.1%3Bid", "q=1' OR '1'='1", "cmd=whoami", "/.env", "/backup_2024.sql.gz", "/../../etc/passwd", "a=%0d%0aSet-Cookie:x",
		"x=${jndi:ldap://a}", "u=http://169.254.169.254/", "{{7*7}}", "<script>alert(1)</script>", "/wp-config.php.bak", "/id_rsa~", "a;cat /etc/passwd",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		folded := prefilter.Fold(s)
		for i, rule := range attackRules {
			if rule.pattern.MatchString(s) && !targetFilters[i].Possible(folded) {
				t.Fatalf("rule %d (%s) matches %q but its filter %q discards it", i, rule.kind, s, targetFilters[i])
			}
		}
	})
}
