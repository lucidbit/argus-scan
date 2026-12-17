package detect

import "regexp"

var kindNames = map[string]string{
	"sqli":           "SQL injection",
	"xss":            "cross-site scripting",
	"path-traversal": "path traversal",
	"cmd-injection":  "command injection",
	"ssrf":           "server-side request forgery",
	"ssti":           "template injection",
	"sensitive-file": "hunting for secret files",
	"crlf":           "header injection",
	"nosql":          "NoSQL injection",
	"xxe":            "XML entity injection",
	"jndi":           "Log4Shell",
	"oob":            "out-of-band callbacks",
	"exploit":        "known exploits",
	"account-abuse":  "abusing account or coupon functions",
}

type rule struct {
	kind, field string
	pattern     *regexp.Regexp
}

// Match each surface separately. The order determines the primary kind shown for a response.
var attackRules = []rule{
	// SQL injection: UNION SELECT
	{"sqli", "payload", regexp.MustCompile(`(?is)\bunion\b[\s/*+()]+(?:all[\s/*+()]+|distinct[\s/*+()]+)?select\b`)},
	// SQL injection: boolean tautology
	{"sqli", "payload", regexp.MustCompile(`(?is)['")]\s*(?:or|and|\|\||&&)\s+['"(]?\w+['")]?\s*(?:=|like|<>|>|<)\s*['"(]?\w+|\b(?:or|and)\s+\d+\s*=\s*\d+\b`)},
	// SQL injection: time delay
	{"sqli", "payload", regexp.MustCompile(`(?is)\b(?:sleep|pg_sleep|benchmark|randomblob)\s*\(|\bwaitfor\s+delay\b|dbms_pipe\.receive_message`)},
	// SQL injection: schema or function probing
	{"sqli", "payload", regexp.MustCompile(`(?is)information_schema|\bsysobjects\b|\bpg_catalog\b|sqlite_master|@@version|\bversion\s*\(\s*\)|\b(?:extractvalue|updatexml|xp_cmdshell|load_file|group_concat)\s*\(`)},
	// SQL injection: quote and comment, or stacked query
	{"sqli", "payload", regexp.MustCompile(`(?is)['"]\s*(?:\)+\s*)?(?:--[\s+-]|#|/\*)|;\s*(?:select|insert|update|delete|drop|declare|exec)\b`)},
	// XSS: script or event-handler payload
	{"xss", "payload", regexp.MustCompile(`(?is)<\s*script\b|<\s*/\s*script\s*>|\bon(?:error|load|mouseover|focus|click|toggle|animationstart)\s*=|<\s*(?:svg|img|iframe|body|details|video|audio|object|embed|math|input)\b[^\n<]*?(?:\bon\w+|src)\s*=`)},
	// XSS: javascript: URI or dialog call
	{"xss", "payload", regexp.MustCompile(`(?is)javascript\s*:|\b(?:alert|prompt|confirm)\s*[(\x60]|document\.(?:cookie|domain)|String\.fromCharCode`)},
	// Path traversal
	{"path-traversal", "payload", regexp.MustCompile(`(?is)(?:\.\.[/\\]){2,}|(?:^|[/=])\.\.[/\\]`)},
	// Encoded path traversal
	{"path-traversal", "raw", regexp.MustCompile(`(?is)(?:%2e|\.){2}(?:%2f|%5c)|%252e%252e|%c0%ae|\.\.%00`)},
	// Known sensitive OS file
	{"path-traversal", "payload", regexp.MustCompile(`(?is)/etc/(?:passwd|shadow|hosts|group|issue)\b|(?:boot|win|system)\.ini\b|/proc/self/(?:environ|cmdline)|c:[\\/]windows[\\/]|\bfile:/{1,3}[a-z]`)},
	// PHP stream wrapper (file inclusion)
	{"path-traversal", "payload", regexp.MustCompile(`(?is)php://(?:filter|input|fd|memory)|expect://|phar://|zip://|data://text/|data:text/plain;base64`)},
	// OS command injection
	{"cmd-injection", "payload", regexp.MustCompile(`(?is)(?:[;|\x60]|&&|\|\||\$\()\s*(?:id|whoami|uname|cat|ls|pwd|ping|nslookup|dig|curl|wget|sleep|echo|bash|sh|nc|ncat|python3?|perl|ifconfig|hostname|env|printenv)\b|\$\{IFS\}|/bin/(?:ba)?sh\b|/dev/tcp/`)},
	// Command passed to a script parameter (web shell use)
	{"cmd-injection", "payload", regexp.MustCompile(`(?is)(?:^|\n)(?:cmd|exec|execute|command|shell)=\s*(?:id|whoami|uname(?:\s+-a)?|pwd|ls(?:\s+-\w+)?|cat\s+/|ifconfig|ipconfig|hostname|net\s+user|dir|systeminfo|ps\s+aux|wget\s|curl\s|powershell|cmd(?:\.exe)?\s*/c)\s*(?:$|\n)`)},
	// Shellshock
	{"cmd-injection", "headers", regexp.MustCompile(`(?is)\(\)\s*\{\s*:?\s*;?\s*\}\s*;`)},
	// Server-side template injection probe
	{"ssti", "payload", regexp.MustCompile(`(?is)\{\{\s*\d+\s*[*+]\s*['\"]?\d+['\"]?\s*\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}|<%=?\s*\d+\s*[*+]\s*\d+\s*%>|#\{\s*\d+\s*[*+]\s*\d+\s*\}|\{\{[^}\n]*(?:__class__|__globals__|config\.|lipsum|cycler)[^}\n]*\}\}`)},
	// SSRF: cloud metadata address
	{"ssrf", "payload", regexp.MustCompile(`(?is)169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|100\.100\.100\.200`)},
	// SSRF: internal URL in a parameter
	{"ssrf", "payload", regexp.MustCompile(`(?is)=\s*(?:https?|gopher|dict|ftp|ldap|tftp)://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1?\]|10\.\d+|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)|=\s*(?:gopher|dict|ldap|tftp)://`)},
	// Out-of-band callback host (blind injection testing)
	{"oob", "payload", regexp.MustCompile(`(?is)\b(?:burpcollaborator\.net|oastify\.com|interact\.sh|interactsh\.com|oast\.fun|oast\.live|oast\.me|oast\.online|oast\.pro|oast\.site|canarytokens\.com|ceye\.io|dnslog\.cn|pipedream\.net|requestbin\.com|requestbin\.net|webhook\.site)\b`)},
	// JNDI lookup (Log4Shell)
	{"jndi", "payload", regexp.MustCompile(`(?is)\$\{(?:jndi|lower|upper|env|sys|date|::-)[:}]|\$\{\$\{`)},
	// JNDI lookup (Log4Shell) in a header
	{"jndi", "headers", regexp.MustCompile(`(?is)\$\{(?:jndi|lower|upper|env|sys|date|::-)[:}]|\$\{\$\{`)},
	// SQL injection in User-Agent or Referer
	{"sqli", "headers", regexp.MustCompile(`(?is)['"]\s*(?:or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d+|\bunion\b\s+select\b|\bsleep\s*\(\s*\d+\s*\)`)},
	// XSS in User-Agent or Referer
	{"xss", "headers", regexp.MustCompile(`(?is)<\s*script\b|\bon(?:error|load)\s*=|javascript:`)},
	// CRLF or header injection
	{"crlf", "raw", regexp.MustCompile(`(?is)%0d%0a|%0a(?:set-cookie|location|content-)`)},
	// NoSQL operator injection
	{"nosql", "payload", regexp.MustCompile(`(?is)\[\$(?:ne|gt|gte|lt|regex|where|exists|nin)\]`)},
	// XML external entity
	{"xxe", "payload", regexp.MustCompile(`(?is)<!ENTITY\b|<!DOCTYPE[^>\n]*\[|\bSYSTEM\s+['\"](?:file|https?|php|expect|gopher)://`)},
	// OGNL expression (Struts, Confluence)
	{"exploit", "payload", regexp.MustCompile(`(?is)#_memberAccess|@java\.lang\.Runtime|ognl\.OgnlContext|%\{\s*\(?#|\$\{\s*\(#`)},
	// Spring4Shell class loader access
	{"exploit", "payload", regexp.MustCompile(`(?is)class\.module\.classLoader|class\.classLoader\.`)},
	// Apache CVE-2021-41773 path traversal
	{"exploit", "raw", regexp.MustCompile(`(?is)/(?:cgi-bin|icons)/(?:[^/]*/)*(?:\.%2e|%2e\.|%2e%2e|%%32%65)/`)},
	// Request for secrets or version-control files
	// Named database dumps, local credentials and deployment backups.
	// Restrict matching to complete basenames, excluding guides and public assets.
	{"sensitive-file", "path", regexp.MustCompile(`(?i)/(?:\.kube/config|\.netrc|\.pypirc|\.git-credentials|(?:db|backup|database|dump|db[-_]backup|db[-_]dump)(?:[-_.][0-9]{4,8})?\.(?:sql|dump|sqlite3?)(?:\.(?:gz|bz2|zip))?|(?:wp-config\.php|configuration\.php|web\.config|settings\.py|config\.php|database\.yml)\.(?:old|orig|save|bak)|(?:service[-_]account|credentials|client[-_]secret)\.json)$`)},
	{"sensitive-file", "path", regexp.MustCompile(`(?is)/\.(?:env|git/(?:config|HEAD|index)|svn/|aws/|ssh/|docker/config|npmrc|htpasswd|bash_history)|/(?:id_rsa|id_ed25519|credentials|wp-config\.php|database\.yml|secrets\.ya?ml|web\.config|appsettings(?:\.\w+)?\.json|docker-compose\.ya?ml)(?:$|[.~])`)},
}

var accountPath = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:(?P<login>log[-_]?in|sign[-_]?in)|(?P<signup>sign[-_]?up|register)|(?P<password>password|passwd|reset|forgot|forget)|(?P<code>otp|mfa|2fa)|(?P<unlock>unlock)|(?P<email>change[-_]?e?mail)|(?P<coupon>coupon|voucher|promo|redeem|gift[-_]?card))(?:$|[/_.-])`)
var accountFunctions = map[string]string{
	"login":    "log in",
	"signup":   "sign up",
	"password": "password reset",
	"code":     "one-time code",
	"unlock":   "unlock",
	"email":    "e-mail change",
	"coupon":   "coupon",
}

var notFoundProbe = regexp.MustCompile(`(?i)(?:^|[/_.=-])(?:non[-_]?existent|not[-_]?exist|does[-_]?not[-_]?exist|doesnt[-_]?exist|should[-_]?not[-_]?exist|404[-_]?(?:check|test|probe|baseline)|control[-_]?404)`)
