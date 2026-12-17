package detect

import "regexp"

var apiPath = regexp.MustCompile(`(?i)(?:^|/)(?:api|rest|graphql|v\d+(?:\.\d+)?)(?:/|$)|\.(?:json|xml)$`)
var secretFiles = regexp.MustCompile(`(?i)/\.(?:env(?:\.[\w-]+)?|aws/credentials|git/(?:config|HEAD|index|logs/)|svn/|hg/|ssh/|docker/config\.json|npmrc|pypirc|netrc|htpasswd|bash_history|kube/config)|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$|/(?:wp-config|configuration|config|settings|LocalSettings)\.php(?:\.\w+|~)?$|/(?:database|secrets?|credentials|config|settings)\.(?:ya?ml|json|ini|xml|toml)$|/appsettings(?:\.\w+)?\.json$|/application(?:-\w+)?\.(?:properties|ya?ml)$|/web\.config$|/docker-compose\.ya?ml$|\.(?:sql|sql\.gz|sqlite3?|db|bak|backup|dump|old|orig|swp|log)$|~$|/(?:backups?|db|database|dump|site|www|html|public_html|wwwroot|data|archive|src|source)[\w.-]*\.(?:zip|tar|tar\.gz|tgz|gz|7z|rar)$|/actuator/(?:env|heapdump|configprops|threaddump)|/server-status$|/(?:php_?)?info\.php$|/debug/(?:vars|pprof)`)
var osFiles = regexp.MustCompile(`(?i)/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/(?:environ|cmdline)|\b(?:win|boot)\.ini\b`)
var metadata = regexp.MustCompile(`(?i)169\.254\.169\.254|fd00:ec2::254|metadata\.google\.internal|100\.100\.100\.200`)
var userPath = regexp.MustCompile(`(?i)(?:^|/)(?:users?|accounts?|members?|customers?|profiles?|employees?|people|students?|patients?)(?:\.(?:json|xml))?(?:/(?P<id>[^/]+))?(?:/|$)`)
var accountName = regexp.MustCompile(`^[\p{L}\p{N}_.@+-]{1,64}$`)
var staticFile = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot)$`)
var userParams = map[string]bool{
	"account": true, "account_id": true, "customer": true, "customer_id": true, "email": true, "login": true,
	"member": true, "member_id": true, "owner": true, "uid": true, "user": true, "user_id": true,
	"userid": true, "username": true,
}

var notAccounts = map[string]bool{
	"all": true, "api": true, "auth": true, "confirmation": true, "count": true, "current": true, "edit": true,
	"export": true, "index": true, "list": true, "login": true, "logout": true, "me": true, "new": true,
	"password": true, "register": true, "search": true, "self": true, "session": true, "sessions": true,
	"settings": true, "sign_in": true, "sign_out": true, "sign_up": true, "signin": true, "signup": true,
	"unlock": true, "v1": true, "v2": true, "v3": true, "v4": true,
}

type category struct{ kind, what string }

var cloud = category{"cloud keys", "the server's cloud keys, which the server fetched for it (SSRF)"}
var attackCategories = map[string]category{
	"sqli":           {"database data", "data from the database, through SQL injection (it may include passwords)"},
	"nosql":          {"database data", "data from the database, through NoSQL injection"},
	"cmd-injection":  {"commands run on the server", "commands it may have run on the server (command injection)"},
	"ssti":           {"code run on the server", "code it may have run on the server (template injection)"},
	"exploit":        {"code run on the server", "code it may have run on the server (a known exploit)"},
	"jndi":           {"code run on the server", "code it may have run on the server (Log4Shell)"},
	"xxe":            {"files from the server", "files read from the server's disk (an XML attack)"},
	"path-traversal": {"files from the server", "files read from the server's disk, outside the website"},
	"ssrf":           {"internal services", "internal services, reached through the server (SSRF)"},
}

// The final entry is a catch-all for recognized configuration files.
var fileCategories = []struct {
	pattern *regexp.Regexp
	category
}{
	{regexp.MustCompile(`(?i)/\.env\b|/proc/self/environ|/actuator/env\b`), category{"passwords and API keys", "the site's passwords and API keys"}},
	{regexp.MustCompile(`(?i)(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)\b|/\.ssh/`), category{"SSH keys", "SSH keys, which let anyone log in to the server"}},
	{regexp.MustCompile(`(?i)/\.aws/credentials|/credentials\.`), category{"cloud keys", "cloud or service keys"}},
	{regexp.MustCompile(`(?i)/\.htpasswd|/etc/shadow`), category{"stored passwords", "stored passwords (scrambled, but often cracked)"}},
	{regexp.MustCompile(`(?i)/\.(?:npmrc|pypirc|netrc|docker/config\.json|kube/config)`), category{"keys to other services", "keys to other services (code packages, containers, the server cluster)"}},
	{regexp.MustCompile(`(?i)/\.(?:git|svn|hg)/`), category{"the site's code", "the site's code and its history, which may hold passwords"}},
	{regexp.MustCompile(`(?i)/\.bash_history`), category{"commands typed on the server", "commands typed on the server, which may hold passwords"}},
	{regexp.MustCompile(`(?i)/actuator/heapdump`), category{"the server's memory", "a copy of the server's memory, which may hold passwords and keys"}},
	{regexp.MustCompile(`(?i)\.log$`), category{"log files", "log files, which may hold logins and keys"}},
	{regexp.MustCompile(`(?i)/(?:php_?)?info\.php$|/server-status$|/actuator/|/debug/`), category{"debug pages", "debug pages, which show the server's settings and may show keys"}},
	{regexp.MustCompile(`(?i)\.(?:sql|sqlite3?|db|dump)(?:\.gz)?$|\.(?:zip|tar|tgz|gz|7z|rar)$`), category{"backups", "a backup or a copy of the database"}},
	{regexp.MustCompile(`(?i)\.(?:bak|backup|old|orig|swp)$|~$`), category{"old copies of files", "old copies of the site's files, which may hold code and passwords"}},
	{regexp.MustCompile(`(?i)/etc/|\.ini\b|/proc/self/`), category{"files from the server", "files read from the server's disk, outside the website"}},
	{regexp.MustCompile(`(?i)`), category{"settings files", "a settings file, which may hold database passwords and keys"}},
}
