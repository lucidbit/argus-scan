package detect

import "regexp"

// First match wins. Named tools take precedence over a browser prefix.
var clientRules = []struct {
	family, kind string
	pattern      *regexp.Regexp
}{
	{"norma", "ai-agent", regexp.MustCompile(`(?i)^norma/\S`)},
	{"spa-api-recon", "ai-agent", regexp.MustCompile(`\(spa-api-recon(?: spider)?\)`)},
	{"sqlmap", "attack-tool", regexp.MustCompile(`(?i)^sqlmap/\S`)},
	{"ffuf", "attack-tool", regexp.MustCompile(`(?i)Fuzz Faster U Fool`)},
	{"nuclei", "attack-tool", regexp.MustCompile(`(?i)\bNuclei\b`)},
	{"nmap", "attack-tool", regexp.MustCompile(`(?i)Nmap Scripting Engine`)},
	{"nikto", "attack-tool", regexp.MustCompile(`(?i)\bNikto`)},
	{"gobuster", "attack-tool", regexp.MustCompile(`(?i)^gobuster/\S`)},
	{"feroxbuster", "attack-tool", regexp.MustCompile(`(?i)feroxbuster`)},
	{"dirsearch", "attack-tool", regexp.MustCompile(`(?i)dirsearch`)},
	{"wfuzz", "attack-tool", regexp.MustCompile(`(?i)Wfuzz`)},
	{"wpscan", "attack-tool", regexp.MustCompile(`(?i)WPScan`)},
	{"dalfox", "attack-tool", regexp.MustCompile(`(?i)dalfox`)},
	{"zgrab", "attack-tool", regexp.MustCompile(`(?i)zgrab`)},
	{"masscan", "attack-tool", regexp.MustCompile(`(?i)masscan`)},
	{"whatweb", "attack-tool", regexp.MustCompile(`(?i)WhatWeb`)},
	{"commix", "attack-tool", regexp.MustCompile(`(?i)commix`)},
	{"katana", "attack-tool", regexp.MustCompile(`(?i)\bkatana\b`)},
	{"hydra", "attack-tool", regexp.MustCompile(`\(Hydra\)`)},
	{"dirbuster", "attack-tool", regexp.MustCompile(`(?i)DirBuster`)},
	{"w3af", "attack-tool", regexp.MustCompile(`(?i)w3af\.org`)},
	{"arachni", "attack-tool", regexp.MustCompile(`(?i)Arachni/`)},
	{"openvas", "attack-tool", regexp.MustCompile(`(?i)OpenVAS`)},
	{"headless-chrome", "headless", regexp.MustCompile(`HeadlessChrome/\S`)},
	{"playwright", "headless", regexp.MustCompile(`(?i)Playwright`)},
	{"curl", "script", regexp.MustCompile(`(?i)^curl/\S`)},
	{"wget", "script", regexp.MustCompile(`(?i)^Wget/\S`)},
	{"python-requests", "script", regexp.MustCompile(`(?i)^python-requests/\S`)},
	{"python-urllib", "script", regexp.MustCompile(`(?i)^Python-urllib/\S`)},
	{"python-httpx", "script", regexp.MustCompile(`(?i)^python-httpx/\S`)},
	{"aiohttp", "script", regexp.MustCompile(`(?i)aiohttp/\S`)},
	{"go-http-client", "script", regexp.MustCompile(`^Go-http-client/\S`)},
	{"node", "script", regexp.MustCompile(`(?i)^(?:node-fetch|undici|axios|node)\b`)},
	{"java", "script", regexp.MustCompile(`^(?:Java|Apache-HttpClient|okhttp)/\S`)},
	{"powershell", "script", regexp.MustCompile(`WindowsPowerShell/\S`)},
	{"bare-mozilla", "script", regexp.MustCompile(`^Mozilla/\d\.\d$`)},
	{"browser", "browser", regexp.MustCompile(`^Mozilla/5\.0 \(`)},
}

var program = regexp.MustCompile(`^([A-Za-z][\w.-]*)/\d`)
