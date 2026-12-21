# How to investigate an Argus result

## Start with the observation

A visit belongs to a client, an application if present, and an observation point. By default, a gap over one hour starts a new visit. Set `visit_gap_minutes` to adjust this boundary. Use one application per run when the format omits the host. Use `--separate-files` to isolate unrelated inputs. Rotations of the same file should normally be scanned together. Forwarding is ignored unless the peer matches an explicit trusted CIDR. The first untrusted address from the right becomes the client. An invalid or exhausted chain leaves the peer in place and limits coverage. The observed peer remains in each evidence row.

Each triage check has an ID, a priority, a reason and an example with a UTC time and original physical line reference. A transition can also have a `before` record. Times are normalized to UTC with up to nine fractional digits. Equal timestamps retain the supplied input order. Minute-only timestamps limit coverage. They cannot establish a ten-second method sweep, exact refusal intervals or experimental burst timing. A missing status or byte count is null. Google, AWS or other upstream services are never contacted.

A high priority means check the records promptly. The default `ARTEX-UA` check records a deterministic User-Agent signature match. A client can imitate a label, so verify attribution separately. A logged username, a successful HTTP status and a particular response length cannot establish authentication, response contents or data loss. Check the original request, the application audit trail, the identity provider and any storage access logs before drawing a conclusion.

## Relationship to IRTEX

Argus uses the documented behavior families and many default thresholds of [IRTEX 0.2.0-alpha](https://github.com/xqtrai/irtex/tree/v0.2.0-alpha) as a comparison point. See its [configuration](https://github.com/xqtrai/irtex/blob/v0.2.0-alpha/config/irtex.yaml) and [synthetic scenarios](https://github.com/xqtrai/irtex/blob/v0.2.0-alpha/docs/SCENARIOS.md). The Go implementation embeds the [dated exact-address subset](indicators.md). It does not run IRTEX, import its Sigma, KEV or external intelligence packs, or reproduce its exact rankings. The two tools can differ on individual records. Argus adds per-visit evidence, explicit observation-point separation and independent behavior checks for rotating peers.

## Precedence and response evidence

The primary status always belongs to the logged observation point. The optional `origin_status` is separate. Missing, zero and informational statuses cannot establish a final response. Conflicting aliases for the same status cause a skipped record. Explicit edge and origin statuses can differ. Denials include 401, 403 and 429. Missing pages include 404 and 410. Other 4xx statuses are rejected. A 3xx is a redirect and a 5xx is a server error.

A catch-all takes precedence over 2xx when 20 different paths in five top-level path components have the same positive response size, or the same positive size after subtracting the request target length. Argus learns this across clients of one application and observation point. HEAD, 204 and 205 responses cannot establish a body. The legacy exposure analysis also checks repeated sizes within the visit. Equal-sized real objects and templates with variable content can confound these tests.

Each finding carries two ratings and their reasons. Argus computes them once over the same visit. The detection rules and observation evidence are independent of the requested output format.

### Threat severity

The strongest matching check sets the visit severity (low, medium, high or critical), subject to the routine activity adjustment below. For each request-pattern family, Argus keeps the strongest observed result and the earliest example at that level. A non-default 2xx with observed body bytes is high. Missing status, 5xx and other 2xx responses are medium. Denied, missing, redirected and default-page responses are low. The status belongs to the observation point. A 403 alone cannot establish an edge block. One request matching multiple patterns contributes once to `matched_requests`.

Argus checks the whole visit for five routine patterns. These are one browser installer download, browser JavaScript reads confined to static asset directories, several browser labels on the same successful path, regular identical non-login GET polling with 401 responses, and regularly spaced archive reads from one directory with at least three requests and intervals of at least ten seconds. A consistent explanation lowers severity to low. The original checks retain their levels and evidence. Queries, untrusted forwarding, login or matching activity, incomplete visit state, the configured burst rate (default 300 requests per minute) or any unrelated check prevent the discount. Scheduled jobs and client labels need independent verification.

### Investigation priority

The first applicable row determines urgency. A high threat severity can coincide with low priority.

| Evidence | Priority |
|---|---|
| A recorded edge block conflicts with an origin response | Medium, with limited coverage |
| An explicit edge block on every request, including authentication attempts | Low |
| Only `ARTEX-UA` matched, even if a single login returned 2xx | Low |
| A login submission or request-pattern match has a non-default origin 2xx or 3xx response | High |
| A login submission or request-pattern match lacks a qualifying origin response | Medium |
| The entire visit fits a documented routine explanation | Low |
| A single successful browser GET for a media file accounts for the volume, with no query, other checks, conflicting upstream status or untrusted forwarding | Low, with the original severity and volume evidence retained |
| A high-severity `ADAPTIVE-RETRY`, `MASS-SEND`, `GIT-DUMP`, `SHELL-SERIES`, `ATTACKER-ONLY`, `UPLOAD-SCRIPT` or `LARGE-ANSWER` cites a non-default 2xx with an explicit 2xx origin response on that request | High |
| Another high or critical check, or `AUTH-FAIL`, `ACCOUNT-ABUSE`, `API-HARVEST`, `BULK-DOWNLOAD`, `EXFIL-VOLUME`, `SEQ-ENUM` or `PAGINATION-SCRAPE` | Medium |
| Remaining behavior, including a large response or a high rate alone | Low |

For example, an edge 200 with response bytes on a matched request can produce high severity and medium priority when the origin status is unknown. Neither rating establishes access. Visits sort by descending priority, severity, [known-exploit](#known-exploits) outcome (a likely success, then a possible success), check count and matched requests, then by time, IP, application and observation point. `ARTEX-UA` appears after other checks and does not count toward the ranking tie-breaker. Rotation groups use their shared behavior for severity and priority. Blocking every contributing request at the edge without origin responses lowers group priority to low while retaining the original severity.

## Input layouts

The reader selects a parser for each file and resets column mappings when a new header appears. Use `--format NAME` to restrict the scan to a single layout. A skipped line limits coverage. Inspect the available fields before using outcomes.

| Name | Required layout and source of status |
|---|---|
| `common`, `combined` | Common or Combined with optional virtual host. Server role unspecified. A syslog header before the record is removed: RFC 3164, RFC 3339 timestamps as rsyslog writes them, or RFC 5424, each ending in a program tag such as `nginx:`. The header's host is the machine that logged the line and does not partition applications. |
| `json` | Supported flat access fields, Caddy's nested request, or nested objects such as ECS exports, which become dotted keys like `http.request.method` down to four levels. An Elasticsearch hit is read from its `_source`. ECS `source.ip` is the client, with `client.ip` as a fallback, and `event.duration` is in nanoseconds. A flattened and a nested mapping of the same key cause a skip. Explicit point and origin fields retain separate meanings. Origin rows retain flat `sc-status` and `http.response.status_code` aliases. A recognized `waf_action` implies a WAF observation when the point is absent. Conflicting status or action aliases, simultaneous `waf_action` and `edge_action` values, and explicit downstream statuses on origin rows cause a skip. |
| `iis-w3c`, `w3c` | W3C with date, time, client, method and stem in a `#Fields` header. IIS software or IIS-specific status fields identify origin logs. A generic header alone establishes no origin. Explicitly select IIS only after checking the source. Only ASCII spaces and tabs separate columns: IIS writes other Unicode, including U+2028, unescaped in `cs-uri-stem`. A question mark in the stem stays in the path. An ANSI-encoded log writes one for each character its code page lacks. A site log without `cs-method` is read with an unknown method, which counts as a missing core field. Request headers logged as IIS custom fields, named `cs(Name)` or `X-Name`, are kept for exploit checks, except cookies. |
| `gcp-http` | Cloud Logging entries with an `httpRequest` object. An external or internal Application Load Balancer (`resource.type` `http_load_balancer` or a type ending in `_lb_rule`) is observation point `gcp-lb`, an edge. Its status becomes an origin status only when `jsonPayload.statusDetails` is `response_sent_by_backend`. A Cloud Armor `DENY` outcome, from a backend or an edge security policy, or a `statusDetails` such as `denied_by_security_policy`, is an edge block, and `ACCEPT` an allow. Other services, such as Cloud Run, get the point `gcp` without edge or origin meaning. The host comes from `requestUrl`. |
| `azure-front-door` | Azure diagnostic records with category `FrontDoorAccessLog` (point `azure-front-door`) or `AzureCdnAccessLog` (point `azure-cdn`). The client is `socketIp`, the address that connected. Front Door takes `clientIp` from the request's `X-Forwarded-For` header when it has one, so the client chooses it: a different `clientIp` is kept as the forwarded chain, which `--trusted-proxies` resolves. Classic Front Door logs only `clientIp`. The status is the edge's, even on a cache miss. `trackingReference`, the X-Azure-Ref sent to the origin, is kept as an edge ID. |
| `azure-app-gateway` | Category `ApplicationGatewayAccessLog`. The gateway status and the backend `serverStatus` stay distinct. `timeTaken` is read as seconds when it has a decimal point and as milliseconds otherwise, as version 1 gateways log it. |
| `csv`, `tsv` | A header row followed by records, separated by commas or tabs, as SIEM and spreadsheet exports write them. The header must name a time, a client address and a target, such as `_time,clientip,method,uri,status,bytes,useragent`. Common spellings are recognized and other columns ignored, including the ECS names of Elastic exports, such as `source.ip` and `http.request.method`, and the names Azure Monitor Logs and Sentinel export, such as `cIP` and `csUriStem` from `W3CIISLog` or `clientIP_s` from `AzureDiagnostics`. When several columns name one field, the most specific name wins, such as `source.ip` over `client.ip`. A `socketIp` column is the client, and a different client address, such as Front Door's `clientIp`, is kept as forwarded: include `socketIp` when you export Front Door records, as `clientIp` alone can be forged. A `Category` of `FrontDoorAccessLog`, `AzureCdnAccessLog` or `ApplicationGatewayAccessLog` sets the observation point. Splunk's `host` names the machine that sent the event, so it is ignored when the export has Splunk's own fields, such as `_time` or `sourcetype`. A time without a zone is read as UTC, and thirteen digits as Unix milliseconds. A time column named with ` [UTC]`, as in `TimeGenerated [UTC]`, also takes the portal's month/day/year time with AM or PM. An export without a method column is read with the method unknown, which coverage counts as incomplete. Kibana's default CSV date, such as `Dec 19, 2026 @ 12:00:00.000`, has no time zone and is not read: set `dateFormat` to an ISO 8601 pattern and `dateFormat:tz` to UTC before exporting. A row with a different number of columns is skipped. |
| `cloudfront` | [CloudFront standard logs](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logs-reference.html) with a fields header. The viewer host takes precedence over the distribution host. The status is edge-only even on a cache miss. Code 000 means unavailable. Time taken is in seconds. An edge ID identifies the record and stays separate from ordinary request IDs. |
| `aws-alb`, `aws-elb` | AWS application and [classic load balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/access-log-collection.html) HTTP rows. Load balancer status and backend status remain distinct. Missing backend status stays unknown. |
| `nginx-proxy` | Explicit ALB-shaped reverse proxy layout. Upstream status is preserved. No ALB identity or trace is assumed. |
| `iis-httperr` | [HTTP.sys error rows](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/error-logging-http-apis) with URI, reason or queue columns. The response can precede application handling. |
| `haproxy` | Syslog with `haproxy[pid]`, client socket, bracketed timestamp, frontend, backend/server, five timers, status, bytes and the standard remaining fields ending in a quoted HTTP request. Use UTC logs. The frontend partitions applications. Captured-header variants need preprocessing. |
| `zeek`, `zeek-json` | [Zeek HTTP](https://docs.zeek.org/en/current/reference/logs/http.html) tab-separated logs with a fields header, or JSON. Uses timestamp, originating address, method and URI. Reads response body length and status when present. Network observations imply no origin role. Connection UIDs never join requests. |
| `iso-custom` | Host, peer, user, date, time, UTC offset, method, protocol, status, bytes, connection flag, request counter, elapsed microseconds and quoted target, referer and user agent. |
| `pipe` | Quoted or plain pipe columns starting with a time header and including client_ip, method and url. Headerless input requires explicit selection and the fixed order time, address, method, URL, status, bytes, agent, WAF action, session. The session value is discarded. With a header, `waf_action` identifies a WAF observation and `edge_action` an edge observation. Supplying both is ambiguous and skips the row. A pass describes only that control's decision. |

The two custom layouts follow the [IRTEX samples](https://github.com/xqtrai/irtex/tree/v0.2.0-alpha/tests/samples/formats). A matching layout provides parser coverage only. Assigning a source to the right application, configuring proxy trust and verifying gap coverage remain important.


## Source identity and coverage

A unique Ray ID, trace Root or explicit request ID can identify one edge and one origin row in different sources. Both sources must have been read and hashed completely with zero skipped lines. Namespaces and hostnames must match. Argus compares client, method, full target including query, available client headers, compatible outcomes and timestamps within five seconds. Minute precision is too coarse.

A verified pair counts once. The origin represents the request and keeps the edge reference. If the origin lacks a final status, the matched edge’s explicit upstream result can support behavior checks. If only an edge response is available, Argus analyzes the request at the edge and keeps the incomplete origin reference. The edge response cannot establish an origin outcome. Physical status fields and coverage still describe the original rows. Body checks require a recorded body-bearing status and positive bytes on the same row.

Either row can supply a missing User-Agent or Referer. Conflicting values keep the rows separate. Argus budgets 8 MiB for retaining headers during the join. If a necessary value cannot be preserved, the observations remain separate and coverage is marked partial.

Missing IDs keep observations separate. Multiple uses, mismatches and failed source checks appear in `read.correlation`. Only the first three records of a repeated ID are sampled. A single input and `--separate-files` both disable joining. Overlapping copies without usable IDs can duplicate traffic.

Daily UTC coverage is graded for the whole selection and separately for each application and observation point. With `--separate-files` the file is also part of the scope. Explicit time bounds apply to each scope. Otherwise Argus uses each scope's first and last observations. A requested host with no rows is insufficient. A gap over one hour marks coverage partial, including quiet periods that may be legitimate. The daily summary uses the weakest grade and counts each observation once. For mixed inputs, `read.scope_issues` lists the affected dates, hosts, observation points and applicable source numbers.

Under 80% parsing, missing core request fields or an empty day means insufficient. Less than 95% parsing or fewer than 95% of observations with both user agent and outcome means partial. A 1xx status alone supplies no final outcome. Unparseable rows lack reliable dates, so their ratio affects the selected window. Any skipped line, unreadable source, calendar, join or detector limit also prevents a fully clean run. Records more than five minutes behind the latest timestamp in their file are counted and sorted normally. `read.observations` counts selected physical records. `read.requests` excludes allowlisted observations and joined duplicates.

`formats detect` samples at most 500 lines and reports field availability and mixed layouts. JSON supports flat access fields and the nested Caddy request object. Explicit `origin`, `application` and IIS sources supply their own status. An ALB target or other explicit origin status is distinct from the edge status. The `nginx-proxy` option is for reverse proxies using ALB field order with upstream status. It takes the host and optional port from an absolute request target, leaves relative targets hostless and ignores AWS identifiers. Generic Common and Combined records carry a server status with unspecified observation point.

## Check reference

The table describes the defaults. See [optional settings](#optional-settings) to tune individual checks. All checks require a timestamp, peer and target at the same observation point. They operate on logged fields only. Field-specific requirements, thresholds and common alternative explanations follow. Windows are rolling and inclusive.

| Check | Additional evidence | Also consider |
|---|---|---|
| `REQUEST-*` | Target, decoded query, User-Agent or Referer matching a built-in request family including named database dumps, deployment backups or credential files in `internal/detect/rules.go` | Authorized testing, error messages and searches for code |
| `RECON-404`, `HIGH-RATE` | 20 or 100 distinct missing paths, or 60 or 300 requests per minute | Broken links, caching, monitoring |
| `SCAN-BURST`, `REFUSED-SWEEP` | 100 paths with 50 client errors in one minute, or 20 refused paths in five minutes | Shared proxies and deployment errors |
| `METHOD-SWEEP`, `ADAPTIVE-RETRY` | Five methods on a path in ten seconds, or three paths where a changed method or query followed an error with 2xx inside 120 seconds | API discovery and retry libraries |
| `UA-ROTATION`, `UA-FAMILIES` | Ten client labels per visit or three non-browser tool families in a minute | NAT gateways, shared workers |
| `XFF-ROTATION` | At least 20 distinct forwarded fields and at least 80% distinct values for one logged peer at the trigger. Track up to 1,024 distinct values per visit. Overflow before a decision limits coverage | Reverse proxies routinely forward many clients |
| `AUTH-FAIL`, `SPRAY-RHYTHM` | Ten refusals per hour or five usernames, high at 50 per hour or 100 total. Ten refusals at the same 1–60 second interval indicate a rhythm | Expired service credentials, periodic clients |
| `LOGIN-REPEAT`, `LOGIN-CHANGE`, `LOGIN-AFTER-FAIL` | POST submissions on a login route. A login or sign-in token must be at the end of the route, optionally with a recognized handler extension or trailing slash. Routes ending in `/session` or `/auth` also qualify. Parent folders alone cannot establish login activity. Custom handlers can be missed. Twenty in ten minutes, a change from 2xx to redirect after repeated submissions, or three refusals followed by 2xx in ten minutes | Login pages can return 200 on failure. Redirects may signal MFA |
| `ACCOUNT-ABUSE` | Five or more calls across at least two account or coupon functions, including at least three 401, 403 or 429 responses | Registration tests, expired credentials |
| `ATTACKER-SIGNUP`, `ACCOUNT-CONTEXT` | A signup 2xx or logged account alongside an independent request-pattern match | Unrelated people behind one address |
| `APP-RECON`, `MULTI-STAGE` | Three distinct discovery paths excluding ordinary static assets, or ten missing pages plus suspicious and login activity in ten minutes | Application QA and broken authentication |
| `AGENTIC-PATTERN`, `TESTING-MARKER` | 15 matches with three pattern families and five variants on a path, or a testing marker alongside matching activity | Labels can be spoofed. Scripts and people can produce these sequences |
| `INTENT-IDS` | Task-like strings in a target, client or username with testing context, or multiple distinct markers | Application object keys |
| `BIG-RESPONSE`, `EXFIL-VOLUME`, `LARGE-ANSWER` | One 10 MB response, 100 MB per visit, or 1 MB at least 20 times larger than the largest of three or more sub-MB responses for a path | Exports, media, updates and pagination |
| `RESPONSE-REVIEW` | Three matched 2xx responses, two request families and 10 MB in the visit | Aggregate volume can include unrelated downloads |
| `BULK-DOWNLOAD`, `API-HARVEST`, `GIT-DUMP` | 200 distinct document or data paths, 500 API targets, or three Git paths with non-default 2xx | Backups and authorized mirroring |
| `JS-HARVEST`, `MASS-SEND` | 30 JavaScript files with fewer than five image or style requests, or 20 messaging POSTs per hour with 2xx | Bundlers and notification services |
| `SEQ-ENUM`, `PAGINATION-SCRAPE` | 50 different numeric IDs on a structured route, or 50 pagination values on one path | Clients browsing lists |
| `SECRET-HUNT` | Five distinct searches containing credential-related terms | Support or compliance searches |
| `UPLOAD-SCRIPT`, `SHELL-SERIES`, `ATTACKER-ONLY` | Server-side script in an upload directory, three numbered scripts returning 2xx, or a script body observed for only one peer with suspicious context | Deployment artifacts and incomplete log coverage |
| `SQLI-TIME`, `IIS2BLEED-SEQ` | A recorded duration consistent with a delay marker, or an IIS short-name request followed by a 206 response in ten minutes | Latency or unrelated partial downloads |
| Named exploit checks | The request matches a [catalog signature](#catalog), such as `CITRIX-BLEED` or `TOOLSHELL`. High severity for an exploit attempt, medium for a probe | Authorized vulnerability scans, and the application's own clients for probes on an endpoint |
| `NEMESIIS` | The path or query matches the [NemesIIS signature](#known-exploits): a VB or C# compiler breakout, or VB statements with a noncanonical traversal, for an exploit attempt. Two weaker markers together, such as a cookieless token and `/.../`, for a probe | Authorized vulnerability scans and WAF tests send the same requests |
| `PHP2SHELL` | The [PHP2Shell signature](#php2shell-cve-2026-109618-cve-2026-109619) matches: the memory-exhaustion query of the public exploits or a PHP session file in a temporary or PHP session folder named in a parameter, for an exploit attempt. A PHP2Shell scanner's probe path or User-Agent, for a probe | Authorized scans, and inclusion tests that name a session file without PHP2Shell |
| `ARTEX-UA` | A logged User-Agent matches a specific [ARTEX signature](../internal/frameworks/catalog/artex/evidence.json). Product labels require a numeric version. The shared Norma client also needs a request-pattern match on that same record. Generic name mentions alone never qualify | Authorized tests, copied labels, software using the same client or a related fork |
| `SCANNER-LABEL` | A logged User-Agent identifies a known scanner. Low severity on its own, at any observation point | Authorized tools, borrowed or inaccurate labels |
| `HISTORICAL-IP` | Selected client IP and event day match a [dated snapshot entry](indicators.md) at any observation point | Shared relays, reassignment, stale reporting, untrusted forwarding |
| `KEYWORD`, `IOC` | Operator-supplied literal in a request field, or an exact address or network active on that UTC date | Stale indicators and reassigned addresses |

## Known exploits

Argus names known exploits from an [embedded signature catalog](../internal/exploits/catalog/README.md). A signature reads the logged method, path, query, User-Agent and Referer. It reads the target after undoing what IIS, HTTP.sys, proxies and the log parser did to it: percent and `%uNNNN` encoding up to two levels deep, plus signs for spaces, Windows-1252 bytes and mojibake from ANSI logs, fullwidth characters and repeated slashes in the path. A signature can also read the target as logged, when the encoding itself is the evidence. Each signature lists its sources and ships the requests its tests must classify.

A request that carries the exploit is an **exploit attempt** and gets a high-severity check named after the signature. A request that tests for the weakness, or carries an incomplete exploit, is a **probe** and gets a medium-severity check. Many exploits put their payload in the request body, which access logs omit. When the application's own clients use the same method and endpoint, the signature reports a probe, because the log cannot tell them apart. The named check replaces `REQUEST-EXPLOIT` for that request. Other request checks, such as `REQUEST-PATH-TRAVERSAL`, still apply.

Each signature lists the origin statuses that mean an attempt **likely** or **possibly** succeeded. A signature can also require a minimum logged response size for a success. When the origin answered a matching request with one of them, the visit's investigation priority is high and cites that request, preferring a likely success. A probe that received such a status suggests the server is vulnerable. An edge block or an unknown origin status never counts as a success. Every exploit visit's next step names the checks to run on the server. Except for NemesIIS, the statuses come from published write-ups and exploits, not from a lab, and each signature's `success_note` says so.

A CVE in the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV) catalog is marked `CISA KEV`, with `ransomware` when CISA knows of its use in ransomware campaigns. The marks come from an embedded snapshot of the catalog, version 2026.12.18, and do not change any rating. Argus never downloads the catalog. The [catalog guide](../internal/exploits/catalog/README.md#refreshing-the-kev-snapshot) explains how to refresh the snapshot.

### Catalog
| Signature | Check | CVEs | In CISA KEV | Reports |
|---|---|---|---|---|
| ADSelfService Plus bypass | `ADSELFSERVICE-BYPASS` | CVE-2021-40539 | Yes, 2021-11-03, ransomware | exploit |
| Apache HTTP Server traversal | `APACHE-TRAVERSAL` | CVE-2021-41773, CVE-2021-42013 | Yes, 2021-11-03, ransomware | exploit |
| Apache mod_proxy socket SSRF | `APACHE-PROXY-SSRF` | CVE-2021-40438 | Yes, 2021-12-01, ransomware | exploit |
| Check Point file read | `CHECKPOINT-FILE-READ` | CVE-2024-24919 | Yes, 2024-05-30, ransomware | probe |
| Cisco ASA web services traversal | `CISCO-ASA-TRAVERSAL` | CVE-2020-3452 | Yes, 2021-11-03 | exploit |
| Cisco IOS XE web UI | `CISCO-IOSXE-WEBUI` | CVE-2023-20198 | Yes, 2023-10-16 | exploit and probe |
| Citrix ADC code injection | `CITRIX-ADC-FORMSSSO` | CVE-2023-3519 | Yes, 2023-07-19, ransomware | exploit and probe |
| Citrix ADC path traversal | `CITRIX-ADC-TRAVERSAL` | CVE-2019-19781 | Yes, 2021-11-03, ransomware | exploit and probe |
| Citrix Bleed | `CITRIX-BLEED` | CVE-2023-4966 | Yes, 2023-10-18, ransomware | probe |
| Confluence OGNL injection | `CONFLUENCE-OGNL` | CVE-2022-26134 | Yes, 2022-06-02, ransomware | exploit and probe |
| Confluence restore bypass | `CONFLUENCE-RESTORE` | CVE-2023-22518 | Yes, 2023-11-07, ransomware | exploit and probe |
| Confluence setup bypass | `CONFLUENCE-SETUP` | CVE-2023-22515 | Yes, 2023-10-05, ransomware | exploit and probe |
| Confluence Webwork injection | `CONFLUENCE-WEBWORK` | CVE-2021-26084 | Yes, 2021-11-03, ransomware | exploit and probe |
| Craft CMS transform injection | `CRAFT-TRANSFORM` | CVE-2025-32432 | Yes, 2026-03-20 | probe |
| Drupalgeddon2 | `DRUPALGEDDON2` | CVE-2018-7600 | Yes, 2021-11-03, ransomware | exploit and probe |
| Exchange ViewState | `EXCHANGE-VIEWSTATE` | CVE-2020-0688 | Yes, 2021-11-03, ransomware | exploit and probe |
| F5 iControl REST bypass | `F5-ICONTROL-BYPASS` | CVE-2022-1388, CVE-2021-22986 | Yes, 2021-11-03, ransomware | exploit and probe |
| F5 TMUI traversal | `F5-TMUI-TRAVERSAL` | CVE-2020-5902 | Yes, 2021-11-03, ransomware | exploit |
| FortiOS admin API bypass | `FORTIOS-AUTH-BYPASS` | CVE-2022-40684 | Yes, 2022-10-11, ransomware | exploit and probe |
| FortiOS SSL VPN traversal | `FORTIOS-TRAVERSAL` | CVE-2018-13379 | Yes, 2021-11-03, ransomware | exploit |
| FortiWeb path traversal | `FORTIWEB-TRAVERSAL` | CVE-2025-64446 | Yes, 2025-11-14 | exploit |
| GeoServer eval injection | `GEOSERVER-EVAL` | CVE-2024-36401 | Yes, 2024-07-15 | exploit |
| GoAnywhere license deserialization | `GOANYWHERE-LICENSE` | CVE-2023-0669 | Yes, 2023-02-10, ransomware | exploit and probe |
| GoAnywhere setup bypass | `GOANYWHERE-SETUP` | CVE-2024-0204 | No | exploit and probe |
| Grafana plugin traversal | `GRAFANA-TRAVERSAL` | CVE-2021-43798 | Yes, 2025-10-09 | exploit |
| Ivanti Connect Secure | `IVANTI-CS-BYPASS` | CVE-2023-46805, CVE-2024-21887 | Yes, 2024-01-10, ransomware | exploit |
| Ivanti EPMM expression injection | `IVANTI-EPMM-EL` | CVE-2025-4427, CVE-2025-4428 | Yes, 2025-05-19 | exploit |
| Ivanti SAML SSRF | `IVANTI-SAML-SSRF` | CVE-2024-21893 | Yes, 2024-01-31, ransomware | probe |
| Joomla API disclosure | `JOOMLA-API-LEAK` | CVE-2023-23752 | Yes, 2024-01-08 | exploit |
| Langflow code validation | `LANGFLOW-VALIDATE` | CVE-2025-3248 | Yes, 2025-05-05, ransomware | probe |
| Laravel Ignition solution | `LARAVEL-IGNITION` | CVE-2021-3129 | Yes, 2023-09-18, ransomware | exploit and probe |
| MOVEit Transfer | `MOVEIT-TRANSFER` | CVE-2023-34362 | Yes, 2023-06-02, ransomware | exploit |
| NemesIIS | `NEMESIIS` | CVE-2026-142748 | Yes, 2026-12-09, ransomware | exploit and probe |
| OFBiz authentication bypass | `OFBIZ-AUTH-BYPASS` | CVE-2023-51467, CVE-2023-49070, CVE-2024-38856 | Yes, 2024-08-27 | exploit and probe |
| Openfire setup bypass | `OPENFIRE-SETUP-BYPASS` | CVE-2023-32315 | Yes, 2023-08-24 | exploit |
| Oracle EBS Configurator | `ORACLE-EBS` | CVE-2025-61882 | Yes, 2025-10-06, ransomware | exploit and probe |
| OWASSRF | `OWASSRF` | CVE-2022-41080, CVE-2022-41082 | Yes, 2022-09-30, ransomware | exploit |
| PAN-OS management bypass | `PANOS-MGMT-BYPASS` | CVE-2024-0012, CVE-2024-9474 | Yes, 2024-11-18, ransomware | exploit |
| PaperCut setup bypass | `PAPERCUT-SETUP` | CVE-2023-27350 | Yes, 2023-04-21, ransomware | exploit |
| PHP-CGI argument injection | `PHP-CGI-ARGUMENT` | CVE-2024-4577, CVE-2012-1823 | Yes, 2022-03-25, ransomware | exploit and probe |
| PHP2Shell | `PHP2SHELL` | CVE-2026-109618, CVE-2026-109619 | Yes, 2026-10-26 | exploit and probe |
| PHPUnit eval-stdin | `PHPUNIT-EVAL-STDIN` | CVE-2017-9841 | Yes, 2022-02-15 | exploit and probe |
| ProxyLogon | `PROXYLOGON` | CVE-2021-26855, CVE-2021-27065 | Yes, 2021-11-03, ransomware | exploit and probe |
| ProxyShell or ProxyNotShell | `EXCHANGE-AUTODISCOVER-SSRF` | CVE-2021-34473, CVE-2021-34523, CVE-2021-31207, CVE-2022-41040, CVE-2022-41082 | Yes, 2021-11-03, ransomware | exploit and probe |
| Pulse Secure file read | `PULSE-TRAVERSAL` | CVE-2019-11510 | Yes, 2021-11-03, ransomware | exploit |
| SAP Visual Composer upload | `SAP-METADATAUPLOADER` | CVE-2025-31324 | Yes, 2025-04-29, ransomware | exploit and probe |
| ScreenConnect setup bypass | `SCREENCONNECT-SETUP` | CVE-2024-1709 | Yes, 2024-02-22, ransomware | exploit and probe |
| SharePoint ToolShell | `TOOLSHELL` | CVE-2025-53770, CVE-2025-53771, CVE-2025-49706, CVE-2025-49704 | Yes, 2025-07-20, ransomware | exploit and probe |
| Sitecore Report.ashx | `SITECORE-REPORT` | CVE-2021-42237 | Yes, 2022-03-25, ransomware | exploit and probe |
| Spring Cloud Gateway SpEL | `SPRING-GATEWAY-SPEL` | CVE-2022-22947 | Yes, 2022-05-16 | exploit and probe |
| Spring4Shell | `SPRING4SHELL` | CVE-2022-22965 | Yes, 2022-04-04 | exploit and probe |
| SysAid traversal | `SYSAID-TRAVERSAL` | CVE-2023-47246 | Yes, 2023-11-13, ransomware | exploit |
| TeamCity JSP bypass | `TEAMCITY-JSP-BYPASS` | CVE-2024-27198 | Yes, 2024-03-07, ransomware | exploit |
| TeamCity token bypass | `TEAMCITY-RPC2` | CVE-2023-42793 | Yes, 2023-10-04, ransomware | exploit |
| Telerik RadAsyncUpload | `TELERIK-RAU` | CVE-2019-18935, CVE-2017-11317 | Yes, 2021-11-03, ransomware | probe |
| ThinkPHP controller injection | `THINKPHP-RCE` | CVE-2018-20062, CVE-2019-9082 | Yes, 2021-11-03 | exploit and probe |
| vBulletin widget_php injection | `VBULLETIN-WIDGET-PHP` | CVE-2019-16759, CVE-2020-17496 | Yes, 2021-11-03 | exploit and probe |
| vCenter OVA upload | `VCENTER-UPLOADOVA` | CVE-2021-21972 | Yes, 2021-11-03, ransomware | exploit and probe |
| vCenter vSAN plugin | `VCENTER-VSAN` | CVE-2021-21985 | Yes, 2021-11-03, ransomware | exploit and probe |
| WebLogic console bypass | `WEBLOGIC-CONSOLE` | CVE-2020-14882, CVE-2020-14750 | Yes, 2021-11-03 | exploit |
| WebLogic XMLDecoder | `WEBLOGIC-XMLDECODER` | CVE-2019-2725, CVE-2017-10271 | Yes, 2022-01-10, ransomware | exploit and probe |
| WordPress File Manager upload | `WP-FILE-MANAGER` | CVE-2020-25213 | Yes, 2021-11-03 | exploit and probe |
| Workspace ONE template injection | `WORKSPACE-ONE-SSTI` | CVE-2022-22954 | Yes, 2022-04-14, ransomware | exploit |
| Zimbra mboximport | `ZIMBRA-MBOXIMPORT` | CVE-2022-27925, CVE-2022-37042 | Yes, 2022-08-11, ransomware | exploit and probe |

The signatures cover the requests that public exploits and advisories describe, in the forms an access log records them. Authorized scanners send the same requests. A probe on its own has low priority unless the origin answered with a success status.

### NemesIIS (CVE-2026-142748)

NemesIIS is pre-authentication code execution in classic ASP.NET on IIS with .NET Framework 3.5 or 4.6.2 to 4.8.1, fixed on December 8, 2026. The request path closes the VB `#ExternalSource` line, or the C# `#line` directive, that ASP.NET compiles and adds statements. The `NEMESIIS` check follows the VB compiler breakout of the Microsoft Azure WAF rule (a quote, a line number, a parenthesis and a line break, in any of their Unicode, fullwidth, hexadecimal or commented forms) and the invariants of the Elastic, VulnCheck and Corelight rules.

The signature was tested against 11 public exploits and their WAF-bypass modes, more than 8,000 distinct requests, and against IIS 10 on unpatched Windows Server 2016 (.NET Framework 4.6.2), 2019 (4.7.2), 2022 (4.8) and 2025 (4.8.1), in UTF-8 and ANSI logging, and on Windows Server 2025 with the update. On each unpatched server, Argus named every exploiting client, flagged no benign one and ranked every client whose code ran above every failed one. IIS removes the cookieless session token from `cs-uri-stem` and logs the path and query confusion inside the stem, such as `/default.aspx/?\..\..` with `x` as the query. HTTP.sys rejected the double-encoded variants with 400 and logged them only in HTTPERR.

| Result | Evidence |
|---|---|
| Exploit attempt | A VB or C# compiler breakout in the path. A breakout in the query together with a traversal, a cookieless token or VB statements. VB statements such as `Shared Sub New` together with `/.../`, `/.. /` or `?\..`. A C# breakout whose line break the log lost, together with `/.../` |
| Probe | A noncanonical dot segment, a cookieless session token such as `/(X(A))/`, `?\..` and a WinSxS path, two of them together. A breakout alone at the start of a query value. A breakout whose line break the log replaced with a question mark |

A 200 from IIS is a likely success and a 500 a possible one, for a request with a noncanonical dot segment. In the lab, every exploit request that IIS answered with 200 had compiled and run its code, and every request that worked had such a segment. A 500 came both from command payloads that ran and from attempts that failed: one exploit's variants without the segment got 500 more than 2,400 times on patched and unpatched servers and never compiled.

The December 2026 update (KB5137282 on Windows Server 2025) answered every exploit request with 400 and `sc-win32-status` 2148734208 (0x80131500), which no unpatched server in the lab returned. The report counts such requests as rejected by an updated server. A visit whose every matching request was rejected, with no other check of medium or higher severity, has low priority. The exploit check keeps its high severity. A 404 usually means the targeted WinSxS page does not exist on that build. HTTP.sys rejects some variants with 400 before the site logs them. Include the HTTPERR logs (`C:\Windows\System32\LogFiles\HTTPERR`) in the scan.

The report lists the commands written into the URL, such as `.Exec("whoami")`, and the request values the injected code reads, such as the request header `X-C` or the query parameter `c`, with their values when the log has them. Default IIS logs omit request headers. To record the commands that exploits send in a header, add the header as a [custom field](https://learn.microsoft.com/en-us/iis/get-started/whats-new-in-iis-85/enhanced-logging-for-iis85) of the site log, such as `X-C` or `X-Cmd`, and Argus shows its value. A value can also be a nonce rather than a command. Response headers such as `X-Marker` stay unlogged. A single weak marker, such as a cookieless session token or a `/.../` segment alone, is not reported. An ANSI-encoded IIS log (the `ex*.log` files) replaces U+2028 with a question mark. The exploits still match on their VB or C# statements and dot segments, but a bare breakout without them is only a probe. HTTP.sys and IIS log the same client separately, so one attack can appear as two visits with the observation points `iis-httperr` and `iis`. Each names the other under `related` when both show a known exploit for the same application within the visit gap. The event stream can only name the earlier visit. A finding is evidence of an attempt. Confirm the outcome on the server: `w3wp.exe` child processes such as `vbc.exe` or `cmd.exe`, new `App_Web_*.dll` or `.compiled` files under Temporary ASP.NET Files, new files in the site and the patch level.

### PHP2Shell (CVE-2026-109618, CVE-2026-109619)

PHP2Shell is a use-after-free in PHP's session upload progress, which PHP enables by default, reached by a multipart upload to any PHP page under mod_php or PHP-FPM. PHP 8.2.35, 8.3.36, 8.4.27 and 8.5.12 fixed it on October 21, 2026. The exploits exhaust memory while PHP parses the upload, leak heap addresses through the session cookie and redirect a destructor to `system`. A separate chain writes PHP code into a session through the upload progress and runs it through a file inclusion flaw in the application.

The exploit lives in the request body, which access logs do not record. The `PHP2SHELL` check reads what the public tools leave in the request line and the User-Agent. It was tested in a lab of official PHP 8.4.26 and 8.4.27 images behind Apache with mod_php and nginx with PHP-FPM, configured with the exploit labs' `php.ini` and with `php.ini-production`. In 47 runs of 14 public scanners and exploits and of the requests of the public Nuclei templates, Argus named every client of 10 tools and of the templates, and ikow's session-inclusion chain. It did not name ikow's checker and handler-mismatch chain, murrez, eness or 3em0, which send no marker: in a default log they are POST requests to a PHP page, mostly without a User-Agent. Argus flagged no benign client as PHP2Shell, and its results on 155,378 real requests from the public SecRepo web logs did not change.

| Result | Evidence |
|---|---|
| Exploit attempt | The query `q0000000=v&q0000001=v&q0000002=v&q0000003=v&q0000004=v` of the memory-exhaustion request in the 9bie and JoasASantos exploits. A PHP session file in a temporary or PHP session folder, such as `/tmp/sess_<id>`, `C:\Windows\Temp\sess_<id>` or `/var/lib/php/sessions/sess_<id>`, in a parameter |
| Probe | A scanner probe path such as `/__php2shell_probe_00000000.php` or `?php2shell_probe=1`. A User-Agent that contains `php2shell` or `p2s-cal/`, such as `PHP2Shell/1.0.0`, `php2shell-scan/2.0` or `php2shell-auto/2.0` |

A 500 from the origin to the memory-exhaustion request is a possible success. With `php.ini-production`, PHP 8.4.26 answered each of them with 500 and 8.4.27 with 200. With `display_errors` on, both answered 200. A 500 shows that PHP ran out of memory parsing the upload, the first step of the exploit, not that code ran. No memory-corruption exploit ran code against the official images in the lab: each failed to leak the heap. nginx with its default 1 MB body limit answered every memory-exhaustion request with 413 before PHP read the body. The report counts a 413 from the origin as a rejection. An Apache or nginx combined log does not say whether a proxy answered, so these statuses count only for IIS logs and logs that set the observation point to `origin` or `application`.

The PHP and web server error logs show more than the access log. Around these requests, look for `Allowed memory size ... in Unknown on line 0`, `Session ID is too long or contains illegal characters`, `zend_mm_heap corrupted` and Apache or PHP-FPM children that exited on a signal. Session file inclusion predates these CVEs and also works on a fixed server with an inclusion flaw. PHP and NCSC-NL advise keeping `session.upload_progress.enabled=0` after the update until the next PHP release, because of CVE-2026-115560.

## Possible IP rotation

The following groups are independent leads. Each retains a separate original reference for every contributing peer. When context is required, the example for a peer prefers the first request that demonstrates that context. Argus makes no transitive links through unrelated groups and never transfers outcomes, accounts or framework confidence between peers.

| Rule | Peer and time criteria |
|---|---|
| `SHARED-INTENT` | At least two addresses share a task-like token with testing context on at least one observation within 24 hours |
| `SHARED-SCRIPT` | At least two addresses request the same numbered script in 24 hours with a 2xx response and independent request-pattern, testing-marker or upload-directory context |
| `SHARED-PROBE` | At least three addresses repeat the same matching method, nontrivial target and client label in ten minutes |
| `SHARED-SHELL` | At least two addresses get a 2xx with a body from the same server script within seven days, numbered or not, and at most five clients got a body from it in the supplied logs. Elsewhere than an upload or temporary folder, the requests must match command injection and the script must have answered no other client. A group continues while each use comes within seven days of the one before. High severity. It replaces a `SHARED-SCRIPT` group of the same script, addresses and time |
| `SHARED-ATTACK` | Two to five addresses send the same matching method and target, at least 24 characters with a query or an encoded path, within seven days, and at least one gets a 2xx with a body. The target carries something of the sender's own: a public IPv4 address other than a well-known DNS resolver or a reserved range, or a run of 12 or more letters and digits that alternate at least three times, in a query value that is more than a bare word. A payload sent by more than five addresses is a campaign and is not linked. A group continues while each use comes within seven days of the one before. Medium severity |
| `DISTRIBUTED-ENUM` | At least three interleaved peers, two requests each, and 12 distinct numeric IDs on one route within ten minutes. IDs fill at least 80% of the interval and peer changes reach half the distinct count |
| `DISTRIBUTED-AUTH` | At least 12 interleaved POST refusals on one login route with the same non-browser label in ten minutes, with at least two observations from each of three or more peers. Address changes must reach half the contributing request count |

The two distributed rules test rolling windows in time order. For numeric routes, Argus first separates ID ranges where the gap alone makes 80% density impossible even with every distinct ID retained for the route. Traffic in the other range does not contribute requests, outcomes or evidence. Noise within a range can still affect detection. Numeric routes and shared scripts retain the case of the original path. The first qualifying start wins and uses the longest qualifying interval from that start. Subsequent groups start after it. A peer with only one record in the interval contributes no requests, identifiers or address changes. Fractional thresholds round up.

**Batch jobs.** An enumeration keeps high severity and receives medium priority if at least three cycles of the same peers take turns at equal, positive intervals reading consecutive IDs. This requires a known application, unchanged nonempty client label, unchanged logged user field, plain GETs without queries and HTTP 200 responses. Coarse timing, a refusal, a differing upstream status, a testing marker, a request-pattern match, an address indicator or saturation of the key prevents this adjustment. A scheduled worker and an automated enumeration can produce identical logs. Check worker identities and schedules. Use `--allow` only for independently verified addresses and dates because it excludes all matching traffic.

When a rotation key fills its 1,024 slots, Argus preserves up to the first and latest 128 samples per busy client to leave room for others and records reduced coverage. Common application identifiers, shared scripts, batch clients and authorized tests can mimic rotation. `SHARED-SHELL` and `SHARED-ATTACK` keep one observation per address, target and UTC day, preferring one with a 2xx, and count the others with it. Past 128 days of one address, its last observation counts its later ones too, so these groups never fill and their counts stay exact. They never link on a client label: labels are shared by too many unrelated clients. An address with more than 32 such scripts or specific payloads is a scanner spraying requests or making a new token for each, so Argus keeps only its first 32 of each. These two rules get a further quarter of `max_rotation_keys` and `max_rotation_candidates` of their own, so a scanner cannot crowd out the other rules. A shared IP prefix or browser alone is never enough.

## Attack attribution

Argus adds a suspected attack label to a visit that meets both conditions below.

1. At least three requests in one unsplit visit independently matched request patterns. Visit-wide account activity cannot supply these three matches.
2. The [agent assessment](../internal/detect/assess.go) returned `ai-agent-attack`. It looks for a [framework marker](../internal/frameworks/catalog/README.md) above hint level, or for repeated automated activity with irregular pauses, multiple kinds of matching requests and variation in the requests or account actions.

Argus can also recognize ARTEX from [task-start or page recheck sequences](../internal/detect/framework.go) within a visit that already meets the agent threshold. A label alone, a cross-address timing hint, a `possible-ai-agent` estimate or a rotation group cannot establish attack attribution. Attribution never adds a finding or changes its checks, ranking, severity, priority or the exit code.

The `association` field in `findings[]`, `triage.incidents[]`, JSON Lines incidents, streamed incidents and `findings.csv` has these values.

| Association | Meaning |
|---|---|
| `suspected-artex-attack` | The visit meets the agent threshold and the framework evidence points to ARTEX alone. |
| `suspected-ai-agent-attack` | The visit meets the agent threshold. The framework may be unknown, another framework or a combination of names. |
| `unattributed` | No attack attribution. This includes all rotation rows in `findings[]` and `findings.csv`. |

Attributed visits include `agent_confidence` (`medium` or `high`), `attribution_reason` and, when available, `framework`. These fields follow `association` in the new CSV columns. Confidence is a heuristic for agent activity. A framework label can be copied, a shared client can serve multiple tools, and unrelated clients behind a shared IP can contribute to the same visit. Verify the source and any authorization independently.

## JSON contract

**Compatibility note.** Consumers of earlier pilot reports should map `AI-AGENT-ATTACK` to `TESTING-MARKER`. The check records a marker alongside matching activity. It cannot establish who generated the requests.

The full JSON report always includes the draft `argus.report/v1-beta.1` projection with `provenance`, daily `coverage` and `findings`. Each visit or rotation includes the decision reason, observed clients and bounds, association, evidence and a next check. Multiple signals can cite the same underlying request. The CSVs are views of the retained evidence. Endpoints are examples, not a full URL inventory. Output is local and potentially sensitive. Rule data, including the KEV snapshot, is embedded, unsigned and versioned with the binary. No signed update command or external enrichment is included.

- Starting in 0.6.0, `ARTEX-UA` appears in `triage.incidents[].checks`, `findings[].evidence`, JSON Lines and the event stream. Argus keeps one example per visit, preferring an explicit assessment label, then a distinctive script or related tool, then a corroborated Norma client. The earliest observation wins ties. The `user_agent` field in that evidence record and in `evidence.csv` contains only the matched product and version or script marker. Use the cited source line to review the original header. Aggregate reports omit the evidence.
- A joined evidence record has either `edge` or `joined_origin`. The attached observation records `supplied_user_agent` or `supplied_referer` when it supplied a missing header. The new columns in `evidence.csv` are `joined_edge`, `joined_origin`, `user_agent_from` and `referer_from`. These contain source references when applicable. The lookup table appends `origin_source_line`.
- A visit with a known exploit has `exploits` in `findings[]`, `triage.incidents[]`, JSON Lines and the event stream. Each entry has `check`, `name`, `cves`, `level` (`exploit` or `probe`), `requests`, and `likely_success` and `possible_success`, the numbers of those requests whose origin status the signature counts as a likely or possible success. `known_exploited` lists the CVEs in the CISA KEV snapshot, each with `cve`, `date_added` and `ransomware`. Entries can add `commands`, written into the requests, and `inputs`, the request values the injected code reads, such as `request header X-C, not in this log` or `request header X-Cmd: "net user"` when an IIS custom field logged it. Both hold attacker-supplied text. `rejected` counts requests answered as only an updated server does. Evidence records from IIS add `win32_status` when it is not zero. `related` lists visits by the same client at the other IIS observation point, each with `observation_point`, `first`, `last`, `requests` and `exploits`. `findings.csv` appends an `exploits` column, such as `NemesIIS exploit attempt · CVE-2026-142748 · CISA KEV, ransomware (13 requests, 1 likely success)`.
- Rotation records include `edge_blocked`, `origin_responses` and `outcomes` across all contributing requests, plus `batch_pattern` when the priority adjustment applies. The corresponding finding carries the counts and `outcome.rotation_outcomes`.
- `findings[].severity` and `findings[].priority` each contain `level` and `reason`. The same finding ID identifies both ratings. In `findings.csv` the existing `priority` and `reason` columns describe urgency. The appended `severity` and `severity_reason` columns describe threat severity.
- `triage.incidents[]` and `triage.possible_ip_rotation[]` have scalar `severity`, `severity_reason` and `priority`. The priority explanation is `priority_reason` for visits and `reason` for groups. The historical `checks[].priority` field keeps the raw rule level. `triage.severities` and `triage.priorities` each count all matched visits before the retention cap. Missing levels count as zero. Rotation groups are counted separately. JSON Lines includes both distributions in the summary and both ratings on each incident and rotation.
- With `--ip` or `--ip-file`, `read.watch` lists each followed address or network with `indicator`, `seen`, `addresses`, `requests`, `visits`, `flagged_visits`, `first` and `last`, and `allowlisted_requests` when the allowlist kept some of its requests out of analysis. With `--timeline`, `read.timeline` has `requests` and `omitted`, and `groups_left_out` when rotation groups read from standard input have no rows. Aggregate reports omit both.
- `provenance.outputs`, in a report directory's `report.json`, lists every file written before it with `name`, `sha256` and `bytes`. `SHA256SUMS` in the same directory covers those files and `report.json`.
- An archive in `read.files` has `members`, the number of its files, which follow it with paths such as `export.zip!/web1/access.log`. Each member's `sha256` covers the file as extraction writes it, so it matches `sha256sum` of the extracted file. A compressed member such as `access.log.gz` is hashed before its own compression is removed.
- `read` includes per-file SHA-256 of the physical input bytes, formats, line counts, skipped and missing fields, and `partial`. The digest is omitted on read failure. Standard input is hashed as consumed. No second pass reads the original files. `read.addresses` counts distinct client addresses across scopes. Equivalent IPv6 spellings and IPv4-mapped addresses are normalized.
- With `--keyword`, `provenance.selection.keyword_sha256` and `read.selection.keyword_sha256` are the SHA-256 of the lowercased UTF-8 term. Keep full reports private. Short search terms are easy to guess from a digest, and matching evidence can contain the term. `--share` omits selection data and evidence.
- `triage.total` and `triage.rotation_total` count detected visits and distinct groups before the evidence limits. `triage.omitted` and `triage.rotation_omitted` count records outside those limits. Either omission makes coverage partial. Candidate exhaustion appears separately in `limited_checks`. JSON Lines and shared JSON use `rotation_groups` for the total and `rotation_omitted` for the omitted count. Shared CSV includes `omitted_visits` and `omitted_rotation_groups`.
- `triage.incidents` and `triage.possible_ip_rotation` are independent of `flagged` and `not_flagged.hinted`. Their counts overlap. Inspect `triage.total`, `priorities`, `omitted` and `limited_checks`. A group may have no individually flagged visits.
- `flagged` retains the expanded assessment only under `--experimental ai-assessment`. Otherwise the assessment arrays are empty and `experimental_ai` is false. Finding attribution and `ARTEX-UA` checks run in either mode. The expanded assessment can also cover individual segments, label-only visits and account activity that does not qualify for finding attribution. Both modes use local deterministic code, with no LLM or API. The legacy `exposed.signed_in` counts account fields on qualifying responses. It cannot verify a sign-in. `secrets_in_urls[].accepted` counts qualifying HTTP responses. A logged username no longer adds a password to `secrets`.
- `read.visits` counts sessions separated by the configured inactivity gap, one hour by default. For a very busy address, `extra_analysis_segments` counts additional framework analysis batches. Affected assessments have `partial_visit`. Behavior windows continue across batches. Report limits and omitted framework evidence are marked explicitly.
- `--jsonl` emits a summary, then rotation, incident, framework and hint records with `type`, `version` and `data`. `--share` replaces the selected report with one aggregate summary and removes per-record and per-file data.

## Event stream

Use `argus logs --events` for a pipe or `argus logs --events -o events.jsonl` for a local file. For a SIEM, ingest the incident and rotation lines as findings. Keep the summary to verify the import.

1. Argus emits one `incident` per matched visit as analysis finishes each visit in client and scope order. Each includes all checks and their retained evidence. The top-level `rule` identifies the first check in severity order.
2. It emits each distinct `rotation` after correlation. Each includes its rule, addresses, outcomes and supporting examples. Groups can overlap visits.
3. A final `summary` includes `priority_visits`, `rotation_groups`, `read.partial` and `limited_checks`. Compare the two counts with the imported rows. A missing summary means an incomplete stream. Look for partial coverage even when all rows arrived.

Each JSON object has `tool`, `version` and `type` at the top level. Findings also include `@timestamp` (the UTC start time), `first`, `last`, `application`, `observation_point`, `rule`, `severity` and `priority`. Client identity is `ip` on a visit and `addresses` on a group. The rest of each record follows the corresponding triage object. The summary uses the fields of the normal JSON Lines summary without a `data` wrapper.

The stream bypasses `--top`, `max_visits` and `max_groups`. All detected findings are exported, so report retention alone never causes exit 3 in this mode. Input and analysis limits still apply. The data can include identifying evidence. Use a private destination. Argus rejects combinations with `--share`, `--json`, `--experimental` or a report directory. A standalone file replaces its destination only after successful completion.

## Optional settings

Pass `--config FILE` to load one local JSON object of up to 64 KiB. All settings are optional. Argus rejects unknown or duplicate keys and invalid values before processing logs. Full reports and the event summary record a SHA-256 digest of the file in `read.selection.config_sha256`. Keep the file alongside your investigation notes to reproduce the settings. Shared reports omit the digest.

| Setting | Default | Maximum | Effect |
|---|---:|---:|---|
| `max_visits` | 500 | 10,000 | Ranked visits in JSON, JSON Lines, HTML and CSV |
| `max_groups` | 100 | 2,000 | Ranked rotation groups in the same reports |
| `visit_gap_minutes` | 60 | 1,440 | A longer idle gap starts another visit. The calendar still marks gaps over one hour |
| `max_routes_per_visit` | 1,024 | 8,192 | Route states within each visit |
| `max_baseline_paths` | 32,768 | 262,144 | Scoped paths tracked for response size and client baselines |
| `max_join_ids` | 32,768 | 131,072 | Distinct request IDs indexed across files. The separate 8 MiB header budget still applies |
| `max_rotation_candidates` | 32,768 | 131,072 | Total observations for possible shared activity. `SHARED-SHELL` and `SHARED-ATTACK` get a further quarter of this number |
| `max_numeric_candidates` | 20,000 | 100,000 | Numeric-route observations within the overall candidate budget |
| `max_rotation_keys` | 4,096 | 16,384 | Rotation keys. Each still holds at most 1,024 observations. `SHARED-SHELL` and `SHARED-ATTACK` get a further quarter of this number |
| `requests_per_minute` | 60 | 100,000 | Low severity for `HIGH-RATE` |
| `burst_per_minute` | 300 | 100,000 | Medium severity for `HIGH-RATE` and no routine discount |
| `auth_failures_per_hour` | 10 | 99 | Medium severity for `AUTH-FAIL`. Five distinct account names also qualify |
| `high_auth_failures_per_hour` | 50 | 100 | High severity for `AUTH-FAIL`. A visit total of 100 also qualifies |
| `login_submissions` | 20 | 1,000 | Submissions on one login route in ten minutes for `LOGIN-REPEAT` and `LOGIN-CHANGE` |
| `api_targets` | 500 | 100,000 | Distinct successful API targets for `API-HARVEST` |
| `bulk_downloads` | 200 | 100,000 | Distinct successful document, data or archive paths for `BULK-DOWNLOAD` |
| `volume_mb` | 100 | 1,000,000 | Non-default response volume for `EXFIL-VOLUME` in decimal MB |
| `max_timeline_rows` | 1,000,000 | 10,000,000 | Requests in `timeline.csv`. `read.timeline.omitted` counts those left out |

Numbers must be positive integers. The first rate threshold must be lower than the burst threshold. The first hourly refusal threshold must be lower than the high threshold. Raising budgets can increase memory use. Check coverage and adjust only the limits that affect the case.

Two arrays extend application coverage. Both default to empty and accept up to 64 paths of 2–256 bytes each. Matching ignores case and excludes the query. Use literal paths with a leading slash and no spaces, query or fragment.

- `login_paths` adds exact login routes, for example `["/members/enter"]`. Child routes remain separate.
- `api_prefixes` adds API path prefixes, for example `["/service/"]`. The trailing slash is required. This also includes matching numeric routes in enumeration checks.

For example, `{"max_visits":2000,"api_prefixes":["/service/"],"api_targets":250}` changes three settings for one investigation. Omitted settings keep their built-in values.
