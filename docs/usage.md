# Argus CLI guide

[Quick start](../README.md#quick-start) · [Inputs](#choose-your-logs) · [Reports](#export-reports) · [Exit codes](#exit-codes) · [Settings](#customize-a-scan) · [Storage](#storage-and-memory)

## Installation

This guide covers the current pilot build. Argus is a single executable. It needs no separate runtime, server, or rule downloads.

**From source**, use Go 1.22 or newer in the repository root. Argus uses only the Go standard library.

```sh
go build -trimpath -o argus ./cmd/argus
./argus selftest
```

**On Windows**, build and try the demo in PowerShell.

```powershell
go build -trimpath -o argus.exe ./cmd/argus
.\argus.exe selftest
.\argus.exe demo -o review
```

**From a ZIP**, download `argus-<os>-<arch>-v<version>.zip` from the [releases page](https://github.com/lucidbit/argus-scan/releases). Use `linux`, `darwin` (macOS), or `windows` for the OS and `amd64` (x64) or `arm64` (including Apple silicon) for the architecture. Compare the archive’s SHA-256 with a trusted copy of `SHA256SUMS`. Extract it and skip the build step above.

**Windows warning.** The Windows build is not code-signed yet. If Windows shows “Windows protected your PC”, check the SHA-256 first, then select **More info** and **Run anyway**. Smart App Control, which is on by default on some new Windows 11 PCs, blocks unsigned programs with no option to continue. On those PCs, build Argus with Go as shown above, or run it on Linux, macOS or WSL. Smart App Control can block a locally built copy too.

Check `./argus --version` and `./argus --help` for the version and options you have. The [upgrade notes](#upgrading) cover differences from earlier pilot builds.

## Choose your logs

```sh
./argus formats detect access.log.gz
./argus access.log access.log.1.gz --details
./argus ./logs -o argus-report-site
./argus export.zip 'export.zip!/web1/access.log.1.zst'
gzip -cd access.log.2.gz | ./argus -
```

`formats detect` samples up to 500 lines and lists the available fields. Argus also reads access records behind a syslog header, GCP load balancer and Azure Front Door or Application Gateway JSON, ECS exports, and CSV or TSV exports with a header row. Argus recognizes gzip, bzip2, xz and Zstandard by content, and reads ZIP and tar archives, including compressed tar files such as `.tar.gz` or `.tar.zst` from evidence collectors, archives inside archives up to four levels deep and members compressed in any of these formats. Each member is a source of its own, named like `export.zip!/web1/access.log`. Name one to scan or verify only it. A collector's archive also holds files that are not logs, which Argus lists as skipped and which make coverage partial, so name its logs instead, such as `'uac.tar.gz!/[root]/var/log/nginx/access.log'`. Use `-` for standard input and `--` before paths that look like options or commands.

- `read.files` lists an archive with its SHA-256 and number of `members`, followed by each member with the SHA-256 of the file as extraction writes it. `argus show SHA256:LINE 'export.zip!/web1/access.log'` verifies a member's line.
- A tar archive is read once, as a stream, also from standard input or inside a compressed file such as `.tar.gz`. A ZIP archive needs random access: one on disk is read in place, and one from standard input, inside a compressed file or inside another archive is copied to temporary storage first. Archive bytes count against the 64 GiB expansion limit. An archive can hold up to 10,000 members. Encrypted ZIP members, and members compressed with methods other than store, deflate, bzip2, xz and Zstandard, are reported in `read.errors`, and the other members are read. Links, directories and devices in a tar archive are skipped.
- An xz dictionary and a Zstandard window can each be up to 128 MiB, and decoding a Zstandard frame keeps up to twice its window in memory. The presets of both tools stay well below it; `zstd --long=31` does not. Zstandard frames that need a dictionary are refused, and so are xz files with a filter before LZMA2, such as `xz --x86`.

- Scan rotated logs together. If the logs omit hostnames, use one application per run. Use `--separate-files` to keep unrelated files apart.
- Argus counts repeated paths and hard links once. It can [match edge and origin records](detection.md#source-identity-and-coverage) by a unique request ID. Overlapping exports without usable IDs can double-count traffic.
- Use `--format NAME` to require a [specific layout](detection.md#input-layouts). Headerless pipe files need `--format pipe`. For reverse proxies using AWS ALB field order, choose `--format nginx-proxy`.
- By default, Argus uses the logged peer as the client. Set `--trusted-proxies` only for networks you control. Argus reads forwarded addresses from right to left until it reaches an untrusted address.

## Narrow the search

```sh
./argus ./logs --since 2026-11-01 --until 2026-12-01 --app shop.example
./argus ./logs --trusted-proxies 10.1.0.0/16 --allow approved.txt
./argus ./logs --keyword billing --ioc-file watch.txt
```

| Option | How it works |
| --- | --- |
| `--since` and `--until` | Use UTC dates or RFC 3339 timestamps. The start is inclusive and the end is exclusive. |
| `--app HOST[,HOST]` | Match exact logged hostnames, ignoring case. Records without a host are excluded. |
| `--trusted-proxies CIDRS` | Supply a comma-separated list of trusted proxy networks in CIDR notation. |
| `--allow FILE` | Exclude approved addresses from detection and keep a separate sample. Argus learns normal response patterns from the remaining requests, so exclusions can affect other findings. |
| `--ioc-file FILE` | Check client addresses against a local text list or dated CSV. |
| `--keyword TEXT` | Flag a case-insensitive literal in the request target, User-Agent, or Referer. Full reports include the SHA-256 of the lowercased term. |
| `--ip LIST`, `--ip-file FILE` | Follow addresses or canonical networks, separated by commas or one per line, whether or not they produce findings. The report lists each with its requests, visits, flagged visits and first and last time, and names those never seen. Full reports include the SHA-256 of the file. |

See [address list examples](indicators.md#local-lists) for both file options. The built-in list covers 173 historical addresses with validity dates ending by 13 December 2026. Argus never refreshes it over the network.

## Review a finding

1. **Check coverage.** Look for missed days, unreadable files, skipped lines, missing fields, and checks that reached a limit.
2. **Start with priority.** Run `./argus ./logs --details --top 5` for reasons, source lines, and next steps. Visits are ordered by priority, then severity. A possible IP rotation group can include the same visits.
3. **Verify the outcome.** An edge response can differ from the origin response. An HTTP status alone cannot confirm a sign-in or tell you what data was returned. Compare the cited requests with application and storage logs.

To check a source line, run `./argus show SHA256:LINE FILE`. Use the full digest from `read.files` and a line number starting at 1. Argus verifies the entire file before displaying a masked line. Supply the original compressed file if applicable. For standard input, keep your own copy of the exact bytes if you need to verify them later.

### ARTEX and other client labels

By default, Argus marks a qualifying visit **Suspected ARTEX attack** or **Suspected AI-agent attack** in the terminal and HTML report. Use `--details` to see why. The [attribution rules](detection.md#attack-attribution) combine matching requests with framework signatures or request patterns over time. Confidence describes the estimate of agent activity. Shared addresses, scripts and authorized tests can produce false positives.

The independent `ARTEX-UA` check records specific User-Agent signatures. A marker alone has low severity and priority and leaves the visit unattributed. Clients can imitate labels, so verify who sent the requests separately.

`--experimental ai-assessment` adds a separate analysis with timing, examples, framework hints and exposure estimates in text, JSON and JSON Lines. Both modes run locally without an LLM and produce the same findings, attribution, priorities and exit codes.

## Export reports

By default, Argus prints a terminal summary. `--top N` controls each text list (default 10, maximum 500). Use `--plain` to omit the banner and colors, or `NO_COLOR=1` to keep the banner.

| Output | Example | Contents |
| --- | --- | --- |
| Report directory | `-o review` | Self-contained `report.html`, `report.json`, `findings.csv`, `evidence.csv`, `endpoints.csv`, `lookups.csv`, and `SHA256SUMS` |
| Timeline | `--timeline -o review` | Adds `timeline.csv`: every request of each listed finding, rotation group and followed address, by client in time order |
| Single file | `-o review.json` | Ranked report in `.json`, `.jsonl`, or `.txt` format |
| Standard output | `--json` or `--jsonl` | Ranked JSON or JSON Lines, independent of `--top` |
| Event stream | `--events -o events.jsonl` | Every detected visit and rotation group, followed by a summary |
| Counts only | `--share -o overview` | Aggregate HTML, JSON, and `summary.csv` without identifying fields, paths, digests, or evidence |

Use a fresh directory outside your inputs with `-o` or `--output`. A trailing directory separator always requests a directory. Add `--json` or `--jsonl` to a directory export to also write to standard output. Argus can replace a single file after rendering succeeds. It refuses to overwrite inputs, including aliases.

Every report records the SHA-256 of what it wrote. A report directory has `SHA256SUMS` for all its files, and `report.json` lists the others under `provenance.outputs`. A single file gets `NAME.sha256` beside it. The message on standard error ends with one digest to note in your case records: the report file's, or for a directory that of `SHA256SUMS`, which covers every file. A digest list kept beside a report cannot show that nobody rewrote both. To check a report later, run `./argus verify review` or `./argus verify review.json`, on any system, or `sha256sum -c SHA256SUMS` in the directory. Argus names each file that changed, went missing or was added, then prints the digest to compare with your notes. Aggregate reports made with `--share` carry no digests.

`timeline.csv` lists every request of each finding in the report and of the followed addresses: the finding ID, whether the address was followed, time, client and peer, method, target, status, the origin's status and the edge's action when the log records them, size, Referer, User-Agent, user, observation point, application, request ID, source file and line. Rows come by client, each client's requests in UTC time order across all inputs, and the source file and line point back to the original record. A rotation group, such as an enumeration spread over many addresses, adds every request its addresses sent to the application between its first and last request, labeled with its `R-` ID. Argus reads the inputs a second time to find them, so pass the logs as files: standard input cannot be read again, and its groups are left out with a warning. A followed address on the allowlist is still counted and its requests are kept, marked `allowlisted` in the `watched` column, but they make no findings. Argus keeps these requests in private temporary storage while it scans and removes them afterwards. A finding outside the report's `max_visits` keeps only the requests of followed addresses.

### JSON Lines and SIEM imports

- Use `--jsonl` for a [ranked report](detection.md#json-contract). The first line is a summary. Reports retain up to 500 visits and 100 rotation groups by default.
- Use `--events` for an [event stream](detection.md#event-stream) that bypasses those report limits. Import `incident` and `rotation` records. Check the final `summary` for counts and `read.partial`. A missing summary means the stream is incomplete.
- Use `--matches` for [all matching requests](rules.md#export-and-verify). One request carries all its per-request hits, whether or not its visit was retained. Require the final summary.

## Optional rule packs

The [offline pilot](rules.md) adds grouped request leads, rule coverage and source references. Start with `argus demo --profile hunt -o tour`. Use `--rules DIR` for local drafts or `--pack FILE --trust team=KEY.pub` for an independently trusted team pack. No external files are required for `--profile hunt`. The existing `argus hunt` command remains a scan alias.

The private report keeps `read.partial` for input and analysis coverage. With the request review enabled, top-level `partial` also includes `hunt.rules_partial`. A lead does not change native scoring. An explicit `--matches` export on its own leaves the core exit decision unchanged.

## Exit codes

Check coverage even when Argus finds suspicious activity. With `--strict`, partial coverage, limited results, or no parsed requests produce exit code `3` after the report is written.

| Code | Meaning |
| --- | --- |
| `0` | No findings and adequate coverage, or a successful utility command such as `demo` or `selftest` |
| `1` | Usage, input, processing, or output error |
| `2` | Native findings, possible IP rotation or an opted-in rule lead, even with partial coverage by default |
| `3` | Incomplete coverage under `--strict`, with or without findings |
| `4` | Incomplete coverage without findings or leads |
| `130` | Interrupted |

Diagnostics go to standard error. A failed write, including a closed output pipe, returns `1`. A report directory already written successfully remains available.

## Customize a scan

Save the overrides you need in `review-settings.json`. This example keeps more findings in reports, recognizes a custom sign-in page, and lowers the threshold for reviewing API activity.

```json
{
  "max_visits": 2000,
  "max_groups": 250,
  "login_paths": ["/members/enter"],
  "api_prefixes": ["/service/"],
  "api_targets": 250
}
```

```sh
./argus ./logs --config review-settings.json -o argus-report-custom
```

Omitted settings keep their defaults. Larger reports and indexes use more memory. See [all settings and valid ranges](detection.md#optional-settings).

## Storage and memory

Use trusted local temporary storage with room for uncompressed records, intermediate files and archives copied for reading. Temporary files contain unmasked fields. Argus removes them on completion, handled errors, and normal interruption. A forced kill or power loss can leave files behind.

`--memory-limit` sets a soft Go memory budget (default `1GiB`, minimum `256MiB`). The process can exceed it. For large cases, split by application or independent time windows and check activity near the boundaries.

| Default limit | What happens at the limit |
| --- | --- |
| 1 MiB per physical line including the line ending | Argus skips oversized lines and resumes at the next record. |
| 64 GiB expanded input, 64 GiB temporary storage in use, or 8,192 initial sort runs | Argus stops with a diagnostic if any limit is exceeded. |
| 3,660 calendar days and 16,384 combinations of scope and day | Extra dates or combinations limit coverage. |
| 32,768 request IDs and 8 MiB of joined headers across inputs | Unverified matches or lost headers limit coverage. Argus keeps up to 100 examples and skips the index for a single file. |
| 32,768 rotation candidates, 20,000 numeric route candidates, 4,096 keys, and 1,024 observations per key | The report flags reduced rotation coverage. |
| 1,024 routes and 1,024 distinct forwarded fields per visit, 32,768 baseline paths, and 131,072 response size keys | The report names the affected checks. |
| 64 MiB of retained framework evidence, plus 64 MiB for expansion across addresses | The report counts omitted evidence separately from investigation coverage. |

Argus reads one line at a time and sorts batches of about 16 MiB by client, scope, UTC time, and input order, writing each batch to disk while it reads the next. Each application and observation point has its own scope. `--separate-files` also separates scopes by file. An address in several scopes counts once in the address total, with separate visits and coverage for each scope.

Disk merges open up to 64 runs at once, and when there are more, Argus first merges only as many as it must. Activity counters continue across 8 MiB segments of a busy visit. Argus leaves split visits unattributed and marks the additional analysis segments in the report.

A scan uses several cores. Up to four parse lines while another reads them, sorted runs are written in the background, and merging overlaps with analysis, which runs in input order on one core. Results and reports do not depend on the number of cores. Set `GOMAXPROCS=1` to keep a scan on one core, where lines are parsed as they are read.

## Upgrading

- **From 0.9.0** — Existing scans use the same core profile. To review individual requests with the [rule pack pilot](rules.md), add `--profile hunt`. The existing `argus hunt` alias still runs a normal scan. When you enable optional rules, a lead can produce exit code `2` even if there are no flagged visits. Check the top-level `partial` field in private JSON for both input and rule coverage. The new `--matches` stream has its own [record format and final summary](rules.md#export-and-verify). Existing `--events` and `--jsonl` consumers can keep their current commands.
- **From 0.8.0** — The [exploit catalog](detection.md#catalog) names 62 more exploits, such as MOVEit Transfer, Citrix Bleed, ProxyShell, SharePoint ToolShell, ThinkPHP and Ivanti EPMM, each with its own check in place of a generic `REQUEST-*` check, so counts of named exploits rise on the same logs. Exploit labels and `findings.csv` add `CISA KEV` and `ransomware` from an embedded snapshot of the KEV catalog, and `exploits` entries add `known_exploited`. Signatures can now read the method and Referer and combine them with the target and the User-Agent, so the same target can be an exploit attempt for one method and a probe for another, and a rule can leave out requests that one of the application's own pages sent. Repeated slashes in a path no longer hide a match. `--timeline` adds `timeline.csv` to a report directory, and `--ip` or `--ip-file` follow addresses and report those never seen, in `read.watch`. A new setting, `max_timeline_rows`, bounds the timeline. Reports record the SHA-256 of every file they write: `SHA256SUMS` and `provenance.outputs` in a report directory, and `NAME.sha256` beside a single file. `argus verify` checks them. Argus reads [more layouts](detection.md#input-layouts): syslog-wrapped records, `gcp-http`, `azure-front-door`, `azure-app-gateway`, nested ECS JSON and headered `csv` and `tsv` exports. Lines that earlier runs skipped can now count as requests, so coverage and findings can rise on the same logs. The new edge points `gcp-lb`, `azure-front-door`, `azure-cdn` and `azure-app-gateway` keep their status separate from origin responses. Argus reads xz and Zstandard files and ZIP and tar archives, including nested archives. A tar archive was earlier read as one text file, which lost the records next to each member's header. `read.files` adds an entry for each archive, with `members`, before entries for its members. Two [rotation rules](detection.md#possible-ip-rotation) link addresses whose uses come no more than seven days apart: `SHARED-SHELL` for one rarely used script answering several addresses, such as a web shell reused from a new address, and `SHARED-ATTACK` for the same specific payload from two to five addresses, one of which got a 2xx. A numbered script in an upload folder that answered several addresses is reported as `SHARED-SHELL` in place of `SHARED-SCRIPT`. Scans of most logs run about 1.7 to 2.3 times faster on a machine with several cores, and up to 1.9 times on one, with the same results. Thousands of small files, and lines with targets of many kilobytes, gain less. Sort batches are about 16 MiB, written in the background, and disk merges open up to 64 runs.
- **From 0.7.0** — Visits that match the [PHP2Shell signature](detection.md#php2shell-cve-2026-109618-cve-2026-109619) get the `PHP2SHELL` check and a `PHP2SHELL` entry in `exploits`. A signature can now match the User-Agent, so a visit can be named from its User-Agent alone. Some NemesIIS requests in ANSI-encoded IIS logs that 0.7.0 missed are now named, so counts can rise on the same logs. Output formats are unchanged.
- **From 0.6.1** — Visits with a [known exploit](detection.md#known-exploits) get a named check, such as `NEMESIIS`, in place of `REQUEST-EXPLOIT`, and `exploits` and `related` fields in JSON and the event stream. IIS evidence adds `win32_status`. `findings.csv` appends an `exploits` column. IIS records that contain Unicode spaces or an ANSI question mark in `cs-uri-stem`, and IIS site logs without `cs-method`, are no longer skipped, so coverage and counts can rise on the same logs. Request headers logged as IIS custom fields are read.
- **From 0.6.0** — No changes to detection or output. The Go module path is now `github.com/lucidbit/argus-scan`, and the Windows install note is new.
- **From 0.5.1** — Build this checkout for default ARTEX checks, `--events`, `--config`, and [updated priorities](detection.md#investigation-priority). Serious behavior such as bulk collection can warrant medium priority on its own.
- **From 0.4** — `scan` and `hunt` remain aliases. Handle exit codes `2` and `4`, use a recognized suffix for single files, and read CSV columns by name to accommodate new evidence fields.
- **From the Python CLI** — Run the Go binary by path and check `--version` before updating scripts. You can run it without Python.

## Builds and benchmarks

See [Contributing](../CONTRIBUTING.md) for the test checklist. Run `go run ./scripts` from the repository root to build six platform ZIPs, CycloneDX inventories, and SHA-256 checksums under `dist/`.

```sh
go test -run '^$' -bench BenchmarkGzipToJSON -benchmem ./internal/cli
go run ./scripts/workload -n 1000000 -profile distinct > sample.gz
./argus sample.gz -o argus-report-sample
```

The `distinct` workload exhausts the default route index. Expect exit code `4`. Other synthetic profiles include `repeated`, `oneip`, and `findings`. The generator is separate from the distributed executable.
