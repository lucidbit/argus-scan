# ![Argus](docs/header.png)

**Argus is an offline command-line tool for detecting agentic attacks in web access logs.**

Argus uses request patterns, timing, and framework signatures to flag suspected AI-agent attacks, including those linked to [ARTEX](docs/usage.md#artex-and-other-client-labels). It ranks suspicious visits and shows the evidence and confidence level for each attribution.

It also flags repeated login failures, requests for sensitive files, bulk downloads, and possible IP rotation. It names [known exploits](docs/detection.md#catalog) by their CVE and CISA KEV status: NemesIIS (CVE-2026-142748) in IIS logs, the public PHP2Shell (CVE-2026-109618, CVE-2026-109619) scanners and exploits, and 62 more, from MOVEit Transfer and Citrix Bleed to SharePoint ToolShell.

[CLI guide](docs/usage.md) · [Log formats](docs/detection.md#input-layouts) · [Detection rules](docs/detection.md#check-reference)

## Quick start

Argus runs as a single executable on Linux, macOS, and Windows. See the [installation guide](docs/usage.md#installation) for prebuilt ZIPs.

With Go 1.22 or newer, build Argus and scan the synthetic logs from the repository root.

```sh
go build -trimpath -o argus ./cmd/argus
./argus tests/fixtures -o review
```

Argus exits with code `2` because the samples contain suspicious activity.

Open **`review/report.html`** in your browser. The first visit, from the IIS sample, is a **NemesIIS exploit attempt** (CVE-2026-142748) with a likely success and the command `whoami`. The next two are labeled **Suspected ARTEX attack** and **Suspected AI-agent attack**. Expand **Review supporting records** to see the requests behind each finding.

![Argus lists a NemesIIS exploit attempt that likely succeeded, then a “Suspected ARTEX attack” with its confidence level and reasons, and opens the supporting records for the ARTEX visit.](docs/argus-demo.svg)

### How to read a finding

- **[Attack attribution](docs/detection.md#attack-attribution)** estimates whether an AI agent generated the requests. In the second visit, Argus recognized an ARTEX probe sequence and found 16 requests that matched attack patterns.
- **Threat severity** describes how suspicious the activity looks. Argus rates this visit **high** because a possible command injection attempt received an HTTP `200` response with a body.
- **Investigation priority** tells you how urgently to follow up. Here it’s **medium** because the log lacks the origin server’s response. Check the application logs to verify what happened.

Check the evidence before acting. Shared IPs, authorized tests, and conventional scripts can produce similar patterns. An `ARTEX-UA` label alone does not establish an attack.

## Scan your logs

Pass a file or directory for a terminal summary. Add `-o` to save HTML, JSON, and CSV reports. Choose a new directory outside your log folder each time.

```sh
./argus access.log
./argus ./logs -o argus-report-site
```

Argus reads Common and Combined logs, including syslog-wrapped lines, IIS, CloudFront, GCP and Azure load balancer logs, JSON logs from Nginx, Caddy and Traefik, ECS exports, and CSV or TSV exports with a header row. You can also pass rotated logs, gzip, bzip2, xz or Zstandard files, ZIP or tar archives, or `-` for standard input.

Check **Coverage in UTC** for gaps and look for skipped records before relying on the results.

| Task | Command |
| --- | --- |
| Check log fields | `./argus formats detect access.log` |
| Inspect the top five visits | `./argus access.log --details --top 5` |
| Try the [offline rule pilot](docs/rules.md) | `./argus demo --profile hunt -o tour` |
| Review optional leads and save every matched request | `./argus ./logs --profile hunt --matches -o private-case` |
| Save ranked findings | `./argus access.log -o review.json` |
| Export all findings | `./argus access.log --events -o events.jsonl` |
| List every request of each finding and of chosen addresses | `./argus ./logs --timeline --ip 203.0.113.7 -o review` |
| Share counts only | `./argus access.log --share` |
| Check a saved report | `./argus verify review.json` |

The [rule pack pilot](docs/rules.md) adds grouped request leads without changing how Argus ranks visits. Try the three built-in checks with `--profile hunt`. Teams can also write their own rules, compare changes on the same logs and verify signed packs offline.

**Exit code `2` means Argus found something to review.** Coverage can still be partial. In scripts, check `read.partial` in core JSON, top-level `partial` with optional review, or use [`--strict`](docs/usage.md#exit-codes).

## Large inputs and privacy

Reports keep up to 500 visits and 100 rotation groups by default. Use `--config` to [adjust limits and thresholds](docs/detection.md#optional-settings) or `--events` to [stream all findings](docs/detection.md#event-stream).

Keep full reports private. They can include client addresses, account names, and URLs. Large scans can write unmasked records to [temporary storage](docs/usage.md#storage-and-memory). A forced shutdown can leave those files behind.

## Disclaimer

This is an experimental tool provided by lucidbit labs “AS IS”, without warranty of any kind, as set out in the license. It is not a security product and is not a substitute for a professional security assessment or incident response. The tool does not guarantee detection of AI agent activity, and its results may include both false positives and false negatives. A “no findings” result does not mean that a system was not attacked. The output should not be relied upon as forensic or legal evidence. Use of the tool is at your own risk, and lucidbit labs shall not be liable for any damage arising from its use. The lucidbit name and logos are not licensed under this project.

## Project

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache 2.0 license](LICENSE) · [Notice](NOTICE)
