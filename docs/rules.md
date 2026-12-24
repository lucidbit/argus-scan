# Offline rule packs

The pilot adds a second question to an Argus investigation. Which requests deserve an extra look, even if their visits never crossed a native threshold? You can use the embedded checks immediately, write checks for your application or verify a pack from a team you trust.

## Try it in two minutes

From a source checkout, build Argus first. If you extracted a ZIP, skip the build command. Use a new output directory each time.

```sh
go build -o argus ./cmd/argus
./argus demo --profile hunt --matches -o tour
./argus verify tour
```

Open **tour/report.html**. The demo uses four synthetic requests. Look for **3 requests to review on 3 endpoints**. The first request has a final origin status and a response size. The rule suggests a way to check for authorized diagnostics. Under **Rule coverage**, the fourth request is unknown for the TRACE rule. The edge logged a block and supplied no origin response. A successful demo returns 0.

For a real investigation, start with one of these commands.

```sh
./argus ./logs --profile hunt -o review
./argus ./logs --profile hunt --matches -o private-case
./argus ./logs --profile hunt --share -o counts
```

Use the first command for a review, the second for a full private export and the third to share aggregate counts. Explicitly request `--matches` on the first pass if your input is stdin and you need every matching request.

### What changed

- The default remains `core`. Existing `argus hunt` is a scan alias. Select `--profile hunt` explicitly.
- The embedded pilot checks for an origin response to TRACE, a COPY or MOVE response on a document service and a large response from a specific diagnostic route. Run `argus rules list` to see the IDs and fields. Try `argus rules explain web/trace-response` to walk through the first example.
- No rule files are discovered automatically. Nothing is downloaded or installed. Each run starts with the options you supply.
- The visit queue, attribution and rotation groups keep their normal scoring. Optional rules cannot set threat severity or investigation priority. A response alone cannot establish who was signed in, what was returned or whether an attack succeeded.

## Review a case

A **hit** is one rule on one request. A **lead** is a request with at least one optional hit. A native **finding** describes a visit or rotation group. One request may appear in both views. Adding these totals would double count evidence.

In the terminal, use `--details` to expand the request review. Use `--top N` to change how many endpoints, matches per example and rule results are shown. This display limit leaves counts and exports intact. Rules with incomplete coverage appear first. In the HTML report, review native findings first when present. Follow **View request review** to see what the optional rules added. The report groups leads by logged application, method and path, independent of query values. Missing hosts and `--separate-files` keep sources apart. Each endpoint shows up to three examples, preferring different outcomes. Expand a request to see the checks, an ordinary explanation, the suggested follow-up and the source references. If more than three optional rules match an example, expand the remaining checks below the first three. A link to a finding appears only when that finding cites the same record.

**Origin recorded** uses a direct origin record. **Upstream reported by edge** has weaker evidence. **Edge only** can include a response served from cache. A 403 alone does not establish an edge block. Check each linked observation separately. Core skips its join index for a single input, including one ZIP archive, and for `--separate-files`. Supply the edge and origin logs as separate inputs when you need verified pairs. A status at the edge and bytes at the origin cannot be combined to establish a large successful origin response. If a proxy records a block and a final upstream response together, the review flags a conflict. Check the original records before interpreting the outcome.

Under **Rule coverage**, every eligible request contributes to exactly one of three counts for each rule.

| Result | Interpretation |
| --- | --- |
| Matched | The recorded fields satisfied the rule. |
| Ruled out | Enough information was available to reject the condition. |
| Unknown | Needed information was absent, ambiguous or limited. Check the named fields. |

A known mismatch on a required application, method or path rules out that scope. Missing scope fields remain potentially relevant. If every in-scope request is unknown for any rule, `hunt.rules_partial` is true. A rule evaluation limit that prevents a decision also sets it. Mixed unknowns remain visible. No relevant requests alone is not a coverage failure.

Private JSON preserves `read.partial` for the original intake and analysis limits. With optional review enabled, check the top-level `partial` for the union of input and rule gaps. A real scan returns **2** for a lead or native finding, **4** for incomplete coverage with neither and **0** for an adequate scan with neither. With `--strict`, incomplete coverage takes precedence and returns **3**. [All exit codes](usage.md#exit-codes).

## Author a team rule

```sh
./argus rules init team
./argus rules check team
./argus rules explain team acme/export-all --example 7
./argus rules check team --logs ./logs --app reports.example.test
./argus ./logs --rules team -o team-review
```

For an interactive draft, start with `argus rules init team --guided` in a terminal. It asks for synthetic values, lets you retry an invalid answer, reads back the rule and waits for confirmation. Press Enter at the confirmation prompt to cancel or Ctrl+C to stop at any prompt. Keep real credentials, headers and query strings out of drafts. Without `--guided`, init writes the [editable starter](design/rule-packs/example/rules/export-all.json) without prompting. Use a new, flat directory containing only rule JSON files. Keep a single namespace in that directory. Local drafts are always labeled unsigned.

Replace the example host, endpoint, expected use, follow-up and synthetic controls. Keep a stable lowercase `team/name` ID and increase `revision` whenever the file changes. The namespaces `argus` and `web` are reserved. Run `rules check` after editing. If an example fails, the output shows the expected and actual result and which comparisons led to it. Every load validates the schema and executes the examples before reading logs.

### The rule language

Use `"schema": "argus.rule/1"`. Each condition contains exactly one field or one of `all`, `any` and `not`. Every accepting alternative needs a positive request constraint. Missing information stays unknown under negation. A decisive miss in `all` or a decisive match in `any` resolves the result.

| Fields | Comparisons |
| --- | --- |
| `host`, `method`, `path`, `query`, `target`, `agent`, `referer` | String shorthand for exact comparison or an object with `equals`, `startswith`, `endswith` or `contains` |
| `parameter` | `{"name":"all","equals":"1"}` checks one exact key and value |
| `point`, `edge.action` | Exact string. Actions are `allow`, `block` and `challenge` |
| `status`, `bytes`, `edge.status`, `edge.bytes`, `origin.status`, `origin.bytes`, `upstream.status` | Integer, `equals`, inclusive `between` or `gte` |
| `catch_all` | Boolean for the baseline's classification on the primary record |

Host and method use the parser's normalized case. Other text comparisons are case sensitive. A complete request without a query has a known empty query. A path-only column with no query field cannot establish that a parameter was absent. An empty separate query column cannot establish whether a trailing question mark was present for a target comparison.

Parameter matching splits before percent decoding, decodes once and preserves literal plus. A repeated requested key, invalid encoding or missing value delimiter makes the test inconclusive. A valid query without the key rules it out. The starter's seventh example demonstrates a repeated key. The parser limits the parameter view to 4,096 distinct keys.

Include 2 to 64 examples with a match and a realistic near miss, a positive control for each alternative and an unknown case for optional fields. In examples use `"origin":{"status":200,"bytes":1572864}` for a direct response or `"edge":{"status":200}` for an edge response. See the [large response example](design/rule-packs/example/rules/export-large.json). The pilot evaluates the native JSON language only. It has no scripts, regexes, YAML imports or includes.

### Compare changes on the same input

```sh
sample=docs/design/rule-packs/example
./argus rules diff "$sample/rules/export-all.json" \
  "$sample/variants/origin-required/export-all.json" --logs "$sample/logs"
```

Expect three matches before and one after. The two lost matches become **unknown** because neither request has direct origin evidence. Neither was ruled out. The comparison also runs earlier examples against the proposed rule. A changed result deserves review even if the total stays the same.

Use files, directories or verified packs in the same namespace. Add `--json` for the transition counts, before and after coverage, gained and lost request totals, and masked examples. A shared rule has nine possible transitions. Additions and removals are separate. Comparisons keep up to three examples per change and rule, with a 100-example overall limit. Counts cover the full selection. Without `--logs`, only the content and its examples are checked. JSON omits the scan counts in this case. With logs, the command can cost as much as a full scan. Use `--since`, `--until` or `--app` to narrow it. A valid comparison returns 0 even if results differ. Incomplete coverage with `--strict` returns 3.

## Use a signed pack

A publisher creates a key pair once and keeps the private key outside both log and rule directories. Publish a new filename for each release.

```sh
./argus rules keygen --out acme
./argus rules sign team --namespace acme --version 4 --key acme.key -o team-v4.arguspack
./argus rules verify team-v4.arguspack --trust acme=acme.pub
./argus ./logs --profile hunt --pack team-v4.arguspack --trust acme=acme.pub --min-version acme=4 -o signed-review
```

Verify the public key fingerprint with the publisher through an independent channel before trusting it. Keep the private seed file in owner-controlled storage. On Unix it needs owner-only permissions. On Windows protect the parent directory with an appropriate ACL. The key file is unencrypted. Use `--expires` with an RFC3339 timestamp when signing a time-limited release.

- One team source can accompany the embedded profile. Choose either `--rules DIR` or a team `--pack` and `--trust` binding. A team key cannot replace the embedded web rules.
- A pack uses a signed inventory of names, lengths and SHA-256 digests. `argus.pack/1` uses Ed25519 and requires `argus.rule/1`. A signature identifies the publisher. Review the rules and advice before adopting them.
- Use `--pin acme=SHA256` with the exact pack digest for reproducible runs. `--min-version acme=4` rejects lower versions. Argus has no persistent update state or online revocation checks. Keep a known-good pack and its digest for deliberate rollback.
- The release binaries use the embedded web checks and accept team packs with an explicit trust binding. They ship without a publisher key for replacing the embedded checks.

Across active sources Argus permits 500 rules, 16 MiB decoded content and 24 MiB of pack envelopes. A rule is limited to 256 KiB, 16 expression levels and 256 nodes. Filenames use ASCII letters, digits, underscores and hyphens followed by `.json`. Start each name with a letter or digit. Hidden files, links and nested directories fail validation.

## Export and verify

A private bundle adds **leads.csv** for every matching endpoint and **rules.csv** for the checks and coverage. HTML and JSON retain up to 20 endpoints. `--matches` adds **matches.jsonl** with every matching request, including native-only matches. Request-level checks can repeat even when a visit keeps one example. Sequence and threshold decisions remain in the visit and rotation reports. `--matches` alone preserves the core exit decision.

```sh
./argus ./logs --profile hunt --matches -o matches.jsonl
./argus verify matches.jsonl
```

For stdout omit `-o`. Choose one of `--matches`, `--json`, `--jsonl` or `--events`. Use `--share` separately for aggregate reports. Private exports omit query and header values from match records. Paths, client addresses, file references and team guidance can still be sensitive. Protect the entire private bundle.

For `argus.matches/1`, ingest in scan order, which can differ from time order. The event key combines the run ID, primary source number and physical line. One record carries all its hits and any verified linked observation. Require one final `summary` with the same run ID and `complete: true`. Reject missing summaries, duplicate request or hit identities and inconsistent counts. A valid zero-hit export has only the summary. A complete export can still have partial evidence. In the match summary or the JSON from `rules check` and `rules diff` with logs, inspect `read.errors` for file failures and `read.unread` for files with no supported records. A compressed file can yield valid requests before a read error, even with zero skipped lines.

- `requests = selected_physical − allowed − joined_pairs`
- `matching_requests = native_only + optional_only + overlap`
- `lead_requests = optional_only + overlap`
- `hits` equals the sum of all hit array lengths.

Private reviews with many distinct endpoints can write temporary files containing request examples. `--share` skips collecting and storing these examples. The core scan can still use temporary storage. Allow room for up to 64 GiB of additional temporary writes and for the selected outputs. A count, write or merge failure stops publication. Reduce the time range or run one application at a time if storage is tight.

The source checkout includes an interactive preview with synthetic data in `docs/design/rule-packs/review.html`. Open it locally to compare how edge and origin records affect a review.
