# Offline address indicators

The historical snapshot in `internal/triage/dated.txt` contains 173 exact addresses. Argus compares the selected client address to the entry's inclusive UTC dates. An exact historical match produces a medium-severity `HISTORICAL-IP` check. The visit priority follows the [normal precedence](detection.md#precedence-and-response-evidence). An address may be shared, rented, reused or incorrectly reported. A match alone supplies no kit attribution and no evidence of a successful action.

The snapshot is derived from [IRTEX 0.2.0-alpha](https://github.com/xqtrai/irtex/releases/tag/v0.2.0-alpha) dated 13 December 2026, revision `2f6458439b132eaa75eb4dddd752471600fec217`. The release's `iocs/irtex_builtin.csv` has SHA-256 `6c154d0774ecd48865e28064f253613e27e3f557c54fa4378b50b5d6d0b9b676`. The [upstream notice](https://github.com/xqtrai/irtex/blob/v0.2.0-alpha/NOTICE.md) identifies public reporting as the source of the address facts. Each entry records its reporting source. Only exact IP entries were retained. The three broad network entries, framework labels, descriptive text and external feeds are excluded. Start dates come from `valid_from`. End dates use the earlier of `valid_until` and the snapshot date, with missing end dates capped at the snapshot date. This is a deliberately conservative local expiration policy. No remote service is queried.

## Local lists

Use `--ioc-file watch.txt` to flag matching addresses or `--allow approved.txt` to exclude approved traffic. Both accept a UTF-8 text file with one IP address or network per line. Optional start and end dates include both UTC days. Use `revoked` to withdraw an entry.

```text
192.0.2.11 2026-10-01 2026-12-31
198.51.100.0/24
2001:db8::7 revoked
```

For dated indicators, `--ioc-file` also accepts CSV.

```csv
indicator,kind,valid_from,valid_until,revoked
192.0.2.4,ip,2026-11-01,2026-11-30,false
2001:db8:1::/48,network,2026-12-01,2026-12-31,false
192.0.2.5,ip,,,true
```

The first column must be `indicator`. The other required headers are `kind`, `valid_from` and `valid_until`. Optional `revoked` accepts true, false, 1, 0 or an empty value. The IRTEX built-in list's `confidence`, `source`, `context` and `framework` columns are accepted and ignored. Use one record per line. Unknown columns, noncanonical networks, repeated active entries, missing start dates on active entries and malformed records fail the load. Use ISO dates. An empty end date on an operator-supplied CSV leaves the entry active until withdrawn. Review open-ended entries before use.

Local exact entries override the historical entry even outside the local date range. Revocations take precedence for the same entry in either order. A revoked address or network also suppresses bundled matches in its range. A separate active local prefix still applies according to its own validity. Exact local matches have high severity and local network matches have low severity. The report records the local file's SHA-256. Keep the file to reproduce the result.

`--allow` accepts only text lists. Keep exclusion lists separate from indicator feeds. Never allow an address solely on the basis of a claimed user agent.

## Upstream software license

MIT License

Copyright (c) 2026 Mario Krbot

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Third-party rules, data and libraries shipped with IRTEX keep their own licences; see NOTICE.md,
LICENSES/ and THIRD-PARTY-LICENSES.txt.
