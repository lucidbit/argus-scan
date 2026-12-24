# Request review examples

For the CLI and current export format, see the [offline rule guide](../../rules.md). To explore the design, open [review.html](review.html) locally in a browser. Its four views and sample downloads use fixed synthetic data. Each CLI report covers a single scan.

## Follow an export request

1. Select **Edge only** and open the request at **09:14:02**. The edge recorded a 200 response. Check whether the evidence shows that the origin responded.
2. Switch to **Edge + origin**. The same request has two linked records and a 1.5 MiB response at the origin. A scheduled export could explain it. The next step is to check the actor, job and row count in the application audit log.
3. Select **09:16:43** to see an explicit block. Compare **Missing fields** with **No match**. Both have zero hits, but only one has enough information to rule out a match.

## Reproduce the comparison

From the repository root, use an Argus binary on your PATH.

```sh
sample=docs/design/rule-packs/example
argus rules check "$sample/rules" --logs "$sample/logs"
argus rules diff "$sample/rules/export-all.json" \
  "$sample/variants/origin-required/export-all.json" --logs "$sample/logs"
```

The [first rule](example/rules/export-all.json) matches three requests. [Requiring an origin response](example/variants/origin-required/export-all.json) leaves one match and changes the other two to unknown. The [path-only variant](example/variants/path-only/export-all.json) matches all four requests, including one with a different parameter value.
