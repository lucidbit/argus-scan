# Framework catalog

Each folder here is one AI-agent framework that Argus can name. The Go build embeds each
`evidence.json` file. Rebuild the binary after editing this directory.

The default `ARTEX-UA` check uses [additional evidence rules](../artex.go).
It excludes generic name hints and requires a version for product labels.
Norma needs a request-pattern match on the same record. The check retains only
the matched token and the source reference. The agent model below also runs
for [finding attribution](../../../docs/detection.md#attack-attribution) by default.
Use `--experimental ai-assessment` for the expanded evidence and hints.

## Adding a framework

1. Make a folder named after the framework, in lower case with hyphens, such as `my-framework`.
2. Create `evidence.json` in that folder.

   ```json
   {
     "name": "My Framework",
     "sources": ["owner/my-framework @1a2b3c4: src/http.go:42, src/probe.go:17"],
     "user_agent": {
       "starts_with": ["MyFramework/"],
       "contains": [" MyFramework/"],
       "regex": "^myframework(?:$|/)"
     },
     "url": {
       "contains": ["myfw-canary-"],
       "regex": "myfw[0-9a-f]{8}"
     }
   }
   ```

3. Run `go test ./...` from the module root. The tests load every folder, check each file's fields, and check that
   each string names its framework. Include a representative match and a near miss for new regular expressions.

## Fields

- `name`: the name the report shows.
- `sources`: the places in the framework's own code that send these strings: the repository, the
  commit, and the file and line of each.
- `user_agent`: strings in the User-Agent header. `starts_with` matches the start, `contains`
  matches anywhere, and `regex` uses Go’s RE2 regular expression syntax, for a version number or an exact
  name.
- `url`: strings in the path or query: `contains`, or `regex` for a marker with a random part.

Every match ignores case. A regex can match exact case with `(?-i:...)`. A framework needs at
least one `user_agent` or `url` string.

When some strings count differently from others, `user_agent` or `url` can be a list of these
objects instead of one. A request counts for the first object that matches, and each object can
also have these fields.

- `level`: `likely` (the default) names the framework on an AI-agent attack. `confirmed` is for a
  label the framework adds to say what it is, and confirms the observed label. `hint` is shown only as a
  clue.
- `what`: how the report describes a match, such as "User-Agent of the Norma client behind
  ARTEX's WebFetch tool".
- `plain`: the same in a few plain words for the report's Framework line, such as "it used the web
  client built into ARTEX".

`artex/evidence.json` uses all three.

## What makes good evidence

A string belongs here when the framework's own code sends it on every run. Examples include
a fixed User-Agent, a marker in its probes and a default callback host. Read it in the framework's source and cite
that place in `sources`. Each string should be one that only this framework sends.

A visit with a confirmed or likely string and at least 3 matching requests can
receive a suspected AI-agent attack label. Finding attribution requires three
direct request matches in an unsplit visit. Hint-level strings alone cannot
trigger this verdict. The expanded assessment can report a `confirmed` label
without an agent verdict.

Timing and request-sequence evidence for ARTEX lives in
[`internal/detect/framework.go`](../../detect/framework.go). Test changes against both the
positive and near-miss cases in [framework_test.go](../../detect/framework_test.go).
