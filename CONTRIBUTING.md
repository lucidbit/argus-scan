# Contributing to Argus

Use Go 1.22 or newer. The CLI and tests use the Go standard library. Run these checks from the repository root.

```sh
gofmt -l cmd internal scripts
go test -shuffle=on ./...
go vet ./...
go test -race ./...
go run ./cmd/argus selftest
```

Formatting should produce no filenames. Run the race detector on a supported host. The repository's test workflow also runs the CLI outside the source tree and checks the distribution archives.

## Reporting a problem

Include the Argus version, operating system, command, exit code, expected behavior and a minimal synthetic example. Use invented hosts and documentation addresses such as `shop.test` and `192.0.2.10`. Keep real access logs, watch lists, customer information and generated reports out of commits and public issues. Follow [SECURITY.md](SECURITY.md) for private reports.

## Changing a parser or check

- Show the behavior on a positive example and a realistic everyday example. For thresholds, test values immediately below and at the boundary.
- Check missing fields, time precision, observation points and the way related files are grouped. Preserve the source and line references.
- Verify severity, priority, coverage, exit codes and any affected report formats. Confirm that aggregate sharing still omits identifying fields.
- Document the evidence required, plausible alternative explanations and any changed IDs or fields in [the detection guide](docs/detection.md).

Synthetic regressions demonstrate specific behavior. Describe any accuracy measurements separately, with the evaluation set and its limitations.
