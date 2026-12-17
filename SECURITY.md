# Security

Argus reads logs that attackers write in part, so a flaw in how it handles them is a security
bug. Please report any behavior that leads Argus to

- crash, hang, or use far more memory or time than the log's size explains
- pass control characters or other hidden text to the terminal
- show a key or token in full in a report
- modify an input file or write outside the requested report and private temporary storage
- send any network traffic while scanning

Large scans can write unmasked records to private temporary files. Use a trusted temporary
directory and keep reports private. See [storage limits](README.md#large-inputs-and-privacy)
for cleanup and interruption behavior.

## Reporting a vulnerability

To report a problem privately, open this repository's Security tab and choose "Report a vulnerability".
Don't open a public issue for it. If you can, include a log line or a short log that shows the
problem, with made-up addresses and keys.

An agent that Argus misses, or a way to look like a person or a scanner to it, is a limit of
detection. Open a normal issue for those.

## Supported versions

Fixes go into the latest release only.
