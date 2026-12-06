# Golden scanner output

Recorded output from the pinned scanner images, normalised only by removing
absolute paths and timings. These are the contract the parsers are tested
against, so they must be **read before being committed** — a golden nobody
reviewed is not a test.

Files named `*.handwritten.json` are not recordings. They encode a documented
schema case that real output against this corpus does not happen to produce
(an optional field absent, an empty report, a suppressed finding). They stay
here permanently, because those are exactly the cases that crash a parser in
production.

Record them with `shipcheck record-golden`, then read the diff.

Two properties of that command are tested, because both are easy to get
wrong in a way that makes the fixtures worthless:

- It records **raw bytes** straight from the scanner. Recording parsed
  output would make the golden a function of the parser, so the parser
  would be tested against itself and could never fail.
- It refuses to write anything for a run that exited non-zero or produced
  output no parser can read. A golden file holding a crash's output looks
  exactly like evidence.

## Current state

Recorded against the pinned images for three repos -- one per scanner's
speciality -- and reviewed:

| Recording | Findings | Note |
|---|---|---|
| `semgrep.sqli-flask` | 9 | 2 labelled; three rules fire on one line, plus taint sources |
| `semgrep.secret-hardcoded` | 0 | |
| `semgrep.vuln-deps` | 0 | |
| `gitleaks.secret-hardcoded` | 2 | the third labelled secret is a known miss |
| `gitleaks.sqli-flask` | 0 | |
| `gitleaks.vuln-deps` | 0 | |
| `trivy.vuln-deps` | 22 | 3 labelled; the rest are transitive advisories |
| `trivy.sqli-flask` | 1 | from the pinned Flask in `requirements.txt` |
| `trivy.secret-hardcoded` | 0 | |

`tests/unit/test_golden_recordings.py` asserts these counts, so a change means
a scanner, the ruleset or the corpus moved -- each worth a human look rather
than a silently updated number.

**`gitleaks.secret-hardcoded.recorded.json` contains secret material**, because
a Gitleaks report necessarily does. The values are random strings generated for
the corpus fixture and are credentials for nothing. That file is exactly where
redaction is tested: the parser must turn them into `redacted-<hash>` before
anything reaches a Finding, since a Finding ends up in a pull request body.
