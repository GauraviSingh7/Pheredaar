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

Regenerate recordings with `shipcheck scan --record-golden`, then read the diff.

**Current state: every file here is hand-written.** No scanner has been recorded
yet, so the parsers are tested against the documented schemas rather than against
observed bytes. Recording them against the pinned images is the last step of
Phase 1, and any parser that breaks on real output is a finding worth reporting.
