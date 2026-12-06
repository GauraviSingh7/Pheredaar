# ShipCheck

ShipCheck finds security problems in Python repositories, explains them, writes fixes,
verifies those fixes in a sandbox, and opens a pull request — only after you approve it.

## What this is, plainly

**This is a state machine with LLM nodes. It is not an autonomous agent.**

**Detection is deterministic by design.** Whether something is a vulnerability is decided
entirely by three scanners — [Semgrep](https://semgrep.dev) for code,
[Gitleaks](https://github.com/gitleaks/gitleaks) for secrets, and
[Trivy](https://trivy.dev) for dependencies. The language model never makes that call. It is
used only to:

- **triage** — rank findings and drop likely false positives,
- **explain** — describe a finding in plain English,
- **fix** — write a candidate patch.

Every patch is then checked by six deterministic gates before it can reach a pull request,
and nothing is ever pushed or merged without explicit human approval.

Target ecosystem: **Python repositories only** (Flask / FastAPI / Django).

## Status

Phase 1 — in progress. See [the build phases](#build-phases) below.

Measured results live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) and are produced solely
by the `shipcheck eval` command. **No number appears in this README that the eval harness has
not measured.** Where a figure has not yet been measured, it says so.

## Build phases

| Phase | Scope |
|---|---|
| 1 | Eval corpus + labels, scan, dedupe, `shipcheck eval`. Raw scanner false-positive rate. No LLM. |
| 2 | `triage` + `explain`. Measured precision lift over Phase 1. |
| 3 | Docker sandbox, all six verify gates, the `bump` route end to end. |
| 4 | The `patch` route, retry loop, GitHub App, PR opening. Dry-run first. |
| 5 | Secrets reporting, reproduction-test generation, published benchmarks. |

## Not in scope

No web dashboard, no frontend, no JavaScript/Go/Rust support, no runtime monitoring.
**The CLI plus the pull request is the entire interface.**
