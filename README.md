# Pheredaar

Pheredaar finds security problems in Python repositories, explains them, writes fixes,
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

**Phase 1 complete and measured. Phase 2 built, not yet measured.**

Phase 1 — scan, dedupe and the eval harness — is finished and its numbers are below. It
involves no LLM at all, by design: it is the deterministic baseline every later phase is
measured against.

Phase 2 — the `triage` and `explain` nodes — is written and tested, but **its headline
figure does not exist yet**. Measuring the precision lift needs a Gemini API key, so the
"precision after triage" row in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) still reads
`not measured`. The nodes are fully tested offline against a scripted model, including an
adversarial prompt-injection suite; what has not happened is a run against a real model.

Measured results live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) and are produced solely
by the `pheredaar eval` command. **No number appears in this README that the eval harness has
not measured.** Where a figure has not yet been measured, it says so.

### The Phase 1 baseline

Three pinned scanners against the labelled corpus in `tests/eval/`, 8 repositories,
13 labelled findings, no LLM:

| | Tolerant (±3 lines) | Strict (exact line) |
|---|---|---|
| Findings reported | 49 | 49 |
| True / false positives | 12 / 37 | 12 / 37 |
| False negatives | 1 | 1 |
| **Precision** | **24.5%** | **24.5%** |
| **Recall** | **92.3%** | **92.3%** |

**Roughly three in four raw findings are false positives.** That is the number Phase 2's
triage has to beat, and the reason triage exists at all. The single false negative is a
password inside a connection string, which entropy-based secret detection cannot see; it is
kept in the corpus deliberately rather than removed to improve the figure.

Read `docs/BENCHMARKS.md` for the per-repository breakdown and for the limitations of these
figures — in particular that findings are matched to labels by location alone, which
flatters precision.

## Build phases

| Phase | Scope | State |
|---|---|---|
| 1 | Eval corpus + labels, scan, dedupe, `pheredaar eval`. Raw scanner false-positive rate. No LLM. | done, measured |
| 2 | `triage` + `explain`. Precision lift over Phase 1. | built; lift not measured |
| 3 | Docker sandbox, all six verify gates, the `bump` route end to end. | not started |
| 4 | The `patch` route, retry loop, GitHub App, PR opening. Dry-run first. | not started |
| 5 | Secrets reporting, reproduction-test generation, published benchmarks. | not started |

## Not in scope

No web dashboard, no frontend, no JavaScript/Go/Rust support, no runtime monitoring.
**The CLI plus the pull request is the entire interface.**
