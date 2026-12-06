# ShipCheck benchmarks

Every number here was produced by `shipcheck eval` against the labelled corpus in `tests/eval/`. Nothing in this file is estimated, and nothing is carried over from another tool's published figures.

## What produced these numbers

Scanner images are pinned by digest, because a tag is mutable and a benchmark against a moving image is not reproducible.

| Scanner | Version | Digest |
|---|---|---|
| semgrep/semgrep | `1.187.0` | `sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062` |
| zricethezav/gitleaks | `v8.30.1` | `sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| aquasec/trivy | `0.76.2` | `sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb` |

Line tolerance: a finding matches a label within **3 lines**. Strict figures require the exact line.

## Phase 1 — raw scanner detection, no LLM

Counts are true positives / false positives / false negatives. Precision is measured mainly by the deliberately clean repo, where every finding reported is a false positive by definition.

| Repo | Labelled | Found | Deduped | Collapsed | TP/FP/FN (tolerant) | Precision (tolerant) | Recall (tolerant) | Precision (strict) | Recall (strict) |
|---|---|---|---|---|---|---|---|---|---|
| `clean-flask` | 0 | 1 | 1 | 0 | 0 / 1 / 0 | 0.0% | n/a | 0.0% | n/a |
| `cmdi-fastapi` | 2 | 4 | 4 | 0 | 2 / 2 / 0 | 50.0% | 100.0% | 50.0% | 100.0% |
| `debug-flask` | 1 | 3 | 3 | 0 | 1 / 2 / 0 | 33.3% | 100.0% | 33.3% | 100.0% |
| `deser-flask` | 1 | 3 | 3 | 0 | 1 / 2 / 0 | 33.3% | 100.0% | 33.3% | 100.0% |
| `secret-hardcoded` | 3 | 2 | 2 | 0 | 2 / 0 / 1 | 100.0% | 66.7% | 100.0% | 66.7% |
| `sqli-flask` | 2 | 10 | 10 | 0 | 2 / 8 / 0 | 20.0% | 100.0% | 20.0% | 100.0% |
| `ssrf-fastapi` | 1 | 4 | 4 | 0 | 1 / 3 / 0 | 25.0% | 100.0% | 25.0% | 100.0% |
| `vuln-deps` | 3 | 22 | 22 | 0 | 3 / 19 / 0 | 13.6% | 100.0% | 13.6% | 100.0% |
| **total** | 13 | 49 | 49 | 0 | 12 / 37 / 1 | **24.5%** | **92.3%** | 24.5% | 92.3% |

## Not yet measured

These are in the design and have no number because the phase that produces them has not been built. They are listed so the gaps are visible rather than absent.

| Metric | Value | Comes from |
|---|---|---|
| Precision after triage | not measured | Phase two |
| Fixes passing all gates | not measured | Phase three |
| Suppression attempts caught | not measured | Phase three, gate three |
| Cost per repo | not measured | Phase two |
| Tokens per repo | not measured | Phase two |
| Single-prompt baseline | not measured | Phase five |

## Known limitations of these figures

- Dedupe is exact-fingerprint and the fingerprint includes the rule id, so the same problem reported by two scanners under different rule names is **not** collapsed. That cost appears honestly in precision rather than being hidden.
- Matching is by location only. Mapping a scanner rule id to a vulnerability family needs a hand-maintained table, which would itself become a source of silent wrongness, so a finding on a labelled line is credited whatever rule produced it. This flatters precision.
- The tier-one corpus is synthetic and small. Real repositories hide vulnerabilities behind more indirection and produce far more noise, so treat these as an upper bound, not a prediction.

