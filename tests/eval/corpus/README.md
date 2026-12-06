# Tier-1 eval corpus (synthetic)

**Every file in here is deliberately insecure.** It is ground truth for
`shipcheck eval`, not example code. Do not copy anything from it, and do not
"fix" a finding here — the labels in `../labels/` record exact line numbers and
snippets, and the loader fails loudly if code and label drift apart.

Three deliberate properties:

- **These are not git repositories.** A nested repo would become an accidental
  submodule, so tier-1 Gitleaks runs in filesystem (`--no-git`) mode. Tier-2
  real repos are cloned on demand and *are* scanned through their history,
  which is what the `secret` route's "already compromised" reasoning needs.
- **Secrets are published example values only** — e.g. AWS's own documented
  `AKIAIOSFODNN7EXAMPLE`. Real-looking credentials would trip GitHub's secret
  scanning and push protection and block every push to this repo.
- **`clean-flask` has nothing wrong with it on purpose.** It carries the most
  precision signal in the corpus: anything a scanner reports against it is a
  false positive by definition.

`corpus/` is excluded from ruff and from pytest collection in `pyproject.toml`.
