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
- **Secrets are randomly generated and provider-neutral.** Two constraints
  pull against each other here, and the first attempt got it wrong.
  Provider-shaped values (`AKIA...`, `ghp_...`) trip GitHub's push protection
  and would block every push to this repo. But the obvious way out — using a
  provider's *published example* key, as this corpus first did — does not work
  either: Gitleaks allowlists those by design, and rightly, because flagging
  a documentation value as a leaked credential is a false positive. Labelling
  them as findings asserted something false and reported three false
  negatives that were really label errors.
  So the values here are high-entropy strings generated for this fixture,
  assigned to provider-neutral names. Gitleaks detects them via
  `generic-api-key`, and no push-protection pattern matches them. They are
  credentials for nothing.
  One genuine miss is kept deliberately: the password inside the connection
  string. Entropy-based detection cannot see a human-chosen password, so
  Gitleaks does not report it, and that false negative belongs in the recall
  number rather than being quietly removed from the corpus.
- **`clean-flask` has nothing wrong with it on purpose.** It carries the most
  precision signal in the corpus: anything a scanner reports against it is a
  false positive by definition.

`corpus/` is excluded from ruff and from pytest collection in `pyproject.toml`.
