"""
The command line interface. The CLI plus the pull request is the whole product.

`build_suite` is a module-level function rather than inlined so tests can swap
in a stub and exercise the command with no Docker.
"""

from __future__ import annotations

from pathlib import Path

import typer

from shipcheck.eval.loader import CorpusError, load_corpus
from shipcheck.eval.report import render_markdown
from shipcheck.eval.run import DEFAULT_LINE_TOLERANCE, run_eval

app = typer.Typer(
    add_completion=False,
    help=(
        "Deterministic security scanning for Python repositories, with LLM triage, "
        "sandbox-verified fixes and human-approved pull requests."
    ),
)

DEFAULT_GOLDEN = Path("tests/golden")
DEFAULT_CORPUS = Path("tests/eval/corpus")
DEFAULT_LABELS = Path("tests/eval/labels")
DEFAULT_OUT = Path("docs/BENCHMARKS.md")
DEFAULT_RULES = Path("rules")
# Trivy's vulnerability database is ~1.8 GB on disk. It lives outside the
# repository on purpose: a cache that large inside a synced folder (OneDrive,
# Dropbox) churns constantly, and it is not project content.
DEFAULT_DB = Path.home() / ".cache" / "shipcheck" / "trivy-db"
# Model replies are cached outside the repository, next to the Trivy
# database, for the same reason: it is machine state, not project content.
DEFAULT_LLM_CACHE = Path.home() / ".cache" / "shipcheck" / "llm-responses.sqlite"
DEFAULT_LOCK = Path("rules.lock")
DEFAULT_CHECKOUT = Path(".shipcheck/rules-src")

rules_app = typer.Typer(
    add_completion=False,
    help="Manage the pinned Semgrep ruleset (fetched, never vendored).",
)


def build_suite(rules_dir: Path, db_dir: Path, *, scan_history: bool = False):
    """The real Docker-backed suite. Swapped out in tests.

    Paths are resolved here because the sandbox refuses a relative mount
    source, and it is right to: `docker run -v rules:/rules` does not mount the
    ./rules directory, it mounts a NAMED VOLUME called "rules", which would be
    empty. The scan would then run against no rules and report nothing -- a
    clean bill of health produced by a typo. This is the one place CLI-supplied
    paths cross into argv, so it is the place to make them absolute.
    """
    from shipcheck.scanners.suite import DockerScannerSuite

    return DockerScannerSuite(
        rules_dir=rules_dir.resolve(),
        db_dir=db_dir.resolve(),
        scan_history=scan_history,
    )


@rules_app.command("sync")
def rules_sync(
    lock_file: Path = typer.Option(DEFAULT_LOCK, "--lock", help="Pinned ruleset."),
    target: Path = typer.Option(DEFAULT_RULES, "--target", help="Where to install rules."),
    checkout: Path = typer.Option(DEFAULT_CHECKOUT, "--checkout", help="Scratch checkout."),
) -> None:
    """Fetch the pinned Semgrep ruleset. The one step that uses the network.

    Rules are not committed to this repository: they carry a non-OSI licence,
    so shipping them here would redistribute someone else's licensed work.
    Pinning the commit gives reproducibility without redistribution.
    """
    from shipcheck.rules import RulesLockError, read_lock, sync_rules

    try:
        lock = read_lock(lock_file)
        count = sync_rules(lock, checkout=checkout, target=target)
    except RulesLockError as exc:
        typer.echo(f"rules sync failed: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    typer.echo(f"installed {count} rule files into {target}")
    typer.echo(f"  from {lock.repository}")
    typer.echo(f"  at commit {lock.commit}")


@app.callback()
def main() -> None:
    """ShipCheck. Detection is deterministic; the LLM only triages, explains and
    patches, and nothing is pushed without your approval."""


@app.command("eval")
def eval_command(
    out: Path = typer.Option(DEFAULT_OUT, "--out", help="Where to write the benchmark table."),
    corpus: Path = typer.Option(DEFAULT_CORPUS, "--corpus", help="Corpus directory."),
    labels: Path = typer.Option(DEFAULT_LABELS, "--labels", help="Ground-truth labels."),
    rules: Path = typer.Option(DEFAULT_RULES, "--rules", help="Vendored Semgrep ruleset."),
    db: Path = typer.Option(DEFAULT_DB, "--db", help="Cached Trivy vulnerability database."),
    tolerance: int = typer.Option(
        DEFAULT_LINE_TOLERANCE,
        "--tolerance",
        help="Lines of slack when matching a finding to a label.",
    ),
    allow_partial: bool = typer.Option(
        False,
        "--allow-partial",
        help="Exit 0 even if a scanner reported errors. Off by default, because "
        "a partial scan looks exactly like a clean one.",
    ),
    triage: bool = typer.Option(
        False,
        "--triage",
        help="Also run LLM triage and report the precision lift. Needs "
        "GEMINI_API_KEY. Off by default so the Phase 1 baseline stays "
        "re-derivable by anyone, with or without a key.",
    ),
    cache_path: Path = typer.Option(
        DEFAULT_LLM_CACHE,
        "--llm-cache",
        help="Where model replies are cached, keyed by a hash of the prompt.",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-llm-cache",
        help="Ask the model fresh instead of reusing cached replies.",
    ),
) -> None:
    """Score the scanners against the labelled corpus and write the benchmarks."""
    try:
        repos = load_corpus(corpus, labels)
    except CorpusError as exc:
        typer.echo(f"corpus error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    if not repos:
        typer.echo(f"no labelled repos found under {corpus}", err=True)
        raise typer.Exit(code=2)

    triage_model = None
    ledger = None
    if triage:
        from shipcheck.llm.cache import CachedChatModel, ResponseCache
        from shipcheck.llm.client import build_gemini
        from shipcheck.llm.ledger import Ledger

        try:
            triage_model = build_gemini()
        except RuntimeError as exc:
            typer.echo(f"cannot run triage: {exc}", err=True)
            raise typer.Exit(code=2) from exc

        if not no_cache:
            # Free-tier Gemini is rate-limited to single-digit RPM, and a
            # cached rerun reproduces its numbers by construction.
            triage_model = CachedChatModel(inner=triage_model, store=ResponseCache(cache_path))
        ledger = Ledger()

    suite = build_suite(rules, db)
    report = run_eval(
        repos,
        suite,
        line_tolerance=tolerance,
        triage_model=triage_model,
        ledger=ledger,
    )

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(report), encoding="utf-8")

    total = report.tolerant_total
    typer.echo(f"scanned {len(report.repos)} repos -> {out.name}")
    typer.echo(
        f"  precision {_fmt(total.precision)}   recall {_fmt(total.recall)}   "
        f"(tp {total.true_positives} / fp {total.false_positives} / "
        f"fn {total.false_negatives}, tolerance {tolerance})"
    )
    after = report.triaged_tolerant_total
    if after is not None:
        dropped = sum(row.dropped for row in report.repos)
        typer.echo(
            f"  after triage: precision {_fmt(after.precision)}   "
            f"recall {_fmt(after.recall)}   ({dropped} dropped)"
        )
        if ledger is not None:
            cost = ledger.cost_usd()
            typer.echo(
                f"  {ledger.calls} model call(s), {ledger.cache_hits} cache hit(s), "
                f"{ledger.total.total_tokens} tokens, cost "
                + ("not measured (no rate configured)" if cost is None else f"${cost:.4f}")
            )

    typer.echo(f"  wrote {out}")

    if report.had_errors:
        typer.echo("", err=True)
        typer.echo("one or more scans were PARTIAL; the numbers above are understated:", err=True)
        for row in report.repos:
            for message in row.errors:
                typer.echo(f"  {row.repo}: {message}", err=True)
        if not allow_partial:
            raise typer.Exit(code=1)


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


app.add_typer(rules_app, name="rules")


@app.command("record-golden")
def record_golden(
    corpus: Path = typer.Option(DEFAULT_CORPUS, "--corpus", help="Corpus directory."),
    labels: Path = typer.Option(DEFAULT_LABELS, "--labels", help="Ground-truth labels."),
    out: Path = typer.Option(DEFAULT_GOLDEN, "--out", help="Where to write recordings."),
    repo: str | None = typer.Option(None, "--repo", help="Record one repo only."),
    rules: Path = typer.Option(DEFAULT_RULES, "--rules", help="Semgrep ruleset."),
    db: Path = typer.Option(DEFAULT_DB, "--db", help="Cached Trivy database."),
) -> None:
    """Record raw scanner output for the parser tests to be checked against.

    Handwritten fixtures test a parser against my beliefs about a scanner's
    schema. These test it against the scanner. The recordings are raw bytes --
    recording parsed output would make the golden a function of the parser, so
    the parser could never fail its own fixture.

    Nothing is written for a run that failed or produced unreadable output: a
    golden file holding a crash's output looks exactly like evidence.
    Review a recording before committing it; a golden nobody read is not a test.
    """
    from shipcheck.scanners.suite import PARSERS

    try:
        repos = load_corpus(corpus_dir=corpus, labels_dir=labels)
    except CorpusError as exc:
        typer.secho(f"corpus error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from exc

    if repo is not None:
        repos = tuple(r for r in repos if r.name == repo)
        if not repos:
            typer.secho(f"no corpus repo named {repo!r}", fg=typer.colors.RED, err=True)
            raise typer.Exit(2)

    suite = build_suite(rules, db)
    out.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []
    written = 0

    for target in repos:
        for source, output in suite.raw(target.root).items():
            label = f"{source.value}.{target.name}"
            if output.returncode != 0:
                failures.append(f"{label}: exited {output.returncode}; {output.stderr}")
                continue
            try:
                PARSERS[source](output.stdout)
            except Exception as exc:  # noqa: BLE001 - reported to the operator
                failures.append(f"{label}: output is unreadable ({exc})")
                continue
            destination = out / f"{label}.recorded.json"
            destination.write_bytes(output.stdout)
            typer.echo(f"recorded {destination}")
            written += 1

    typer.echo(f"{written} recording(s) written to {out}")
    if failures:
        for failure in failures:
            typer.secho(f"not recorded -- {failure}", fg=typer.colors.RED, err=True)
        raise typer.Exit(1)


# Must stay at the very bottom of this file. Every @app.command decorator
# above registers its command at import time, so an app() call placed
# before them runs with those commands missing -- and only when the module
# is executed as a script, which no in-process test exercises.
if __name__ == "__main__":  # pragma: no cover
    app()
