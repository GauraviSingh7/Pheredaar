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

DEFAULT_CORPUS = Path("tests/eval/corpus")
DEFAULT_LABELS = Path("tests/eval/labels")
DEFAULT_OUT = Path("docs/BENCHMARKS.md")
DEFAULT_RULES = Path("rules")
DEFAULT_DB = Path(".shipcheck/trivy-db")


def build_suite(rules_dir: Path, db_dir: Path, *, scan_history: bool = False):
    """The real Docker-backed suite. Swapped out in tests."""
    from shipcheck.scanners.suite import DockerScannerSuite

    return DockerScannerSuite(rules_dir=rules_dir, db_dir=db_dir, scan_history=scan_history)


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

    suite = build_suite(rules, db)
    report = run_eval(repos, suite, line_tolerance=tolerance)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(report), encoding="utf-8")

    total = report.tolerant_total
    typer.echo(f"scanned {len(report.repos)} repos -> {out.name}")
    typer.echo(
        f"  precision {_fmt(total.precision)}   recall {_fmt(total.recall)}   "
        f"(tp {total.true_positives} / fp {total.false_positives} / "
        f"fn {total.false_negatives}, tolerance {tolerance})"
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


if __name__ == "__main__":  # pragma: no cover
    app()
