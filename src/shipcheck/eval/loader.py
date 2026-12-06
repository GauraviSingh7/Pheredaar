"""
Corpus discovery and label validation.

Every number ShipCheck publishes is computed against these labels, so this
loader's job is to refuse anything it cannot fully account for. A corpus
directory with no labels, a label with no corpus, a typo'd key, a line past the
end of a file, or a snippet that no longer matches the code it points at are all
hard errors — never skips. A silently wrong label produces a confident, false
benchmark, which is worse than having no benchmark.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from shipcheck.models import Severity, Source, normalize_path, normalize_snippet

_REPO_KEYS = {"repo", "description", "expected_findings"}
_FINDING_KEYS = {"id", "kind", "path", "line", "severity", "source", "snippet", "package"}
#: "package" is conditional: required for dependency findings, forbidden elsewhere.
_REQUIRED_FINDING_KEYS = _FINDING_KEYS - {"package"}


class CorpusError(Exception):
    """Ground truth could not be trusted. Always fatal."""


@dataclass(frozen=True, slots=True)
class ExpectedFinding:
    """One thing that is genuinely wrong, and where."""

    id: str
    #: Rule-family tag (e.g. "sql-injection"). The matching rule in metrics.py
    #: compares on this rather than on a scanner's specific rule id, so a
    #: scanner is not penalised for naming a rule differently than we guessed.
    kind: str
    path: str
    line: int
    severity: Severity
    source: Source
    snippet: str
    #: Dependency findings only. Trivy reports a vulnerable *package*, and
    #: requirements.txt line attribution is unreliable, so the matching rule
    #: keys these on the package name rather than on a line number.
    package: str | None = None


@dataclass(frozen=True, slots=True)
class CorpusRepo:
    name: str
    root: Path
    description: str
    expected: tuple[ExpectedFinding, ...]

    @property
    def is_clean(self) -> bool:
        """True when nothing is wrong with this repo.

        Clean repos carry the most precision signal in the corpus: every
        finding reported against one is a false positive by definition.
        """
        return not self.expected


def load_corpus(corpus_dir: Path | str, labels_dir: Path | str) -> list[CorpusRepo]:
    """Load every labelled repo, sorted by name for deterministic reports."""
    corpus_dir = Path(corpus_dir)
    labels_dir = Path(labels_dir)

    repo_dirs: dict[str, Path] = {}
    if corpus_dir.exists():
        repo_dirs = {p.name: p for p in sorted(corpus_dir.iterdir()) if p.is_dir()}

    label_files: dict[str, Path] = {}
    if labels_dir.exists():
        label_files = {p.stem: p for p in sorted(labels_dir.glob("*.yaml"))}

    for name in sorted(repo_dirs.keys() - label_files.keys()):
        raise CorpusError(
            f"corpus repo {name!r} has no label file: expected {labels_dir / f'{name}.yaml'}"
        )
    for name in sorted(label_files.keys() - repo_dirs.keys()):
        raise CorpusError(
            f"label {label_files[name].name!r} has no corpus directory: "
            f"expected {corpus_dir / name}"
        )

    return [_load_repo(name, repo_dirs[name], label_files[name]) for name in sorted(repo_dirs)]


def _load_repo(name: str, root: Path, label_file: Path) -> CorpusRepo:
    try:
        raw = yaml.safe_load(label_file.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CorpusError(f"{label_file.name}: could not be parsed as YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise CorpusError(f"{label_file.name}: expected a mapping at the top level")

    _reject_unknown(raw.keys(), _REPO_KEYS, label_file.name, "top level")
    for key in ("repo", "description"):
        if key not in raw:
            raise CorpusError(f"{label_file.name}: missing {key!r}")
    if "expected_findings" not in raw:
        raise CorpusError(f"{label_file.name}: missing 'expected_findings'")

    if raw["repo"] != name:
        # A filename and a repo field that disagree means one of them is a typo,
        # and we cannot tell which.
        raise CorpusError(
            f"{label_file.name}: repo field {raw['repo']!r} does not match filename {name!r}"
        )

    entries = raw["expected_findings"]
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise CorpusError(f"{label_file.name}: 'expected_findings' must be a list")

    findings: list[ExpectedFinding] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        finding = _load_finding(entry, index, root, label_file.name)
        if finding.id in seen:
            raise CorpusError(f"{label_file.name}: duplicate finding id {finding.id!r}")
        seen.add(finding.id)
        findings.append(finding)

    return CorpusRepo(
        name=name,
        root=root,
        description=str(raw["description"]),
        expected=tuple(findings),
    )


def _load_finding(entry: object, index: int, root: Path, label_name: str) -> ExpectedFinding:
    where = f"{label_name}: expected_findings[{index}]"
    if not isinstance(entry, dict):
        raise CorpusError(f"{where}: expected a mapping")

    _reject_unknown(entry.keys(), _FINDING_KEYS, label_name, f"expected_findings[{index}]")
    for key in sorted(_REQUIRED_FINDING_KEYS):
        if key not in entry:
            raise CorpusError(f"{where}: missing {key!r}")

    line = entry["line"]
    if isinstance(line, bool) or not isinstance(line, int):
        raise CorpusError(f"{where}: 'line' must be an integer, got {line!r}")
    if line < 1:
        raise CorpusError(f"{where}: 'line' must be 1 or greater, got {line}")

    try:
        severity = Severity(str(entry["severity"]))
    except ValueError as exc:
        raise CorpusError(
            f"{where}: invalid severity {entry['severity']!r}; "
            f"expected one of {', '.join(s.value for s in Severity)}"
        ) from exc
    try:
        source = Source(str(entry["source"]))
    except ValueError as exc:
        raise CorpusError(
            f"{where}: invalid source {entry['source']!r}; "
            f"expected one of {', '.join(s.value for s in Source)}"
        ) from exc

    try:
        rel = normalize_path(str(entry["path"]))
    except ValueError as exc:
        raise CorpusError(f"{where}: path escapes the repository: {entry['path']!r}") from exc

    target = root / rel
    if not target.is_file():
        raise CorpusError(f"{where}: {rel!r} does not exist in {root.name}")

    lines = target.read_text(encoding="utf-8").splitlines()
    if line > len(lines):
        raise CorpusError(f"{where}: points at line {line} but {rel!r} has only {len(lines)} lines")

    expected_snippet = str(entry["snippet"])
    actual = normalize_snippet(lines[line - 1])
    if normalize_snippet(expected_snippet) not in actual:
        # The anti-drift guard: edit a corpus file, shift the vulnerable line,
        # and ground truth must break loudly rather than quietly become a lie.
        raise CorpusError(
            f"{where}: recorded snippet no longer matches {rel!r} line {line}.\n"
            f"  label: {normalize_snippet(expected_snippet)!r}\n"
            f"  file:  {actual!r}"
        )

    package = entry.get("package")
    if source is Source.TRIVY and package is None:
        raise CorpusError(
            f"{where}: missing 'package'. A dependency finding cannot be matched on a line "
            f"number, so the package name is what identifies it."
        )
    if source is not Source.TRIVY and package is not None:
        raise CorpusError(
            f"{where}: 'package' is only meaningful for source 'trivy', not {source.value!r}"
        )

    return ExpectedFinding(
        id=str(entry["id"]),
        kind=str(entry["kind"]),
        path=rel,
        line=line,
        severity=severity,
        source=source,
        snippet=expected_snippet,
        package=None if package is None else str(package),
    )


def _reject_unknown(keys, allowed: set[str], label_name: str, where: str) -> None:
    unknown = sorted(set(map(str, keys)) - allowed)
    if unknown:
        raise CorpusError(
            f"{label_name}: unknown key(s) at {where}: {', '.join(unknown)}. "
            f"Allowed: {', '.join(sorted(allowed))}"
        )
