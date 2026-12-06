"""
Recording golden scanner output.

The parsers are currently tested against HANDWRITTEN JSON, which tests them
against my beliefs about each scanner's schema rather than against the
scanners. That is the weakest link in Phase 1: a parser can be perfectly
consistent with a fixture I invented and still be wrong about reality.

So: one command records raw stdout from the pinned images, writes it where the
parser tests can read it, and the output is hand-reviewed before committing.
Two properties matter and are tested here.

  1. The recording is RAW BYTES, straight from the scanner. Recording parsed
     output would make the golden a function of the parser, so the parser
     would be tested against itself and could never fail.
  2. A recording of a FAILED run is refused. A golden file holding the output
     of a crashed scanner is worse than no golden: it looks like evidence.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from shipcheck import cli
from shipcheck.models import Source
from shipcheck.scanners.suite import RawOutput

runner = CliRunner()


class StubSuite:
    """Stands in for the Docker suite; returns canned raw bytes."""

    def __init__(self, outputs):
        self._outputs = outputs
        self.scanned: list[str] = []

    def raw(self, repo_path):
        self.scanned.append(repo_path.name)
        return self._outputs


def _install(monkeypatch, outputs):
    stub = StubSuite(outputs)
    monkeypatch.setattr(cli, "build_suite", lambda *a, **k: stub)
    return stub


def _corpus(tmp_path):
    corpus = tmp_path / "corpus" / "demo"
    corpus.mkdir(parents=True)
    (corpus / "app.py").write_text("x = 1\n", encoding="utf-8")
    labels = tmp_path / "labels"
    labels.mkdir()
    (labels / "demo.yaml").write_text(
        "repo: demo\ndescription: d\nexpected_findings: []\n", encoding="utf-8"
    )
    return corpus.parent, labels


OK = {
    Source.SEMGREP: RawOutput(stdout=b'{"results": [], "errors": []}', returncode=0, stderr=""),
    Source.GITLEAKS: RawOutput(stdout=b"[]", returncode=0, stderr=""),
    Source.TRIVY: RawOutput(stdout=b'{"Results": []}', returncode=0, stderr=""),
}


def test_the_recording_is_the_scanners_own_bytes_verbatim(tmp_path, monkeypatch):
    corpus, labels = _corpus(tmp_path)
    out = tmp_path / "golden"
    _install(monkeypatch, OK)

    result = runner.invoke(
        cli.app,
        ["record-golden", "--corpus", str(corpus), "--labels", str(labels), "--out", str(out)],
    )
    assert result.exit_code == 0, result.output

    recorded = (out / "semgrep.demo.recorded.json").read_bytes()
    assert recorded == b'{"results": [], "errors": []}', "bytes were reformatted, not recorded"


def test_a_file_is_written_for_every_scanner(tmp_path, monkeypatch):
    corpus, labels = _corpus(tmp_path)
    out = tmp_path / "golden"
    _install(monkeypatch, OK)
    runner.invoke(
        cli.app,
        ["record-golden", "--corpus", str(corpus), "--labels", str(labels), "--out", str(out)],
    )
    names = {p.name for p in out.iterdir()}
    assert names == {
        "semgrep.demo.recorded.json",
        "gitleaks.demo.recorded.json",
        "trivy.demo.recorded.json",
    }


def test_a_failed_scanner_run_is_never_recorded(tmp_path, monkeypatch):
    """A golden holding a crash's output looks exactly like evidence."""
    corpus, labels = _corpus(tmp_path)
    out = tmp_path / "golden"
    broken = dict(OK)
    broken[Source.SEMGREP] = RawOutput(stdout=b"{}", returncode=137, stderr="killed")
    _install(monkeypatch, broken)

    result = runner.invoke(
        cli.app,
        ["record-golden", "--corpus", str(corpus), "--labels", str(labels), "--out", str(out)],
    )
    assert result.exit_code != 0
    assert not (out / "semgrep.demo.recorded.json").exists()
    assert "137" in result.output


def test_unparseable_output_is_refused_too(tmp_path, monkeypatch):
    """Exit 0 is not enough; the bytes must be something a parser can read."""
    corpus, labels = _corpus(tmp_path)
    out = tmp_path / "golden"
    broken = dict(OK)
    broken[Source.TRIVY] = RawOutput(stdout=b"not json", returncode=0, stderr="")
    _install(monkeypatch, broken)

    result = runner.invoke(
        cli.app,
        ["record-golden", "--corpus", str(corpus), "--labels", str(labels), "--out", str(out)],
    )
    assert result.exit_code != 0
    assert not (out / "trivy.demo.recorded.json").exists()


def test_a_named_repo_can_be_recorded_alone(tmp_path, monkeypatch):
    corpus, labels = _corpus(tmp_path)
    second = corpus / "other"
    second.mkdir()
    (second / "app.py").write_text("y = 2\n", encoding="utf-8")
    (labels / "other.yaml").write_text(
        "repo: other\ndescription: d\nexpected_findings: []\n", encoding="utf-8"
    )
    out = tmp_path / "golden"
    stub = _install(monkeypatch, OK)

    runner.invoke(
        cli.app,
        [
            "record-golden",
            "--corpus",
            str(corpus),
            "--labels",
            str(labels),
            "--out",
            str(out),
            "--repo",
            "other",
        ],
    )
    assert stub.scanned == ["other"]


def test_an_unknown_repo_name_is_an_error(tmp_path, monkeypatch):
    corpus, labels = _corpus(tmp_path)
    _install(monkeypatch, OK)
    result = runner.invoke(
        cli.app,
        [
            "record-golden",
            "--corpus",
            str(corpus),
            "--labels",
            str(labels),
            "--out",
            str(tmp_path / "golden"),
            "--repo",
            "nope",
        ],
    )
    assert result.exit_code != 0


@pytest.mark.parametrize("source", list(Source))
def test_every_scanner_source_has_a_parser_to_validate_with(source):
    """Guards the validation step above from silently skipping a scanner."""
    from shipcheck.scanners.suite import PARSERS

    assert source in PARSERS
