"""
Semgrep JSON -> Finding. Pure: bytes in, findings out, no Docker.

A parser returns a ScanResult rather than a bare list because Semgrep reports
non-fatal errors alongside results, and a scan that half-failed must never be
presented as a clean one.
"""

import pytest

from shipcheck.models import Severity, Source
from shipcheck.scanners.base import ScannerOutputError
from shipcheck.scanners.semgrep import parse_semgrep


@pytest.fixture
def sqli(golden_dir):
    return (golden_dir / "semgrep.sqli-flask.handwritten.json").read_bytes()


@pytest.fixture
def edges(golden_dir):
    return (golden_dir / "semgrep.edge-cases.handwritten.json").read_bytes()


def test_each_result_becomes_a_finding(sqli):
    assert len(parse_semgrep(sqli).findings) == 2


def test_fields_are_mapped(sqli):
    first = parse_semgrep(sqli).findings[0]
    assert first["source"] == Source.SEMGREP
    assert first["rule"].endswith("avoid-sqlalchemy-text")
    assert first["path"] == "app.py"
    assert first["line"] == 17
    assert "SELECT name, email FROM users" in first["snippet"]


def test_every_finding_gets_an_id(sqli):
    ids = [f["id"] for f in parse_semgrep(sqli).findings]
    assert all(ids) and len(set(ids)) == 2


@pytest.mark.parametrize(
    "raw_severity,expected",
    [
        ("ERROR", Severity.HIGH),
        ("WARNING", Severity.MEDIUM),
        ("INFO", Severity.LOW),
        ("CRITICAL", Severity.CRITICAL),
        ("HIGH", Severity.HIGH),
        ("MEDIUM", Severity.MEDIUM),
        ("LOW", Severity.LOW),
    ],
)
def test_severity_maps_onto_our_scale(raw_severity, expected):
    raw = (
        '{"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1}, '
        '"end": {"line": 1}, "extra": {"severity": "' + raw_severity + '"}}], "errors": []}'
    )
    assert parse_semgrep(raw).findings[0]["severity"] == expected


def test_an_unrecognised_severity_does_not_crash():
    raw = (
        '{"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1}, '
        '"end": {"line": 1}, "extra": {"severity": "WAT"}}], "errors": []}'
    )
    assert parse_semgrep(raw).findings[0]["severity"] == Severity.INFO


def test_a_result_missing_optional_fields_still_parses(edges):
    minimal = next(f for f in parse_semgrep(edges).findings if f["path"] == "src/minimal.py")
    assert minimal["line"] == 4
    assert minimal["snippet"] == ""


def test_an_already_suppressed_finding_is_skipped(edges):
    # is_ignored means an existing nosemgrep comment suppressed it. That is a
    # pre-existing suppression in someone else's repo, not a finding we can act
    # on, and including it would make rescan comparisons unstable.
    paths = [f["path"] for f in parse_semgrep(edges).findings]
    assert "src/suppressed.py" not in paths


def test_scanner_errors_are_surfaced_not_swallowed(edges):
    # A partial scan that reports nothing looks exactly like a clean one.
    assert parse_semgrep(edges).errors


def test_a_clean_scan_has_no_findings_and_no_errors():
    result = parse_semgrep('{"results": [], "errors": []}')
    assert result.findings == ()
    assert result.errors == ()


def test_malformed_json_raises_a_typed_error():
    with pytest.raises(ScannerOutputError, match="not valid JSON"):
        parse_semgrep("{not json")


def test_output_without_a_results_key_raises():
    # Always present in real output; its absence means we are parsing something
    # else entirely, and returning [] would read as "nothing wrong".
    with pytest.raises(ScannerOutputError, match="results"):
        parse_semgrep('{"version": "1.187.0"}')


def test_empty_output_raises_rather_than_reading_as_clean():
    with pytest.raises(ScannerOutputError):
        parse_semgrep("")


def test_bytes_and_str_are_both_accepted(sqli):
    assert parse_semgrep(sqli).findings == parse_semgrep(sqli.decode()).findings


def test_windows_style_paths_normalise():
    raw = (
        '{"results": [{"check_id": "r", "path": "src\\\\pkg\\\\a.py", '
        '"start": {"line": 1}, "end": {"line": 1}, "extra": {"severity": "INFO"}}], '
        '"errors": []}'
    )
    assert parse_semgrep(raw).findings[0]["path"] == "src/pkg/a.py"


def test_parsing_is_deterministic(sqli):
    assert parse_semgrep(sqli) == parse_semgrep(sqli)


def test_the_container_mount_point_is_stripped_from_paths():
    # Scanners see the repo at /src and report /src/app.py; labels and the host
    # both say app.py. Without stripping, every finding looks like a false
    # positive because no path ever matches.
    raw = (
        '{"results": [{"check_id": "r", "path": "/src/app.py", "start": {"line": 1}, '
        '"end": {"line": 1}, "extra": {"severity": "INFO"}}], "errors": []}'
    )
    assert parse_semgrep(raw, mount_point="/src").findings[0]["path"] == "app.py"
