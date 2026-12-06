"""
Gitleaks JSON -> Finding.

The load-bearing decision here: **the raw secret never enters a Finding.**
Findings flow into report output and pull request bodies, so storing the matched
credential would take a secret that was in one private repository and publish it
somewhere new. The snippet is a stable redaction instead, which is all the
fingerprint needs.
"""

import pytest

from shipcheck.models import Severity, Source
from shipcheck.scanners.base import ScannerOutputError
from shipcheck.scanners.gitleaks import parse_gitleaks

SECRET = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture
def report(golden_dir):
    return (golden_dir / "gitleaks.secret-hardcoded.handwritten.json").read_bytes()


def test_each_leak_becomes_a_finding(report):
    assert len(parse_gitleaks(report).findings) == 2


def test_fields_are_mapped(report):
    first = parse_gitleaks(report).findings[0]
    assert first["source"] == Source.GITLEAKS
    assert first["rule"] == "aws-access-token"
    assert first["path"] == "settings.py"
    assert first["line"] == 3


def test_the_raw_secret_never_enters_the_finding(report):
    for finding in parse_gitleaks(report).findings:
        serialised = repr(finding)
        assert SECRET not in serialised
        assert "hunter2hunter2" not in serialised


def test_the_snippet_is_a_redaction_that_still_identifies_the_leak(report):
    snippet = parse_gitleaks(report).findings[0]["snippet"]
    assert "aws-access-token" in snippet
    assert SECRET not in snippet
    assert snippet  # must not be empty, or every leak in a file collides


def test_two_leaks_in_one_file_get_different_ids(report):
    ids = {f["id"] for f in parse_gitleaks(report).findings}
    assert len(ids) == 2


def test_redaction_is_stable_across_runs(report):
    assert parse_gitleaks(report) == parse_gitleaks(report)


def test_all_leaks_are_severe_because_gitleaks_reports_no_severity(report):
    # Gitleaks supplies no severity field at all, so this is our fixed
    # assignment rather than something read from the report.
    assert all(f["severity"] == Severity.CRITICAL for f in parse_gitleaks(report).findings)


def test_an_empty_report_is_clean(golden_dir):
    raw = (golden_dir / "gitleaks.empty.handwritten.json").read_bytes()
    assert parse_gitleaks(raw).findings == ()


def test_a_null_report_is_clean():
    # Gitleaks writes `null` rather than `[]` when it finds nothing with some
    # report settings.
    assert parse_gitleaks("null").findings == ()


def test_malformed_json_raises_a_typed_error():
    with pytest.raises(ScannerOutputError, match="not valid JSON"):
        parse_gitleaks("[{broken")


def test_a_non_list_report_raises():
    with pytest.raises(ScannerOutputError, match="list"):
        parse_gitleaks('{"Description": "a single object"}')


def test_a_leak_missing_a_rule_id_still_parses():
    raw = '[{"File": "a.py", "StartLine": 2, "Match": "xyz", "Secret": "xyz"}]'
    finding = parse_gitleaks(raw).findings[0]
    assert finding["line"] == 2
    assert finding["rule"]


def test_windows_style_paths_normalise():
    raw = '[{"RuleID": "r", "File": "src\\\\a.py", "StartLine": 1, "Secret": "s"}]'
    assert parse_gitleaks(raw).findings[0]["path"] == "src/a.py"


def test_the_container_mount_point_is_stripped_from_paths():
    raw = '[{"RuleID": "r", "File": "/src/settings.py", "StartLine": 1, "Secret": "s"}]'
    assert parse_gitleaks(raw, mount_point="/src").findings[0]["path"] == "settings.py"
