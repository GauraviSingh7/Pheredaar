"""
Trivy JSON -> Finding.

Dependency findings carry the package, its installed version and the advisory's
fixed versions, because the `bump` route is deterministic and computes the new
pin from exactly those three things. Capturing them here is what makes that
route possible without an LLM.

Trivy reports no line number for language packages, so line is 0 and matching
keys on the package name instead.
"""

import pytest

from shipcheck.models import Severity, Source
from shipcheck.scanners.base import ScannerOutputError
from shipcheck.scanners.trivy import parse_trivy


@pytest.fixture
def deps(golden_dir):
    return (golden_dir / "trivy.vuln-deps.handwritten.json").read_bytes()


@pytest.fixture
def edges(golden_dir):
    return (golden_dir / "trivy.edge-cases.handwritten.json").read_bytes()


def test_each_vulnerability_becomes_a_finding(deps):
    assert len(parse_trivy(deps).findings) == 3


def test_fields_are_mapped(deps):
    jinja = next(f for f in parse_trivy(deps).findings if f["package"] == "Jinja2")
    assert jinja["source"] == Source.TRIVY
    assert jinja["rule"] == "CVE-2019-10906"
    assert jinja["advisory"] == "CVE-2019-10906"
    assert jinja["path"] == "requirements.txt"
    assert jinja["installed_version"] == "2.10"
    assert jinja["severity"] == Severity.HIGH


def test_the_bump_route_gets_the_fixed_versions(deps):
    jinja = next(f for f in parse_trivy(deps).findings if f["package"] == "Jinja2")
    assert jinja["fixed_versions"] == ["2.10.1"]


def test_a_comma_separated_fixed_range_is_split(deps):
    urllib = next(f for f in parse_trivy(deps).findings if f["package"] == "urllib3")
    assert urllib["fixed_versions"] == ["1.24.2", "1.25.2"]


def test_a_vulnerability_with_no_fix_has_an_empty_fixed_list(edges):
    nofix = next(f for f in parse_trivy(edges).findings if f["package"] == "nofix")
    assert nofix["fixed_versions"] == []


def test_the_snippet_identifies_the_pin(deps):
    jinja = next(f for f in parse_trivy(deps).findings if f["package"] == "Jinja2")
    assert jinja["snippet"] == "Jinja2==2.10"


def test_there_is_no_line_number_for_a_language_package(deps):
    assert all(f["line"] == 0 for f in parse_trivy(deps).findings)


def test_unknown_severity_becomes_info(edges):
    nofix = next(f for f in parse_trivy(edges).findings if f["package"] == "nofix")
    assert nofix["severity"] == Severity.INFO


def test_misconfigurations_are_ignored(edges):
    # Only Vulnerabilities feed the bump route. Trivy's misconfiguration and
    # secret scanning overlap other tools and are out of scope by design.
    assert all(f["path"] != "Dockerfile" for f in parse_trivy(edges).findings)


def test_a_result_with_no_vulnerabilities_key_is_skipped(edges):
    assert len(parse_trivy(edges).findings) == 1


def test_a_null_results_list_is_clean(golden_dir):
    raw = (golden_dir / "trivy.empty.handwritten.json").read_bytes()
    assert parse_trivy(raw).findings == ()


def test_malformed_json_raises_a_typed_error():
    with pytest.raises(ScannerOutputError, match="not valid JSON"):
        parse_trivy("{nope")


def test_output_without_a_results_key_raises():
    with pytest.raises(ScannerOutputError, match="Results"):
        parse_trivy('{"SchemaVersion": 2}')


def test_two_advisories_for_one_package_get_different_ids():
    raw = (
        '{"Results": [{"Target": "requirements.txt", "Vulnerabilities": ['
        '{"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1", '
        '"Severity": "HIGH"},'
        '{"VulnerabilityID": "CVE-2", "PkgName": "p", "InstalledVersion": "1", '
        '"Severity": "HIGH"}]}]}'
    )
    ids = {f["id"] for f in parse_trivy(raw).findings}
    assert len(ids) == 2


def test_parsing_is_deterministic(deps):
    assert parse_trivy(deps) == parse_trivy(deps)


def test_the_container_mount_point_is_stripped_from_targets():
    raw = (
        '{"Results": [{"Target": "/src/requirements.txt", "Vulnerabilities": ['
        '{"VulnerabilityID": "CVE-1", "PkgName": "p", "InstalledVersion": "1", '
        '"Severity": "HIGH"}]}]}'
    )
    found = parse_trivy(raw, mount_point="/src").findings[0]
    assert found["path"] == "requirements.txt"
