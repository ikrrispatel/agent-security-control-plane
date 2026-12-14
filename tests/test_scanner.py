from __future__ import annotations

from pathlib import Path

from controlplane.scanner import scan_path

ROOT = Path(__file__).parent / "fixtures"


def test_safe_fixture_has_no_findings() -> None:
    report = scan_path(ROOT / "safe")
    assert report.files_scanned == 2
    assert report.findings == ()


def test_unsafe_fixture_reports_structured_rules_and_locations() -> None:
    report = scan_path(ROOT / "unsafe")
    rule_ids = {finding.rule_id for finding in report.findings}
    assert {"ASCP-001", "ASCP-002", "ASCP-003", "ASCP-004", "ASCP-005", "ASCP-006"} <= rule_ids
    assert all(finding.location and finding.location.line >= 1 for finding in report.findings)
    assert all(finding.remediation and 0 <= finding.confidence <= 1 for finding in report.findings)


def test_malformed_configuration_fails_closed(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text('{"servers": [}', encoding="utf-8")
    report = scan_path(tmp_path)
    assert report.findings[0].rule_id == "ASCP-000"
    assert report.findings[0].severity.value == "high"


def test_secret_evidence_is_redacted() -> None:
    report = scan_path(ROOT / "unsafe" / "mcp.json")
    findings = [finding for finding in report.findings if finding.rule_id == "ASCP-004"]
    assert len(findings) == 1
    assert "example_placeholder_1234" not in findings[0].evidence
    assert "redacted:length=24" in findings[0].evidence
