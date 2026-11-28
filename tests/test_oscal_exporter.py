"""Tests for OSCAL assessment-results and POA&M export."""

from pathlib import Path

import pytest

from vtx_vuln_triage.models import AssetCriticality, Priority
from vtx_vuln_triage.main import run_pipeline
from vtx_vuln_triage.reporting.oscal_exporter import (
    build_oscal_assessment_results,
    build_oscal_poam,
    export_oscal_assessment_results,
    export_oscal_poam,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_trivy.json"


def test_build_oscal_assessment_results_structure():
    decisions = run_pipeline(
        input_path=FIXTURE_PATH,
        output_path="/tmp/dummy.md",
        criticality=AssetCriticality.CDE,
        policy_path="config/pci_policy.yaml",
        offline=True,
    )
    assert len(decisions) >= 1

    doc = build_oscal_assessment_results(decisions, asset_id="test-asset")
    assert "assessment-results" in doc
    ar = doc["assessment-results"]
    assert "uuid" in ar
    assert "metadata" in ar
    assert ar["metadata"]["oscal-version"] == "1.1.2"
    assert "results" in ar
    assert len(ar["results"]) == 1
    result = ar["results"][0]
    assert "findings" in result
    assert "observations" in result
    assert "risks" in result
    assert len(result["findings"]) == len(decisions)
    assert len(result["observations"]) == len(decisions)
    assert len(result["risks"]) == len(decisions)

    # Priority mapping check
    first_risk = result["risks"][0]
    first_decision = decisions[0]
    expected_level = {
        Priority.P0: "critical",
        Priority.P1: "high",
        Priority.P2: "moderate",
        Priority.P3: "low",
    }[first_decision.priority]
    assert first_risk["risk-level"] == expected_level


def test_build_oscal_poam_structure():
    decisions = run_pipeline(
        input_path=FIXTURE_PATH,
        output_path="/tmp/dummy2.md",
        criticality=AssetCriticality.CDE,
        policy_path="config/pci_policy.yaml",
        offline=True,
    )
    doc = build_oscal_poam(decisions)
    assert "plan-of-action-and-milestones" in doc
    poam = doc["plan-of-action-and-milestones"]
    assert "uuid" in poam
    assert "poam-items" in poam
    assert len(poam["poam-items"]) == len(decisions)
    item = poam["poam-items"][0]
    assert "milestones" in item
    assert len(item["milestones"]) >= 1
    assert "scheduled-completion-date" in item["milestones"][0]


def test_export_oscal_files(tmp_path):
    decisions = run_pipeline(
        input_path=FIXTURE_PATH,
        output_path=tmp_path / "report.md",
        criticality=AssetCriticality.CDE,
        policy_path="config/pci_policy.yaml",
        offline=True,
    )

    ar_path = tmp_path / "assessment-results.json"
    poam_path = tmp_path / "poam.json"

    export_oscal_assessment_results(ar_path, decisions)
    export_oscal_poam(poam_path, decisions)

    assert ar_path.exists()
    assert poam_path.exists()
    ar_content = ar_path.read_text(encoding="utf-8")
    assert "assessment-results" in ar_content
    poam_content = poam_path.read_text(encoding="utf-8")
    assert "plan-of-action-and-milestones" in poam_content


def test_cli_oscal_flags(tmp_path, monkeypatch):
    """Smoke test that pipeline accepts oscal paths without error."""
    output_md = tmp_path / "out.md"
    oscal_path = tmp_path / "ar.json"
    poam_path = tmp_path / "poam.json"

    decisions = run_pipeline(
        input_path=FIXTURE_PATH,
        output_path=output_md,
        criticality=AssetCriticality.CDE,
        policy_path="config/pci_policy.yaml",
        offline=True,
        oscal_output_path=oscal_path,
        poam_output_path=poam_path,
    )
    assert len(decisions) >= 1
    assert oscal_path.exists()
    assert poam_path.exists()
