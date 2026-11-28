"""OSCAL assessment-results and POA&M exporter for vulnerability triage decisions."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from vtx_vuln_triage.models import Priority, TriageDecision


def _priority_to_risk_level(priority: Priority) -> str:
    mapping = {
        Priority.P0: "critical",
        Priority.P1: "high",
        Priority.P2: "moderate",
        Priority.P3: "low",
    }
    return mapping.get(priority, "moderate")


def _generate_uuid(namespace: str, name: str) -> str:
    """Deterministic UUID for stable OSCAL identifiers."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"vtx-vuln-triage-ai:{namespace}:{name}"))


def build_oscal_assessment_results(
    decisions: list[TriageDecision],
    assessment_title: str = "VTX Vulnerability Triage Assessment",
    asset_id: Optional[str] = None,
) -> dict[str, Any]:
    """Build a minimal valid OSCAL assessment-results document from triage decisions."""
    now = datetime.now(timezone.utc).isoformat()
    assessment_uuid = _generate_uuid("assessment", assessment_title)

    findings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    risks: list[dict[str, Any]] = []

    for idx, decision in enumerate(decisions):
        v = decision.vulnerability
        finding_uuid = _generate_uuid("finding", f"{v.cve_id}-{idx}")
        observation_uuid = _generate_uuid("observation", f"{v.cve_id}-{idx}")
        risk_uuid = _generate_uuid("risk", f"{v.cve_id}-{decision.priority.value}-{idx}")

        risk_level = _priority_to_risk_level(decision.priority)
        description = "; ".join(decision.rationale) if decision.rationale else "No rationale provided."

        observations.append({
            "uuid": observation_uuid,
            "title": f"Vulnerability observation: {v.cve_id}",
            "description": description,
            "methods": ["TEST"],
            "collected": now,
            "subjects": [{"type": "component", "title": asset_id or v.target or "unassigned-asset"}],
            "relevant-evidence": [
                {
                    "description": f"Scanner: {v.source_scanner}, CVSS: {v.cvss_score}, EPSS: {v.epss_score}, KEV: {v.in_cisa_kev}",
                    "href": f"#evidence-{v.cve_id}",
                }
            ],
        })

        findings.append({
            "uuid": finding_uuid,
            "title": f"{decision.priority.value}: {v.cve_id} on {v.package_name}",
            "description": description,
            "target": {"type": "objective-id", "id-ref": "pci-dss-6.3.3"},
            "related-observations": [{"observation-uuid": observation_uuid}],
            "related-risks": [{"risk-uuid": risk_uuid}],
        })

        risks.append({
            "uuid": risk_uuid,
            "title": f"Risk from {v.cve_id} ({decision.priority.value})",
            "description": f"Priority {decision.priority.value} (SLA {decision.sla_days} days). Due: {decision.sla_due_at.isoformat() if decision.sla_due_at else 'N/A'}",
            "status": "open",
            "risk-level": risk_level,
            "related-observations": [{"observation-uuid": observation_uuid}],
        })

    return {
        "assessment-results": {
            "uuid": assessment_uuid,
            "metadata": {
                "title": assessment_title,
                "last-modified": now,
                "version": "1.0",
                "oscal-version": "1.1.2",
                "roles": [{"id": "assessor", "title": "VTX Vulnerability Triage Pipeline"}],
                "parties": [{"uuid": _generate_uuid("party", "vtx"), "type": "organization", "name": "Vórtex AI"}],
            },
            "import-ap": {"href": "#local-assessment-plan"},
            "results": [
                {
                    "uuid": _generate_uuid("result", assessment_title),
                    "title": "Vulnerability Triage Results",
                    "description": f"Automated triage of {len(decisions)} findings using PCI-DSS aligned policy engine.",
                    "start": now,
                    "end": now,
                    "findings": findings,
                    "observations": observations,
                    "risks": risks,
                }
            ],
        }
    }


def build_oscal_poam(
    decisions: list[TriageDecision],
    poam_title: str = "VTX Vulnerability POA&M",
) -> dict[str, Any]:
    """Build a minimal OSCAL plan-of-action-and-milestones from triage decisions."""
    now = datetime.now(timezone.utc).isoformat()
    poam_uuid = _generate_uuid("poam", poam_title)

    poam_items: list[dict[str, Any]] = []
    for idx, decision in enumerate(decisions):
        v = decision.vulnerability
        item_uuid = _generate_uuid("poam-item", f"{v.cve_id}-{idx}")
        due = decision.sla_due_at.isoformat() if decision.sla_due_at else now

        poam_items.append({
            "uuid": item_uuid,
            "title": f"Remediate {v.cve_id} ({decision.priority.value})",
            "description": "; ".join(decision.rationale) if decision.rationale else f"Address {v.cve_id}",
            "related-findings": [{"finding-uuid": _generate_uuid("finding", f"{v.cve_id}-{idx}")} ],
            "milestones": [
                {
                    "uuid": _generate_uuid("milestone", f"{v.cve_id}-{idx}"),
                    "title": f"Remediate by SLA ({decision.sla_days} days)",
                    "scheduled-completion-date": due,
                }
            ],
        })

    return {
        "plan-of-action-and-milestones": {
            "uuid": poam_uuid,
            "metadata": {
                "title": poam_title,
                "last-modified": now,
                "version": "1.0",
                "oscal-version": "1.1.2",
            },
            "poam-items": poam_items,
        }
    }


def export_oscal_assessment_results(
    output_path: str | Path,
    decisions: list[TriageDecision],
    assessment_title: str = "VTX Vulnerability Triage Assessment",
    asset_id: Optional[str] = None,
) -> dict[str, Any]:
    """Write OSCAL assessment-results JSON to disk."""
    doc = build_oscal_assessment_results(decisions, assessment_title, asset_id)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


def export_oscal_poam(
    output_path: str | Path,
    decisions: list[TriageDecision],
    poam_title: str = "VTX Vulnerability POA&M",
) -> dict[str, Any]:
    """Write OSCAL POA&M JSON to disk."""
    doc = build_oscal_poam(decisions, poam_title)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc
