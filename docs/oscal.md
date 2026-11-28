# OSCAL Export

The pipeline can generate minimal OSCAL (Open Security Controls Assessment Language) artifacts from triage decisions:

- **assessment-results**: findings, observations and risks derived from the deterministic policy engine.
- **plan-of-action-and-milestones (POA&M)**: remediation items with SLA-based milestones.

## Usage

```bash
python -m vtx_vuln_triage.main \
  --input tests/fixtures/sample_trivy.json \
  --output data/reports/triage.md \
  --oscal-out data/reports/assessment-results.json \
  --poam-out data/reports/poam.json \
  --offline
```

## Mapping

| Triage field | OSCAL concept |
|--------------|---------------|
| `Priority` (P0–P3) | `risk.risk-level` (critical/high/moderate/low) |
| `sla_due_at` | POA&M milestone `scheduled-completion-date` |
| `rationale` | observation/finding description |
| `asset_id` / `target` | subject / component |
| KEV / EPSS / CVSS | evidence description |

## Validation

The generated JSON follows a practical subset of OSCAL 1.1.2 `assessment-results` and `plan-of-action-and-milestones`. It is suitable for further processing by GRC tools or full OSCAL validators.

## Example

After running the command above, inspect `data/reports/assessment-results.json`. Each finding is linked to an observation and a risk whose level reflects the PCI-aligned priority.
