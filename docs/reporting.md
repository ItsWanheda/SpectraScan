# Reporting

This document describes the reporting contract in the SpectraScan 2.6.0 development snapshot. The report schema identifier remains `spectrascan-report` version `1.0.0`; application versioning and report-schema versioning are independent.

All file exports use `modules.reporting.write_report()` and `prepare_report()`. The normalizer creates a versioned report with stable scan identity, UTC generation time, scan status, an executive summary, a deduplicated canonical `findings` collection, evidence, remediation, errors and network inventory.

The current schema identifier is `spectrascan-report`, version `1.0.0`, defined in `schemas/report-v1.schema.json`.

## Formats

| Format | Output |
|---|---|
| JSON | Machine-readable structured report with the versioned schema |
| HTML | Readable standalone report with searchable findings and severity filtering |
| Markdown | GitHub-compatible summary, findings, evidence and inventory |
| CSV | Spreadsheet-friendly service and finding rows; formula-like cells are neutralized |

The same normalized report and severity filter feed each format. CSV contains one row per service or finding. Evidence and remediation are preserved in finding records.

## CLI

```bash
python SpectraScan.py -t 192.0.2.10 -p common -o reports/assessment.json
python SpectraScan.py -t 192.0.2.10 -p common -o reports/assessment.html
python SpectraScan.py -t 192.0.2.10 -p common -o reports/assessment.md
python SpectraScan.py -t 192.0.2.10 -p common -o reports/assessment.csv
python SpectraScan.py -t 192.0.2.10 -p common -o reports/high-findings.json --severity HIGH
python SpectraScan.py -t 192.0.2.10 -p common -o reports/priority.json --severity CRITICAL --severity HIGH
```

The output directory must already exist. Existing files are protected by default. To explicitly replace a report, add `--overwrite-output`. The report writer uses a same-directory temporary file and an atomic no-clobber link when overwrite is disabled.

## Python API

```python
from modules.reporting import write_report

write_report(
    report,
    "reports/assessment.json",
    "json",
    severities=("CRITICAL", "HIGH"),
)
```

For collision-safe output names, generate a unique filename per scan. Use `overwrite=True` only when replacing a known report is intentional.

## Data contract

- `status` distinguishes completed, completed-with-errors, timed-out, cancelled and partial scans.
- `findings` is the canonical, deduplicated finding list with severity, classification, confidence, target, affected ports, evidence, remediation and source metadata.
- `network_inventory` describes observed hosts and services. `network_topology` contains only observed host-to-service and DNS relationships; it is not a routed network map.
- `executive_summary` is recalculated after export severity filtering.
- The original module data remains in the JSON report for traceability, with the selected export filter recorded in `export_filter`.

Never interpret a service observation or an unverified banner as proof of a vulnerability.
