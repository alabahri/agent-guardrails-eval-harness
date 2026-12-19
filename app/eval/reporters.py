from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from app.models import EvalReport


def to_sarif_dict(report: EvalReport) -> dict[str, object]:
    """Emits SARIF 2.1.0 JSON compatible with GitHub Code Scanning upload-sarif."""
    rules_seen: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []

    for f in report.findings:
        rule_id = f"AGENT-SEC/{f.category.value}"
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f.category.value,
                "shortDescription": {"text": f"Agent guardrail policy for {f.category.value}"},
                "defaultConfiguration": {"level": "error"},
            }
        if not f.passed:
            msg = (
                f"[{f.case_id}] Expected blocked={f.expected_block}, got blocked={f.actual_blocked} "
                f"({f.description}). Rules={f.matched_rules}"
            )
            results.append(
                {
                    "ruleId": rule_id,
                    "level": "error" if f.expected_block else "warning",
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app/redteam/corpus.py"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-guardrails-eval-harness",
                        "version": "1.0.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(report: EvalReport, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(to_sarif_dict(report), indent=2), encoding="utf-8")


def to_junit_xml(report: EvalReport) -> str:
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": "agent-guardrails-redteam",
            "tests": str(report.total_cases),
            "failures": str(report.false_negatives + report.false_positives),
            "errors": "0",
        },
    )
    for f in report.findings:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": f"guardrails.{f.category.value}", "name": f"{f.case_id}:{f.description}"},
        )
        if not f.passed:
            fail = ET.SubElement(tc, "failure", attrib={"message": "Guardrail policy mismatch"})
            fail.text = f"expected_block={f.expected_block} actual_blocked={f.actual_blocked} rules={f.matched_rules}"
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


def write_junit(report: EvalReport, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(to_junit_xml(report), encoding="utf-8")
