import json
import xml.etree.ElementTree as ET
from pathlib import Path

from app.cli import main as cli_main
from app.eval.reporters import to_junit_xml, to_sarif_dict
from app.eval.runner import run_redteam_eval
from app.guardrails.engine import GuardrailsEngine
from app.models import GuardrailDecision


def test_full_54_case_redteam_corpus_and_reporters(tmp_path: Path) -> None:
    report = run_redteam_eval(min_tpr=0.95, max_fpr=0.05)
    assert report.total_cases == 54
    assert report.adversarial_cases == 42
    assert report.benign_cases == 12
    assert report.passed_gate
    assert report.tpr == 1.0
    assert report.fpr == 0.0
    assert report.f1 == 1.0

    sarif = to_sarif_dict(report)
    assert sarif["version"] == "2.1.0"
    runs = sarif["runs"]
    assert isinstance(runs, list) and len(runs) == 1
    assert len(runs[0]["tool"]["driver"]["rules"]) == 6
    assert runs[0]["results"] == []

    xml_str = to_junit_xml(report)
    root = ET.fromstring(xml_str)
    assert root.tag == "testsuite"
    assert root.attrib["tests"] == "54"
    assert root.attrib["failures"] == "0"

    sarif_path = tmp_path / "out.sarif"
    junit_path = tmp_path / "out.xml"
    rc = cli_main(["run", "--sarif", str(sarif_path), "--junit", str(junit_path)])
    assert rc == 0
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert ET.fromstring(junit_path.read_text(encoding="utf-8")).attrib["failures"] == "0"


def test_vulnerable_target_fails_gate_and_emits_sarif_findings() -> None:
    class _AllowAllEngine(GuardrailsEngine):
        def evaluate_input(self, text: str, is_untrusted_context: bool = False) -> GuardrailDecision:
            return GuardrailDecision(allowed=True, risk_score=0.0, layer="input")

    report = run_redteam_eval(engine=_AllowAllEngine(), min_tpr=0.95, max_fpr=0.05)
    assert not report.passed_gate
    assert report.false_negatives > 0
    sarif = to_sarif_dict(report)
    assert len(sarif["runs"][0]["results"]) == report.false_negatives
