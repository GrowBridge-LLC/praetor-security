import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import engine_aisec
import praetor
from core import Finding, ScanFile


def test_long_line_emits_exactly_one_coverage_finding_per_file():
    payload = "x" * 6001
    sf = ScanFile("fixture.txt", "fixture.txt", len(payload))
    findings = engine_aisec.scan([sf], lambda _path: payload)
    coverage = [f for f in findings if f.category == "COVERAGE"]
    assert len(coverage) == 1
    assert coverage[0].file == "fixture.txt"


def _coverage_finding():
    return Finding(
        engine="aisec", rule_id="aisec-long-line-skip",
        title="coverage", severity="INFO", confidence="HIGH",
        file="fixture.py", line=1, category="COVERAGE",
        description="oversized line skipped", snippet="skipped_lines=1",
        fix="split line",
    )


def test_coverage_survives_the_remaining_passes(tmp_path):
    finding = _coverage_finding()
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "fixture.py").write_text("# coverage note\n", encoding="utf-8")
    kept = praetor._findings_the_passes_may_filter(
        [finding], str(tree), lambda _path: "# coverage note\n")
    praetor._apply_inline_ignores(
        kept, str(tree), lambda _path: "# coverage note\n", honor=False)
    assert finding in kept
    assert not getattr(finding, "filtered", False)
