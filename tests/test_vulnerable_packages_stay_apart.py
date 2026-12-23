"""
Two vulnerable packages whose names look like a token are two findings.

The key that merges equal findings was made from the masked name, so one was lost.
"""
import interpret
from core import Finding, Severity, Confidence


def test_the_key_of_a_package_is_made_before_the_mask():
    found = [Finding(engine="sca", rule_id="GHSA-x", title="t", severity=Severity.HIGH,
                     confidence=Confidence.HIGH, file="package-lock.json", line=1,
                     category="VULNERABLE_DEPENDENCY",
                     snippet="xo" + f"xb-{name}@1.0") for name in ("abcdefghij", "abcdefghik")]
    assert found[0].snippet == found[1].snippet     # both are masked
    assert len(interpret.interpret(found)["active"]) == 2
