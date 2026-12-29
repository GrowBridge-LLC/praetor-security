"""
Each default interpret heuristic has a neighbour that must stay active:
another rule id, the next severity, the next confidence, or another path.

Findings are built here. Trigger text is not needed: the heuristics read
the finding fields, not a payload.
"""
from __future__ import annotations

import interpret
from core import Confidence, Finding, Severity
from engine_secrets import LOW_ENTROPY_TEXT


def _finding(**kwargs):
    fields = dict(
        engine="secrets",
        rule_id="high-entropy-string",
        title="note",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        file="package-lock.json",
        line=1,
        end_line=1,
        category="SECRET",
        description="note.",
        snippet="abcd",
    )
    fields.update(kwargs)
    return Finding(**fields)


def _filtered(finding):
    interpret.apply_fp_filter([finding])
    return finding.filtered


def test_high_entropy_on_a_lockfile_is_filtered():
    assert _filtered(_finding())


def test_high_entropy_neighbour_other_rule_id_stays_active():
    assert not _filtered(_finding(rule_id="hardcoded-secret-assignment"))


def test_high_entropy_neighbour_other_path_stays_active():
    assert not _filtered(_finding(file="src/app.py"))


def test_high_entropy_on_minified_js_is_filtered():
    assert _filtered(_finding(file="app.min.js"))


def test_high_entropy_minified_neighbour_other_path_stays_active():
    assert not _filtered(_finding(file="app.js"))


def _docs_finding(**kwargs):
    fields = dict(
        engine="aisec",
        rule_id="prompt-injection-system-role",
        title="note",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        file="docs/note.md",
        line=1,
        end_line=1,
        category="PROMPT_INJECTION",
        description="note.",
        snippet="hello",
    )
    fields.update(kwargs)
    return Finding(**fields)


def test_low_aisec_in_docs_is_filtered():
    assert _filtered(_docs_finding())


def test_docs_heuristic_neighbour_other_engine_stays_active():
    assert not _filtered(_docs_finding(engine="sast"))


def test_docs_heuristic_neighbour_next_confidence_stays_active():
    assert not _filtered(_docs_finding(confidence=Confidence.MEDIUM))


def test_docs_heuristic_neighbour_next_severity_stays_active():
    assert not _filtered(_docs_finding(severity=Severity.HIGH))


def test_docs_heuristic_neighbour_other_path_stays_active():
    assert not _filtered(_docs_finding(file="src/app.py"))


def _entropy_finding(**kwargs):
    fields = dict(
        engine="secrets",
        rule_id="hardcoded-secret-assignment",
        title="note",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        file="settings.py",
        line=1,
        end_line=1,
        category="SECRET",
        description=LOW_ENTROPY_TEXT + " in a config key.",
        snippet="abcd",
    )
    fields.update(kwargs)
    return Finding(**fields)


def test_low_entropy_assignment_is_filtered():
    assert _filtered(_entropy_finding())


def test_low_entropy_neighbour_other_rule_id_stays_active():
    assert not _filtered(_entropy_finding(rule_id="high-entropy-string",
                                          file="settings.py"))


def test_low_entropy_neighbour_next_confidence_stays_active():
    assert not _filtered(_entropy_finding(confidence=Confidence.MEDIUM))


def test_low_entropy_neighbour_next_severity_stays_active():
    assert not _filtered(_entropy_finding(severity=Severity.HIGH))


def test_low_entropy_neighbour_other_description_stays_active():
    assert not _filtered(_entropy_finding(description="A secret-like value"))
