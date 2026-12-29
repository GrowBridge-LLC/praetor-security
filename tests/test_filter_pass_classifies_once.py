"""
The git-hook matcher and the pass that decides which findings may be
filtered each classify or split a file one time, even when the file holds
many matches.

Counts come from monkeypatch, not from a clock.
"""
from __future__ import annotations

import engine_aisec
import lexctx
import praetor
from core import Confidence, Finding, Severity

_EVAL = "ev" + "al"


def test_git_hook_named_match_classifies_and_splits_once(monkeypatch):
    text = "".join("# " + _EVAL + "('" + str(i) + "')\n" for i in range(2000))
    classify_calls = []
    split_calls = []
    real_classify = lexctx.classify_lines
    real_split = engine_aisec.split_lines

    def classify(src, name):
        classify_calls.append(name)
        return real_classify(src, name)

    def split(src):
        split_calls.append(len(src))
        return real_split(src)

    monkeypatch.setattr(lexctx, "classify_lines", classify)
    monkeypatch.setattr(engine_aisec, "split_lines", split)
    hit = engine_aisec._git_hook_named_match(text, "update.py")
    assert hit is not None
    assert len(classify_calls) == 1, classify_calls
    assert len(split_calls) == 1, split_calls


def test_findings_the_passes_may_filter_splits_once(tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    tree.mkdir()
    body = "".join("# note " + str(i) + "\n" for i in range(2000))
    (tree / "run.py").write_text(body, encoding="utf-8")
    findings = [
        Finding(
            engine="aisec", rule_id="remote-code-pipe", title="remote-code-pipe",
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            file="run.py", line=(i % 2000) + 1, end_line=(i % 2000) + 1,
            category="EXFIL", description="note.", snippet="hello",
        )
        for i in range(2000)
    ]
    split_calls = []
    classify_calls = []
    real_split = praetor.core.split_lines
    real_classify = lexctx.classify_lines

    def split(src):
        split_calls.append(len(src))
        return real_split(src)

    def classify(src, name):
        classify_calls.append(name)
        return real_classify(src, name)

    monkeypatch.setattr(praetor.core, "split_lines", split)
    monkeypatch.setattr(lexctx, "classify_lines", classify)
    kept = praetor._findings_the_passes_may_filter(
        findings, str(tree), lambda p: body)
    assert len(kept) == 2000
    assert len(split_calls) == 1, split_calls
    assert classify_calls == []
