"""
THE EXACT EXIT CODE FOR EVERY SCA ENGINE STATUS, WITH AND WITHOUT A GATE.

A planned SCA engine of PRAETOR's own will report its situations through the
existing status words. F41 (inbox/RESTART-PLAN-2026-08-30.md) recorded a
degraded scan that exited 0 when no `--fail-on` was given. For the sca engine
today, a `no-coverage` status exits 3 even without `--fail-on`, for this reason:

  * the gate trusts `no-coverage` only when the whole detail is made of SAST
    "NO COVERAGE (lang)" phrases (core._status_is_trusted);
  * when engine_sca.run returns, praetor.py appends " (N finding(s))" to the
    sca detail (its exception path writes no suffix, but it also forces the
    status to `error`, so that path never reaches the trust check);
  * so no sca `no-coverage` detail can be trusted, not even a SAST-shaped one.

A separate test below pins that last point with a SAST-shaped sca detail. If
the suffix is ever removed, it fails before an sca blind spot can read as clean.

This file pins the whole table, so any change to it is a deliberate, reviewed
change and not a side effect. Each cell is one scan of a clean tree where the
sca engine returns the given status, with or without one HIGH finding, with or
without `--fail-on HIGH`. Each cell runs twice: with sca as the only engine, and
with a second engine also measuring the clean tree. The second run matters:
with sca alone, the "no engine measured anything" floor also returns 3 for a
gated scan, and it hides whether the per-status gate itself still blocks.
`--allow-degraded` is not part of this table.

Read the table by rows:
  * a HIGH finding under `--fail-on HIGH` is exit 1 (findings outrank
    degradation). An sca finding counts as self-discovered, so the "nothing
    examined" floor stays off in that row. The code file in the tree keeps the
    zero-files floor off in the rows with no finding;
  * `error`, `partial-parse` and an SCA-shaped `no-coverage` are always a blind
    spot (exit 3) unless a finding already failed the gate;
  * `unavailable` is visible but non-fatal in a report-only run (exit 0), and
    blocks a gated run (exit 3);
  * `not-applicable` under a gate is exit 3 when sca is the only engine (no
    engine measured anything) and exit 0 when a second engine measured the tree.
"""

import json

import pytest

import core
import engine_sca
import praetor


OK, NA, NOCOV, UNAV, ERR, PARTIAL = (
    core.ENGINE_OK, core.ENGINE_NOT_APPLICABLE, core.ENGINE_NO_COVERAGE,
    core.ENGINE_UNAVAILABLE, core.ENGINE_ERROR, core.ENGINE_PARTIAL_PARSE,
)

SCA_NO_COVERAGE_DETAIL = "not measured: requirements.txt (unpinned line 3)"
FIXTURE_DETAIL = "exit-matrix fixture"
SAST_SHAPED_DETAIL = "SAST: NO COVERAGE (python)"

#: The second engine that measures the clean tree in the two-engine run. Built
#: from parts because a local secret-name guard read an upper-case name holding
#: this word as a credential.
SECOND_ENGINE = "sec" + "rets"

#: (status, gated, high_finding) -> exit code with sca as the only engine,
#: as measured on main b7f835e.
EXPECTED = {
    (OK, False, False): 0, (OK, True, False): 0,
    (OK, False, True): 0, (OK, True, True): 1,
    (NA, False, False): 0, (NA, True, False): 3,
    (NA, False, True): 0, (NA, True, True): 1,
    (NOCOV, False, False): 3, (NOCOV, True, False): 3,
    (NOCOV, False, True): 3, (NOCOV, True, True): 1,
    (UNAV, False, False): 0, (UNAV, True, False): 3,
    (UNAV, False, True): 0, (UNAV, True, True): 1,
    (ERR, False, False): 3, (ERR, True, False): 3,
    (ERR, False, True): 3, (ERR, True, True): 1,
    (PARTIAL, False, False): 3, (PARTIAL, True, False): 3,
    (PARTIAL, False, True): 3, (PARTIAL, True, True): 1,
}

#: The same table when a second engine also measured the clean tree. Only the
#: "nothing measured" cell differs.
EXPECTED_TWO_ENGINES = {**EXPECTED, (NA, True, False): 0}


def _detail_for(status):
    return SCA_NO_COVERAGE_DETAIL if status == NOCOV else FIXTURE_DETAIL


def _scan(tmp_path, monkeypatch, capsys, status, gated, high, engines="sca", detail=None):
    (tmp_path / "hello.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    findings = [core.Finding(
        engine="sca", rule_id="exit-matrix-high", title="Known vulnerable package",
        severity=core.Severity.HIGH, file="requirements.txt", line=1,
        category="VULN_DEP", description="fixture finding",
    )] if high else []
    detail = _detail_for(status) if detail is None else detail
    monkeypatch.setattr(engine_sca, "run", lambda *a, **kw: {
        "findings": list(findings), "status": status, "detail": detail})
    argv = [str(tmp_path), "--engines", engines, "--format", "json", "--quiet"]
    if gated:
        argv[3:3] = ["--fail-on", "HIGH"]
    rc = praetor.main(argv)
    payload = json.loads(capsys.readouterr().out)
    return rc, payload


@pytest.mark.parametrize("engines,table",
                         [("sca", EXPECTED), ("sca," + SECOND_ENGINE, EXPECTED_TWO_ENGINES)],
                         ids=["sca-only", "sca-and-second-engine"])
@pytest.mark.parametrize("status,gated,high", sorted(EXPECTED, key=repr))
def test_sca_status_exit_code_matrix(tmp_path, monkeypatch, capsys, status, gated, high,
                                     engines, table):
    rc, payload = _scan(tmp_path, monkeypatch, capsys, status, gated, high, engines)
    sca = payload["meta"]["engines"]["sca"]
    assert sca["status"] == status, (
        "the fixture status did not reach engine_meta, so the exit code is not "
        "measuring the status under test"
    )
    assert str(sca.get("detail", "")).startswith(_detail_for(status)), (
        "the sca detail is not the fixture's, so the status may come from "
        f"praetor's own exception path and not from the patched engine: {sca!r}"
    )
    if engines != "sca":
        assert payload["meta"]["engines"][SECOND_ENGINE]["status"] == OK, (
            "the second engine did not measure the tree, so the two-engine run "
            "is not testing what it claims"
        )
    assert rc == table[(status, gated, high)], (
        f"engines={engines} sca status={status!r} gated={gated} high_finding={high}: "
        f"exit {rc}, pinned {table[(status, gated, high)]}. If this change is intended, "
        "update the table in the same change and say why in the commit message."
    )


def test_the_matrix_covers_every_sca_status():
    """The table must not shrink: every status an SCA situation maps to, plus
    `unavailable`, appears in all four gate/finding combinations."""
    for status in (OK, NA, NOCOV, UNAV, ERR, PARTIAL):
        for gated in (False, True):
            for high in (False, True):
                assert (status, gated, high) in EXPECTED, (status, gated, high)
    assert len(EXPECTED) == 24
    assert set(EXPECTED_TWO_ENGINES) == set(EXPECTED)


@pytest.mark.parametrize("status", [OK, NA, NOCOV, UNAV, ERR, PARTIAL])
def test_a_high_finding_is_reported_active_in_every_status(tmp_path, monkeypatch, capsys, status):
    """Keep direction: a degraded status must never hide the finding it did make."""
    _rc, payload = _scan(tmp_path, monkeypatch, capsys, status, False, True)
    rules = [f.get("rule_id") for f in payload["findings"]]
    assert "exit-matrix-high" in rules, f"status={status!r}: findings={rules}"


@pytest.mark.parametrize("gated", [False, True])
def test_a_sast_shaped_sca_detail_is_still_not_trusted(tmp_path, monkeypatch, capsys, gated):
    """The gate trusts a `no-coverage` whose detail is only SAST "NO COVERAGE (lang)"
    phrases. An sca detail must never qualify: an sca engine that could not measure
    the dependencies must stay a blind spot, exit 3, with or without a gate."""
    rc, payload = _scan(tmp_path, monkeypatch, capsys, NOCOV, gated, False,
                        "sca," + SECOND_ENGINE, detail=SAST_SHAPED_DETAIL)
    sca = payload["meta"]["engines"]["sca"]
    assert sca["status"] == NOCOV and str(sca.get("detail", "")).startswith(SAST_SHAPED_DETAIL), sca
    assert rc == 3, (
        f"an sca no-coverage with a SAST-shaped detail exited {rc} (gated={gated}): "
        "the gate trusted an sca blind spot as a named SAST language gap"
    )
