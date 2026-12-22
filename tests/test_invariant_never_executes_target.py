"""
INVARIANT 1 -- PRAETOR NEVER EXECUTES THE CODE IT SCANS.

This invariant was briefly FALSE: the SCA/pip-audit path resolved an
attacker-controlled requirements.txt, built source distributions, and executed
setup.py / PEP517 backends -- arbitrary code execution. It was fixed by passing
`--disable-pip`, which removes pip's resolve-and-build step entirely.

The fix is one string in one argv list. Nothing in this repo guarded it until
this file existed: deleting `--disable-pip` restored the RCE and broke no test.

These tests assert the invariant BEHAVIOURALLY -- they capture the argv PRAETOR
would hand to the subprocess, without executing anything -- so they fail when the
flag stops reaching the command line, not merely when a comment changes.

Every new SCA backend widens this surface. Add a test here when you add one.
"""

import os
import pathlib
import re
import subprocess
import contextlib
import io
import json

import engine_sca
import engine_sast
import core
import praetor
import report


class _FakeCompleted:
    """Stands in for subprocess.CompletedProcess. Empty result set, clean exit."""

    returncode = 0
    stdout = '{"dependencies": []}'
    stderr = ""


def _capture_argv(monkeypatch, tool):
    """Route `tool` through a fake exec and record every argv it is called with."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return _FakeCompleted()

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(
        engine_sca.shutil, "which", lambda name: os.path.abspath(f"/usr/bin/{name}") if name == tool else None
    )
    return calls


def test_pip_audit_argv_carries_disable_pip(tmp_path, monkeypatch):
    """The load-bearing flag must reach the actual command line, not just the docstring."""
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.31.0\n", encoding="utf-8")

    calls = _capture_argv(monkeypatch, "pip-audit")
    engine_sca._run_pip_audit([str(req)], str(tmp_path))

    assert calls, "pip-audit was never invoked -- test is vacuous, fix the fixture"
    argv = calls[0]
    assert "--disable-pip" in argv, (
        "RCE REGRESSION: pip-audit invoked WITHOUT --disable-pip. pip will resolve and "
        "BUILD the target's requirements, executing attacker-controlled setup.py / PEP517 "
        f"backends. argv was: {argv}"
    )


def test_pip_audit_never_retries_in_a_resolving_mode(tmp_path, monkeypatch):
    """
    An unauditable requirements file must ERROR, never fall back to a mode that resolves.

    The fallback is the tempting fix when --disable-pip refuses unpinned requirements --
    and it is exactly the RCE. Every invocation must carry the flag, not just the first.
    """
    req = tmp_path / "requirements.txt"
    req.write_text("requests\n", encoding="utf-8")  # unpinned: unauditable with --disable-pip

    calls = []

    def failing_run(cmd, **kwargs):
        calls.append(list(cmd))
        r = _FakeCompleted()
        r.returncode = 1
        r.stdout = ""  # no parseable output -> engine records an ERROR
        r.stderr = "requirements must be pinned"
        return r

    monkeypatch.setattr(subprocess, "run", failing_run)
    monkeypatch.setattr(
        engine_sca.shutil, "which", lambda name: os.path.abspath("/usr/bin/pip-audit") if name == "pip-audit" else None
    )

    result = engine_sca._run_pip_audit([str(req)], str(tmp_path))

    assert calls, "pip-audit was never invoked -- test is vacuous, fix the fixture"
    for argv in calls:
        assert "--disable-pip" in argv, (
            f"RCE REGRESSION: a retry dropped --disable-pip. argv was: {argv}"
        )
    assert result["status"] == "error", (
        "An unauditable requirements file was laundered into a non-error result; "
        "a clean-looking 0 findings here is the dangerous outcome."
    )


def test_npm_audit_pins_the_registry_on_the_command_line(tmp_path, monkeypatch):
    """
    A target-controlled .npmrc must not be able to redirect the audit request.

    The dependency list travels with that request, so a redirect leaks it to an
    attacker host. CLI config outranks a project .npmrc -- only if it is actually passed.
    """
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")

    calls = _capture_argv(monkeypatch, "npm")
    engine_sca._run_npm_audit([str(tmp_path / "package-lock.json")], str(tmp_path))

    assert calls, "npm audit was never invoked -- test is vacuous, fix the fixture"
    argv = calls[0]
    assert "--registry" in argv, f"npm audit invoked without a pinned registry: {argv}"
    assert "https://registry.npmjs.org/" in argv, f"registry not pinned to npmjs: {argv}"


# --------------------------------------------------------------------------- #
# THE SAST PATH -- OWED SINCE 36c00af AND NOT WRITTEN UNTIL NOW
#
# That commit added three subprocess call sites to the SAST engine (a docker
# daemon probe, a `--version` probe, a WSL `command -v`) plus the semgrep run
# itself, and added nothing here. The file's own header says "every new SCA
# backend widens this surface" -- which is narrower than the invariant, and the
# narrowness is why four new call sites arrived unguarded.
#
# 🔴 The SAST surface is a DIFFERENT shape from SCA's. SCA's danger was a tool
# BUILDING the target. SAST's dangers are: a container given write access to the
# target, and target-derived text reaching a SHELL. Both are asserted here.
# --------------------------------------------------------------------------- #

import core as _core
import engine_sast


def _capture_sast_argv(monkeypatch, mode):
    """Pin a runtime and record every argv the SAST engine would execute."""
    calls = []

    def fake_run_tool(cmd, **kwargs):
        calls.append((list(cmd), kwargs))

        class _R:
            returncode = 0
            stdout = '{"results": [], "paths": {"scanned": ["a.py"]}}'
            stderr = ""

        return _R()

    monkeypatch.setattr(engine_sast, "detect_runtime", lambda *a, **kw: {
        "mode": mode, "prefix": ["semgrep"] if mode != "docker" else ["docker"],
        "available": True, "detail": "test", "version": "test"})
    monkeypatch.setattr(_core, "run_tool", fake_run_tool)
    return calls


def test_sast_argv_carries_disable_nosem(monkeypatch, tmp_path):
    """Semgrep must report nosemgrep lines so PRAETOR can filter them with reasons."""
    calls = _capture_sast_argv(monkeypatch, "native")
    (tmp_path / "a.py").write_text("subprocess.call(cmd)\n", encoding="utf-8")
    engine_sast.run(str(tmp_path), bundled_rules="", use_registry=False,
                    extra_configs=["p/ci"], enumerated_code_files=1)
    assert calls and "--disable-nosem" in calls[-1][0]


def test_sast_retry_removes_only_rejected_nosem_flag(monkeypatch, tmp_path):
    """An old Semgrep retry must drop exactly the flag it rejected."""
    calls = []

    def fake_run_tool(cmd, **kwargs):
        calls.append(list(cmd))

        class _R:
            stderr = "unknown option --disable-nosem"
            returncode = 2
            stdout = ""

        if "--disable-nosem" not in cmd:
            _R.returncode = 0
            _R.stderr = ""
            _R.stdout = '{"results": [], "paths": {"scanned": ["a.py"]}}'
        return _R()

    monkeypatch.setattr(engine_sast, "detect_runtime", lambda *a, **kw: {
        "mode": "native", "prefix": ["semgrep"], "available": True,
        "detail": "test", "version": "test"})
    monkeypatch.setattr(_core, "run_tool", fake_run_tool)
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    result = engine_sast.run(str(tmp_path), bundled_rules="", use_registry=False,
                             extra_configs=["p/ci"], enumerated_code_files=1)
    assert len(calls) == 2, calls
    assert "--disable-nosem" in calls[0]
    assert "--disable-nosem" not in calls[1]
    assert "--x-ignore-semgrepignore-files" in calls[1]
    assert "rejected --disable-nosem" in result["detail"]


def test_nosemgrep_outcome_is_filtered_with_reason_and_without_marker_active(monkeypatch, tmp_path):
    """Pin the composed outcome, not only the Semgrep argv mechanism."""
    calls = []

    def fake_sast_run(*args, **kwargs):
        calls.append(1)
        return {
            "status": "ok",
            "detail": "fixture",
            "runtime": "test",
            "findings": [core.Finding(
                engine="sast", rule_id="praetor-py-subprocess-shell-true",
                title="shell=True", severity=core.Severity.HIGH,
                file="fixture.py", line=1, category="INJECTION", cwe="CWE-78",
            )],
        }

    monkeypatch.setattr(engine_sast, "language_coverage", lambda *a, **kw: {
        "detected": frozenset({"python"}),
        "covered": frozenset({"python"}),
        "uncovered": frozenset(),
        "eligible_files": 1,
        "pinned": frozenset({"python"}),
        "sources": {"python": [{"source": "pinned rules", "count": 1}]},
        "unresolved": (),
        "ignored_target_configs": (),
        "resolved_optional": (),
        "rules_loaded": True,
    })
    monkeypatch.setattr(engine_sast, "run", fake_sast_run)

    def scan(source):
        (tmp_path / "fixture.py").write_text(source, encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = praetor.main([
                str(tmp_path), "--format", "json", "--quiet", "--engines", "sast",
                "--fail-on", "HIGH", "--no-registry", "--honor-inline-ignores",
            ])
        return rc, json.loads(out.getvalue())

    filtered_rc, filtered_doc = scan("subprocess.call(cmd, shell=True)  # nosemgrep\n")
    assert filtered_rc == 0
    assert filtered_doc["findings"] == []
    assert len(filtered_doc["filtered"]) == 1
    assert filtered_doc["filtered"][0]["filter_reason"] == (
        "suppressed by inline ignore marker on the flagged line"
    )

    active_rc, active_doc = scan("subprocess.call(cmd, shell=True)\n")
    assert active_rc == 1
    assert len(active_doc["findings"]) == 1
    assert active_doc["findings"][0]["rule_id"] == "praetor-py-subprocess-shell-true"
    assert not active_doc["filtered"]
    assert len(calls) == 2


def test_the_docker_runtime_mounts_the_target_read_only(tmp_path):
    """A container with write access to the target could modify what it scans.

    PRAETOR reads; it does not touch. The `:ro` suffix is the whole guarantee,
    and like `--disable-pip` it is one string in one argv list.
    """
    import pytest
    calls = []

    def fake_run_tool(cmd, **kwargs):
        calls.append(list(cmd))

        class _R:
            returncode = 0
            stdout = '{"results": [], "paths": {"scanned": ["a.py"]}}'
            stderr = ""
        return _R()

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(engine_sast, "detect_runtime", lambda *a, **kw: {
            "mode": "docker", "prefix": ["docker"], "available": True,
            "detail": "test", "version": "test"})
        mp.setattr(_core, "run_tool", fake_run_tool)
        (tmp_path / "a.py").write_text("x = 1" + chr(10), encoding="utf-8")
        engine_sast.run(str(tmp_path), bundled_rules="", use_registry=False,
                        extra_configs=["p/ci"], enumerated_code_files=1)

    assert calls, "premise: the docker path must have been exercised"
    mounts = [a for argv in calls for i, a in enumerate(argv)
              if i and argv[i - 1] == "-v"]
    assert mounts, f"expected a -v mount in {calls[0]}"
    for m in mounts:
        assert m.endswith(":ro"), (
            f"every docker mount must be read-only; {m!r} is writable. A container "
            f"that can write to the target is PRAETOR modifying what it scans."
        )


def test_the_runtime_probes_never_receive_the_target_at_all(monkeypatch):
    """🔴 THE PROBE CALL SITES, which the test below CANNOT see.

    `_capture_sast_argv` monkeypatches `detect_runtime`, so the three probe
    invocations 36c00af added (docker daemon, `--version`, WSL `command -v`) never
    run under it. A test named "no SAST invocation reaches a shell" that observes
    one of four invocations is the coverage-claim defect this repo keeps hitting,
    so the probes get their own test that does NOT stub them out.

    The strongest available property is structural: `detect_runtime` is not
    given the target, so no probe argv can contain target-derived text however it
    is later edited. Asserting the signature makes that load-bearing rather than
    incidental -- adding a target parameter reddens this.
    """
    import inspect
    params = list(inspect.signature(engine_sast.detect_runtime).parameters)
    assert "target" not in params and "path" not in params, (
        f"detect_runtime must never receive the scanned path; got {params}. The "
        f"probes run a SHELL (`bash -lc`), so target text reaching them is "
        f"command injection from the tree PRAETOR was asked to read."
    )

    calls = []

    def fake_run_tool(cmd, **kwargs):
        calls.append((list(cmd), kwargs))

        class _R:
            returncode = 1
            stdout = ""
            stderr = ""
        return _R()

    # 🔴 STUB `which` TOO, or this test is HOST-DEPENDENT. Every probe sits behind
    # `shutil.which(...)`, so on a machine with no semgrep/wsl/docker -- i.e. every
    # CI runner, since the invariants job installs no tools -- detect_runtime makes
    # ZERO calls and the arming assertion below fails. Found by an independent
    # reviewer before this ever ran in CI; the suite is green locally only because
    # this box happens to have wsl.
    monkeypatch.setattr(engine_sast.shutil, "which", lambda name: os.path.abspath("/usr/bin/" + name))
    monkeypatch.setattr(_core, "run_tool", fake_run_tool)
    for prefer in ("native", "wsl", "docker", "auto"):
        try:
            engine_sast.detect_runtime(prefer, "Ubuntu")
        except Exception:
            pass
    assert calls, "premise: at least one probe must have been attempted"
    for argv, kwargs in calls:
        assert kwargs.get("shell") in (None, False), f"probe used a shell: {argv}"


def test_no_sast_invocation_ever_reaches_a_shell(tmp_path, monkeypatch):
    """`shell=True` would make every argv element target-influenced text.

    The WSL branch runs `bash -lc <string>`, which IS a shell -- so the rule is
    not "never name a shell" but "never let anything derived from the TARGET into
    one".

    ⚠️ SCOPE, stated because the name overreaches: this stubs
    `detect_runtime`, so it observes the semgrep RUN invocation only. The probe
    call sites are covered by the test above, which does not stub them.
    """
    (tmp_path / "a.py").write_text("x = 1" + chr(10), encoding="utf-8")
    for mode in ("native", "wsl", "docker"):
        calls = _capture_sast_argv(monkeypatch, mode)
        engine_sast.run(str(tmp_path), bundled_rules="", use_registry=False,
                        extra_configs=["p/ci"], enumerated_code_files=1)
        for argv, kwargs in calls:
            assert kwargs.get("shell") in (None, False), (
                f"{mode}: shell=True makes the target's own path a shell word: {argv}"
            )
            for i, a in enumerate(argv):
                if a == "-lc":
                    shell_word = argv[i + 1]
                    assert str(tmp_path) not in shell_word, (
                        f"{mode}: the target reached a shell string: {shell_word!r}"
                    )


def test_the_target_is_passed_as_data_never_as_a_program(tmp_path, monkeypatch):
    """The target path may appear as an ARGUMENT; it must never be argv[0].

    argv[0] is the thing that gets executed. If a path under the scanned tree
    ever became argv[0], PRAETOR would be running the code it was asked to read.
    """
    (tmp_path / "a.py").write_text("x = 1" + chr(10), encoding="utf-8")
    target = str(tmp_path)
    for mode in ("native", "wsl", "docker"):
        calls = _capture_sast_argv(monkeypatch, mode)
        engine_sast.run(target, bundled_rules="", use_registry=False,
                        extra_configs=["p/ci"], enumerated_code_files=1)
        for argv, _ in calls:
            assert argv, "empty argv"
            assert target not in argv[0], (
                f"{mode}: argv[0]={argv[0]!r} lies inside the scanned tree -- that "
                f"is executing the target, not reading it"
            )


def test_coverage_resolution_never_exposes_target_as_a_config_source(
        tmp_path, monkeypatch):
    """INV-1 covers metadata probes and dump-config as well as the scan path."""
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    bundled = trusted / "rules.yaml"
    bundled.write_text(
        "rules:\n  - id: pinned-python\n    languages: [python]\n"
        "    severity: WARNING\n    message: pinned\n    pattern: eval(...)\n",
        encoding="ascii",
    )
    # Keep the target beside the pinned file: mounting the config's parent would
    # expose the scanned tree even though the config file itself is trusted.
    target = trusted / "target"
    target.mkdir()
    target_config = target / "target-owned.yaml"
    target_config.write_text(
        "rules:\n  - id: target-bash\n    languages: [bash]\n"
        "    severity: WARNING\n    message: target\n    pattern: echo ...\n",
        encoding="ascii",
    )
    dump = (
        'config = Valid { rules =\n  [{ Rule.id = ("fixture", _);\n'
        '  message = "fixture"; severity = `Warning; '
        'target_selector = (Some [Python]);\n'
        '  target_analyzer = (Analyzer.AnalyzerType.L (Python, []));\n'
        '  options = None; fix = None; fix_regexp = None; paths = None;\n'
        '  metadata = None; }];\n  invalid_rules = [];\n}\n'
    )

    for mode in ("native", "wsl", "docker"):
        calls = []

        def fake_run_tool(cmd, **kwargs):
            calls.append((list(cmd), kwargs))

            class _R:
                returncode = 0
                stdout = (
                    "/trusted/semgrep-core\n" if "--dump-engine-path" in cmd else
                    "Language to supported file extension mappings:\npython->.py\n"
                    if "-dump_extensions" in cmd else dump
                )
                stderr = ""
            return _R()

        prefix = ["semgrep"] if mode == "native" else (
            ["wsl", "-d", "Ubuntu", "semgrep"] if mode == "wsl" else ["docker"]
        )
        monkeypatch.setattr(engine_sast, "detect_runtime", lambda *a, **kw: {
            "mode": mode, "prefix": prefix, "available": True,
            "detail": "test", "version": "test",
        })
        monkeypatch.setattr(_core, "run_tool", fake_run_tool)

        coverage = engine_sast.language_coverage(
            ["app.py"], str(bundled), target=str(target),
            extra_configs=[str(target_config), str(target)], use_registry=False,
        )

        assert coverage["covered"] == frozenset({"python"})
        assert len(calls) == 3, calls
        assert "--dump-engine-path" in calls[0][0]
        assert "-dump_extensions" in calls[1][0]
        assert "dump-config" in calls[2][0]
        for index, (argv, kwargs) in enumerate(calls):
            assert kwargs.get("shell") in (None, False)
            assert kwargs.get("cwd") != str(target)
            assert all(str(target) not in arg for arg in argv), argv
            if mode == "docker":
                mounts = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-v"]
                _source, config_target, binding = engine_sast._docker_local_config_mount(
                    str(bundled)
                )
                assert mounts == ([binding] if index == 2 else [])
                if index == 2:
                    assert config_target in argv


def test_file_selection_never_follows_a_symlinked_file(tmp_path, monkeypatch):
    source = tmp_path / "linked.py"
    source.write_text("TOKEN = 'host data'\n", encoding="utf-8")
    real_islink = _core.os.path.islink
    source_abs = os.path.abspath(source)
    monkeypatch.setattr(
        _core.os.path, "islink",
        lambda path: os.path.abspath(path) == source_abs or real_islink(path),
    )
    assert _core.walk_files(str(source)) == []
    assert _core.walk_files(str(tmp_path)) == []


def test_file_selection_keeps_ordinary_files_and_nul_observation_reaches_report(tmp_path):
    source = tmp_path / "ordinary.py"
    source.write_bytes(b"TOKEN = 1\x00\n")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "other.py").write_text("value = 2\n", encoding="utf-8")
    selected = _core.walk_files(str(tmp_path))
    assert {item.relpath for item in selected} == {"ordinary.py", "nested/other.py"}
    assert next(item for item in selected if item.relpath == "ordinary.py").contains_nul
    rendered = report.render_text(
        {"active": [], "filtered": [], "summary": {}, "total_active": 0,
         "total_filtered": 0},
        {"target": "t", "timestamp": "now", "version": "x", "file_count": 2,
         "nul_text_file_count": 1, "engines": {}},
    )
    assert "NUL-bearing text files: 1" in rendered


# --------------------------------------------------------------------------- #
# The invariant broke through the INVOCATION SURFACE, not through an engine
# --------------------------------------------------------------------------- #

_SCRIPTS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")


def _plant_a_module_shadow(tmp_path, module_name, marker):
    """A benign stand-in for a hostile module: it records that it ran."""
    (tmp_path / f"{module_name}.py").write_text(
        "import pathlib\n"
        f"pathlib.Path({marker!r}).write_text('ran', encoding='utf-8')\n",
        encoding="utf-8")
    (tmp_path / "ordinary.py").write_text("x = 1\n", encoding="utf-8")


def _run_dash_m(tmp_path):
    """`python -m praetor .` FROM INSIDE the target, the way a user would.

    `-m` is reproduced through PYTHONPATH rather than a real install: `-m` puts
    the working directory first on `sys.path` either way, which is the whole
    mechanism. Measured to reproduce the break identically to an installed copy.
    """
    env = dict(os.environ, PYTHONPATH=_SCRIPTS)
    return subprocess.run(
        [_sys_executable(), "-m", "praetor", ".", "--engines", "aisec",
         "--no-registry", "--format", "json", "--quiet"],
        cwd=str(tmp_path), env=env, capture_output=True)


def _sys_executable():
    import sys
    return sys.executable


def test_running_as_a_module_does_not_import_the_targets_code(tmp_path):
    """🔴 THE INVARIANT, BROKEN THROUGH `python -m praetor`.

    PRAETOR installs as FIFTEEN FLAT TOP-LEVEL MODULES -- `core`, `interpret`,
    `taint`, every `engine_*`. `python -m <name>` puts the working directory
    first on `sys.path`. So:

        cd <a repository you were asked to vet>
        python -m praetor .

    made PRAETOR's own `import core` resolve to the TARGET's `core.py` and run
    it. Measured on an installed copy: the planted file wrote its marker and the
    scan produced no output at all.

    ⚠️ AND THE EXIT CODE HID IT -- that run returned 1, the same code as "found
    findings at or above --fail-on". A CI gate reading `$?` could not tell a real
    HIGH finding from "the scanner never ran and your target's code did". This
    repository has recorded that shape before under a different cause.

    ⚠️ NOT FOUND BY A TEST. Found by an agent whose brief was to break this
    module. Every test in this file passed throughout.
    """
    marker = "EXECUTED-core-shadow.marker"
    _plant_a_module_shadow(tmp_path, "core", marker)
    proc = _run_dash_m(tmp_path)
    assert not (tmp_path / marker).exists(), (
        "PRAETOR imported and EXECUTED a module from the tree it was scanning")
    # The control: without real output this would pass on a scan that never ran.
    assert proc.stdout, f"the scan produced nothing: {proc.stderr[-400:]!r}"
    json.loads(proc.stdout.decode("utf-8", "replace"))


def _installed_module_names():
    """The flat top-level modules PRAETOR installs, read from pyproject.

    🔴 READ, NOT LISTED. The first version of this test hand-typed ten names
    while `pyproject.toml` declared fifteen, so `engine_sast`, `engine_sca` and
    `engine_model` were never covered -- by a test whose own docstring said it
    asserted "the class". An enumeration described as a class is the exact shape
    this file warns about two lines below.
    """
    text = (pathlib.Path(_SCRIPTS).parent / "pyproject.toml").read_text(encoding="utf-8")
    block = text.split("py-modules", 1)[1].split("]", 1)[0]
    return re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"', block)


def test_every_installed_module_name_is_covered_not_just_core(tmp_path):
    """⚠️ "I HANDLED THE CASE THE AUDITOR DEMONSTRATED" IS THE NARROWEST
    POSSIBLE SCOPE, and this repository has been caught by exactly that shape
    before -- a guard written from one finding, filtering the one spelling that
    finding used. `core` was the demonstrated shadow. Every flat module PRAETOR
    installs is shadowable the same way, so assert the class."""
    names = _installed_module_names()
    assert len(names) >= 15, f"expected every installed module, got {names}"
    for name in names:
        if name == "praetor":
            continue  # shadowing the entry point pre-empts `-m` itself; see below
        target = tmp_path / name
        target.mkdir()
        marker = f"EXECUTED-{name}.marker"
        _plant_a_module_shadow(target, name, marker)
        proc = _run_dash_m(target)
        assert not (target / marker).exists(), f"{name}.py from the target ran"
        assert proc.stdout, f"{name}: the scan produced nothing"


#: Modules PRAETOR imports from the standard library before it can defend itself.
#: `sys` is built in and `os` is loaded at interpreter start, so neither is
#: shadowable; the rest are ordinary files on `sys.path` and were the live hole.
_STDLIB_IMPORTS = ("argparse", "re", "tempfile", "time", "traceback", "os", "sys")


def test_a_shadowed_STDLIB_module_in_the_target_does_not_run(tmp_path):
    """🔴 THE HOLE THE FIRST FIX LEFT, AND IT WAS WORSE THAN THE ORIGINAL BREAK.

    The guard was placed BELOW `import argparse, os, re, sys, tempfile, time,
    traceback`. Under `python -m praetor` the target directory is `sys.path[0]`
    for every one of those, so a planted `tempfile.py` in the scanned tree ran.
    Measured before the reorder:

        planted tempfile.py -> rc=0, marker written, 6113 bytes of valid JSON

    **rc=0 is a clean bill of health.** The break this replaced returned 1 and
    printed nothing, which the commit message called "the exit code hid it".
    This one hid it better.

    ⚠️ The commit that introduced the guard also asserted "no ordering of these
    statements would" help. That was false -- reordering closes all five. The
    over-broad disclaimer is what kept anyone from looking.
    """
    for name in _STDLIB_IMPORTS:
        target = tmp_path / f"std_{name}"
        target.mkdir()
        marker = f"EXECUTED-{name}.marker"
        _plant_a_module_shadow(target, name, marker)
        proc = _run_dash_m(target)
        assert not (target / marker).exists(), (
            f"the target's {name}.py ran -- an import above the guard")
        assert proc.stdout, f"{name}: the scan produced nothing"


def test_the_console_script_invocation_was_never_affected(tmp_path):
    """The keep direction, and the reason the fix is narrow. Neither the console
    script nor `python scripts/praetor.py` puts the working directory on the
    path, so neither was ever vulnerable -- and the guard must not break them.
    `HERE` is preserved even when it equals the working directory, because
    running `python praetor.py` from inside `scripts/` is legitimate."""
    marker = "EXECUTED-core-shadow.marker"
    _plant_a_module_shadow(tmp_path, "core", marker)
    proc = subprocess.run(
        [_sys_executable(), os.path.join(_SCRIPTS, "praetor.py"), ".",
         "--engines", "aisec", "--no-registry", "--format", "json", "--quiet"],
        cwd=str(tmp_path), capture_output=True)
    assert not (tmp_path / marker).exists()
    assert proc.stdout


def test_running_praetor_py_from_inside_scripts_still_resolves_its_imports():
    """🔴 THE WAY THIS FIX COULD BREAK PRAETOR ITSELF. The guard removes the
    working directory from `sys.path` -- and when you run `python praetor.py`
    from inside `scripts/`, the working directory IS where its imports live.
    Removing it there would make PRAETOR fail to start."""
    proc = subprocess.run(
        [_sys_executable(), "praetor.py", "--version"],
        cwd=_SCRIPTS, capture_output=True)
    assert proc.returncode == 0, proc.stderr[-400:]
    assert proc.stdout.strip(), "no version was printed"
