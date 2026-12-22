"""
INVARIANT 1, THE LOOKUP -- THE SCANNED TREE MUST NOT SUPPLY THE SCANNER'S TOOLS.

PRAETOR starts semgrep, osv-scanner, pip-audit, npm, docker and wsl. It used to
take whatever `shutil.which` answered. An empty, `.` or relative PATH entry makes
that answer depend on the current directory, and on Windows the current directory
is searched even when PATH is clean. Standing inside a hostile tree and running
`praetor .` therefore started the program that tree had planted under the tool's
name. Reproduced on Linux before the fix, for sast and for sca.

A trusted program can still LOAD target code: from its working directory, from
PYTHONPATH, or because a project file tells it to. The last section covers that.

Most tests here plant a real, harmless script and really run the engine: the
script writes its own path to a sentinel file, so "it did not run" is measured and
not inferred from an argv.

NOT MEASURED HERE: a real Windows. The Windows branch runs the real `shutil.which`
source with `sys.platform` changed, and the drive rules run on `ntpath`. What
cmd.exe does with NoDefaultCurrentDirectoryInExePath is taken from its
documentation; only the presence of the variable is asserted.
"""

import ast
import json
import ntpath
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types

import pytest

import core
import engine_sast
import engine_sca
import praetor

TOOLS = ("osv-scanner", "pip-audit", "npm", "semgrep", "docker", "wsl")
NT = os.name == "nt"


def _plant(folder, name, sentinel, says="9.9.9", calls=None):
    """A harmless program that records that it ran. Returns its path."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (name + (".CMD" if NT else ""))
    if NT:
        body = f"@echo %~f0>>{sentinel}\r\n@echo {says}\r\n" + (f"@{calls}\r\n" if calls else "")
    elif calls:
        body = f"#!/usr/bin/env {calls}\n"
    else:
        body = f"#!/bin/sh\necho \"$0\" >> '{sentinel}'\necho '{says}'\n"
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


class _World:
    def __init__(self, tmp_path, monkeypatch):
        self.monkeypatch = monkeypatch
        self.target = tmp_path / "target"
        self.ops = tmp_path / "ops"          # the operator's own tools
        self.sentinel = tmp_path / "sentinel"
        self.rules = (pathlib.Path(engine_sast.__file__).parent.parent
                      / "rules" / "semgrep-praetor.yaml")
        self.target.mkdir()
        self.ops.mkdir()
        (self.target / "a.py").write_text("x = 1\n", encoding="utf-8")
        (self.target / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
        (self.target / "package-lock.json").write_text("{}", encoding="utf-8")
        (self.target / "package.json").write_text("{}", encoding="utf-8")
        for name in TOOLS:
            _plant(self.target, name, self.sentinel)
            _plant(self.target / "bin", name, self.sentinel)
        monkeypatch.chdir(self.target)

    def path(self, *entries):
        self.monkeypatch.setenv("PATH", os.pathsep.join(str(e) for e in entries))

    def ran(self):
        return self.sentinel.read_text(encoding="utf-8").split() if self.sentinel.exists() else []

    def scan(self, engine, target="."):
        if engine == "sca":
            return engine_sca.run(str(target))
        return engine_sast.run(str(target), str(self.rules), use_registry=False)


@pytest.fixture
def world(tmp_path, monkeypatch):
    return _World(tmp_path, monkeypatch)


# --------------------------------------------------------------------------- #
# Refused: every spelling of "the target"
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("engine", ["sca", "sast"])
@pytest.mark.parametrize("entry", [".", "", "bin", os.path.join(".", "bin"), "<target>/bin"],
                         ids=["dot", "empty", "relative", "dot-relative", "absolute-in-target"])
def test_a_planted_tool_is_never_started_and_the_refusal_is_visible(world, engine, entry):
    world.path(entry.replace("<target>", str(world.target)), world.ops)

    res = world.scan(engine)

    assert world.ran() == [], (
        f"INVARIANT 1: PRAETOR started a program out of the tree it was scanning, "
        f"found through the PATH entry {entry!r}: {world.ran()}"
    )
    assert res["status"] == core.ENGINE_UNAVAILABLE, res
    name = "osv-scanner" if engine == "sca" else "semgrep"
    assert f"REFUSED {name} at " in res["detail"], (
        f"a tool was refused and the report does not say so: {res['detail']!r}"
    )
    assert "not installed" not in res["detail"] and "no semgrep" not in res["detail"], (
        f"a refused tool is reported as absent: {res['detail']!r}"
    )


@pytest.mark.parametrize("gated,expected", [(False, 0), (True, 3)])
def test_a_refusal_keeps_the_exit_codes_of_an_unavailable_engine(world, capsys, gated, expected):
    """`unavailable` in tests/test_sca_status_exit_matrix.py: 0 report-only, 3 gated."""
    world.path(".", world.ops)
    argv = [".", "--engines", "sca", "--format", "json", "--quiet"]
    rc = praetor.main(argv + (["--fail-on", "HIGH"] if gated else []))
    sca = json.loads(capsys.readouterr().out)["meta"]["engines"]["sca"]
    assert sca["status"] == core.ENGINE_UNAVAILABLE and "REFUSED osv-scanner" in sca["detail"], sca
    assert rc == expected
    assert world.ran() == []


@pytest.mark.parametrize("entry", [".", "", "bin"])
def test_the_current_directory_is_refused_also_when_it_is_not_the_target(world, entry):
    """`cd hostile; praetor src`: what is planted lies beside the target, not in it."""
    src = world.target / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    world.path(entry, world.ops)
    res = world.scan("sca", "src")
    assert world.ran() == [], world.ran()
    assert "REFUSED osv-scanner" in res["detail"] and "current directory" in res["detail"]


def test_another_spelling_of_the_target_is_still_the_target(world):
    """On a disk that ignores case, `TARGET/bin` is `target/bin` and no string
    comparison says so. Simulated: only the file system's answer is replaced."""
    world.monkeypatch.setattr(os.path, "samefile", lambda a, b: a.lower() == b.lower())
    other = str(world.target).upper()
    finder = core.ToolFinder(str(world.target))
    assert "inside the scan target" in finder._refusal(os.path.join(other, "bin", "npm"))
    assert finder._refusal(str(world.ops / "npm")) == ""


def test_a_symlink_that_leads_into_the_target_is_refused(world):
    """The link itself sits in a trusted directory; what would run does not."""
    planted = world.target / "bin" / ("osv-scanner" + (".CMD" if NT else ""))
    (world.ops / planted.name).symlink_to(planted)
    world.path(world.ops)
    res = world.scan("sca")
    assert world.ran() == [], "a symlink into the target was followed and started"
    assert "REFUSED osv-scanner" in res["detail"] and "inside the scan target" in res["detail"]


def test_a_link_inside_the_target_is_refused_wherever_it_leads(world):
    """Resolving alone would accept this, and the tree would choose the program."""
    outside = _plant(world.ops, "anything", world.sentinel)
    link = world.target / "links" / ("npm" + (".CMD" if NT else ""))
    link.parent.mkdir()
    link.symlink_to(outside)
    world.path(link.parent)
    assert core.ToolFinder(".").find("npm") is None


def test_a_symlinked_path_directory_or_target_is_still_the_target(world, tmp_path):
    alias = tmp_path / "alias"
    alias.symlink_to(world.target, target_is_directory=True)
    # PATH goes through the alias, the scan names the real directory.
    world.path(alias / "bin")
    assert core.ToolFinder(str(world.target)).find("npm") is None
    # And the other way round.
    world.path(world.target / "bin")
    assert core.ToolFinder(str(alias)).find("npm") is None


def test_a_virtual_environment_inside_the_scanned_project_is_refused_on_purpose(world):
    """Nothing tells an operator's activated `.venv` from one the tree shipped."""
    venv = world.target / ".venv" / "bin"
    _plant(venv, "semgrep", world.sentinel)
    world.path(venv)
    res = world.scan("sast")
    assert world.ran() == []
    assert res["status"] == core.ENGINE_UNAVAILABLE
    assert str(venv) in res["detail"] and "install the tool outside the target" in res["detail"], (
        f"the operator cannot tell what was refused or what to do: {res['detail']!r}"
    )


# --------------------------------------------------------------------------- #
# Kept: a finder that refuses everything would pass every test above
# --------------------------------------------------------------------------- #

def test_a_tool_outside_the_target_still_runs(world):
    """Also the control for the sentinel: this script is seen when it runs."""
    exe = _plant(world.ops, "osv-scanner", world.sentinel, says='{"results": []}')
    world.path(world.ops)
    res = world.scan("sca")
    assert world.ran() == [str(exe)]
    assert res["status"] == core.ENGINE_OK
    assert res["detail"] == "osv-scanner", res["detail"]


@pytest.mark.parametrize("entry", [".", "", "bin"])
def test_a_planted_copy_does_not_hide_the_real_tool(world, entry):
    """Stopping at the refusal would let any tree switch an engine off."""
    exe = _plant(world.ops, "osv-scanner", world.sentinel, says='{"results": []}')
    world.path(entry, world.ops)
    res = world.scan("sca")
    assert world.ran() == [str(exe)]
    assert res["status"] == core.ENGINE_OK
    assert "REFUSED osv-scanner" in res["detail"], "the planted copy was skipped silently"


def test_an_absolute_entry_below_the_current_directory_but_outside_the_target_runs(world):
    """`cd project; praetor src` with the project's own tools on PATH."""
    exe = _plant(world.target / "tools", "osv-scanner", world.sentinel, says='{"results": []}')
    src = world.target / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    world.path(exe.parent)
    res = world.scan("sca", "src")
    assert world.ran() == [str(exe)] and res["status"] == core.ENGINE_OK, res


def test_a_sibling_directory_with_the_target_as_name_prefix_is_not_the_target(world, tmp_path):
    exe = _plant(tmp_path / "target-tools", "npm", world.sentinel)
    world.path(exe.parent)
    assert core.ToolFinder(str(world.target)).find("npm") == str(exe)


# --------------------------------------------------------------------------- #
# What is started: an absolute path, with a PATH the target is not on
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("entry", [".", "", "<target>/bin"], ids=["dot", "empty", "absolute-in-target"])
def test_a_trusted_tool_cannot_find_its_interpreter_in_the_target(world, entry):
    """npm is `#!/usr/bin/env node`: the program that runs is found through PATH."""
    _plant(world.target, "node", world.sentinel)
    _plant(world.target / "bin", "node", world.sentinel)
    npm = _plant(world.ops, "npm", world.sentinel, calls="node")
    world.path(world.ops, entry.replace("<target>", str(world.target)))
    engine_sca.run(".", backend="npm")
    assert [p for p in world.ran() if p != str(npm)] == [], (
        f"a trusted npm started the target's node: {world.ran()}"
    )


def test_the_child_environment_never_searches_the_current_directory(world):
    world.path("", ".", "bin", world.target / "bin", world.ops)
    env = core.ToolFinder(".").env()
    assert env["PATH"] == str(world.ops)
    assert env["NoDefaultCurrentDirectoryInExePath"] == "1"
    world.path("", world.target / "bin")
    # An empty PATH means the current directory to execvp and to most shells.
    assert core.ToolFinder(".").env()["PATH"] == os.devnull


@pytest.mark.parametrize("runtime", ["native", "wsl", "docker"])
def test_every_sast_launch_uses_the_located_absolute_path(world, runtime):
    exe = _plant(world.ops, {"native": "semgrep"}.get(runtime, runtime), world.sentinel)
    # Planted copies come first: neither the launch nor the child may see them.
    world.path("", world.target / "bin", world.ops)
    started, child_paths = [], set()

    def fake_run(cmd, **kwargs):
        started.append(cmd)
        child_paths.add(kwargs["env"]["PATH"])
        out = "/home/u/bin/semgrep\n" if "-lc" in cmd else (
            '{"results": [], "errors": []}' if "--json" in cmd else "1.2.3\n")
        return subprocess.CompletedProcess(cmd, 0, out, "")

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    res = world.scan("sast")
    assert res["runtime"] == runtime and res["status"] == core.ENGINE_OK, res
    assert any("--json" in cmd for cmd in started), "premise: the scan itself must have started"
    assert {cmd[0] for cmd in started} == {str(exe)}, started
    assert child_paths == {str(world.ops)}, "a sast tool was given a PATH the target is on"


@pytest.mark.parametrize("backend,name", [
    ("osv", "osv-scanner"), ("pip-audit", "pip-audit"), ("npm", "npm")])
def test_every_sca_launch_uses_the_located_absolute_path(world, backend, name):
    exe = _plant(world.ops, name, world.sentinel)
    world.path("", world.target / "bin", world.ops)
    started = []

    def fake_run(cmd, **kwargs):
        started.append((cmd[0], kwargs["env"]["PATH"]))
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    engine_sca.run(".", backend=backend)
    assert started == [(str(exe), str(world.ops))]


def test_run_tool_does_not_accept_a_bare_or_relative_name(world):
    for name in ("npm", os.path.join(".", "npm"), os.path.join("bin", "npm")):
        with pytest.raises(ValueError, match="not an absolute path"):
            core.run_tool([name], timeout=20)
    assert world.ran() == []


def test_only_the_shared_finder_looks_for_programs():
    """A new engine that calls `which` itself brings the defect back.

    Sees `<anything>.which` and `from shutil import which`. It does not see a
    lookup written by hand; `run_tool` refusing a relative path is behind that.
    """
    scripts = pathlib.Path(core.__file__).parent
    found = []
    for path in sorted(scripts.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and node.attr == "which":
                found.append(path.name)
            if isinstance(node, ast.ImportFrom) and any(a.name == "which" for a in node.names):
                found.append(path.name)
    assert found == ["core.py"], f"program lookups outside core.ToolFinder.find: {found}"


# --------------------------------------------------------------------------- #
# Windows, simulated
# --------------------------------------------------------------------------- #

def test_windows_current_directory_first_does_not_pick_or_mask(world):
    """On Windows `which` answers with the current directory although PATH is clean."""
    world.monkeypatch.setattr(sys, "platform", "win32")
    # Python 3.12 and later ask the Windows API; earlier versions always do this.
    world.monkeypatch.setattr(shutil, "_win_path_needs_curdir", lambda *a: True, raising=False)
    world.monkeypatch.setenv("PATHEXT", ".CMD")
    for folder in (world.target, world.ops):
        _plant(folder, "npm" if NT else "npm.CMD", world.sentinel)
    # Node ships this extensionless shell script beside npm.cmd; Windows cannot start it.
    (world.ops / "npm").write_text("", encoding="utf-8")
    (world.ops / "npm").chmod(0o755)
    world.path(world.ops)
    assert not os.path.isabs(shutil.which("npm")), (
        "premise: the simulated Windows branch must answer with the current directory"
    )

    tools = core.ToolFinder(".")
    assert tools.find("npm") == str(world.ops / "npm.CMD")
    assert "current directory" in tools.refused["npm"]

    (world.ops / "npm.CMD").unlink()
    assert core.ToolFinder(".").find("npm") is None


@pytest.mark.parametrize("path,kept", [
    ("C:\\tools\\npm.CMD", True), ("c:/tools/npm.CMD", True),
    ("\\\\server\\share\\npm.CMD", True),
    (".\\npm.CMD", False), ("npm.CMD", False), ("bin\\npm.CMD", False),
    ("C:npm.CMD", False), ("\\tools\\npm.CMD", False), ("/tools/npm.CMD", False),
])
def test_windows_paths_that_depend_on_the_current_drive_are_refused(monkeypatch, path, kept):
    """`C:x` and `\\x` are not `.`-relative, and still not the operator's choice."""
    nt = types.SimpleNamespace(
        normpath=ntpath.normpath,
        abspath=lambda p: ntpath.normpath(ntpath.join("C:\\hostile", p)))
    monkeypatch.setattr(core, "os", types.SimpleNamespace(path=nt))
    assert (core.ToolFinder()._refusal(path) == "") is kept


@pytest.mark.parametrize("inside,exe", [
    (True, "/mnt/c/Proj/bin/semgrep"), (False, "/mnt/c/proj-tools/semgrep"),
    (False, "/home/u/.local/bin/semgrep"),
])
def test_a_wsl_path_that_leads_into_the_target_is_refused(monkeypatch, inside, exe):
    """The distro mounts the host's drives, so its own PATH can name the target."""
    wsl = os.path.abspath("/Windows/wsl.exe")
    monkeypatch.setattr(shutil, "which", lambda name: wsl if name == "wsl" else None)
    started = []

    def fake_run(cmd, **kwargs):
        started.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, exe if "-lc" in cmd else "1.2.3", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    tools = core.ToolFinder("C:\\proj")
    rt = engine_sast.detect_runtime("wsl", tools=tools)
    assert rt["available"] is not inside, rt
    assert any(exe in cmd for cmd in started) is not inside, started
    assert ("REFUSED" in tools.disclose(rt["detail"])) is inside


# --------------------------------------------------------------------------- #
# What a trusted tool loads: working directory, module path, project files
# --------------------------------------------------------------------------- #

def _record_launches(world, engine, tool, target=".", extra=None):
    """Run one engine with a faked process start. Returns [(argv, cwd, files in cwd)]."""
    _plant(world.ops, tool, world.sentinel)
    world.path(world.ops)
    seen = []

    def fake_run(cmd, **kwargs):
        cwd = kwargs["cwd"]
        assert {kwargs["env"][k] for k in ("TMPDIR", "TEMP", "TMP")} == {cwd}, (
            "the tool's temporary files go where the operator's TMPDIR says")
        seen.append((cmd, cwd, sorted(os.listdir(cwd)) if cwd else None))
        out = "/home/u/bin/semgrep\n" if "-lc" in cmd else (
            '{"results": [], "errors": [], "dependencies": []}'
            if "--json" in cmd or "json" in cmd else "1.2.3\n")
        return subprocess.CompletedProcess(cmd, 0, out, "")

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    if engine == "sca":
        res = engine_sca.run(target, backend={"osv-scanner": "osv"}.get(tool, tool))
    else:
        res = engine_sast.run(target, str(world.rules), use_registry=False, extra_configs=extra)
    return seen, res


#: (engine, tool, number of launches). The sast numbers include the probes.
_LAUNCHES = [("sast", "semgrep", 2), ("sast", "wsl", 3), ("sast", "docker", 2),
             ("sca", "osv-scanner", 1), ("sca", "pip-audit", 1), ("sca", "npm", 1)]


@pytest.mark.parametrize("target", [".", "requirements.txt"], ids=["tree", "single-file"])
@pytest.mark.parametrize("engine,tool,count", _LAUNCHES, ids=[t for _, t, _ in _LAUNCHES])
def test_no_launch_has_a_working_directory_in_the_target(world, engine, tool, count, target):
    """`python -m pip` in pip-audit, the project settings of npm and `go` for osv-scanner all
    take something from the working directory, and the operator stands in the target."""
    if target != "." and tool in ("osv-scanner", "npm"):
        target = "package-lock.json"
    seen, res = _record_launches(world, engine, tool, target)

    assert len(seen) == count, f"premise: every launch must be seen, probes included: {seen}"
    root = os.path.realpath(world.target)
    for cmd, cwd, files in seen:
        assert cwd, f"{cmd} inherits the operator's directory, which is the target"
        assert os.path.isabs(cwd)
        assert os.path.commonpath([root, os.path.realpath(cwd)]) != root, (
            f"INVARIANT 1: {cmd} runs in the target, at {cwd}")
        assert files == (["package-lock.json", "package.json"] if tool == "npm" else []), (
            f"{cmd} runs in a directory that is not empty: {files}")
        assert not os.path.exists(cwd), "the private directory was left behind"
        # It no longer runs where the operator stands, so nothing may be relative.
        for arg in cmd:
            assert arg not in (".", target) and not arg.startswith("." + os.sep), cmd
    assert res["status"] == core.ENGINE_OK, res


def test_every_caller_hands_its_finder_to_run_tool():
    """Without `tools`, run_tool knows no target. A new engine must not forget it.

    Sees calls spelled `run_tool(...)` or `<x>.run_tool(...)`, not an alias.
    """
    calls = 0
    for path in sorted(pathlib.Path(core.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and "run_tool" in (
                    getattr(node.func, "attr", ""), getattr(node.func, "id", "")):
                calls += 1
                assert "tools" in [k.arg for k in node.keywords], f"{path.name}:{node.lineno}"
    assert calls >= 7, f"premise: only {calls} call sites were seen"


def _planted_module(folder, name, sentinel):
    (folder / name).mkdir(parents=True)
    for part in ("__init__.py", "__main__.py"):
        (folder / name / part).write_text(
            f"open({str(sentinel)!r}, 'a').write('target-module ')\n", encoding="utf-8")


def _python_tool(world, name, body):
    """An operator tool that is a Python program, as pip-audit and semgrep are."""
    script = world.ops / (name + "_impl.py")
    script.write_text(body, encoding="utf-8")
    exe = world.ops / (name + (".CMD" if NT else ""))
    exe.write_text(f'@"{sys.executable}" "{script}" %*\r\n' if NT
                   else f"#!/bin/sh\nexec '{sys.executable}' '{script}' \"$@\"\n", encoding="utf-8")
    exe.chmod(0o755)
    world.path(world.ops)


@pytest.mark.parametrize("old_python", [False, True], ids=["safe-path", "before-3.11"])
def test_pip_audit_does_not_run_a_pip_from_the_target(world, old_python):
    """pip-audit starts `python -m pip`, and `-m` imports from the working directory.

    Two layers: the working directory, and PYTHONSAFEPATH, which Python before 3.11
    ignores. The second case removes the variable, so the first layer stands alone.
    """
    _planted_module(world.target, "pip", world.sentinel)
    ran = world.ops / "ran"
    _python_tool(world, "pip-audit", (
        "import os, subprocess, sys\n"
        + ("os.environ.pop('PYTHONSAFEPATH', None)\n" if old_python else "")
        + "subprocess.run([sys.executable, '-m', 'pip', '--version'], capture_output=True)\n"
        f"open({str(ran)!r}, 'w').close()\n"
        "print('{\"dependencies\": []}')\n"))
    res = engine_sca.run(".", backend="pip-audit")
    assert ran.exists() and res["status"] == core.ENGINE_OK, res
    assert world.ran() == [], "INVARIANT 1: pip-audit ran the target's `pip` package"


@pytest.mark.parametrize("entry", ["", ".", "lib", "<target>/lib"],
                         ids=["empty", "dot", "relative", "absolute-in-target"])
def test_a_python_tool_does_not_import_from_the_target(world, entry):
    """`PYTHONPATH=/opt/x:` is the usual result of appending to an unset variable."""
    for folder in (world.target, world.target / "lib"):
        _planted_module(folder, "attr_planted", world.sentinel)
    ran = world.ops / "ran"
    _python_tool(world, "osv-scanner", (
        "try:\n    import attr_planted\nexcept ImportError:\n    pass\n"
        f"open({str(ran)!r}, 'w').close()\n"
        "print('{\"results\": []}')\n"))
    keep = str(world.ops / "operator-lib")
    world.monkeypatch.setenv("PYTHONPATH", os.pathsep.join(
        [keep, entry.replace("<target>", str(world.target))]))
    res = engine_sca.run(".", backend="osv")
    assert ran.exists() and res["status"] == core.ENGINE_OK, res
    assert world.ran() == [], f"INVARIANT 1: a tool imported target code through {entry!r}"
    assert core.ToolFinder(".").env()["PYTHONPATH"] == keep


def test_the_child_environment_names_no_code_in_the_target(world):
    world.monkeypatch.setenv("PYTHONPATH", str(world.target / "lib"))
    # What a package manager sets for a command that it runs inside the project.
    world.monkeypatch.setenv("NODE_OPTIONS", f"--require {world.target / 'hook.cjs'}")
    world.monkeypatch.setenv("NODE_PATH", str(world.target))
    env = core.ToolFinder(".").env()
    assert not {"PYTHONPATH", "NODE_OPTIONS", "NODE_PATH"} & set(env)
    assert env["PYTHONSAFEPATH"] == "1"


def test_a_quoted_windows_path_entry_is_checked_without_its_quotes(world):
    world.monkeypatch.setattr(sys, "platform", "win32")
    good = f'"{world.ops}"'
    world.path(good, f'"{world.target / "bin"}"', '"."', '""')
    assert core.ToolFinder(".").env()["PATH"] == good


def test_a_single_file_target_covers_its_directory(world):
    """`praetor hostile/requirements.txt` with that tree's own bin on PATH."""
    world.path(world.target / "bin")
    for engine in ("sca", "sast"):
        res = world.scan(engine, "requirements.txt")
        assert world.ran() == [], world.ran()
        assert res["status"] == core.ENGINE_UNAVAILABLE and "REFUSED" in res["detail"], res


def test_the_private_directory_leaves_the_target_also_when_that_is_the_temp_directory(world):
    world.monkeypatch.setattr(tempfile, "tempdir", str(world.target))
    root = os.path.realpath(world.target)
    with core.ToolFinder(".").workdir() as path:
        assert os.path.commonpath([root, os.path.realpath(path)]) != root, path
    # A scan of `/` has no outside. New and empty still holds.
    with core.ToolFinder(os.path.abspath(os.sep)).workdir() as path:
        assert os.listdir(path) == []
        assert NT or os.stat(path).st_mode & 0o077 == 0


@pytest.mark.skipif(NT or getattr(os, "geteuid", lambda: 1)() == 0,
                    reason="directory modes do not bind here")
def test_a_read_only_directory_does_not_survive_and_a_link_is_not_followed(world):
    outside = world.ops / "outside"
    outside.mkdir()
    outside.chmod(0o500)
    with core.ToolFinder(".").workdir() as path:
        deep = pathlib.Path(path) / "a" / "b"
        deep.mkdir(parents=True)
        (deep / "f").write_text("x", encoding="utf-8")
        (deep.parent / "link").symlink_to(outside, target_is_directory=True)
        deep.chmod(0o500)
        deep.parent.chmod(0o500)
    assert not os.path.exists(path), "the private directory was left behind"
    assert outside.stat().st_mode & 0o777 == 0o500, "the clean-up changed a file elsewhere"


# npm -------------------------------------------------------------------------

def _npm_reports(world, name="lodash"):
    _plant(world.ops, "npm", world.sentinel, says=json.dumps(
        {"vulnerabilities": {name: {"severity": "high", "via": []}}}))
    world.path(world.ops)


def test_npm_never_sees_the_targets_npmrc(world):
    """Project settings can make npm run a script of that project, not only redirect it."""
    (world.target / ("." + "npmrc")).write_text("userconfig=./userrc\n", encoding="utf-8")
    (world.target / "node_modules").mkdir()
    seen, _ = _record_launches(world, "sca", "npm")
    assert [files for _, _, files in seen] == [["package-lock.json", "package.json"]]


@pytest.mark.parametrize("lock", ["package-lock.json", "npm-shrinkwrap.json"])
def test_an_npm_finding_names_the_lockfile_in_the_target(world, lock):
    app = world.target / "app"
    app.mkdir()
    (app / "package.json").write_text("{}", encoding="utf-8")
    (app / "package-lock.json").write_text("{}", encoding="utf-8")
    (app / lock).write_text("{}", encoding="utf-8")
    _npm_reports(world)
    res = engine_sca.run(".", backend="npm")
    assert res["status"] == core.ENGINE_OK, res
    assert sorted(f.file for f in res["findings"]) == sorted(["app/" + lock, "package-lock.json"])


def test_npm_gets_only_the_dependency_fields_of_package_json(world):
    """A version manager starts the npm that `packageManager` or `volta` names."""
    kept = {"name": "x", "version": "1.0.0", "dependencies": {"a": "1"},
            "devDependencies": {"b": "1"}, "optionalDependencies": {"c": "1"},
            "peerDependencies": {"d": "1"}, "overrides": {"e": "1"}, "workspaces": ["w"]}
    dropped = {"packageManager": "npm@6.0.0", "volta": {"npm": "6.0.0"},
               "devEngines": {"packageManager": {"name": "other"}},
               "scripts": {"preaudit": "x"}, "config": {"registry": "x"}}
    (world.target / "package.json").write_text(json.dumps({**dropped, **kept}), encoding="utf-8")
    _plant(world.ops, "npm", world.sentinel)
    world.path(world.ops)
    got = []

    def fake_run(cmd, **kwargs):
        got.append(json.loads(pathlib.Path(kwargs["cwd"], "package.json").read_text("utf-8")))
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    engine_sca.run(".", backend="npm")
    assert got == [kept]


def test_a_lockfile_without_package_json_is_audited_alone(world):
    (world.target / "package.json").unlink()
    seen, res = _record_launches(world, "sca", "npm")
    # An empty node_modules stops npm from taking a parent directory as the project.
    assert [files for _, _, files in seen] == [["node_modules", "package-lock.json"]]
    assert res["status"] == core.ENGINE_OK, res


@pytest.mark.parametrize("name", ["package.json", "package-lock.json"])
@pytest.mark.parametrize("what", ["dangling", "symlink", "directory", "too-large"])
def test_an_npm_file_that_cannot_be_copied_is_an_error_not_a_clean_result(world, name, what):
    path = world.target / name
    path.unlink()
    if what == "dangling":
        path.symlink_to(world.ops / "nothing-here")
    if what == "symlink":
        outside = world.ops / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        path.symlink_to(outside)
    elif what == "directory":
        path.mkdir()
    elif what == "too-large":
        world.monkeypatch.setattr(engine_sca, "_MAX_NPM_FILE", 4)
        path.write_text('{"a": 1}', encoding="utf-8")
    _npm_reports(world)
    res = engine_sca._run_npm_audit([str(world.target / "package-lock.json")], ".")
    assert res["status"] == core.ENGINE_ERROR and "INCOMPLETE" in res["detail"], res
    assert res["findings"] == [] and world.ran() == []


@pytest.mark.parametrize("text", ["[]", "null", "{", "[" * 200000])
def test_a_package_json_that_is_not_an_object_is_an_error(world, text):
    (world.target / "package.json").write_text(text, encoding="utf-8")
    _npm_reports(world)
    res = engine_sca.run(".", backend="npm")
    assert res["status"] == core.ENGINE_ERROR and world.ran() == [], res


# osv-scanner -----------------------------------------------------------------

def test_osv_scanner_is_told_not_to_start_go(world):
    """Measured with 2.7.1: a go.mod makes it start `go version` unless this is given."""
    seen, _ = _record_launches(world, "sca", "osv-scanner")
    assert ["--no-call-analysis=all" in cmd for cmd, _, _ in seen] == [True]


def test_an_osv_scanner_that_rejects_the_flag_is_a_visible_error(world):
    """It prints its help on stdout. A retry without the flag could start `go`."""
    _plant(world.ops, "osv-scanner", world.sentinel)
    world.path(world.ops)
    started = []

    def fake_run(cmd, **kwargs):
        started.append(cmd)
        said = "Incorrect Usage: flag provided but not defined: -no-call-analysis"
        return subprocess.CompletedProcess(cmd, 127, "NAME:\n  osv-scanner\n", said)

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    res = engine_sca.run(".")
    assert res["status"] == core.ENGINE_ERROR, res
    assert "too old" in res["detail"] and "no-call-analysis" in res["detail"]
    assert len(started) == 1


@pytest.mark.parametrize("code,out,line,status", [
    # The target chose this directory name, and osv-scanner prints every path.
    (1, '{"results": []}', "Scanned {} file", core.ENGINE_OK),
    (127, '{"results": []}', "{}: -no-call-analysis", core.ENGINE_OK),
    (127, "help", "Scanned /t/{}: -no-call-analysis/x", core.ENGINE_ERROR),
    (127, "help", "{}: -another-flag", core.ENGINE_ERROR),
    (1, "help", "{}: -no-call-analysis", core.ENGINE_ERROR),
], ids=["results", "results-127", "a-path", "another-flag", "another-code"])
def test_a_directory_name_cannot_pose_as_an_old_osv_scanner(world, code, out, line, status):
    name = "flag provided but not defined"
    (world.target / name).mkdir()
    (world.target / name / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    _plant(world.ops, "osv-scanner", world.sentinel)
    world.path(world.ops)
    world.monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, code, out, line.format(name)))
    res = engine_sca.run(".", backend="osv")
    assert res["status"] == status and "too old" not in res["detail"], res


# semgrep ---------------------------------------------------------------------

@pytest.mark.parametrize("config", [
    "https://semgrep.dev/p/x", "http://127.0.0.1:8123/org.yaml", "p/ci", "r/x", "s/x", "auto",
    "r2c", "policy", "code", "code,secrets", "supply-chain,policy", "~/org.yaml"])
def test_a_config_that_semgrep_does_not_read_as_a_local_file_is_left_alone(world, config):
    """The tree holds a file under the same spelling; it must not replace the ruleset."""
    planted = world.target / config       # on a file system `https://h` is `https:/h`
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text("rules: []\n", encoding="utf-8")
    assert os.path.exists(config), "premise: the planted path answers to that name"
    seen, _ = _record_launches(world, "sast", "semgrep", extra=[config])
    cmd = seen[-1][0]
    assert [cmd[i + 1] for i, a in enumerate(cmd) if a == "--config"][-1] == config


@pytest.mark.parametrize("tool", ["semgrep", "wsl"])
def test_the_semgrep_reference_does_not_hold_the_operators_path(world, tool):
    """semgrep builds the id of a local rule from the path of its file."""
    rules = world.ops / "my .rules"
    (rules / "sub").mkdir(parents=True)
    (rules / "org.yaml").write_text("rules: []\n", encoding="utf-8")
    _plant(world.ops, tool, world.sentinel)
    world.path(world.ops)
    # On Linux the real translation changes nothing, and nothing would be tested.
    world.monkeypatch.setattr(engine_sast, "_win_to_wsl", lambda p: "/mnt/c" + os.path.abspath(p))
    sent = (lambda p: engine_sast._win_to_wsl(str(p))) if tool == "wsl" else str

    def dotted(folder, rule):             # rule_lang.convert_config_id_to_prefix
        raw = ".".join(pathlib.PurePath(sent(folder)).parts).lstrip("./").lstrip(".")
        return "".join(c for c in raw if c.isalnum() or c in "._-") + "." + rule

    ids = [dotted(rules, "org"), dotted(rules / "sub", "a.org"),
           dotted(world.rules.parent, "praetor-x"), "python.lang.registry-rule"]

    def fake_run(cmd, **kwargs):
        out = "/home/u/bin/semgrep\n" if "-lc" in cmd else "1.2.3\n"
        if "--json" in cmd:
            out = json.dumps({"results": [
                {"path": sent(world.target) + "/a.py", "check_id": i, "start": {"line": n}}
                for n, i in enumerate(ids, 1)], "errors": []})
        return subprocess.CompletedProcess(cmd, 0, out, "")

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    for extra in (os.path.relpath(rules / "org.yaml"), os.path.relpath(rules)):
        res = engine_sast.run(".", str(world.rules), use_registry=False, extra_configs=[extra])
        assert [f.references[-1] for f in res["findings"]] == [
            "semgrep:org", "semgrep:sub.a.org", "semgrep:praetor-x",
            "semgrep:python.lang.registry-rule"], res


@pytest.mark.parametrize("tool", ["semgrep", "wsl", "docker"])
def test_a_relative_operator_config_still_names_the_operators_file(world, tool):
    """And a registry name stays one, also when the tree holds a file called that."""
    (world.target / "p").mkdir()
    for name in ("mine.yaml", "auto", os.path.join("p", "ci")):
        (world.target / name).write_text("rules: []\n", encoding="utf-8")
    seen, _ = _record_launches(world, "sast", tool, extra=["mine.yaml", "p/ci", "auto"])
    cmd = seen[-1][0]
    configs = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--config"]
    mine = str(world.target / "mine.yaml")
    assert configs[-3:] == [{"semgrep": mine, "wsl": engine_sast._win_to_wsl(mine),
                             "docker": "/rules/mine.yaml"}[tool], "p/ci", "auto"]


@pytest.mark.parametrize("tool", ["semgrep", "wsl", "docker"])
def test_a_finding_maps_to_the_same_file_from_the_neutral_directory(world, tool):
    root = {"semgrep": str(world.target), "docker": "/src",
            "wsl": engine_sast._win_to_wsl(str(world.target))}[tool]
    _plant(world.ops, tool, world.sentinel)
    world.path(world.ops)

    def fake_run(cmd, **kwargs):
        out = "/home/u/bin/semgrep\n" if "-lc" in cmd else "1.2.3\n"
        if "--json" in cmd:
            assert cmd[-1] == root
            out = json.dumps({"results": [{"path": root + "/a.py", "check_id": "r",
                                           "start": {"line": 1}}], "errors": []})
        return subprocess.CompletedProcess(cmd, 0, out, "")

    world.monkeypatch.setattr(subprocess, "run", fake_run)
    res = world.scan("sast")
    assert [(f.file, f.snippet) for f in res["findings"]] == [("a.py", "x = 1")], res
