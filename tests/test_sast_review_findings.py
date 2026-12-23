"""What the scanned tree must not get from the SAST engine: a script that is not scanned
and not named, findings of other files lost by its scripts, a trusted status after a
failed query, coverage from a rule file that it can choose, or a scan time that it chooses."""

import errno
import json
import os
import stat
import subprocess
import types

import pytest

import core
import engine_sast
import praetor
import report
import sarif

RULE = "praetor-py-eval-exec"
DUMP = ('config = Valid { rules =\n  [{ Rule.id = ("r", _);\n'
        "  target_selector = (Some [%s]);\n"
        "  target_analyzer = x; paths = None; }];\n  invalid_rules = [];\n}\n")
EXTENSIONS = ("Language to supported file extension mappings:\n"
              "python->.py\njs->.js\nts->.ts\nbash->.sh\nruby->.rb\nhtml->.html\n")
QUERIES = {"engine-path query": "--dump-engine-path", "extension-list query": "-dump_extensions"}
UNPROVEN = "#!/opt/venv/bin/python3.11"


@pytest.fixture
def semgrep(tmp_path, monkeypatch):
    """A fake semgrep behind `core.run_tool`, and a fake clock. The rest is real.

    Like the real one it walks one folder and takes the parser from the suffix: `x()` is
    a finding of RULE in a `.py` file and of "shell-rule" in a `.sh` file. `answer(cmd)`
    may replace an answer; each process takes `seconds(cmd)` of the clock, up to its
    timeout. `copies` holds what the scans of the copies saw.
    """
    state = types.SimpleNamespace(
        target=tmp_path / "target", clock=100.0, started=[], copies=[], opens_all=False,
        seconds=lambda cmd: 0.0, answer=lambda cmd: None)
    state.target.mkdir()
    monkeypatch.setattr(engine_sast, "_monotonic", lambda: state.clock)
    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: (
        "/trusted/semgrep" if name == "semgrep" else None))

    def scan(cmd):
        named = [part for before, part in zip(cmd, cmd[1:])
                 if os.path.isabs(part) and before != "--config"]
        assert named == [cmd[-1]], "only the folder is named to semgrep"
        folder, files = cmd[-1], [cmd[-1]]
        if os.path.isdir(folder):
            files = sorted(os.path.join(at, name) for at, _, names in os.walk(folder)
                           for name in names)
            files = [path for path in files if stat.S_ISREG(os.lstat(path).st_mode)
                     and not (".git" in cmd and "/.git/" in path)]  # `--exclude .git`
        target = folder.startswith(str(state.target))
        if not target:
            state.copies.append({name: os.stat(name).st_mode for name in files})
        opened, found = [], []
        for path in files:
            suffix = os.path.splitext(path)[1]
            known = "->" + suffix in EXTENSIONS and suffix
            if known or (target and state.opens_all):
                opened.append(path)
            rule = {".py": RULE, ".sh": "shell-rule"}.get(suffix)
            for number, line in enumerate(open(path, encoding="utf-8"), 1):
                if rule and line == "x()\n":
                    found.append({"path": path, "check_id": rule, "start": {"line": number},
                                  "extra": {"severity": "ERROR", "message": "fixture"}})
        return json.dumps({"results": found, "errors": [], "paths": {"scanned": opened}})

    def run_tool(cmd, *, timeout, tools=None, env=None):
        assert timeout > 0 and tools is not None, cmd
        state.started.append((cmd, timeout))
        took = state.seconds(cmd)
        state.clock += min(took, timeout)
        if took > timeout:
            raise subprocess.TimeoutExpired(cmd, timeout)
        answer = state.answer(cmd)
        if answer is None:
            answer = ("/trusted/semgrep-core\n" if "--dump-engine-path" in cmd
                      else EXTENSIONS if "-dump_extensions" in cmd
                      else DUMP % "Python; Js; Ts" if "dump-config" in cmd
                      else scan(cmd) if "--json" in cmd else "1.177.0\n")
        code, output = answer if isinstance(answer, tuple) else (0, answer)
        return subprocess.CompletedProcess(cmd, code, output, "")

    def of_copies(cmd):
        return "--json" in cmd and not cmd[-1].startswith(str(state.target))

    monkeypatch.setattr(core, "run_tool", run_tool)
    state.real_scan, state.of_copies = scan, of_copies
    state.scans = lambda: [cmd for cmd, _ in state.started if "--json" in cmd]
    return state


def _write(semgrep, **files):
    """`name__suffix=line` writes name.suffix with that `#!` line, and `x()` on line 2."""
    for name, line in files.items():
        path = semgrep.target / name.replace("__", ".").replace("_", "-")
        path.write_text(f"{line}\nx()\n", encoding="utf-8")


def _praetor(semgrep, capsys, *extra, target=None, registry=False):
    rc = praetor.main([str(target or semgrep.target), "--format", "json", "--quiet",
                       "--engines", "sast", "--fail-on", "HIGH",
                       *([] if registry else ["--no-registry"]), *extra])
    report = json.loads(capsys.readouterr().out)
    active = [(f["file"], f["rule_id"]) for f in report["findings"]]
    return rc, active, report["meta"]["engines"]["sast"], report


# -- every script is scanned for the language of its `#!` line -----------------

@pytest.mark.parametrize("name", [
    "pre-commit",           # no suffix, and a name that the walker lists
    "deploy.js", "deploy.sh", "deploy.rb", "run.html",  # a suffix of another language
    "notes.md", "run.tool", "run",  # a name that no list of source files has
])
@pytest.mark.parametrize("line", [
    UNPROVEN, "#!/usr/bin/env python3", "#!/usr/bin/env -S -u node python3",
    "#!/usr/bin/env -S -C node python3", "#!/usr/bin/env -S --unset node python3",
    "#!/usr/bin/env -S -u node -- python3", "#!/usr/bin/env -u node python3",
    "#!/usr/bin/env A=node python3", "#!/usr/bin/python3\r",
])
def test_a_script_is_scanned_whatever_its_suffix_and_proof(semgrep, capsys, name, line):
    (semgrep.target / name).write_text(line + "\nx()\n", encoding="utf-8", newline="")
    rc, findings, sast, report = _praetor(semgrep, capsys)
    assert (name, RULE) in findings, sast
    assert report["filtered"] == [] and rc == 1


def test_a_generic_rule_that_opens_a_script_does_not_prove_its_scan(semgrep, capsys):
    """`paths.scanned` also holds what only a regex rule opened."""
    semgrep.opens_all = True
    _write(semgrep, tool__html="#!/usr/bin/python3.11")
    semgrep.answer = lambda cmd: (json.dumps(
        {"results": [], "errors": [], "paths": {"scanned": []}}) if semgrep.of_copies(cmd) else None)
    rc, _, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == core.ENGINE_ERROR and rc == 3, sast
    assert "1 file(s) not scanned as python: tool.html (semgrep did not open it)" in sast["detail"]
    semgrep.answer = lambda cmd: None
    rc, findings, sast, _ = _praetor(semgrep, capsys)
    assert ("tool.html", RULE) in findings and rc == 1 and sast["status"] == core.ENGINE_OK, sast


def test_a_mention_is_no_coverage_and_without_a_rule_it_is_a_gap(semgrep, capsys):
    _write(semgrep, pre_commit=UNPROVEN)
    _, _, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == core.ENGINE_NO_COVERAGE and "python covered" not in sast["detail"]
    (semgrep.target / "pre-commit").unlink()  # Its name is a gap of its own.
    _write(semgrep, deploy__js="#!/opt/x/bin/bash")
    _, _, sast, _ = _praetor(semgrep, capsys)
    assert "NO COVERAGE (shell)" in sast["detail"] and "javascript covered" in sast["detail"]
    coverage = engine_sast.language_coverage(
        ["deploy.js"], praetor.BUNDLED_SEMGREP, target=str(semgrep.target))
    assert coverage["uncovered"] == {"shell"} and coverage["scripts"] == {}


def test_a_file_that_is_no_script_costs_no_second_scan(semgrep, capsys):
    _write(semgrep, lib__rs='#![doc = "python"]', notes__md="text about #!/usr/bin/python3",
           app__py="#!/usr/bin/env python3", x__pl="#!/usr/bin/perl -w")
    rc, findings, _, _ = _praetor(semgrep, capsys)
    assert findings == [("app.py", RULE)] and rc == 1
    assert len(semgrep.scans()) == 1


def test_one_clean_file_as_the_target_is_a_clean_scan(semgrep, capsys, monkeypatch):
    """Its name counts from the current directory in one place and from itself in another."""
    app = semgrep.target / "app.py"
    app.write_text("y()\n", encoding="utf-8")
    monkeypatch.chdir(semgrep.target.parent)
    rc, findings, sast, _ = _praetor(semgrep, capsys, target=app)
    assert (rc, findings, sast["status"]) == (0, [], core.ENGINE_OK), sast
    script = semgrep.target / "run.tool"
    script.write_text(UNPROVEN + "\nx()\n", encoding="utf-8")
    rc, findings, _, _ = _praetor(semgrep, capsys, target=script)
    assert (rc, findings) == (1, [("run.tool", RULE)])


@pytest.mark.parametrize("line,language", [
    # Proven. The kernel drops spaces and tabs at the end of the line.
    (b"#!/usr/bin/python3.11\n", "python"), (b"#!/usr/bin/env python3\n", "python"),
    (b"#!/usr/bin/env -S python3 -u\n", "python"), (b"#!/usr/bin/env python3.12\n", "python"),
    (b"#! /bin/sh\n", "shell"), (b"#!/bin/bash -eu\n", "shell"), (b"#!/bin/sh \t\n", "shell"),
    (b"#!/usr/bin/python3 -I\n", "python"), (b"#!/usr/bin/node --harmony\n", "javascript"),
    # An option of `env`, or the operand of one.
    (b"#!/usr/bin/env -S -u node python3\n", None), (b"#!/usr/bin/env -u node python3\n", None),
    (b"#!/usr/bin/env A=node python3\n", None),
    # A program that starts another one, or that is not known.
    (b"#!/usr/bin/busybox sh\n", None), (b"#!/usr/bin/sudo python3\n", None),
    (b"#!/usr/bin/nice python3\n", None), (b"#!/usr/bin/env sudo python3\n", None),
    (b"#!/usr/bin/env\n", None), (b"#!/usr/bin/env -S\n", None),
    (b"#!/usr/bin/env -S -S node\n", None), (b"#!/usr/bin/env -Snode\n", None),
    # A program from a place that the tree can fill.
    (b"#!node\n", None), (b"#!./node\n", None), (b"#!/usr/bin/../../tmp/node\n", None),
    (b"#!/tmp/env node\n", None), (b"#!/usr/bin/env ./node\n", None),
    # An operand or an option that names other code.
    (b"#!/bin/sh wrapper\n", None), (b"#!/usr/bin/env -S sh wrapper\n", None),
    (b"#!/usr/bin/ruby -rwrapper\n", None), (b"#!/usr/bin/python3 -mwrapper\n", None),
    (b"#!/usr/bin/node --require=./wrapper\n", None),
    (b"#!/usr/bin/env -S node --require -x\n", None),
    # Bytes that make the name another one, or that the kernel does not read.
    (b"#!/usr/bin/python3\r\n", None), (b"#!/usr/bin/python3\x00\n", None),
    (b"#!/usr/bin/env node\x0bpython3\n", None), (b"\xef\xbb\xbf#!/usr/bin/python3\n", None),
    (b"#!/usr/bin/python3\xc2\xa0\n", None), (b"#!/usr/bin/python3", None),
    (b"#!" + b" " * 300 + b"/usr/bin/python3\n", None),
    (b'#!/usr/bin/env "python3"\n', None), (b"#!/usr/bin/env -S python3\\\n", None),
    (b"#!/usr/bin/env $PY\n", None), (b"#!/usr/bin/env -S ${X}node\n", None),
    (b"#!\n", None), (b"", None),
])
def test_an_unproven_shebang_is_unknown(line, language):
    assert engine_sast._proven_interpreter(line) == language


# -- a failed metadata query --------------------------------------------------

@pytest.mark.parametrize("query,failure", [
    *[(query, failure) for query in QUERIES
      for failure in ("exit-2", "timeout", "unparseable", "empty-list")],
    # The list has every language with pinned rules, each once, with a suffix.
    ("extension-list query", "other-spelling"), ("extension-list query", "twice"),
    ("extension-list query", "one-missing"),
])
def test_a_failed_metadata_query_is_an_error_that_keeps_the_findings(
        semgrep, capsys, query, failure):
    _write(semgrep, app__py="# text")
    asked = QUERIES[query]
    if failure == "timeout":
        semgrep.seconds = lambda cmd: 9999.0 if asked in cmd else 0.0
    else:
        # Exit 2 beside a good answer: the exit code alone must be enough.
        good = "/trusted/semgrep-core\n" if query == "engine-path query" else EXTENSIONS
        said = {"exit-2": (2, good), "unparseable": (0, "a new format\n"),
                "empty-list": (0, EXTENSIONS.splitlines(True)[0]),
                "other-spelling": (0, EXTENSIONS.replace("python->", "Python->")),
                "twice": (0, EXTENSIONS + "python->.pyw\n"),
                "one-missing": (0, EXTENSIONS.replace("ts->.ts\n", ""))}[failure]
        semgrep.answer = lambda cmd: said if asked in cmd else None
    rc, findings, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == core.ENGINE_ERROR and query in sast["detail"], sast
    assert ("app.py", RULE) in findings and rc == 1


# -- rule files that the target can choose ------------------------------------

def _rules_folder(tmp_path, target, case):
    folder, elsewhere = tmp_path / "rules", tmp_path / "elsewhere"
    folder.mkdir()
    elsewhere.mkdir()
    (folder / "own.yaml").write_text("rules: []\n", encoding="ascii")
    (elsewhere / "shared.yaml").write_text("rules: []\n", encoding="ascii")
    (target / "owned.yaml").write_text("rules: []\n", encoding="ascii")
    # Links of the target. They end outside it, where the target's author wants.
    (target / "link.yaml").symlink_to("../elsewhere/shared.yaml")
    (target / "linked").symlink_to(elsewhere, target_is_directory=True)
    if case == "file":
        (folder / "sub").mkdir()
        (folder / "sub" / "x.yaml").symlink_to(target / "owned.yaml")
    elif case == "folder":
        (folder / "x").symlink_to(target, target_is_directory=True)
    elif case == "file-behind-a-linked-folder":
        (elsewhere / "x.yaml").symlink_to(target / "owned.yaml")
        (folder / "x").symlink_to(elsewhere, target_is_directory=True)
    elif case == "folder-above-the-target":
        (folder / "x").symlink_to(tmp_path, target_is_directory=True)
    elif case == "dead-link":
        (folder / "x.yaml").symlink_to(tmp_path / "gone.yaml")
    elif case == "through-a-link-of-the-target":
        (folder / "x.yaml").symlink_to("../target/link.yaml")
    elif case == "through-a-linked-parent-in-the-target":
        (folder / "x.yaml").symlink_to(target / "linked" / "shared.yaml")
    elif case == "second-hop":
        (elsewhere / "hop.yaml").symlink_to(target / "link.yaml")
        (folder / "x.yaml").symlink_to(elsewhere / "hop.yaml")
    elif case == "outside":
        (folder / "x.yaml").symlink_to(elsewhere / "shared.yaml")
        (folder / "y").symlink_to("../elsewhere", target_is_directory=True)
    return str(folder)


@pytest.mark.parametrize("case,crosses", [
    ("file", True), ("folder", True), ("file-behind-a-linked-folder", True),
    ("folder-above-the-target", True), ("dead-link", True),
    ("through-a-link-of-the-target", True), ("through-a-linked-parent-in-the-target", True),
    ("second-hop", True), ("plain", False), ("outside", False),
])
def test_a_rules_folder_that_leads_into_the_target_is_not_trusted(tmp_path, case, crosses):
    target = tmp_path / "target"
    target.mkdir()
    folder = _rules_folder(tmp_path, target, case)
    crossing = engine_sast._config_crosses_target_trust_boundary
    assert crossing(folder, str(target)) is crosses
    # The same for one file as the config, and for a target that is reached by a link.
    if os.path.lexists(os.path.join(folder, "x.yaml")) and case != "dead-link":
        assert crossing(os.path.join(folder, "x.yaml"), str(target)) is crosses
    (tmp_path / "alias").symlink_to(target, target_is_directory=True)
    assert crossing(folder, str(tmp_path / "alias")) is crosses


@pytest.mark.parametrize("config,crosses", [
    ("target/link.yaml", True), ("target/linked/shared.yaml", True), ("target/linked", True),
    ("target/owned.yaml", True), (".", True), ("elsewhere/shared.yaml", False),
])
def test_no_step_of_the_path_may_lie_in_the_target(tmp_path, config, crosses):
    target = tmp_path / "target"
    target.mkdir()
    _rules_folder(tmp_path, target, "plain")
    crossing = engine_sast._config_crosses_target_trust_boundary
    assert crossing(str(tmp_path / config), str(target)) is crosses
    assert crossing(str(tmp_path / config), os.path.abspath(os.sep)), "all lies in the root"


def test_a_rules_folder_that_cannot_be_walked_to_the_end_is_not_trusted(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    folder = _rules_folder(tmp_path, target, "plain")
    with monkeypatch.context() as patched:
        patched.setattr(engine_sast, "_CONFIG_WALK_BOUND", 1)
        assert engine_sast._config_crosses_target_trust_boundary(folder, str(target))

    def refuse(path):
        raise PermissionError(path)

    monkeypatch.setattr(os, "scandir", refuse)
    assert engine_sast._config_crosses_target_trust_boundary(folder, str(target))


@pytest.mark.parametrize("case,status", [
    ("file", core.ENGINE_NO_COVERAGE), ("through-a-link-of-the-target", core.ENGINE_NO_COVERAGE),
    ("plain", core.ENGINE_OK)])
def test_a_linked_rule_file_runs_and_gives_no_coverage(
        semgrep, tmp_path, capsys, case, status):
    _write(semgrep, build__sh="# text")
    folder = _rules_folder(tmp_path, semgrep.target, case)
    semgrep.answer = lambda cmd: DUMP % "Bash" if cmd[-2:] == ["dump-config", folder] else None
    rc, findings, sast, _ = _praetor(semgrep, capsys, "--semgrep-config", folder)
    assert ("build.sh", "shell-rule") in findings and rc == 1
    assert folder in semgrep.scans()[0], "the rules must still run"
    assert sast["status"] == status, sast


# -- rules with a path filter: a copy does not have the real path ---------------

NO_FILTER = "paths = (Some { Rule.require = []; exclude = [] })"
EXCLUDE = 'paths =\n     (Some { Rule.require = [];\n     exclude =\n     [{ Rule.source_pattern = "*.py"; }] })'
INCLUDE = 'paths =\n     (Some { Rule.require =\n     [{ Rule.source_pattern = "run"; }]; exclude = [] })'


def _operator_rules(semgrep, tmp_path, language, *paths):
    """A config with one rule for each text of a `paths` field."""
    config = tmp_path / "x.yaml"
    config.write_text("rules: []\n", encoding="ascii")
    head, rule, tail = (DUMP % language).partition('{ Rule.id = ("r", _);\n')
    body, end = tail.split("}];")
    dump = head + ";\n    ".join(
        rule + body.replace("paths = None", text) + "}" for text in paths) + "];" + end
    semgrep.answer = lambda cmd: dump if cmd[-2:] == ["dump-config", str(config)] else None
    return ["--semgrep-config", str(config)], f"operator config {config}"


@pytest.mark.parametrize("paths", [EXCLUDE, INCLUDE], ids=["exclude", "include"])
def test_a_rule_with_a_path_filter_is_a_named_gap_for_scripts(semgrep, tmp_path, capsys, paths):
    _write(semgrep, run="#!/usr/bin/env python3", run__tool=UNPROVEN, app__py="# text")
    option, source = _operator_rules(semgrep, tmp_path, "Python", paths, "paths = None")
    rc, findings, sast, _ = _praetor(semgrep, capsys, *option)
    assert ("run", RULE) in findings and rc == 1
    assert sast["status"] == core.ENGINE_OK, "each scan with registry packs would fail"
    assert (f"SAST: 1 rule(s) of {source} applied a path filter to the name of a copy, not "
            "to the real path, for 2 python file(s)") in sast["detail"], sast
    assert core.sast_gap_details(sast["detail"]) == ["SAST: PATH FILTER GAP (python)"]
    text = "\n".join(report._engine_status_block({"engines": {"sast": sast}}))
    assert "[ran+GAP]" in text and "DEGRADED" not in text
    document = json.loads(sarif.render_sarif({"active": [], "filtered": []}, {
        "version": "x", "timestamp": "now", "scope": {}, "engines": {"sast": sast}}))
    note, = document["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert note["message"]["text"] == "SAST: PATH FILTER GAP (python)"
    assert note["descriptor"]["id"] == "praetor-sast-path-filter-gap"
    # Without app.py only the rule that sees a script counts for it.
    (semgrep.target / "app.py").unlink()
    _, _, sast, _ = _praetor(semgrep, capsys, *option)
    assert f"python covered by {source} (1 rule)" in sast["detail"], sast


def test_only_rules_with_a_path_filter_are_no_coverage_of_a_script(semgrep, tmp_path, capsys):
    _write(semgrep, run="#!/bin/sh")
    option, source = _operator_rules(semgrep, tmp_path, "Bash", EXCLUDE)
    rc, findings, sast, _ = _praetor(semgrep, capsys, *option)
    assert findings == [("run", "shell-rule")] and rc == 1, "the script must still be scanned"
    assert sast["status"] == core.ENGINE_NO_COVERAGE and "covered by" not in sast["detail"]
    assert core.sast_gap_details(sast["detail"]) == [
        "SAST: PATH FILTER GAP (shell)", "SAST: NO COVERAGE (shell)"]
    # A file whose own name says it is scanned in its place, and the filter is right there.
    (semgrep.target / "run").rename(semgrep.target / "run.sh")
    _, _, sast, _ = _praetor(semgrep, capsys, *option)
    assert f"shell covered by {source} (1 rule)" in sast["detail"]
    assert core.sast_gap_details(sast["detail"]) == [], sast


def test_a_rule_without_a_path_filter_is_no_such_gap(semgrep, tmp_path, capsys):
    _write(semgrep, run="#!/usr/bin/env python3")
    option, source = _operator_rules(semgrep, tmp_path, "Python", NO_FILTER, "paths = None")
    _, _, sast, _ = _praetor(semgrep, capsys, *option)
    assert f"python covered by {source} (2 rules)" in sast["detail"], sast
    assert sast["status"] == core.ENGINE_OK and "PATH FILTER" not in sast["detail"]


def _three_reports(semgrep, tmp_path, *option):
    """(exit code, the sast block, text report, SARIF gap notes) of one scan."""
    out = tmp_path / "out"
    rc = praetor.main([str(semgrep.target), "--format", "json", "--out", str(out), "--quiet",
                       "--no-registry", "--engines", "sast", "--fail-on", "HIGH", *option])
    document = json.loads((out / "praetor-report.json").read_text(encoding="utf-8"))
    run, = json.loads((out / "praetor-report.sarif").read_text(encoding="utf-8"))["runs"]
    notes = [note["message"]["text"]
             for note in run["invocations"][0].get("toolExecutionNotifications", [])]
    text = (out / "praetor-report.txt").read_text(encoding="utf-8")
    return rc, document["meta"]["engines"]["sast"], text, notes


def _source(semgrep, tmp_path, where, *rules):
    """A config with (language or None, `paths` text) rules. `where` says why it is ignored."""
    folder = {"target": semgrep.target / ".semgrep", "trusted": tmp_path / "rules",
              "dead link": tmp_path / "rules"}[where]
    folder.mkdir()
    config = folder / "x.yaml"
    config.write_text("rules: []\n", encoding="ascii")
    if where == "dead link":
        (folder / "gone.yaml").symlink_to("nowhere.yaml")
        config = folder
    head, rule, tail = (DUMP % "?").partition('{ Rule.id = ("r", _);\n')
    body, end = tail.split("}];")
    dump = head + ";\n    ".join(
        rule + body.replace("paths = None", paths).replace(
            "(Some [?])", f"(Some [{language}])" if language else "None") + "}"
        for language, paths in rules) + "];" + end
    semgrep.answer = lambda cmd: dump if cmd[-2:] == ["dump-config", str(config)] else None
    return ["--semgrep-config", str(config)], f"operator config {config}"


@pytest.mark.parametrize("where", ["target", "trusted", "dead link"])
@pytest.mark.parametrize("language", ["Python", "Python2", "Brand_new", None],
                         ids=["known", "python2", "unknown", "regex"])
def test_the_path_filter_gap_is_named_for_every_source_and_rule(
        semgrep, tmp_path, where, language):
    """Semgrep runs a source that PRAETOR ignores for coverage, and `python2` on a copy."""
    (semgrep.target / "pre-commit").write_text(
        "#!/usr/bin/env python3\ny()\n", encoding="utf-8")
    (semgrep.target / "app.py").write_text("y()\n", encoding="utf-8")
    option, source = _source(semgrep, tmp_path, where, (language, INCLUDE))
    rc, sast, text, notes = _three_reports(semgrep, tmp_path, *option)
    assert (rc, sast["status"]) == (0, core.ENGINE_OK), sast
    assert (f"SAST: 1 rule(s) of {source} applied a path filter to the name of a copy, not "
            "to the real path, for 1 python file(s)" if where == "trusted" else
            f"SAST: the path filters of {source} were not checked for the copies of "
            "1 python file(s)") in sast["detail"], sast
    assert notes == ["SAST: PATH FILTER GAP (python)"]
    assert "[ran+GAP]" in text and notes[0] in text
    assert f"covered by {source}" not in sast["detail"], "this grants no coverage"


@pytest.mark.parametrize("where", ["target", "dead link"])
@pytest.mark.parametrize("paths", [INCLUDE, NO_FILTER], ids=["filter", "no filter"])
def test_a_source_that_the_target_controls_is_never_resolved(semgrep, tmp_path, where, paths):
    """A resolved rule is up to 1000 times larger than its source: the target could use up
    the time or the memory of the scan with one rule file, and its findings with them."""
    _write(semgrep, run=UNPROVEN)
    option, source = _source(semgrep, tmp_path, where, ("Python", paths))
    semgrep.seconds = lambda cmd: 9999.0 if cmd[-2:] == ["dump-config", option[1]] else 1.0
    rc, sast, _, notes = _three_reports(semgrep, tmp_path, *option)
    assert [cmd for cmd, _ in semgrep.started if cmd[-2:] == ["dump-config", option[1]]] == []
    assert (rc, sast["status"]) == (1, core.ENGINE_OK), "the finding of the script stays"
    assert (f"SAST: the path filters of {source} were not checked for the copies of "
            "1 python file(s)") in sast["detail"], sast
    assert notes == ["SAST: PATH FILTER GAP (python)"]


@pytest.mark.parametrize("script,language,paths", [
    (False, "Python", INCLUDE),  # no copy exists
    (True, "Python", NO_FILTER), (True, "Ruby", INCLUDE)])  # no filter, or it opens no copy
def test_no_path_filter_gap_without_a_filtered_rule_that_meets_a_copy(
        semgrep, tmp_path, script, language, paths):
    _write(semgrep, app__py="# text", **({"run": UNPROVEN} if script else {}))
    option, _ = _source(semgrep, tmp_path, "trusted", (language, paths))
    _, sast, text, notes = _three_reports(semgrep, tmp_path, *option)
    assert "PATH FILTER" not in sast["detail"] and notes == [] and "[ran]" in text, sast


@pytest.mark.parametrize("case", [
    "filters only", "one rule without a filter", "no list of files", "one copy opened",
    "an unknown source"])
def test_copies_that_only_filters_leave_out_are_a_gap_and_no_error(semgrep, tmp_path, case):
    (semgrep.target / "app.py").write_text("y()\n", encoding="utf-8")
    for name in ("run", "start"):
        (semgrep.target / name).write_text("#!/bin/bash\ny()\n", encoding="utf-8")
    rules = [("Bash", EXCLUDE)] + [("Bash", NO_FILTER)] * (case == "one rule without a filter")
    option, _ = _source(semgrep, tmp_path, "trusted", *rules)
    if case == "an unknown source":
        (semgrep.target / "own.yaml").write_text("rules: []\n", encoding="ascii")
        option += ["--semgrep-config", str(semgrep.target / "own.yaml")]
    dump = semgrep.answer

    def answer(cmd):
        if semgrep.of_copies(cmd):
            opened = [cmd[-1] + "/0.sh"] if case == "one copy opened" else []
            return json.dumps({"results": [], "errors": [],
                               "paths": {} if case == "no list of files" else {"scanned": opened}})
        return (2, "") if cmd[-1].endswith("own.yaml") and "dump-config" in cmd else dump(cmd)

    semgrep.answer = answer
    rc, sast, text, notes = _three_reports(semgrep, tmp_path, *option)
    assert "SAST: PATH FILTER GAP (shell)" in notes, sast
    if case == "filters only":
        assert (rc, sast["status"]) == (0, core.ENGINE_OK) and "[ran+GAP]" in text, sast
        assert ("2 file(s) not scanned as shell: every rule for it has a path filter, and "
                "semgrep opened no copy") in sast["detail"]
        assert "did not open it" not in sast["detail"]
        assert notes == ["SAST: PATH FILTER GAP (shell)", "SAST: NO COVERAGE (shell)"]
    else:
        assert (rc, sast["status"]) == (3, core.ENGINE_ERROR), sast
        assert "(semgrep did not open it)" in sast["detail"], sast


def test_a_path_filter_gap_alone_does_not_make_no_coverage_trusted():
    gap = {"status": core.ENGINE_NO_COVERAGE, "detail": "SAST: PATH FILTER GAP (python)"}
    assert core.engine_blind_spots({"sast": gap}) and core.engine_malfunctions({"sast": gap})


# -- a source that the scan can do without ---------------------------------------

@pytest.mark.parametrize("where,config", [
    ("registry", engine_sast.DEFAULT_REGISTRY_CONFIGS[0]), ("operator", "p/own")])
@pytest.mark.parametrize("why", ["exit code", "time", "dump", "memory"])
def test_a_source_that_cannot_be_resolved_does_not_stop_the_scan(
        semgrep, capsys, where, config, why):
    _write(semgrep, app__py="# text", run=UNPROVEN)
    asked = ["dump-config", config]
    semgrep.seconds = lambda cmd: 9999.0 if why == "time" and cmd[-2:] == asked else 1.0
    bad = {"exit code": (2, DUMP % "Python"), "dump": "a new format\n"}.get(why)

    def answer(cmd):
        if cmd[-2:] == asked and why == "memory":
            raise MemoryError
        return bad if cmd[-2:] == asked else None

    semgrep.answer = answer
    option = ["--semgrep-config", config] if where == "operator" else []
    rc, findings, sast, _ = _praetor(semgrep, capsys, *option, registry=where == "registry")
    assert (rc, sast["status"]) == (1, core.ENGINE_OK), sast
    assert findings == [("app.py", RULE), ("run", RULE)]
    assert all(config in cmd for cmd in semgrep.scans()), "it still runs"
    source = f"{where} config {config}"
    named = next(part for part in sast["detail"].split("; ") if part.startswith("unresolved: "))
    assert source in named and f"covered by {source}" not in sast["detail"], sast
    assert (f"SAST: the path filters of {source} were not checked for the copies of "
            "1 python file(s)") in sast["detail"], sast
    assert core.sast_gap_details(sast["detail"]) == ["SAST: PATH FILTER GAP (python)"]


@pytest.mark.parametrize("registry", [True, False], ids=["registry", "operator"])
def test_the_optional_sources_share_half_of_the_time_that_is_left(semgrep, capsys, registry):
    _write(semgrep, app__py="# text")
    packs = engine_sast.DEFAULT_REGISTRY_CONFIGS if registry else ["p/one", "p/two", "p/three"]
    option = [] if registry else [word for pack in packs for word in ("--semgrep-config", pack)]
    kind = "registry" if registry else "operator"

    def scan(seconds):
        semgrep.started.clear()
        semgrep.seconds = lambda cmd: seconds if cmd[-1] in packs else 1.0
        rc, findings, sast, _ = _praetor(
            semgrep, capsys, "--semgrep-timeout", "100", *option, registry=registry)
        assert (rc, findings, sast["status"]) == (1, [("app.py", RULE)], core.ENGINE_OK), sast
        unresolved = [pack for pack in packs
                      if f"covered by {kind} config {pack}" not in sast["detail"]]
        assert ("unresolved: " + ", ".join(f"{kind} config {pack}" for pack in unresolved)
                in sast["detail"]) == bool(unresolved), sast
        return ([left for cmd, left in semgrep.started if cmd[-1] in packs],
                semgrep.started[-1][1], unresolved)

    # Four processes of 1 s are before them, and one between them and the scan.
    assert scan(9999.0) == ([48.0], 47.0, packs)
    assert scan(20.0) == ([48.0, 28.0, 8.0], 47.0, packs[2:])
    assert scan(1.0) == ([48.0, 47.0, 46.0], 92.0, [])


# -- a config URL can be a credential --------------------------------------------

_SIGN = "Fake" + "Signature0123"


@pytest.mark.parametrize("url", [
    "https://rules.example/r.yaml?X-Sig=%s", "https://rules.example/r.yaml#%s",
    "https://user:%s@rules.example/r.yaml", "https://user:a/b?c#%s@rules.example/r.yaml",
    "https://rules.example/r.yaml?a=b c'%s"])
@pytest.mark.parametrize("case", ["scan works", "unresolved", "no time", "scan fails",
                                  "scan cannot start", "message in two lines"])
def test_the_private_part_of_a_config_url_is_never_shown(
        semgrep, tmp_path, capsys, monkeypatch, url, case):
    url %= _SIGN
    _write(semgrep, run=UNPROVEN)

    def answer(cmd):
        if cmd[-2:] == ["dump-config", url] and case == "unresolved":
            return (2, "")
        if "--config" in cmd and case in ("scan fails", "message in two lines"):
            return (7, "")
        if "--config" in cmd and case == "scan cannot start":
            raise OSError(f"cannot start {cmd}")
        return None

    semgrep.answer = answer
    semgrep.seconds = lambda cmd: 9999.0 if case == "no time" and cmd[-1] == url else 1.0
    real = core.run_tool

    def with_message(cmd, **kw):
        done = real(cmd, **kw)
        if done.returncode == 7:
            text = f"cannot fetch {url}"
            done.stderr = (text.replace(_SIGN, _SIGN[:4] + "\n" + _SIGN[4:])
                           if case == "message in two lines" else text)
        return done

    monkeypatch.setattr(core, "run_tool", with_message)
    out = tmp_path / "out"
    praetor.main([str(semgrep.target), "--format", "json", "--out", str(out), "--no-registry",
                  "--engines", "sast", "--fail-on", "HIGH", "--semgrep-config", url])
    said = capsys.readouterr()
    shown = {path.name: path.read_text(encoding="utf-8") for path in out.iterdir()}
    assert len(shown) >= 3
    shown.update(stdout=said.out, stderr=said.err)
    for name, text in shown.items():
        assert _SIGN[4:] not in text and "a/b" not in text, name
    detail = json.loads(shown["praetor-report.json"])["meta"]["engines"]["sast"]["detail"]
    assert "https://" in detail or case in ("scan fails", "message in two lines"), detail


@pytest.mark.parametrize("more", ["", " y" * 500])
def test_the_failure_text_of_semgrep_goes_through_the_mask(semgrep, capsys, monkeypatch, more):
    _write(semgrep, app__py="# text")
    semgrep.answer = lambda cmd: (7, "") if "--config" in cmd else None
    real = core.run_tool

    def with_message(cmd, **kw):
        done = real(cmd, **kw)
        if done.returncode == 7:
            done.stderr = "bad line: DB=postgres" + "://app:Zq7vX4k9@db/x" + more
        return done

    monkeypatch.setattr(core, "run_tool", with_message)
    _rc, _found, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == "error"
    assert "Zq7vX4k9" not in sast["detail"]
    assert ("exit 7; the message is too long to show safely" if more
            else "bad line: DB=postgres" + "://app:********@db/x") in sast["detail"], sast


def test_a_config_without_a_private_part_is_shown_as_it_is():
    detail = "ran configs=['p/x', 'https://rules.example/r.yaml']; at https://other.example/a?b=c"
    assert engine_sast.hide_config_secrets(detail, ["p/x"]) == detail
    assert engine_sast.hide_config_secrets(detail, ["https://rules.example/r.yaml"]) == (
        "ran configs=['p/x', 'https://rules.example/r.yaml']; at https://other.example/a?***")
    url = "https://rules.example/r.yaml?a=b"
    assert engine_sast.hide_config_secrets(f"no answer from {url}; (see {url})", [url]) == (
        "no answer from https://rules.example/r.yaml?***; (see https://rules.example/r.yaml?***)")


# -- git's own folder, TypeScript, docker ----------------------------------------

def test_the_samples_of_git_are_no_scripts_of_the_project(semgrep, capsys):
    hooks = semgrep.target / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "pre-commit.sample").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (hooks / "update.sample").write_text("#!/usr/bin/env python3\nx()\n", encoding="utf-8")
    (semgrep.target / "app.py").write_text("y()\n", encoding="utf-8")
    rc, findings, sast, _ = _praetor(semgrep, capsys)
    assert (rc, findings, core.sast_gap_details(sast["detail"])) == (0, [], []), sast
    assert len(semgrep.scans()) == 1
    # Only there, and only that suffix.
    (hooks / "own-tool").write_text(UNPROVEN + "\nx()\n", encoding="utf-8")
    (semgrep.target / "hooks").mkdir()
    (semgrep.target / "hooks" / "run.sample").write_text(UNPROVEN + "\nx()\n", encoding="utf-8")
    _, findings, _, _ = _praetor(semgrep, capsys)
    assert sorted(findings) == [(".git/hooks/own-tool", RULE), ("hooks/run.sample", RULE)]


@pytest.mark.skipif(os.name == "nt", reason="a backslash cannot be in a file name there")
def test_a_backslash_in_a_name_makes_no_git_hook(semgrep, capsys):
    (semgrep.target / "x\\.git\\hooks\\tool.sample").write_text(
        UNPROVEN + "\nx()\n", encoding="utf-8")
    _, findings, _, _ = _praetor(semgrep, capsys)
    assert len(findings) == 1 and findings[0][1] == RULE


@pytest.mark.parametrize("name,line", [("helper.py", "# text"), ("helper.PY", "# text"),
                                       ("helper.py", "#!/usr/bin/env python3")])
@pytest.mark.parametrize("target", [".", ".git/hooks", ".git/hooks/{}"])
def test_a_file_in_git_hooks_is_scanned_as_a_copy(semgrep, capsys, name, line, target):
    """The scan of the folder leaves out .git, so nothing there may be expected from it."""
    hooks = semgrep.target / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / name).write_text(line + "\nx()\n", encoding="utf-8")
    rc, findings, sast, _ = _praetor(
        semgrep, capsys, target=semgrep.target / target.format(name))
    assert len(findings) == 1 and findings[0][1] == RULE and rc == 1, sast
    assert findings[0][0].endswith(name)
    assert sast["status"] == core.ENGINE_OK and "not scanned" not in sast["detail"], sast


@pytest.mark.parametrize("name", ["tool.ts", "tool.tsx", "tool.TS"])
@pytest.mark.parametrize("line", ["#!/usr/bin/env node", "#!/opt/node/bin/node --test"])
def test_a_node_line_on_a_typescript_file_is_typescript(semgrep, capsys, monkeypatch, name, line):
    monkeypatch.setitem(globals(), "EXTENSIONS", EXTENSIONS + "typescript->.tsx\n")
    _write(semgrep, **{name.replace(".", "__"): line})
    _, _, sast, _ = _praetor(semgrep, capsys)
    copies = [os.path.basename(path) for scan in semgrep.copies for path in scan]
    assert copies == (["0.ts"] if name == "tool.TS" else []), "never a .js copy"
    assert sast["status"] == core.ENGINE_OK and "typescript covered by" in sast["detail"], sast
    assert "javascript" not in sast["detail"].split("; SAST:", 1)[1]


def test_docker_gets_the_time_to_pull_the_image(semgrep, monkeypatch):
    """The query for the engine path is the first command that needs the image."""
    def timeouts(mode, pull, budget=900):
        monkeypatch.setattr(engine_sast, "detect_runtime", lambda *a, **kw: {
            "mode": mode, "prefix": ["/trusted/" + mode], "available": True, "detail": "x"})
        semgrep.started.clear()
        semgrep.clock, semgrep.seconds = 100.0, lambda cmd: (
            pull if "--dump-engine-path" in cmd else 0.0)
        coverage = engine_sast.language_coverage(
            ["app.py"], praetor.BUNDLED_SEMGREP, target=str(semgrep.target), timeout=budget)
        return coverage["metadata_error"], [timeout for _, timeout in semgrep.started][:2]

    assert timeouts("docker", 300.0) == (None, [900.0, 600.0])
    with pytest.raises(engine_sast.RulesetEligibilityError,
                       match="engine-path query failed: timed out; .*not scanned: every file"):
        timeouts("docker", 9999.0)
    # Elsewhere a quarter of what is left, so that the operator can raise it.
    assert timeouts("native", 0.0) == (None, [225.0, 225.0])
    assert timeouts("native", 0.0, budget=60) == (None, [15.0, 15.0])
    assert timeouts("native", 12.0, budget=60) == (None, [15.0, 12.0])


# -- what scripts can cost, and what they cannot take away ---------------------

def test_a_folder_scan_that_opens_nothing_takes_no_finding_of_a_script(semgrep, capsys):
    """The real semgrep does not open .git, and PRAETOR lists the hooks in it."""
    _write(semgrep, app__py="# text", run="#!/usr/bin/env python3")
    empty = json.dumps({"results": [], "errors": [], "paths": {"scanned": []}})
    semgrep.answer = lambda cmd: (
        empty if "--json" in cmd and not semgrep.of_copies(cmd) else None)
    rc, findings, sast, _ = _praetor(semgrep, capsys)
    assert findings == [("run", RULE)] and rc == 1
    assert sast["status"] == core.ENGINE_ERROR and "scope disagreement" in sast["detail"], sast


def test_an_unreadable_file_is_not_called_a_script(semgrep, capsys, monkeypatch):
    image, real_open = semgrep.target / "img", os.open
    image.write_text("data", encoding="utf-8")

    def deny(path, *args, **kwargs):
        if path == str(image):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny)
    rc, _, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == core.ENGINE_ERROR and rc == 3
    assert "1 file(s) not scanned and not readable, first line unknown: img" in sast["detail"]
    assert "script" not in sast["detail"], sast


def test_copying_scripts_ends_with_the_time_budget(semgrep, capsys, monkeypatch):
    for index in range(50):
        (semgrep.target / f"run{index}").write_text(UNPROVEN + "\nx()\n", encoding="utf-8")
    real_workdir, real_open = core.ToolFinder.workdir, core.open_regular
    copying = []

    def workdir(self):
        copying.append(True)
        return real_workdir(self)

    def slow_open(path):
        semgrep.clock += 100.0 if copying else 0.0
        return real_open(path)

    monkeypatch.setattr(core.ToolFinder, "workdir", workdir)
    monkeypatch.setattr(core, "open_regular", slow_open)
    rc, _, sast, _ = _praetor(semgrep, capsys)
    assert semgrep.clock <= 100.0 + 900.0, "the target chose how long the copies take"
    assert "50 file(s) not scanned as python" in sast["detail"] and rc == 3, sast


@pytest.mark.skipif(os.name == "nt", reason="there the two names are one file")
def test_two_files_that_differ_only_in_case_are_two_findings(semgrep, capsys):
    _write(semgrep, a__py="# text", a__PY="# text")
    _, findings, _, _ = _praetor(semgrep, capsys)
    assert sorted(findings) == [("a.PY", RULE), ("a.py", RULE)]


def test_a_finding_from_a_copy_is_masked_like_every_other(semgrep, capsys):
    key = "AKIA" + "Q7RTZWMK9L2VD4NB"
    (semgrep.target / "run").write_text(
        f"{UNPROVEN}\nx({' ' * 180}'{key}')\n", encoding="utf-8")

    def answer(cmd):
        if not semgrep.of_copies(cmd):
            return None
        copy = os.path.join(cmd[-1], "0.py")
        return json.dumps({"errors": [], "paths": {"scanned": [copy]}, "results": [{
            "path": copy, "check_id": RULE, "start": {"line": 2},
            "extra": {"severity": "ERROR", "message": "m" * 585 + " " + key,
                      "fix": "f" * 385 + " " + key,
                      "metadata": {"shortDescription": "calls " + key}}}]})

    semgrep.answer = answer
    _, findings, _, full = _praetor(semgrep, capsys)
    assert findings == [("run", RULE)]
    assert key[:12] not in json.dumps(full), "a cut before the mask shows a part of the key"

def test_any_number_of_scripts_costs_one_scan_for_each_language(semgrep, capsys):
    _write(semgrep, app__py="# text")
    counts = []
    for number in (1, 40):
        for index in range(number):
            for kind, line in (("a", UNPROVEN), ("b", "#!/usr/bin/env node")):
                folder = semgrep.target / f"{kind}{index}"
                folder.mkdir(exist_ok=True)
                (folder / "pre-commit").write_text(line + "\nx()\n", encoding="utf-8")
        semgrep.started.clear()
        semgrep.copies.clear()
        rc, findings, sast, _ = _praetor(semgrep, capsys)
        assert rc == 1 and sast["status"] == core.ENGINE_OK, sast
        assert ("app.py", RULE) in findings and ("a0/pre-commit", RULE) in findings
        assert len(findings) == number + 1, "each finding belongs to the file with that text"
        assert sorted(map(len, semgrep.copies)) == [number, number]
        counts.append(([len(cmd) for cmd, _ in semgrep.started]))
    assert counts[0] == counts[1], "the target chose the number of processes or arguments"
    assert semgrep.scans()[0][-1] == str(semgrep.target) and len(semgrep.scans()) == 3


def test_a_copy_is_private_data_that_is_removed(semgrep, capsys):
    script = semgrep.target / "run.tool"
    script.write_text(UNPROVEN + "\nx()\n", encoding="utf-8")
    script.chmod(0o755)
    _praetor(semgrep, capsys)
    (copy, mode), = semgrep.copies[0].items()
    assert copy.endswith(".py") and not mode & 0o111, "nothing in a copy may be run"
    assert not copy.startswith(str(semgrep.target)) and not os.path.exists(os.path.dirname(copy))


@pytest.mark.parametrize("vulnerable", [True, False])
@pytest.mark.parametrize("failure", ["timeout", "no-time", "exit-2", "unparseable",
                                     "other-shape", "crash", "no-place"])
def test_scripts_that_fail_take_no_finding_of_another_file(
        semgrep, capsys, monkeypatch, failure, vulnerable):
    if vulnerable:
        _write(semgrep, app__py="# text")
    for index in range(7):
        (semgrep.target / f"run{index}.tool").write_text(UNPROVEN + "\ny()\n", encoding="utf-8")
    if failure == "timeout":
        semgrep.seconds = lambda cmd: 9999.0 if semgrep.of_copies(cmd) else 1.0
    elif failure == "no-time":  # The scan of the target takes all that is left.
        semgrep.seconds = lambda cmd: 900.0 - (semgrep.clock - 100.0) if "--json" in cmd else 1.0
    elif failure == "no-place":
        def refuse(self):
            raise OSError(errno.ENOSPC, "No space left on device")
        monkeypatch.setattr(core.ToolFinder, "workdir", refuse)
    else:
        def answer(cmd):
            if not semgrep.of_copies(cmd):
                return None
            if failure == "crash":
                raise OSError("Argument list too long")
            return {"exit-2": (2, semgrep.real_scan(cmd)), "unparseable": "not JSON",
                    "other-shape": "[1]"}[failure]
        semgrep.answer = answer
    rc, findings, sast, _ = _praetor(semgrep, capsys)
    assert findings == [("app.py", RULE)] * vulnerable
    assert sast["status"] == core.ENGINE_ERROR and rc == (1 if vulnerable else 3), sast
    assert "7 file(s) not scanned as python: run0.tool (" in sast["detail"], sast
    assert "and 2 more" in sast["detail"] and "run5.tool" not in sast["detail"], sast


def test_a_file_that_is_not_copied_is_named_and_the_others_are_scanned(
        semgrep, tmp_path, monkeypatch):
    names = ["large", "link", "pipe", "gone", "secret", "good"]
    large, link, pipe, gone, secret, good = (semgrep.target / name for name in names)
    for path in (large, secret, good):
        path.write_text(UNPROVEN + "\nx()\n", encoding="utf-8")
    with open(large, "a", encoding="utf-8") as fh:
        fh.write("#" * engine_sast._MAX_TARGET_BYTES)
    link.symlink_to(good)
    os.mkfifo(pipe)
    real_open = os.open

    def deny(path, *args, **kwargs):
        if path == str(secret):
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny)
    result = engine_sast.run(
        str(semgrep.target), praetor.BUNDLED_SEMGREP, use_registry=False,
        scripts={"python": [(str(semgrep.target / name), ".py") for name in names]})
    assert [(f.file, f.line) for f in result["findings"]] == [("good", 2)]
    assert result["status"] == core.ENGINE_ERROR
    assert ("5 file(s) not scanned as python: gone (No such file or directory), large (too large), "
            "link (not a regular file), pipe (not a regular file), "
            "secret (Permission denied)") in result["detail"], result


@pytest.mark.parametrize("name", ["pre-commit", "run.tool"])
@pytest.mark.parametrize("why", ["too large", "unreadable"])
def test_a_script_that_cannot_be_scanned_blocks_the_gate(
        semgrep, capsys, monkeypatch, name, why):
    """From the walk on: the text walker drops both kinds with a note that blocks nothing."""
    path = semgrep.target / name
    path.write_text(UNPROVEN + "\n" + "#" * 3_000_001, encoding="utf-8")
    if why == "unreadable":
        real_open = os.open

        def deny(at, *args, **kwargs):
            if at == str(path):
                raise PermissionError(errno.EACCES, "Permission denied", at)
            return real_open(at, *args, **kwargs)

        monkeypatch.setattr(os, "open", deny)
    rc, _, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == core.ENGINE_ERROR and rc == 3, sast
    assert "1 file(s) not scanned " in sast["detail"] and name in sast["detail"], sast


def test_the_copies_have_a_total_limit(semgrep, capsys, monkeypatch):
    """A sparse file takes no room in the tree, and its copy does."""
    monkeypatch.setattr(engine_sast, "_COPY_BOUND", 50)
    _write(semgrep, a__tool=UNPROVEN, b__tool=UNPROVEN)
    rc, findings, sast, _ = _praetor(semgrep, capsys)
    assert findings == [("a.tool", RULE)] and rc == 1
    assert "1 file(s) not scanned as python: b.tool" in sast["detail"], sast


@pytest.mark.parametrize("vulnerable,rc", [(True, 1), (False, 3)])
def test_exit_2_is_an_error_beside_complete_json(semgrep, capsys, vulnerable, rc):
    (semgrep.target / "app.py").write_text("x()\n" if vulnerable else "y()\n", encoding="utf-8")
    semgrep.answer = lambda cmd: (2, semgrep.real_scan(cmd)) if "--json" in cmd else None
    got, findings, sast, _ = _praetor(semgrep, capsys)
    assert sast["status"] == core.ENGINE_ERROR and "exit 2" in sast["detail"], sast
    assert findings == [("app.py", RULE)] * vulnerable and got == rc


def test_all_sast_processes_share_one_time_budget(semgrep, capsys):
    _write(semgrep, app__py="# text", a__tool=UNPROVEN)
    semgrep.seconds = lambda cmd: 3.0
    rc, findings, sast, _ = _praetor(semgrep, capsys, "--semgrep-timeout", "20")
    # 5 processes for coverage and probe, then the scan. The scan of the copies has 2 s.
    assert [timeout for _, timeout in semgrep.started][-2:] == [5.0, 2.0], semgrep.started
    assert semgrep.clock == 120.0 and all(timeout <= 20 for _, timeout in semgrep.started)
    assert findings == [("app.py", RULE)] and rc == 1
    assert "not scanned as python: a.tool (semgrep timed out)" in sast["detail"], sast


@pytest.mark.parametrize("budget", range(1, 18, 2))
def test_a_budget_that_ends_early_is_an_error_that_says_so(semgrep, capsys, budget):
    """Wherever it ends: probe, metadata, rule resolution, second probe, scan."""
    _write(semgrep, app__py="# text")
    semgrep.seconds = lambda cmd: 3.0
    rc, _, sast, _ = _praetor(semgrep, capsys, "--semgrep-timeout", str(budget))
    assert semgrep.clock <= 100.0 + budget, semgrep.started
    assert sast["status"] == core.ENGINE_ERROR and rc == 3, sast
    assert "not scanned" in sast["detail"], sast


def test_a_budget_that_is_enough_is_no_error(semgrep, capsys):
    (semgrep.target / "app.py").write_text("y()\n", encoding="utf-8")
    semgrep.seconds = lambda cmd: 3.0
    rc, _, sast, _ = _praetor(semgrep, capsys, "--semgrep-timeout", "18")
    assert (semgrep.clock, sast["status"], rc) == (118.0, core.ENGINE_OK, 0), sast
