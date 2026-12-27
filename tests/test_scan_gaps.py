"""
A scan names every file it could not read, so a later compare can tell an old
unread file from a new one.

Each test names the guard it protects. Fixtures are built from parts so this
file is not itself a finding.
"""
import json
import os
import stat
import subprocess
import types

import pytest

import core
import engine_aisec
import engine_model
import engine_sast
import engine_secrets
import praetor

_BAD = b"# a comment\nvalue = 1\n" + b"\xff" + b"\nmore = 2\n"
_BIN = b"\x01" * 40
_PAD = "x" * 200
_MAX = 80
RULE = "praetor-py-eval-exec"
DUMP = ('config = Valid { rules =\n  [{ Rule.id = ("r", _);\n'
        "  target_selector = (Some [%s]);\n"
        "  target_analyzer = x; paths = None; }];\n  invalid_rules = [];\n}\n")
EXTENSIONS = ("Language to supported file extension mappings:\n"
              "python->.py\njs->.js\nts->.ts\nbash->.sh\nruby->.rb\nhtml->.html\n")
UNPROVEN = "#!/opt/venv/bin/python3.11"
_RULES = praetor.BUNDLED_SEMGREP


def _args(target, engines="secrets,aisec", max_bytes=_MAX):
    return praetor.parse_args([
        target, "--engines", engines, "--quiet", "--no-registry",
        "--max-file-size", str(max_bytes),
    ])


def _scan(target, engines=("secrets", "aisec"), max_bytes=_MAX):
    target = os.path.abspath(target)
    flag = ",".join(engines)
    return praetor._scan_tree(target, _args(target, flag, max_bytes), list(engines))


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


@pytest.fixture
def semgrep(tmp_path, monkeypatch):
    """A fake semgrep behind `core.run_tool`. `answer(cmd)` may replace an answer."""
    state = types.SimpleNamespace(
        target=tmp_path / "target", started=[], copies=[],
        answer=lambda cmd: None)
    state.target.mkdir()
    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: (
        "/trusted/semgrep" if name == "semgrep" else None))

    def scan(cmd):
        folder, files = cmd[-1], [cmd[-1]]
        if os.path.isdir(folder):
            files = sorted(os.path.join(at, name) for at, _, names in os.walk(folder)
                           for name in names)
            files = [path for path in files if stat.S_ISREG(os.lstat(path).st_mode)]
        if not folder.startswith(str(state.target)):
            state.copies.append(folder)
        opened, found = [], []
        for path in files:
            suffix = os.path.splitext(path)[1]
            if "->" + suffix in EXTENSIONS and suffix:
                opened.append(path)
            rule = {".py": RULE, ".sh": "shell-rule"}.get(suffix)
            try:
                lines = open(path, encoding="utf-8")
            except OSError:
                continue
            with lines:
                for number, line in enumerate(lines, 1):
                    if rule and line == "x()\n":
                        found.append({"path": path, "check_id": rule,
                                      "start": {"line": number},
                                      "extra": {"severity": "ERROR", "message": "fixture"}})
        return json.dumps({"results": found, "errors": [], "paths": {"scanned": opened}})

    def run_tool(cmd, *, timeout, tools=None, env=None):
        state.started.append(cmd)
        answer = state.answer(cmd)
        if answer is None:
            answer = ("/trusted/semgrep-core\n" if "--dump-engine-path" in cmd
                      else EXTENSIONS if "-dump_extensions" in cmd
                      else DUMP % "Python; Js; Ts" if "dump-config" in cmd
                      else scan(cmd) if "--json" in cmd else "1.177.0\n")
        if isinstance(answer, tuple) and len(answer) == 3:
            code, output, err = answer
        elif isinstance(answer, tuple):
            code, output, err = answer[0], answer[1], ""
        else:
            code, output, err = 0, answer, ""
        return subprocess.CompletedProcess(cmd, code, output, err)

    def of_copies(cmd):
        return "--json" in cmd and not cmd[-1].startswith(str(state.target))

    monkeypatch.setattr(core, "run_tool", run_tool)
    state.real_scan, state.of_copies = scan, of_copies
    return state


def _sast(target, max_bytes=core.DEFAULT_MAX_BYTES):
    target = os.path.abspath(target)
    return praetor._scan_tree(
        target, _args(target, "sast", max_bytes), ["sast"])


def _detail_ok(opened, extra="", findings=0, errors=0, coverage=None):
    if coverage is None:
        coverage = "SAST: python covered by pinned rules (1 rule)"
    text = (f"semgrep 1.177.0; ran configs={[_RULES]!r}; scan errors={errors}; "
            f"Semgrep opened {opened} file(s){extra}")
    return f"{text} ({findings} finding(s)) via native; {coverage}"


# -- refused names every skipped file -----------------------------------------

def test_refused_holds_every_oversize_file(tmp_path):
    """Guard: refused keeps all 25 names; the report still lists 20 examples."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    names = []
    for i in range(24):
        name = "big%02d.py" % i
        names.append(name)
        _write(root, name, _PAD)
    _write(root, "vendor/secret.py", _PAD)
    names.append("vendor/secret.py")
    scan = _scan(str(root))
    assert set(scan.refused) == set(names)
    assert set(scan.refused.values()) == {"oversize"}
    assert len(scan.meta["scope"]["oversize_examples"]) == 20
    assert "refused" not in scan.meta and "refused" not in scan.meta["scope"]
    alone = tmp_path / "alone.py"
    alone.write_text(_PAD, encoding="utf-8")
    one = _scan(str(alone))
    assert one.refused == {"alone.py": "oversize"}


def test_refused_holds_every_binary_file(tmp_path):
    """Guard: refused keeps all 25 binary names; the report still lists 20."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    names = []
    for i in range(24):
        name = "bin%02d.py" % i
        names.append(name)
        _write(root, name, _BIN)
    _write(root, "vendor/blob.py", _BIN)
    names.append("vendor/blob.py")
    scan = _scan(str(root))
    assert set(scan.refused) == set(names)
    assert set(scan.refused.values()) == {"binary"}
    assert len(scan.meta["scope"]["binary_examples"]) == 20
    alone = tmp_path / "blob.py"
    alone.write_bytes(_BIN)
    one = _scan(str(alone))
    assert one.refused == {"blob.py": "binary"}


# -- decode gaps --------------------------------------------------------------

def test_undecodable_files_are_named_in_secrets_and_aisec_gaps(tmp_path):
    """Guard: each undecodable file is one gap entry, and seven files make seven."""
    _write(tmp_path, "ok.py", "x = 1\n")
    names = []
    for i in range(7):
        name = "bad%d.py" % i
        names.append(name)
        _write(tmp_path, name, _BAD)
    scan = _scan(str(tmp_path))
    for engine in ("secrets", "aisec"):
        got = sorted(scan.gaps[engine])
        assert got == [(name, "UnicodeDecodeError") for name in names]


def test_an_engine_that_raises_is_a_gap_without_a_file(tmp_path, monkeypatch):
    """Guard: if the engine itself raised, the gap is (None, "error")."""
    _write(tmp_path, "ok.py", "x = 1\n")

    def boom(*_a, **_k):
        raise RuntimeError("stopped")

    monkeypatch.setattr(engine_secrets, "scan", boom)
    scan = _scan(str(tmp_path), engines=("secrets",))
    assert scan.gaps["secrets"] == [(None, "error")]


# -- sast gaps, and detail stays as it is today --------------------------------

def test_sast_missing_path_is_not_opened(semgrep):
    """Guard: a path semgrep did not open is named not-opened; detail is unchanged."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    (semgrep.target / "missed.py").write_text("y()\n", encoding="utf-8")

    def answer(cmd):
        if "--json" not in cmd or semgrep.of_copies(cmd):
            return None
        data = json.loads(semgrep.real_scan(cmd))
        data["paths"]["scanned"] = [p for p in data["paths"]["scanned"]
                                    if not p.endswith("missed.py")]
        return json.dumps(data)

    semgrep.answer = answer
    scan = _sast(semgrep.target)
    assert ("missed.py", "not-opened") in scan.gaps["sast"]
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(
        1, "; 1 eligible file(s) not scanned", findings=1)


def test_sast_script_too_large_is_script_not_scanned(semgrep):
    """Guard: a script over the copy cap is script-not-scanned; detail is unchanged."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    body = UNPROVEN + "\n" + "#" * (engine_sast._MAX_TARGET_BYTES + 1)
    (semgrep.target / "large").write_text(body, encoding="utf-8")
    scan = _sast(semgrep.target)
    assert ("large", "script-not-scanned") in scan.gaps["sast"]
    extra = "; 1 file(s) not scanned as python: large (too large)"
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra)


def test_sast_script_name_with_brackets_and_comma(semgrep):
    """Guard: the path is kept whole; it is not cut out of the detail string."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    name = "a[b],c"
    body = UNPROVEN + "\n" + "#" * (engine_sast._MAX_TARGET_BYTES + 1)
    (semgrep.target / name).write_text(body, encoding="utf-8")
    scan = _sast(semgrep.target)
    assert (name, "script-not-scanned") in scan.gaps["sast"]
    extra = "; 1 file(s) not scanned as python: a[b],c (too large)"
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra)


def _inject_error(semgrep, error, copies=False):
    def answer(cmd):
        if "--json" not in cmd:
            return None
        if copies != semgrep.of_copies(cmd):
            return None
        data = json.loads(semgrep.real_scan(cmd))
        err = dict(error)
        if "path" in err and err["path"] == "FILE":
            scanned = data["paths"]["scanned"]
            err["path"] = scanned[0] if scanned else "FILE"
        data["errors"] = [err]
        return json.dumps(data)
    semgrep.answer = answer


def test_sast_partial_parsing_with_a_path(semgrep):
    """Guard: PartialParsing with a path is a gap of that path; detail is unchanged."""
    path = semgrep.target / "ok.py"
    path.write_text("y()\n", encoding="utf-8")
    _inject_error(semgrep, {"level": "warn", "path": "FILE",
                            "type": ["PartialParsing", [{"path": "FILE"}]]})
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [("ok.py", "PartialParsing")]
    extra = ("; ALL reported errors are PartialParsing -- some source could not "
             "be parsed, the rest was scanned; --fail-on still refuses to certify "
             "this clean (see core.GATE_TRUSTED_STATUSES)")
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra, errors=1)


def test_sast_timeout_with_a_path(semgrep):
    """Guard: Timeout with a path is a gap of that path; detail is unchanged."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    _inject_error(semgrep, {"level": "warn", "path": "FILE", "type": "Timeout"})
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [("ok.py", "Timeout")]
    extra = "; Semgrep reported file/analysis errors -- SAST coverage cannot be certified"
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra, errors=1)


def test_sast_error_without_a_path(semgrep):
    """Guard: an error with no path is (None, type name); detail is unchanged."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    _inject_error(semgrep, {"level": "warn", "type": "Timeout"})
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "Timeout")]
    extra = "; Semgrep reported file/analysis errors -- SAST coverage cannot be certified"
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra, errors=1)


def test_sast_error_in_a_copy_names_the_original(semgrep):
    """Guard: a copy-scan error names the original file; detail is unchanged."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    (semgrep.target / "run.tool").write_text(UNPROVEN + "\ny()\n", encoding="utf-8")

    def answer(cmd):
        if not semgrep.of_copies(cmd):
            return None
        data = json.loads(semgrep.real_scan(cmd))
        copy = data["paths"]["scanned"][0]
        data["errors"] = [{"level": "warn", "path": copy, "type": "Timeout"}]
        return json.dumps(data)

    semgrep.answer = answer
    scan = _sast(semgrep.target)
    assert ("run.tool", "Timeout") in scan.gaps["sast"]
    extra = "; Semgrep reported file/analysis errors -- SAST coverage cannot be certified"
    # Main scan opened ok.py; the copy of run.tool was opened too.
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(2, extra, errors=1)


def test_sast_error_path_outside_the_folder(semgrep):
    """Guard: a path outside the scanned folder is (None, type name)."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    outside = str(semgrep.target.parent / "elsewhere.py")
    _inject_error(semgrep, {"level": "warn", "path": outside, "type": "Timeout"})
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "Timeout")]
    extra = "; Semgrep reported file/analysis errors -- SAST coverage cannot be certified"
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra, errors=1)


def test_sast_rejected_disable_nosem(semgrep):
    """Guard: rejected --disable-nosem is nosem-rejected; detail is unchanged."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")

    def answer(cmd):
        if "--json" in cmd and "--disable-nosem" in cmd:
            return (2, "", "unknown option --disable-nosem")
        return None

    semgrep.answer = answer
    scan = _sast(semgrep.target)
    assert (None, "nosem-rejected") in scan.gaps["sast"]
    extra = ("; NOTE this semgrep rejected --disable-nosem; retry omitted exactly "
             "that flag -- upgrade semgrep for full protection; --disable-nosem was "
             "rejected and --honor-inline-ignores was not given, so SAST cannot "
             "certify that findings on nosemgrep lines were reported")
    assert scan.engine_meta["sast"]["detail"] == _detail_ok(1, extra)


def test_sast_no_semgrep(tmp_path, monkeypatch):
    """Guard: with no run, sast gaps are (None, unavailable); detail is unchanged."""
    (tmp_path / "ok.py").write_text("y()\n", encoding="utf-8")
    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: None)
    scan = _sast(tmp_path)
    assert scan.gaps["sast"] == [(None, "unavailable")]
    assert scan.engine_meta["sast"]["status"] == "unavailable"


def test_sast_metadata_error(semgrep):
    """Guard: metadata_error makes the gap (None, error); detail still names the query."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    semgrep.answer = lambda cmd: (2, EXTENSIONS) if "-dump_extensions" in cmd else None
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "error")]
    assert "extension-list query" in scan.engine_meta["sast"]["detail"]


def test_blind_engine_with_nothing_to_name(tmp_path, monkeypatch):
    """Guard: a blind engine whose list would be empty gets (None, state)."""
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("x==1\n", encoding="utf-8")

    def no_sca(*_a, **_k):
        return {"findings": [], "status": "unavailable",
                "detail": "no backend", "backend": "none"}

    monkeypatch.setattr(praetor.engine_sca, "run", no_sca)
    scan = praetor._scan_tree(
        str(tmp_path), _args(str(tmp_path), "sca", core.DEFAULT_MAX_BYTES), ["sca"])
    assert scan.gaps["sca"] == [(None, "unavailable")]


# -- old gaps and new refusals ------------------------------------------------

def _pair(tmp_path, head_extra=None, base_extra=None):
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    _write(base, "bad.py", _BAD)
    _write(head, "bad.py", _BAD)
    if base_extra:
        base_extra(base)
    if head_extra:
        head_extra(head)
    return _scan(str(head)), _scan(str(base))


def _against(head, bases, name):
    new_gaps, old_gaps = praetor._split_gaps(
        head, bases, core.same_regular_file)
    held = types.SimpleNamespace(new_gaps=new_gaps, old_gaps=old_gaps)
    paths = sorted({path for path, _kind in old_gaps.get(name) or ()})
    return paths, praetor._engine_excused(held, name)


def test_old_gaps_unchanged_file_is_old(tmp_path):
    """Guard: the same unread file, unchanged, is old."""
    head, base = _pair(tmp_path)
    paths, excused = _against(head, [base], "secrets")
    assert paths == ["bad.py"]
    assert excused


def test_old_gaps_one_byte_changed_is_none(tmp_path):
    """Guard: one byte changed means the gap is not old."""
    def change(root):
        _write(root, "bad.py", _BAD + b"\n")
    head, base = _pair(tmp_path, head_extra=change)
    _paths, excused = _against(head, [base], "secrets")
    assert not excused


def test_old_gaps_new_file_is_none(tmp_path):
    """Guard: a new unread file is not excused."""
    def add(root):
        _write(root, "new.py", _BAD)
    head, base = _pair(tmp_path, head_extra=add)
    _paths, excused = _against(head, [base], "secrets")
    assert not excused


def test_old_gaps_moved_file_is_none(tmp_path):
    """Guard: a moved unread file is not the old path."""
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    _write(base, "a/bad.py", _BAD)
    _write(head, "b/bad.py", _BAD)
    _paths, excused = _against(_scan(str(head)), [_scan(str(base))], "secrets")
    assert not excused


def test_old_gaps_another_kind_in_base_is_none(semgrep, tmp_path):
    """Guard: the same path with another kind in base is not old."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    _inject_error(semgrep, {"level": "warn", "path": "FILE", "type": "Timeout"})
    head = _sast(semgrep.target)
    base_dir = tmp_path / "base"
    base_dir.mkdir()
    (base_dir / "ok.py").write_text("y()\n", encoding="utf-8")
    # Point the fake at the base folder for the second scan.
    old_target = semgrep.target
    semgrep.target = base_dir
    _inject_error(semgrep, {"level": "warn", "path": "FILE",
                            "type": ["PartialParsing", [{"path": "FILE"}]]})
    base = _sast(base_dir)
    semgrep.target = old_target
    _paths, excused = _against(head, [base], "sast")
    assert not excused


def test_old_gaps_timeout_only_in_head_is_none(semgrep, tmp_path):
    """Guard: a Timeout that only head has is not old."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    _inject_error(semgrep, {"level": "warn", "path": "FILE", "type": "Timeout"})
    head = _sast(semgrep.target)
    base_dir = tmp_path / "base"
    base_dir.mkdir()
    (base_dir / "ok.py").write_text("y()\n", encoding="utf-8")
    old_target = semgrep.target
    semgrep.target = base_dir
    semgrep.answer = lambda cmd: None
    base = _sast(base_dir)
    semgrep.target = old_target
    _paths, excused = _against(head, [base], "sast")
    assert not excused


def test_old_gaps_one_old_and_one_new_is_none(tmp_path):
    """Guard: one entry that is not old is not excused."""
    def add(root):
        _write(root, "new.py", _BAD)
    head, base = _pair(tmp_path, head_extra=add)
    _paths, excused = _against(head, [base], "secrets")
    assert not excused


def test_old_gaps_two_bases_each_explain_one_entry(tmp_path):
    """Guard: two bases, each explaining one entry, count as old."""
    head = tmp_path / "head"
    b1, b2 = tmp_path / "b1", tmp_path / "b2"
    for folder in (head, b1, b2):
        folder.mkdir()
        _write(folder, "ok.py", "x = 1\n")
    _write(head, "one.py", _BAD)
    _write(head, "two.py", _BAD)
    _write(b1, "one.py", _BAD)
    _write(b2, "two.py", _BAD)
    paths, excused = _against(
        _scan(str(head)), [_scan(str(b1)), _scan(str(b2))], "secrets")
    assert paths == ["one.py", "two.py"]
    assert excused


def _oversize_tree(root, count, start=0):
    os.makedirs(root, exist_ok=True)
    _write(root, "ok.py", "x = 1\n")
    names = []
    for i in range(start, start + count):
        name = "big%02d.py" % i
        names.append(name)
        _write(root, name, _PAD)
    return names


def test_new_refused_unchanged_is_not_new(tmp_path):
    """Guard: the same refused file, unchanged, is old."""
    base, head = tmp_path / "base", tmp_path / "head"
    _oversize_tree(base, 1)
    _oversize_tree(head, 1)
    assert praetor._new_refused(_scan(str(head)), [_scan(str(base))]) == []


def test_new_refused_one_byte_changed_is_new(tmp_path):
    """Guard: one byte changed means the refusal is new."""
    base, head = tmp_path / "base", tmp_path / "head"
    _oversize_tree(base, 1)
    _oversize_tree(head, 1)
    _write(head, "big00.py", _PAD + "y")
    assert praetor._new_refused(_scan(str(head)), [_scan(str(base))]) == [
        ("big00.py", "oversize")]


def test_new_refused_new_file_is_named(tmp_path):
    """Guard: file 25 is new and is named."""
    base, head = tmp_path / "base", tmp_path / "head"
    _oversize_tree(base, 24)
    names = _oversize_tree(head, 25)
    got = praetor._new_refused(_scan(str(head)), [_scan(str(base))])
    assert got == [("big24.py", "oversize")]
    assert names[-1] == "big24.py"


def test_new_refused_moved_file_is_new(tmp_path):
    """Guard: a moved refused file is new at the new path."""
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    _write(base, "a/big.py", _PAD)
    _write(head, "b/big.py", _PAD)
    assert praetor._new_refused(_scan(str(head)), [_scan(str(base))]) == [
        ("b/big.py", "oversize")]


def test_new_refused_another_kind_in_base_is_new(tmp_path):
    """Guard: the same path refused for another kind in base is new."""
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    _write(base, "same.py", _BIN + b"\x01" * 20)
    _write(head, "same.py", _PAD)
    assert praetor._new_refused(_scan(str(head)), [_scan(str(base))]) == [
        ("same.py", "oversize")]


def test_new_refused_base_had_the_bytes_but_did_not_refuse(tmp_path):
    """Guard: same bytes the base did not refuse are new when head refuses them."""
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    _write(base, "big.py", _PAD)
    _write(head, "big.py", _PAD)
    head_scan = _scan(str(head), max_bytes=_MAX)
    base_scan = _scan(str(base), max_bytes=10_000)
    assert "big.py" not in base_scan.refused
    assert praetor._new_refused(head_scan, [base_scan]) == [("big.py", "oversize")]


# -- same_regular_file --------------------------------------------------------

def test_same_regular_file_link_is_false(tmp_path):
    """Guard: a link to an equal file is False, in either place."""
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"same")
    b.write_bytes(b"same")
    link_a, link_b = tmp_path / "la", tmp_path / "lb"
    link_a.symlink_to(a)
    link_b.symlink_to(b)
    assert core.same_regular_file(str(a), str(b)) is True
    assert core.same_regular_file(str(link_a), str(b)) is False
    assert core.same_regular_file(str(a), str(link_b)) is False


def test_same_regular_file_one_byte_at_the_end(tmp_path):
    """Guard: equal size with one other byte at the end of a 3 MB file is False."""
    n = 3 * 1024 * 1024
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"x" * n)
    b.write_bytes(b"x" * (n - 1) + b"y")
    assert core.same_regular_file(str(a), str(b)) is False
    assert core.same_regular_file(str(a), str(a)) is True


def test_same_regular_file_folder_missing_and_pipe(tmp_path):
    """Guard: a folder, a missing file and a pipe are False and do not wait."""
    regular = tmp_path / "f"
    regular.write_bytes(b"x")
    folder = tmp_path / "d"
    folder.mkdir()
    missing = tmp_path / "gone"
    assert core.same_regular_file(str(folder), str(regular)) is False
    assert core.same_regular_file(str(regular), str(folder)) is False
    assert core.same_regular_file(str(missing), str(regular)) is False
    fifo = tmp_path / "p"
    if not hasattr(os, "mkfifo"):
        pytest.skip("no mkfifo")
    os.mkfifo(fifo)
    assert core.same_regular_file(str(fifo), str(regular)) is False
    assert core.same_regular_file(str(regular), str(fifo)) is False


def _read_then_raise(scan_files, reader):
    for sf in scan_files:
        reader(sf.abspath)
    raise RuntimeError("stopped")


def test_secrets_read_then_raise_is_only_error(tmp_path, monkeypatch):
    """Guard: a named unread file does not hide a later raise of secrets."""
    _write(tmp_path, "ok.py", "x = 1\n")
    _write(tmp_path, "bad.py", _BAD)

    def boom(scan_files, read_text):
        _read_then_raise(scan_files, read_text)

    monkeypatch.setattr(engine_secrets, "scan", boom)
    scan = _scan(str(tmp_path), engines=("secrets",))
    assert scan.gaps["secrets"] == [(None, "error")]


def test_aisec_read_then_raise_is_only_error(tmp_path, monkeypatch):
    """Guard: a named unread file does not hide a later raise of aisec."""
    _write(tmp_path, "ok.py", "x = 1\n")
    _write(tmp_path, "bad.py", _BAD)

    def boom(scan_files, read_text, **_k):
        _read_then_raise(scan_files, read_text)

    monkeypatch.setattr(engine_aisec, "scan", boom)
    scan = _scan(str(tmp_path), engines=("aisec",))
    assert scan.gaps["aisec"] == [(None, "error")]


def test_model_read_then_raise_is_only_error(tmp_path, monkeypatch):
    """Guard: a named unread model file does not hide a later raise of model."""
    _write(tmp_path, "ok.py", "x = 1\n")
    _write(tmp_path, "weights.pkl", b"abc")

    def fail_read(path, max_bytes):
        raise OSError("cannot open")

    def boom(scan_files, read_bytes):
        for sf in scan_files:
            read_bytes(sf.abspath, 64)
        raise RuntimeError("stopped")

    monkeypatch.setattr(core, "read_bytes", fail_read)
    monkeypatch.setattr(engine_model, "scan", boom)
    scan = _scan(str(tmp_path), engines=("model",))
    assert scan.gaps["model"] == [(None, "error")]


def test_model_reader_fail_names_the_path(tmp_path, monkeypatch):
    """Guard: a model reader that fails without a raise names the path."""
    _write(tmp_path, "ok.py", "x = 1\n")
    _write(tmp_path, "weights.pkl", b"abc")

    def fail_read(path, max_bytes):
        raise OSError("cannot open")

    monkeypatch.setattr(core, "read_bytes", fail_read)
    scan = _scan(str(tmp_path), engines=("model",))
    assert scan.gaps["model"] == [("weights.pkl", "OSError")]


def test_sast_metadata_error_hides_named_run_gap(semgrep):
    """Guard: metadata_error wins over a named gap that run still reported."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")

    def answer(cmd):
        if "-dump_extensions" in cmd:
            return (2, EXTENSIONS)
        if "--json" not in cmd or semgrep.of_copies(cmd):
            return None
        data = json.loads(semgrep.real_scan(cmd))
        scanned = data["paths"]["scanned"]
        data["errors"] = [{"level": "warn", "path": scanned[0], "type": "Timeout"}]
        return json.dumps(data)

    semgrep.answer = answer
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "error")]


def test_sast_untrusted_no_coverage_is_state(semgrep, monkeypatch):
    """Guard: untrusted no-coverage is exactly (None, no-coverage)."""
    (semgrep.target / "ok.rb").write_text("y()\n", encoding="utf-8")
    monkeypatch.setattr(
        engine_sast, "coverage_detail",
        lambda coverage: "languages were not fully checked")
    scan = _sast(semgrep.target)
    assert scan.engine_meta["sast"]["status"] == core.ENGINE_NO_COVERAGE
    assert scan.gaps["sast"] == [(None, "no-coverage")]


def test_sast_run_raised_after_named_gap(semgrep, monkeypatch):
    """Guard: a raise after run named a gap still yields (None, error)."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    (semgrep.target / "missed.py").write_text("y()\n", encoding="utf-8")

    def answer(cmd):
        if "--json" not in cmd or semgrep.of_copies(cmd):
            return None
        data = json.loads(semgrep.real_scan(cmd))
        data["paths"]["scanned"] = [p for p in data["paths"]["scanned"]
                                    if not p.endswith("missed.py")]
        return json.dumps(data)

    real = engine_sast.run

    def run_then_break(*args, **kwargs):
        res = dict(real(*args, **kwargs))
        del res["runtime"]
        return res

    semgrep.answer = answer
    monkeypatch.setattr(engine_sast, "run", run_then_break)
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "error")]


def test_sast_no_run_is_state_without_a_file(tmp_path, monkeypatch):
    """Guard: when sast never ran, the gap is (None, state)."""
    (tmp_path / "ok.py").write_text("y()\n", encoding="utf-8")
    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: None)
    scan = _sast(tmp_path)
    assert scan.gaps["sast"] == [(None, "unavailable")]


def test_sast_untrusted_when_semgrep_opened_nothing(semgrep):
    """Guard: opened nothing with code files present adds (None, untrusted)."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")

    def answer(cmd):
        if "--json" not in cmd or semgrep.of_copies(cmd):
            return None
        data = json.loads(semgrep.real_scan(cmd))
        data["paths"]["scanned"] = []
        return json.dumps(data)

    semgrep.answer = answer
    scan = _sast(semgrep.target)
    assert (None, "untrusted") in scan.gaps["sast"]


def test_sast_error_path_prefix_of_folder_is_none(semgrep):
    """Guard: a sibling whose path starts with the folder text is not inside."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    sibling = str(semgrep.target) + "-other/a.py"
    _inject_error(semgrep, {"level": "warn", "path": sibling, "type": "Timeout"})
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "Timeout")]


def test_sast_error_path_with_dotdot_is_none(semgrep):
    """Guard: a path that walks out with /../ is not inside the folder."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")
    sneaky = str(semgrep.target) + "/../outside.py"
    _inject_error(semgrep, {"level": "warn", "path": sneaky, "type": "Timeout"})
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "Timeout")]


def test_sast_error_payload_path_without_error_path_is_none(semgrep):
    """Guard: a payload path is ignored when the error itself has no path."""
    path = semgrep.target / "ok.py"
    path.write_text("y()\n", encoding="utf-8")
    _inject_error(semgrep, {
        "level": "warn",
        "type": ["PartialParsing", [{"path": str(path)}]],
    })
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "PartialParsing")]


def test_sast_blind_engine_empty_gaps_gets_state(semgrep, monkeypatch):
    """Guard: sast status error with an empty gap list becomes (None, error)."""
    (semgrep.target / "ok.py").write_text("y()\n", encoding="utf-8")

    def empty_error(*_a, **_k):
        return {"findings": [], "status": "error", "detail": "stopped",
                "runtime": "native", "version": "1.177.0",
                "scanned_file_count": 1, "gaps": []}

    monkeypatch.setattr(engine_sast, "run", empty_error)
    scan = _sast(semgrep.target)
    assert scan.gaps["sast"] == [(None, "error")]


def test_refused_from_aisec_walk_in_vendor(tmp_path):
    """Guard: --engines aisec still records an oversize agent file in vendor/."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "vendor/hooks.json", _PAD)
    scan = _scan(str(root), engines=("aisec",))
    assert scan.refused.get("vendor/hooks.json") == "oversize"


def test_refused_from_main_walk_with_aisec_only(tmp_path):
    """Guard: --engines aisec still records an oversize file in the main folder."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "big.py", _PAD)
    scan = _scan(str(root), engines=("aisec",))
    assert scan.refused.get("big.py") == "oversize"


def test_refused_from_model_walk(tmp_path, monkeypatch):
    """Guard: --engines model records a model file over the admit cap."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "weights.pkl", b"x" * 20)
    monkeypatch.setattr(core, "DEFAULT_MODEL_MAX_ADMIT_BYTES", 10)
    scan = _scan(str(root), engines=("model",))
    assert scan.refused.get("weights.pkl") == "oversize"


def _bare(root, gaps=None, refused=None):
    return praetor.TreeScan(
        result={}, raw_findings=[], meta={"target": os.path.abspath(root)},
        engine_meta={}, scope_stats={}, walked_nothing=False, file_count=0,
        unreadable=[], unreadable_binary=[],
        refused=refused or {}, gaps=gaps or {},
    )


def test_old_gaps_none_entry_beside_named_is_none(tmp_path):
    """Guard: (None, kind) in head and base makes the answer None."""
    head, base = tmp_path / "head", tmp_path / "base"
    head.mkdir()
    base.mkdir()
    _write(head, "bad.py", _BAD)
    _write(base, "bad.py", _BAD)
    entries = [(None, "error"), ("bad.py", "UnicodeDecodeError")]
    _paths, excused = _against(
        _bare(head, {"secrets": entries}),
        [_bare(base, {"secrets": list(entries)})],
        "secrets")
    assert not excused


def test_new_refused_same_bytes_other_kind_is_new(tmp_path):
    """Guard: the same bytes with another kind in base are new."""
    base, head = tmp_path / "base", tmp_path / "head"
    _oversize_tree(base, 1)
    _oversize_tree(head, 1)
    head_scan = _scan(str(head))
    base_scan = _scan(str(base))
    base_scan.refused["big00.py"] = "binary"
    assert praetor._new_refused(head_scan, [base_scan]) == [
        ("big00.py", "oversize")]


def test_same_regular_file_prefix_multiple_of_block(tmp_path):
    """Guard: a prefix whose sizes are multiples of the block is False."""
    # The chunk loop already returns False when one file ends first; the size
    # check only skips that read.
    block = 1 << 16
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"x" * block)
    b.write_bytes(b"x" * (block * 2))
    assert core.same_regular_file(str(a), str(b)) is False
    assert core.same_regular_file(str(b), str(a)) is False


def test_same_regular_file_link_with_plain_open_is_false(tmp_path, monkeypatch):
    """Guard: a link stays False even when open_regular is plain open."""
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_bytes(b"same")
    b.write_bytes(b"same")
    link_a, link_b = tmp_path / "la", tmp_path / "lb"
    link_a.symlink_to(a)
    link_b.symlink_to(b)
    monkeypatch.setattr(core, "open_regular", lambda path: open(path, "rb"))
    assert core.same_regular_file(str(link_a), str(b)) is False
    assert core.same_regular_file(str(a), str(link_b)) is False


def test_old_gaps_twenty_thousand_entries_stay_linear(tmp_path):
    """Guard: 20,000 old gaps walk each base list a constant number of times."""
    head, base = tmp_path / "head", tmp_path / "base"
    head.mkdir()
    base.mkdir()
    entries = []
    for i in range(20_000):
        name = "f%05d.py" % i
        _write(head, name, b"x")
        _write(base, name, b"x")
        entries.append((name, "UnicodeDecodeError"))

    class Counted(list):
        walks = 0

        def __iter__(self):
            Counted.walks += 1
            return list.__iter__(self)

    paths, excused = _against(
        _bare(head, {"secrets": list(entries)}),
        [_bare(base, {"secrets": Counted(entries)})],
        "secrets")
    assert paths == sorted(name for name, _kind in entries)
    assert excused
    assert Counted.walks <= 4
