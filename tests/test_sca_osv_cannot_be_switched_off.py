"""
The scanned project cannot switch off the dependency check.

A target osv-scanner.toml or .gitignore must not hide manifests from osv-scanner.
A manifest PRAETOR found and osv-scanner did not read is named, and with
--fail-on the scan does not exit 0. Each case runs in plain mode and with
--new-since. The fake osv-scanner is a local program; nothing uses the network.
"""
import json
import os
import stat
import sys

import pytest

import praetor

_READS = (
    "requirements.txt", "requirements-dev.txt", "Pipfile.lock", "poetry.lock",
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock", "pom.xml",
    "gradle.lockfile", "mix.lock",
)

_FAKE = r'''#!%s
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLAN = os.path.join(HERE, "plan.json")
RECORD = os.path.join(HERE, "record.json")

def load():
    if os.path.isfile(PLAN):
        with open(PLAN, encoding="utf-8") as fh:
            return json.load(fh)
    return {}

def target_of(argv):
    return os.path.abspath(argv[-1])

def plan_for(plan, target):
    by_target = plan.get("by_target") or {}
    for key, value in by_target.items():
        if os.path.abspath(key) == target:
            merged = dict(plan)
            merged.update(value)
            return merged
    return plan

def main():
    argv = sys.argv[1:]
    target = target_of(argv)
    plan = plan_for(load(), target)
    cfg = ""
    if "--config" in argv:
        cfg = argv[argv.index("--config") + 1]
    record = {
        "argv": argv,
        "config": cfg,
        "config_exists": bool(cfg) and os.path.isfile(cfg),
        "config_empty": bool(cfg) and os.path.isfile(cfg) and open(cfg, encoding="utf-8").read() == "",
        "config_outside": bool(cfg) and os.path.commonpath(
            [os.path.realpath(target if os.path.isdir(target) else os.path.dirname(target)),
             os.path.realpath(cfg)]) != os.path.realpath(
                 target if os.path.isdir(target) else os.path.dirname(target)),
        "target": target,
    }
    records = []
    if os.path.isfile(RECORD):
        with open(RECORD, encoding="utf-8") as fh:
            records = json.load(fh)
    records.append(record)
    with open(RECORD, "w", encoding="utf-8") as fh:
        json.dump(records, fh)

    reads = set(plan.get("read") or [])
    zero = set(plan.get("zero") or [])
    skip = set(plan.get("skip") or [])
    high = set(plan.get("high") or [])
    stderr_extra = plan.get("stderr") or ""
    code = int(plan.get("code", 0))
    stdout = plan.get("stdout")

    results = []
    err_lines = []
    names = %r
    if os.path.isdir(target):
        walk = os.walk(target)
    else:
        walk = [(os.path.dirname(target), [], [os.path.basename(target)])]
    for root, dirs, files in walk:
        dirs[:] = [d for d in dirs if d not in {".git", ".hg", ".svn"}]
        for fn in files:
            if fn not in names:
                continue
            joined = os.path.join(root, fn)
            # Real osv-scanner does not follow a manifest that is a link.
            if os.path.islink(joined):
                continue
            path = os.path.abspath(joined)
            rel = os.path.relpath(path, target if os.path.isdir(target) else os.path.dirname(target)).replace("\\\\", "/")
            if rel in skip or path in skip:
                continue
            if reads and rel not in reads and path not in reads and fn not in reads:
                continue
            if rel in zero or path in zero or fn in zero:
                err_lines.append("Scanned %%s file and found 0 packages" %% path)
                continue
            pkgs = [{"package": {"name": "pkg", "version": "1.0.0"}, "vulnerabilities": []}]
            if rel in high or path in high or fn in high:
                pkgs = [{"package": {"name": "pkg", "version": "1.0.0"},
                         "vulnerabilities": [{"id": "OSV-TEST-1",
                                              "database_specific": {"severity": "HIGH"},
                                              "summary": "known issue"}]}]
            results.append({"source": {"path": path}, "packages": pkgs})
            n = len(pkgs)
            word = "package" if n == 1 else "packages"
            err_lines.append("Scanned %%s file and found %%d %%s" %% (path, n, word))

    if stderr_extra:
        sys.stderr.write(stderr_extra)
        if not stderr_extra.endswith("\n"):
            sys.stderr.write("\n")
    for line in err_lines:
        sys.stderr.write(line + "\n")
    if stdout is None:
        if code == 128 and not results:
            sys.stdout.write("")
        else:
            sys.stdout.write(json.dumps({"results": results}))
    else:
        sys.stdout.write(stdout)
    return code

if __name__ == "__main__":
    sys.exit(main())
''' % (sys.executable, _READS)


def _write(root, name, data="pkg==1.0.0\n"):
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


def _plant(ops, plan=None):
    ops.mkdir(parents=True, exist_ok=True)
    exe = ops / "osv-scanner"
    exe.write_text(_FAKE, encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    (ops / "plan.json").write_text(json.dumps(plan or {}), encoding="utf-8")
    record = ops / "record.json"
    if record.exists():
        record.unlink()
    return exe


def _records(ops):
    path = ops / "record.json"
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def _env_path(monkeypatch, ops):
    monkeypatch.setenv("PATH", str(ops))


def _plain(target, *extra):
    return praetor.main([
        str(target), "--engines", "sca", "--sca-backend", "osv",
        "--no-registry", "--quiet", "--fail-on", "HIGH", "--format", "json",
        *extra,
    ])


def _since(head, base, *extra):
    return praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca",
        "--sca-backend", "osv", "--no-registry", "--quiet", "--fail-on", "HIGH",
        "--format", "json", *extra,
    ])


def _json(capsys):
    return json.loads(capsys.readouterr().out)


def _pair(tmp_path):
    base = tmp_path / "base"
    head = tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    return base, head


@pytest.mark.parametrize("where", ["root", "sub"])
def test_osv_scanner_toml_does_not_choose_the_config(tmp_path, monkeypatch, capsys, where):
    """Guard: a target osv-scanner.toml cannot replace --config with an outside empty file."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt")
    if where == "root":
        _write(tree, "osv-scanner.toml", "[[IgnoredVulns]]\nid = \"OSV-TEST-1\"\n")
    else:
        _write(tree, os.path.join("nested", "osv-scanner.toml"),
               "[[IgnoredVulns]]\nid = \"OSV-TEST-1\"\n")
        _write(tree, os.path.join("nested", "requirements.txt"))
    rc = _plain(tree)
    capsys.readouterr()
    recs = _records(ops)
    assert recs, "fake osv-scanner did not run"
    rec = recs[-1]
    argv = rec["argv"]
    assert "--config" in argv, argv
    assert rec["config_exists"] and rec["config_empty"], rec
    assert rec["config_outside"], rec
    assert not rec["config"].startswith(os.path.abspath(tree) + os.sep), rec
    assert rc in (0, 1, 3)

    base, head = _pair(tmp_path)
    _write(head, "requirements.txt")
    _write(base, "requirements.txt")
    if where == "root":
        _write(head, "osv-scanner.toml", "")
        _write(base, "osv-scanner.toml", "")
    else:
        _write(head, os.path.join("nested", "osv-scanner.toml"), "")
        _write(base, os.path.join("nested", "osv-scanner.toml"), "")
    _plant(ops)
    rc = _since(head, base)
    capsys.readouterr()
    recs = _records(ops)
    assert recs, "fake osv-scanner did not run under --new-since"
    for rec in recs:
        argv = rec["argv"]
        assert "--config" in argv, argv
        assert rec["config_exists"] and rec["config_empty"] and rec["config_outside"], rec
    assert rc in (0, 1, 3)


@pytest.mark.parametrize("where", ["root", "sub"])
def test_gitignore_does_not_hide_the_scan(tmp_path, monkeypatch, capsys, where):
    """Guard: a target .gitignore cannot drop --no-ignore from the osv-scanner command."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt")
    if where == "root":
        _write(tree, ".gitignore", "requirements.txt\n")
    else:
        os.makedirs(tree / "nested")
        _write(tree, os.path.join("nested", ".gitignore"), "requirements.txt\n")
        _write(tree, os.path.join("nested", "requirements.txt"))
    rc = _plain(tree)
    capsys.readouterr()
    recs = _records(ops)
    assert recs, "fake osv-scanner did not run"
    assert "--no-ignore" in recs[-1]["argv"], recs[-1]["argv"]
    assert "--all-packages" in recs[-1]["argv"], recs[-1]["argv"]
    assert rc in (0, 1, 3)

    base, head = _pair(tmp_path)
    _write(head, "requirements.txt")
    _write(base, "requirements.txt")
    if where == "root":
        _write(head, ".gitignore", "requirements.txt\n")
        _write(base, ".gitignore", "requirements.txt\n")
    else:
        _write(head, os.path.join("nested", ".gitignore"), "requirements.txt\n")
        _write(base, os.path.join("nested", ".gitignore"), "requirements.txt\n")
    _plant(ops)
    rc = _since(head, base)
    capsys.readouterr()
    recs = _records(ops)
    assert recs
    for rec in recs:
        assert "--no-ignore" in rec["argv"], rec["argv"]
    assert rc in (0, 1, 3)


def test_one_unread_manifest_exits_3_and_is_named(tmp_path, monkeypatch, capsys):
    """Guard: two manifests, one unread: exit 3, the file is named, never exit 0."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt")
    _write(tree, "package-lock.json", "{}\n")
    _plant(ops, {"read": ["requirements.txt"]})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "package-lock.json" in files, files
    sample = [row["file"] for row in doc["meta"]["scope"]["unreadable_sample"]]
    assert "package-lock.json" in sample, sample

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(head, "package-lock.json", "{}\n")
    _plant(ops, {"read": ["requirements.txt"]})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc
    assert rc != 0
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "package-lock.json" in files, files


def test_old_unread_manifest_new_since_exits_0(tmp_path, monkeypatch, capsys):
    """Guard: an old unchanged unread manifest exits 0 with --new-since and is named."""
    ops = tmp_path / "ops"
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(base, "package-lock.json", "{}\n")
    _write(head, "package-lock.json", "{}\n")
    _plant(ops, {"read": ["requirements.txt"]})
    _env_path(monkeypatch, ops)
    rc = _since(head, base)
    err = capsys.readouterr()
    doc = json.loads(err.out)
    assert rc == 0, err.err
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "package-lock.json" in files, files
    assert "NOT READ IN FULL" in err.err
    assert "package-lock.json" in err.err


def test_new_unread_manifest_new_since_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: a new unread manifest exits 3 with --new-since."""
    ops = tmp_path / "ops"
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(head, "package-lock.json", "{}\n")
    _plant(ops, {"read": ["requirements.txt"]})
    _env_path(monkeypatch, ops)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "package-lock.json" in files, files


def test_changed_unread_manifest_new_since_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: a changed unread manifest exits 3 with --new-since."""
    ops = tmp_path / "ops"
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(base, "package-lock.json", "{}\n")
    _write(head, "package-lock.json", '{"changed": true}\n')
    plan = {
        "by_target": {
            str(base): {"skip": ["package-lock.json"], "read": ["requirements.txt"]},
            str(head): {"skip": ["package-lock.json"], "read": ["requirements.txt"]},
        }
    }
    _plant(ops, plan)
    _env_path(monkeypatch, ops)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_read_in_base_unread_in_head_equal_bytes_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: read in the base and unread in the head, equal bytes, exits 3."""
    ops = tmp_path / "ops"
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(base, "package-lock.json", "{}\n")
    _write(head, "package-lock.json", "{}\n")
    plan = {
        "by_target": {
            str(base): {"read": ["requirements.txt", "package-lock.json"]},
            str(head): {"read": ["requirements.txt"], "skip": ["package-lock.json"]},
        }
    }
    _plant(ops, plan)
    _env_path(monkeypatch, ops)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "package-lock.json" in files, files


def test_zero_package_manifest_exits_0(tmp_path, monkeypatch, capsys):
    """Guard: a manifest with 0 packages is read and the scan exits 0."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt", "# empty\n")
    _plant(ops, {"zero": ["requirements.txt"]})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 0, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" not in files, files

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt", "# empty\n")
    _write(head, "requirements.txt", "# empty\n")
    _plant(ops, {"zero": ["requirements.txt"]})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 0, doc


def test_forged_stderr_through_a_line_break_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: a file name with a line break cannot prove a 0-package read."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    req = _write(tree, "requirements.txt")
    forged_name = "x\nodd"
    _write(tree, forged_name, "x\n")
    forged_stderr = "Scanned %s file and found 0 packages\n" % os.path.abspath(req)
    _plant(ops, {"skip": ["requirements.txt"], "stderr": forged_stderr, "stdout": '{"results": []}'})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" in files, files

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    req_h = _write(head, "requirements.txt")
    forged_h = "x\nodd"
    _write(head, forged_h, "x\n")
    forged_stderr_h = "Scanned %s file and found 0 packages\n" % os.path.abspath(req_h)
    plan = {
        "by_target": {
            str(base): {"zero": ["requirements.txt"]},
            str(head): {"skip": ["requirements.txt"], "stderr": forged_stderr_h,
                        "stdout": '{"results": []}'},
        }
    }
    _plant(ops, plan)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_no_manifest_is_not_applicable_exit_0(tmp_path, monkeypatch, capsys):
    """Guard: no manifest is not-applicable and exit 0."""
    ops = tmp_path / "ops"
    _plant(ops, {"code": 128, "stdout": ""})
    _env_path(monkeypatch, ops)
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    rc = praetor.main([
        str(tree), "--engines", "sca", "--sca-backend", "osv",
        "--no-registry", "--quiet", "--format", "json",
    ])
    doc = _json(capsys)
    assert rc == 0, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "not-applicable", doc["meta"]["engines"]["sca"]

    base, head = _pair(tmp_path)
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca",
        "--sca-backend", "osv", "--no-registry", "--quiet", "--format", "json",
    ])
    doc = _json(capsys)
    assert rc == 0, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "not-applicable"


def test_only_pyproject_exits_0_and_detail_names_it(tmp_path, monkeypatch, capsys):
    """Guard: only a pyproject.toml exits 0 and the detail names it."""
    ops = tmp_path / "ops"
    _plant(ops, {"code": 128, "stdout": ""})
    _env_path(monkeypatch, ops)
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "pyproject.toml",
           "[project]\nname = \"x\"\ndependencies = [\"pkg\"]\n")
    rc = praetor.main([
        str(tree), "--engines", "sca", "--sca-backend", "osv",
        "--no-registry", "--quiet", "--format", "both",
    ])
    captured = capsys.readouterr()
    # format both prints text then json
    text, _, rest = captured.out.partition("{")
    doc = json.loads("{" + rest)
    assert rc == 0, captured.out
    detail = doc["meta"]["engines"]["sca"]["detail"]
    assert "pyproject.toml" in detail, detail
    assert "named, not checked" in detail, detail
    assert "pyproject.toml" in text, text

    base, head = _pair(tmp_path)
    _write(base, "pyproject.toml",
           "[project]\nname = \"x\"\ndependencies = [\"pkg\"]\n")
    _write(head, "pyproject.toml",
           "[project]\nname = \"x\"\ndependencies = [\"pkg\"]\n")
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca",
        "--sca-backend", "osv", "--no-registry", "--quiet", "--format", "json",
    ])
    doc = _json(capsys)
    assert rc == 0, doc
    assert "pyproject.toml" in doc["meta"]["engines"]["sca"]["detail"]


def test_unread_manifest_and_high_finding_exits_1(tmp_path, monkeypatch, capsys):
    """Guard: a missing manifest and a HIGH finding in another one exits 1."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt")
    _write(tree, "package-lock.json", "{}\n")
    _plant(ops, {"read": ["requirements.txt"], "high": ["requirements.txt"]})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 1, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "package-lock.json" in files, files
    assert doc["findings"], doc

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(head, "package-lock.json", "{}\n")
    plan = {
        "by_target": {
            str(base): {"read": ["requirements.txt"]},
            str(head): {"read": ["requirements.txt"], "high": ["requirements.txt"]},
        }
    }
    _plant(ops, plan)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 1, doc
    assert doc["findings"], doc


def test_removed_readable_manifest_says_packages_are_no_longer_checked(
        tmp_path, monkeypatch, capsys):
    """Guard: a gone readable manifest with an unread neighbour names the gap."""
    ops = tmp_path / "ops"
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "pyproject.toml", "[project]\nname = \"x\"\n")
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca",
        "--sca-backend", "osv", "--no-registry", "--quiet", "--fail-on", "HIGH",
        "--format", "both",
    ])
    captured = capsys.readouterr()
    text, _, rest = captured.out.partition("{")
    doc = json.loads("{" + rest)
    assert rc == 0, captured.out + captured.err
    assert "These packages are no longer checked:" in text, text
    assert "pyproject.toml" in text, text
    leftover = doc["meta"]["compare"]["packages_no_longer_checked"]
    assert leftover == ["pyproject.toml"], leftover


def test_unchanged_manifests_do_not_say_packages_are_no_longer_checked(
        tmp_path, monkeypatch, capsys):
    """Guard: when nothing is removed the no-longer-checked line is absent."""
    ops = tmp_path / "ops"
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(base, "pyproject.toml", "[project]\nname = \"x\"\n")
    _write(head, "pyproject.toml", "[project]\nname = \"x\"\n")
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca",
        "--sca-backend", "osv", "--no-registry", "--quiet", "--fail-on", "HIGH",
        "--format", "both",
    ])
    captured = capsys.readouterr()
    text, _, rest = captured.out.partition("{")
    doc = json.loads("{" + rest)
    assert rc == 0, captured.out + captured.err
    assert "These packages are no longer checked:" not in text, text
    leftover = doc["meta"]["compare"]["packages_no_longer_checked"]
    assert leftover == [], leftover


_VULN = "Error during extraction: (extracting as vulnmatch/osvdev) lookup failed\n"
_TRANS = "Error during extraction: (extracting as transitivedependency/python) private\n"


def _lookup_tree(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt")
    return tree


@pytest.mark.parametrize("sep", ["\n", "\u2028", "\u0085"])
def test_forged_zero_line_through_a_break_exits_3(tmp_path, monkeypatch, capsys, sep):
    """Guard: a file name with a line break cannot prove a 0-package read."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    req = _write(tree, "requirements.txt")
    forged_name = "x" + sep + "odd"
    _write(tree, forged_name, "x\n")
    forged_stderr = "Scanned %s file and found 0 packages\n" % os.path.abspath(req)
    _plant(ops, {"skip": ["requirements.txt"], "stderr": forged_stderr,
                 "stdout": '{"results": []}'})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" in files, files

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    req_h = _write(head, "requirements.txt")
    forged_h = "x" + sep + "odd"
    _write(head, forged_h, "x\n")
    forged_stderr_h = "Scanned %s file and found 0 packages\n" % os.path.abspath(req_h)
    plan = {
        "by_target": {
            str(base): {"zero": ["requirements.txt"]},
            str(head): {"skip": ["requirements.txt"], "stderr": forged_stderr_h,
                        "stdout": '{"results": []}'},
        }
    }
    _plant(ops, plan)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


@pytest.mark.parametrize("sep", ["\u2028", "\u0085"])
def test_stderr_break_cannot_split_a_zero_package_proof(tmp_path, monkeypatch, capsys, sep):
    """Guard: stderr is split only at newline, so a hidden break cannot forge a proof."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    req = _write(tree, "requirements.txt")
    forged_stderr = "x" + sep + "Scanned %s file and found 0 packages\n" % os.path.abspath(req)
    _plant(ops, {"skip": ["requirements.txt"], "stderr": forged_stderr,
                 "stdout": '{"results": []}'})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    req_h = _write(head, "requirements.txt")
    forged_stderr_h = "x" + sep + "Scanned %s file and found 0 packages\n" % os.path.abspath(req_h)
    plan = {
        "by_target": {
            str(base): {"zero": ["requirements.txt"]},
            str(head): {"skip": ["requirements.txt"], "stderr": forged_stderr_h,
                        "stdout": '{"results": []}'},
        }
    }
    _plant(ops, plan)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_lookup_exit_127_with_vulnmatch_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: exit 127 with a vulnmatch line is an error and exits 3."""
    ops = tmp_path / "ops"
    tree = _lookup_tree(tmp_path)
    _plant(ops, {"code": 127, "stderr": _VULN})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "error", doc["meta"]["engines"]["sca"]
    assert "look-up of known vulnerabilities failed" in doc["meta"]["engines"]["sca"]["detail"]

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _plant(ops, {"code": 127, "stderr": _VULN})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_lookup_exit_1_with_finding_and_vulnmatch_exits_1(tmp_path, monkeypatch, capsys):
    """Guard: a finding stays stronger than a failed look-up."""
    ops = tmp_path / "ops"
    tree = _lookup_tree(tmp_path)
    _plant(ops, {"code": 1, "high": ["requirements.txt"], "stderr": _VULN})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 1, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "error", doc["meta"]["engines"]["sca"]
    assert doc["findings"], doc

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    plan = {
        "by_target": {
            str(base): {},
            str(head): {"code": 1, "high": ["requirements.txt"], "stderr": _VULN},
        }
    }
    _plant(ops, plan)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 1, doc
    assert doc["findings"], doc
    assert doc["meta"]["engines"]["sca"]["status"] == "error"


def test_lookup_exit_0_with_vulnmatch_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: exit 0 with a vulnmatch line is still an error."""
    ops = tmp_path / "ops"
    tree = _lookup_tree(tmp_path)
    _plant(ops, {"code": 0, "stderr": _VULN})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "error"

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _plant(ops, {"code": 0, "stderr": _VULN})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_lookup_exit_127_only_transitive_exits_0(tmp_path, monkeypatch, capsys):
    """Guard: exit 127 with only a transitivedependency line is a private package."""
    ops = tmp_path / "ops"
    tree = _lookup_tree(tmp_path)
    _plant(ops, {"code": 127, "stderr": _TRANS})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 0, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "ok", doc["meta"]["engines"]["sca"]

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _plant(ops, {"code": 127, "stderr": _TRANS})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 0, doc


def test_lookup_exit_127_with_no_extraction_line_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: exit 127 with valid JSON and no extraction line exits 3."""
    ops = tmp_path / "ops"
    tree = _lookup_tree(tmp_path)
    _plant(ops, {"code": 127})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    assert doc["meta"]["engines"]["sca"]["status"] == "error"

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _plant(ops, {"code": 127})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_lookup_fail_in_the_base_only_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: a failed look-up in the base alone still exits 3 with --new-since."""
    ops = tmp_path / "ops"
    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    plan = {
        "by_target": {
            str(base): {"code": 127, "stderr": _VULN},
            str(head): {},
        }
    }
    _plant(ops, plan)
    _env_path(monkeypatch, ops)
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc


def test_only_vendor_requirements_runs_the_engine(tmp_path, monkeypatch, capsys):
    """Guard: only vendor/requirements.txt still runs osv-scanner."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, os.path.join("vendor", "requirements.txt"))
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    rc = praetor.main([
        str(tree), "--engines", "sca", "--no-registry", "--quiet",
        "--fail-on", "HIGH", "--format", "json",
    ])
    doc = _json(capsys)
    recs = _records(ops)
    assert recs, "osv-scanner did not run"
    assert rc == 0, doc
    assert "no dependency manifests/lockfiles found" not in doc["meta"]["engines"]["sca"]["detail"]

    base, head = _pair(tmp_path)
    _write(base, os.path.join("vendor", "requirements.txt"))
    _write(head, os.path.join("vendor", "requirements.txt"))
    _plant(ops, {})
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca",
        "--no-registry", "--quiet", "--fail-on", "HIGH", "--format", "json",
    ])
    doc = _json(capsys)
    recs = _records(ops)
    assert recs, "osv-scanner did not run under --new-since"
    assert rc == 0, doc


def test_git_folder_is_excluded_from_osv(tmp_path, monkeypatch, capsys):
    """Guard: the osv-scanner command excludes .git at each depth."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, "requirements.txt")
    _write(tree, os.path.join(".git", "requirements.txt"))
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    capsys.readouterr()
    recs = _records(ops)
    assert recs, "fake osv-scanner did not run"
    argv = recs[-1]["argv"]
    values = [argv[i + 1] for i, arg in enumerate(argv[:-1])
              if arg == "--experimental-exclude"]
    assert any(".git" in value for value in values), argv
    assert rc == 0, recs

    base, head = _pair(tmp_path)
    _write(base, "requirements.txt")
    _write(head, "requirements.txt")
    _write(head, os.path.join(".git", "requirements.txt"))
    _plant(ops, {})
    rc = _since(head, base)
    capsys.readouterr()
    recs = _records(ops)
    assert recs
    for rec in recs:
        argv = rec["argv"]
        values = [argv[i + 1] for i, arg in enumerate(argv[:-1])
                  if arg == "--experimental-exclude"]
        assert any(".git" in value for value in values), argv
    assert rc == 0


_SKIP_UNREADABLE_DIR = pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="root and Windows can still list the folder",
)


@_SKIP_UNREADABLE_DIR
def test_unlistable_vendor_folder_exits_3_and_is_named(tmp_path, monkeypatch, capsys):
    """Guard: a vendor folder the manifest walk cannot list is unread, exit 3."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    vendor = tree / "vendor"
    vendor.mkdir()
    _write(tree, os.path.join("vendor", "requirements.txt"))
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    os.chmod(vendor, 0)
    try:
        rc = _plain(tree)
        doc = _json(capsys)
    finally:
        os.chmod(vendor, 0o755)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "vendor" in files, files


@_SKIP_UNREADABLE_DIR
def test_unlistable_vendor_folder_new_since_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: a new unlistable vendor folder exits 3 with --new-since."""
    ops = tmp_path / "ops"
    base, head = _pair(tmp_path)
    vendor = head / "vendor"
    vendor.mkdir()
    _write(head, os.path.join("vendor", "requirements.txt"))
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    os.chmod(vendor, 0)
    try:
        rc = _since(head, base)
        doc = _json(capsys)
    finally:
        os.chmod(vendor, 0o755)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "vendor" in files, files


def test_manifest_link_to_a_read_file_inside_the_target_exits_0(
        tmp_path, monkeypatch, capsys):
    """Guard: a manifest link whose real file inside the target was read is read."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    real = _write(tree, "requirements.txt")
    nested = tree / "deps"
    nested.mkdir()
    os.symlink(real, nested / "requirements.txt")
    _plant(ops, {})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 0, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "deps/requirements.txt" not in files, files

    base, head = _pair(tmp_path)
    real_b = _write(base, "requirements.txt")
    real_h = _write(head, "requirements.txt")
    (base / "deps").mkdir()
    (head / "deps").mkdir()
    os.symlink(real_b, base / "deps" / "requirements.txt")
    os.symlink(real_h, head / "deps" / "requirements.txt")
    _plant(ops, {})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 0, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "deps/requirements.txt" not in files, files


def test_manifest_link_outside_the_target_stays_unread(tmp_path, monkeypatch, capsys):
    """Guard: a manifest link whose real path is outside the target stays unread."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    outside = tmp_path / "outside"
    tree.mkdir()
    outside.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    held = _write(outside, "requirements.txt")
    os.symlink(held, tree / "requirements.txt")
    _plant(ops, {"code": 128})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" in files, files

    since = tmp_path / "since"
    since.mkdir()
    base, head = _pair(since)
    held_h = _write(since / "outside", "requirements.txt")
    os.symlink(held_h, os.path.join(head, "requirements.txt"))
    _plant(ops, {"code": 128})
    rc = _since(head, base)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" in files, files


def test_broken_manifest_link_stays_unread(tmp_path, monkeypatch, capsys):
    """Guard: a broken manifest link stays unread."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    os.symlink("missing.txt", tree / "requirements.txt")
    _plant(ops, {"code": 128})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" in files, files


def test_manifest_link_to_an_unread_file_stays_unread(tmp_path, monkeypatch, capsys):
    """Guard: a link to a file osv-scanner did not read stays unread."""
    ops = tmp_path / "ops"
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    real = _write(tree, os.path.join("held", "requirements.txt"))
    os.symlink(real, tree / "requirements.txt")
    _plant(ops, {"skip": ["held/requirements.txt", "requirements.txt"]})
    _env_path(monkeypatch, ops)
    rc = _plain(tree)
    doc = _json(capsys)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "requirements.txt" in files, files
