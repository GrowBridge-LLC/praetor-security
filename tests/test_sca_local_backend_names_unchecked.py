"""
pip-audit and npm name the manifests they did not check.

A manifest in a folder those tools skip, and a manifest of another kind, used
to stay silent. When the skipped file was the only manifest, the result said
that no manifests were found. The walk with the short skip list still decides
that sentence. osv-scanner keeps its own skip list and its own naming.
"""
import json
import os
import stat
import sys

import praetor

_PIP_FAKE = r'''#!%s
import json, sys
out = {"dependencies": []}
sys.stdout.write(json.dumps(out))
''' % sys.executable

_NPM_FAKE = r'''#!%s
import json, sys
sys.stdout.write(json.dumps({"vulnerabilities": {}}))
''' % sys.executable

_OSV_FAKE = r'''#!%s
import json, os, sys

target = os.path.abspath(sys.argv[-1])
names = {
    "requirements.txt", "requirements-dev.txt", "Pipfile.lock", "poetry.lock",
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock", "pom.xml",
    "gradle.lockfile", "mix.lock",
}
results = []
if os.path.isdir(target):
    walk = os.walk(target)
else:
    walk = [(os.path.dirname(target), [], [os.path.basename(target)])]
for root, dirs, files in walk:
    dirs[:] = [d for d in dirs if d not in {".git", ".hg", ".svn"}]
    for fn in files:
        if fn not in names:
            continue
        path = os.path.abspath(os.path.join(root, fn))
        results.append({
            "source": {"path": path},
            "packages": [{"package": {"name": "pkg", "version": "1.0.0"},
                          "vulnerabilities": []}],
        })
        sys.stderr.write("Scanned %%s file and found 1 package\n" %% path)
sys.stdout.write(json.dumps({"results": results}))
''' % sys.executable


def _write(root, name, data="pkg==1.0.0\n"):
    path = os.path.join(root, name)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(data)
    return path


def _plant(ops, name, body):
    ops.mkdir(parents=True, exist_ok=True)
    exe = ops / name
    exe.write_text(body, encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    return exe


def _env_path(monkeypatch, ops):
    monkeypatch.setenv("PATH", str(ops))


def _scan(tree, backend, *extra):
    return praetor.main([
        str(tree), "--engines", "sca", "--sca-backend", backend,
        "--no-registry", "--quiet", "--format", "both",
        *extra,
    ])


def _both(capsys):
    captured = capsys.readouterr()
    text, _, rest = captured.out.partition("{")
    doc = json.loads("{" + rest)
    return captured, text, doc


def _detail(doc):
    return doc["meta"]["engines"]["sca"]["detail"]


def _tree(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    return tree


def test_pip_audit_only_vendor_requirements_is_named_not_missing(
        tmp_path, monkeypatch, capsys):
    """Guard: only vendor/requirements.txt with pip-audit is named, not called absent."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, os.path.join("vendor", "requirements.txt"))
    rc = _scan(tree, "pip-audit")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "no dependency manifests/lockfiles found" not in detail, detail
    assert "named, not checked" in detail, detail
    assert "vendor/requirements.txt" in detail, detail
    assert "vendor/requirements.txt" in text, text
    assert "named, not checked" in text, text


def test_pip_audit_names_package_lock_beside_requirements(
        tmp_path, monkeypatch, capsys):
    """Guard: pip-audit names a package-lock.json it did not check."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, "requirements.txt")
    _write(tree, "package-lock.json", "{}\n")
    rc = _scan(tree, "pip-audit")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "named, not checked" in detail, detail
    assert "package-lock.json" in detail, detail
    assert "package-lock.json" in text, text
    assert detail.count("package-lock.json") == 1, detail


def test_npm_only_vendor_package_lock_is_named_not_missing(
        tmp_path, monkeypatch, capsys):
    """Guard: only vendor/package-lock.json with npm is named, not called absent."""
    ops = tmp_path / "ops"
    _plant(ops, "npm", _NPM_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, os.path.join("vendor", "package-lock.json"), "{}\n")
    rc = _scan(tree, "npm")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "no dependency manifests/lockfiles found" not in detail, detail
    assert "named, not checked" in detail, detail
    assert "vendor/package-lock.json" in detail, detail
    assert "vendor/package-lock.json" in text, text
    assert "named, not checked" in text, text


def test_npm_names_requirements_beside_package_lock(
        tmp_path, monkeypatch, capsys):
    """Guard: npm names a requirements.txt it did not check."""
    ops = tmp_path / "ops"
    _plant(ops, "npm", _NPM_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, "requirements.txt")
    _write(tree, "package-lock.json", "{}\n")
    rc = _scan(tree, "npm")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "named, not checked" in detail, detail
    assert "requirements.txt" in detail, detail
    assert "requirements.txt" in text, text
    assert detail.count("requirements.txt") == 1, detail


def test_osv_still_reads_vendor_and_both_kinds(tmp_path, monkeypatch, capsys):
    """Guard: osv-scanner still reads vendor and both kinds; naming stays as it was."""
    ops = tmp_path / "ops"
    _plant(ops, "osv-scanner", _OSV_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, os.path.join("vendor", "requirements.txt"))
    rc = _scan(tree, "osv")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "no dependency manifests/lockfiles found" not in detail, detail
    assert "named, not checked" not in detail, detail
    assert "vendor/requirements.txt" not in detail or "named, not checked" not in detail

    tree2 = tmp_path / "tree2"
    tree2.mkdir()
    _write(tree2, "ok.py", "x = 1\n")
    _write(tree2, "requirements.txt")
    _write(tree2, "package-lock.json", "{}\n")
    rc = _scan(tree2, "osv")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "named, not checked" not in detail, detail


def test_exclude_still_takes_a_skipped_manifest_out(tmp_path, monkeypatch, capsys):
    """Guard: --exclude still takes a skipped-folder manifest out of the names."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, os.path.join("vendor", "requirements.txt"))
    rc = _scan(tree, "pip-audit", "--exclude", r"^vendor/")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "vendor/requirements.txt" not in detail, detail
    assert "no dependency manifests/lockfiles found" in detail, detail


def test_many_unchecked_names_show_count_and_the_first(
        tmp_path, monkeypatch, capsys):
    """Guard: many unchecked names show the count and the first names."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    folders = (".venv", "build", "dist", "node_modules", "vendor", "venv")
    for folder in folders:
        _write(tree, os.path.join(folder, "requirements.txt"))
    rc = _scan(tree, "pip-audit")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "named, not checked" in detail, detail
    assert "(6)" in detail, detail
    assert "and 1 more" in detail, detail
    named = detail.split("named, not checked: ", 1)[1]
    named = named.split(" (", 1)[0]
    first, _, more = named.partition(" and ")
    shown = [part.strip() for part in first.split(",")]
    assert shown == [
        ".venv/requirements.txt",
        "build/requirements.txt",
        "dist/requirements.txt",
        "node_modules/requirements.txt",
        "vendor/requirements.txt",
    ], detail
    assert more == "1 more", detail
    assert "venv/requirements.txt" not in shown, detail


def test_a_skipped_other_kind_is_named_once(tmp_path, monkeypatch, capsys):
    """Guard: a skipped manifest of another kind is named one time."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, "requirements.txt")
    _write(tree, os.path.join("vendor", "package-lock.json"), "{}\n")
    rc = _scan(tree, "pip-audit")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert detail.count("vendor/package-lock.json") == 1, detail
    assert "named, not checked" in detail, detail


def test_vendor_only_pip_audit_keeps_the_gated_exit(
        tmp_path, monkeypatch, capsys):
    """Guard: naming a skipped manifest does not change the exit code."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, os.path.join("vendor", "requirements.txt"))
    rc = praetor.main([
        str(tree), "--engines", "sca,secrets", "--sca-backend", "pip-audit",
        "--no-registry", "--quiet", "--fail-on", "HIGH", "--format", "json",
    ])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0, doc
    detail = _detail(doc)
    assert "named, not checked" in detail, detail
    assert "no dependency manifests/lockfiles found" not in detail, detail


def test_true_absence_still_says_no_manifests(tmp_path, monkeypatch, capsys):
    """Guard: the short skip walk with no manifest still says none were found."""
    ops = tmp_path / "ops"
    _plant(ops, "pip-audit", _PIP_FAKE)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    rc = _scan(tree, "pip-audit")
    captured, text, doc = _both(capsys)
    detail = _detail(doc)
    assert rc == 0, captured.out + captured.err
    assert "no dependency manifests/lockfiles found" in detail, detail
    assert "named, not checked" not in detail, detail
