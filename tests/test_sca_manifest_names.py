"""
osv-scanner 2.7.1 reads more names than the old list.

A tree with only uv.lock or requirements-prod.txt was called empty. Each test
names the guard it protects. The fake osv-scanner is a local program.
"""
import importlib
import json
import os
import stat
import sys

import pytest

import core
import engine_sca
import interpret
import praetor

_READ = (
    "Cargo.lock", "Gemfile.lock", "gems.locked", "Package.resolved", "Pipfile.lock",
    "buildscript-gradle.lockfile", "gradle.lockfile", "bun.lock",
    "cabal.project.freeze", "stack.yaml.lock", "composer.lock", "conan.lock",
    "go.mod", "mix.lock", "npm-shrinkwrap.json", "package-lock.json",
    "packages.config", "packages.lock.json", "pdm.lock", "pnpm-lock.yaml",
    "poetry.lock", "pom.xml", "pubspec.lock", "renv.lock", "uv.lock", "yarn.lock",
    "bom.json", "app.spdx.json", "app.csproj", "app.deps.json", "pylock.toml",
    "pylock.dev.toml", "requirements.txt", "requirements-prod.txt",
    "dev_requirements.txt", "requirementsfoo.txt",
)

_NOT_READ = (
    "requirements.in", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile",
    "package.json", "build.gradle", "build.gradle.kts", "go.sum", "bun.lockb",
    "deno.lock", "conda-lock.yml", "environment.yml", "Podfile.lock",
    "Directory.Packages.props", "libs.versions.toml", "Cargo.toml", "Gemfile",
    "composer.json", "constraints.txt", "Requirements.txt", "UV.LOCK",
    "cargo.lock", "App.CSPROJ", "Pylock.toml",
)

_ALWAYS = (
    "requirements.in", "requirements/base.in", "requirements/base.txt",
    "bun.lockb", "deno.lock", "conda-lock.yml", "Podfile.lock", "go.sum",
    "build.gradle", "build.gradle.kts", "Requirements.txt", "UV.LOCK",
)

_IF_NO_LOCK = ("setup.py", "setup.cfg", "Pipfile", "environment.yml", "Gemfile",
               "composer.json", "package.json", "Cargo.toml",
               "Directory.Packages.props", "libs.versions.toml", "constraints.txt")

_TABLES = {
    "package.json": ('{"dependencies": {"pkg": "1.0.0"}}\n', '{"name": "x"}\n'),
    "pyproject.toml": ('[project]\nname = "x"\ndependencies = ["pkg"]\n',
                       '[project]\nname = "x"\n'),
    "Cargo.toml": ('[package]\nname = "x"\n[dependencies]\npkg = "1"\n',
                   '[package]\nname = "x"\n'),
}

_FAKE = r'''#!%s
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = %r
PLAN = os.path.join(HERE, "plan.json")
RECORD = os.path.join(HERE, "record.json")

def load():
    if os.path.isfile(PLAN):
        with open(PLAN, encoding="utf-8") as fh:
            return json.load(fh)
    return {}

def target_of(argv):
    return os.path.abspath(argv[-1])

def main():
    argv = sys.argv[1:]
    target = target_of(argv)
    plan = load()
    record = {"argv": argv, "target": target}
    records = []
    if os.path.isfile(RECORD):
        with open(RECORD, encoding="utf-8") as fh:
            records = json.load(fh)
    records.append(record)
    with open(RECORD, "w", encoding="utf-8") as fh:
        json.dump(records, fh)

    skip = set(plan.get("skip") or [])
    zero = set(plan.get("zero") or [])
    broken = set(plan.get("broken") or [])
    stderr_extra = plan.get("stderr") or ""
    code = int(plan.get("code", 0))
    stdout = plan.get("stdout")
    reads = plan.get("reads")

    results = []
    err_lines = []
    if os.path.isdir(target):
        walk = os.walk(target)
    else:
        walk = [(os.path.dirname(target), [], [os.path.basename(target)])]
    for root, dirs, files in walk:
        dirs[:] = [d for d in dirs if d not in {".git", ".hg", ".svn"}]
        for fn in files:
            joined = os.path.join(root, fn)
            if os.path.islink(joined):
                continue
            path = os.path.abspath(joined)
            rel = os.path.relpath(
                path, target if os.path.isdir(target) else os.path.dirname(target)
            ).replace("\\", "/")
            if reads is None:
                if fn not in NAMES:
                    continue
            elif rel not in reads and fn not in reads and path not in reads:
                continue
            if rel in skip or path in skip or fn in skip:
                continue
            if rel in broken or path in broken or fn in broken:
                err_lines.append(
                    "Error during extraction: (extracting as python/uvlock) %%s: could not extract" %% path.lstrip("/")
                )
                continue
            if rel in zero or path in zero or fn in zero:
                err_lines.append("Scanned %%s file and found 0 packages" %% path)
                continue
            pkgs = [{"package": {"name": "pkg", "version": "1.0.0"},
                     "vulnerabilities": []}]
            results.append({"source": {"path": path}, "packages": pkgs})
            err_lines.append("Scanned %%s file and found 1 package" %% path)

    if stderr_extra:
        sys.stderr.write(stderr_extra)
        if not stderr_extra.endswith("\n"):
            sys.stderr.write("\n")
    for line in err_lines:
        sys.stderr.write(line + "\n")
    if stdout is None:
        if not results and plan.get("code", 128) == 128:
            sys.stdout.write("")
        else:
            sys.stdout.write(json.dumps({"results": results}))
    else:
        sys.stdout.write(stdout)
    if plan.get("code") is None and not results:
        return 128
    return code

if __name__ == "__main__":
    sys.exit(main())
''' % (sys.executable, tuple(_READ))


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


def _scan(tree, *extra):
    return praetor.main([
        str(tree), "--engines", "sca", "--sca-backend", "auto",
        "--no-registry", "--quiet", "--format", "json",
        *extra,
    ])


def _json(capsys):
    return json.loads(capsys.readouterr().out)


def _tree(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    return tree


def _pair(tmp_path):
    base = tmp_path / "base"
    head = tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    return base, head


def _sca(tmp_path, monkeypatch, files, plan=None, backend="auto"):
    ops = tmp_path / "ops"
    _plant(ops, plan)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    for name, data in files.items():
        _write(tree, name, data)
    res = engine_sca.run(str(tree), backend=backend)
    return res, _records(ops), tree


def _named(res):
    detail = res["detail"]
    if "named, not checked: " not in detail:
        return []
    part = detail.split("named, not checked: ", 1)[1].rsplit(" (", 1)[0]
    return part.split(", ")


def _unread(res, tree):
    return sorted(os.path.relpath(path, tree).replace(os.sep, "/")
                  for path in res["unread"])


@pytest.mark.parametrize("name", _READ + ("gradle/verification-metadata.xml",
                                          "requirements/dev_requirements.txt"))
def test_manifest_kind_says_read(tmp_path, name):
    """Guard: each name that osv-scanner reads is read."""
    assert engine_sca.manifest_kind(str(tmp_path / name)) == "read"


@pytest.mark.parametrize("name", _NOT_READ + ("requirements/base.in",
                                              "requirements/base.txt",
                                              "Gradle/verification-metadata.xml"))
def test_manifest_kind_says_known(tmp_path, name):
    """Guard: each known dependency file that osv-scanner does not read is known."""
    assert engine_sca.manifest_kind(str(tmp_path / name)) == "known"


@pytest.mark.parametrize("name", ("notes.txt", "verification-metadata.xml",
                                  "base.in", "pylock.toml.bak", "requirements.md",
                                  "Package.json", "other/base.txt"))
def test_manifest_kind_says_none(tmp_path, name):
    """Guard: any other file is no manifest."""
    assert engine_sca.manifest_kind(str(tmp_path / name)) == "none"


@pytest.mark.parametrize("name", ("uv.lock", "requirements-prod.txt"))
def test_new_name_alone_is_checked(tmp_path, monkeypatch, capsys, name):
    """Guard: a tree with only uv.lock or requirements-prod.txt is checked."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, name)
    rc = _scan(tree, "--fail-on", "HIGH")
    doc = _json(capsys)
    assert _records(ops), "osv-scanner did not run"
    sca = doc["meta"]["engines"]["sca"]
    assert sca["status"] == "ok", sca
    assert "1 manifest(s)" in sca["detail"], sca
    assert rc == 0, doc


@pytest.mark.parametrize("backend", ("auto", "osv"))
def test_osv_starts_when_no_manifest_name_is_known(tmp_path, monkeypatch, backend):
    """Guard: osv-scanner starts even when no manifest name is known."""
    res, recs, _ = _sca(tmp_path, monkeypatch, {}, backend=backend)
    assert len(recs) == 1, recs
    assert res["status"] == core.ENGINE_NOT_APPLICABLE, res
    assert res["detail"] == "osv-scanner found no dependency files", res


def test_osv_finds_a_file_of_an_unknown_name(tmp_path, monkeypatch):
    """Guard: a file that only osv-scanner knows is still checked."""
    res, recs, _ = _sca(tmp_path, monkeypatch, {"new.lock": "x\n"},
                        plan={"reads": ["new.lock"]})
    assert recs
    assert res["status"] == "ok", res


def test_without_osv_and_without_manifest_stays_as_before(tmp_path, monkeypatch):
    """Guard: no osv-scanner and no known manifest keeps the old answer."""
    empty = tmp_path / "empty"
    empty.mkdir()
    _env_path(monkeypatch, empty)
    tree = _tree(tmp_path)
    _write(tree, "package.json", '{"name": "x"}\n')
    res = engine_sca.run(str(tree), backend="auto")
    assert res["status"] == core.ENGINE_NOT_APPLICABLE, res
    assert res["detail"] == "no dependency manifests/lockfiles found", res


def test_without_osv_a_known_manifest_is_named(tmp_path, monkeypatch):
    """Guard: without osv-scanner a new manifest name is still named."""
    empty = tmp_path / "empty"
    empty.mkdir()
    _env_path(monkeypatch, empty)
    tree = _tree(tmp_path)
    _write(tree, "uv.lock", "version = 1\n")
    res = engine_sca.run(str(tree), backend="auto")
    assert res["status"] == "unavailable", res
    assert _named(res) == ["uv.lock"], res


@pytest.mark.parametrize("name", _ALWAYS)
def test_always_named_file_is_named_beside_a_lockfile(tmp_path, monkeypatch, name):
    """Guard: these files are named also beside a lockfile."""
    res, _, _ = _sca(tmp_path, monkeypatch, {"uv.lock": "x\n", name: "x\n"})
    assert _named(res) == [name], res
    assert res["status"] == "ok", res


def test_named_files_do_not_change_the_exit_code(tmp_path, monkeypatch, capsys):
    """Guard: named, not checked does not change the exit code."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, "bun.lockb", b"lock")
    _write(tree, "requirements.in", "pkg\n")
    rc = praetor.main([
        str(tree), "--engines", "sca,secrets", "--no-registry", "--quiet",
        "--fail-on", "HIGH", "--format", "json",
    ])
    doc = _json(capsys)
    detail = doc["meta"]["engines"]["sca"]["detail"]
    assert detail.startswith("osv-scanner found no dependency files; "
                             "named, not checked: bun.lockb, requirements.in (2)"), detail
    assert rc == 0, doc


@pytest.mark.parametrize("name", _IF_NO_LOCK)
def test_project_file_is_named_only_without_a_lockfile(tmp_path, monkeypatch, name):
    """Guard: a project file is named only when no read file is beside or above it."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    cases = {
        "alone": ({"app/" + name: "x\n"}, ["app/" + name]),
        "beside": ({"app/" + name: "x\n", "app/uv.lock": "x\n"}, []),
        "above": ({"app/sub/" + name: "x\n", "uv.lock": "x\n"}, []),
        "below": ({"app/" + name: "x\n", "app/sub/uv.lock": "x\n"}, ["app/" + name]),
        "sibling": ({"app/" + name: "x\n", "other/uv.lock": "x\n"}, ["app/" + name]),
    }
    for tag, (files, want) in cases.items():
        tree = tmp_path / tag
        tree.mkdir()
        for rel, data in files.items():
            _write(tree, rel, data)
        res = engine_sca.run(str(tree))
        assert _named(res) == want, (tag, res)


def test_a_lockfile_above_the_tree_does_not_count(tmp_path, monkeypatch):
    """Guard: only a read file inside the tree hides a project file."""
    _write(tmp_path, "uv.lock", "x\n")
    res, _, _ = _sca(tmp_path, monkeypatch, {"Gemfile": "x\n"})
    assert _named(res) == ["Gemfile"], res


def test_limits_lists_the_files_named_only_without_a_lockfile():
    """Guard: LIMITS.md lists each file that is named only without a lockfile."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "references", "LIMITS.md"), encoding="utf-8") as fh:
        text = " ".join(fh.read().split())
    end = text.index("are named only when no file that osv-scanner reads stands "
                     "in the same folder or in a parent folder.")
    listed = text[:end].rsplit(". ", 1)[1]
    names = set(listed.split("`")[1::2])
    assert names == set(_IF_NO_LOCK), names
    assert names == set(engine_sca._OSV_NAME_IF_NO_LOCK), names


@pytest.mark.parametrize("name", sorted(_TABLES))
def test_dependency_table_decides_the_naming(tmp_path, monkeypatch, name):
    """Guard: a project file is named with a dependency table or when unreadable."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    with_table, without = _TABLES[name]
    want_without = []
    if name in ("Cargo.toml", "pyproject.toml"):
        try:
            importlib.import_module("tomllib")
        except ImportError:
            want_without = [name]
    cases = (
        ("with", with_table, [name]),
        ("without", without, want_without),
        ("broken", "{[[[ not data", [name]),
        ("bytes", b"\xff\xfe\x00", [name]),
        ("large", without + " " * (engine_sca._MAX_DEP_FILE + 1), [name]),
    )
    for tag, data, want in cases:
        tree = tmp_path / tag
        tree.mkdir()
        _write(tree, name, data)
        res = engine_sca.run(str(tree))
        assert _named(res) == want, (tag, res)


@pytest.mark.parametrize("name", ("Cargo.toml", "pyproject.toml"))
def test_toml_file_is_named_without_tomllib(tmp_path, monkeypatch, name):
    """Guard: without tomllib a TOML project file is named also with no dependency table."""
    monkeypatch.setitem(sys.modules, "tomllib", None)
    res, _, _ = _sca(tmp_path, monkeypatch, {name: _TABLES[name][1]})
    assert _named(res) == [name], res


def test_deep_json_is_named(tmp_path, monkeypatch):
    """Guard: a package.json nested too deep is named and does not stop the scan."""
    res, _, _ = _sca(tmp_path, monkeypatch, {"package.json": "[" * 200000})
    assert _named(res) == ["package.json"], res


def test_tool_dependency_table_of_pyproject_is_named(tmp_path, monkeypatch):
    """Guard: a dependency table of a tool in pyproject.toml counts."""
    body = '[tool.poetry.group.dev.dependencies]\npkg = "1"\n'
    res, _, _ = _sca(tmp_path, monkeypatch, {"pyproject.toml": body})
    assert _named(res) == ["pyproject.toml"], res


def test_npm_does_not_name_the_package_json_beside_its_lockfile(tmp_path, monkeypatch):
    """Guard: a local backend uses the same naming rule."""
    ops = tmp_path / "ops"
    ops.mkdir()
    npm = ops / "npm"
    npm.write_text("#!%s\nprint('{\"vulnerabilities\": {}}')\n" % sys.executable,
                   encoding="utf-8")
    npm.chmod(npm.stat().st_mode | stat.S_IEXEC)
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, "package-lock.json", "{}\n")
    _write(tree, "package.json", _TABLES["package.json"][0])
    res = engine_sca.run(str(tree), backend="npm")
    assert res["status"] == "ok", res
    assert _named(res) == [], res


@pytest.mark.parametrize("name", ("bom.json", "app.spdx.json", "app.deps.json",
                                  "app.csproj", "Package.resolved"))
def test_zero_packages_is_not_unread(tmp_path, monkeypatch, name):
    """Guard: a file read without an error and with 0 packages is not unread."""
    res, recs, _ = _sca(tmp_path, monkeypatch, {name: "{}\n"}, plan={"zero": [name]})
    assert recs
    assert res["unread"] == [], res
    assert res["status"] == core.ENGINE_NOT_APPLICABLE, res
    assert "no lockfile packages" in res["detail"], res


@pytest.mark.parametrize("name", ("uv.lock", "requirements-prod.txt", "app.csproj",
                                  "pylock.dev.toml", "gradle/verification-metadata.xml"))
def test_broken_new_name_is_unread_exit_3(tmp_path, monkeypatch, capsys, name):
    """Guard: a broken file of a new name is unread and exits 3."""
    ops = tmp_path / "ops"
    _plant(ops, {"broken": [name], "reads": [name]})
    _env_path(monkeypatch, ops)
    tree = _tree(tmp_path)
    _write(tree, name, "{bad")
    rc = _scan(tree, "--fail-on", "HIGH")
    doc = _json(capsys)
    assert rc == 3, doc
    assert name in doc["meta"]["scope"]["not_read_in_full"]["files"], doc
    assert doc["meta"]["engines"]["sca"]["status"] == "ok", doc


def _rooted(path):
    return os.path.abspath(path).lstrip("/")


def test_extraction_line_marks_the_file_unread(tmp_path, monkeypatch):
    """Guard: a manifest-reader extraction line marks that file unread."""
    tree = tmp_path / "tree"
    line = ("Error during extraction: (extracting as python/uvlock) %s: could not extract\n"
            % _rooted(tree / "sub" / "uv.lock"))
    res, _, tree = _sca(tmp_path, monkeypatch, {"uv.lock": "x\n", "sub/uv.lock": "x\n"},
                        plan={"code": 127, "stderr": line})
    assert res["status"] == "ok", res
    assert _unread(res, tree) == ["sub/uv.lock"], res


def test_grouped_extraction_lines_mark_each_file_unread(tmp_path, monkeypatch):
    """Guard: several extraction errors of one reader mark each file unread."""
    tree = tmp_path / "tree"
    text = ("Error during extraction: (extracting as python/uvlock) \n"
            "\t%s: could not extract\n\t%s: could not extract\n"
            % (_rooted(tree / "a" / "uv.lock"), _rooted(tree / "b" / "uv.lock")))
    files = {"a/uv.lock": "x\n", "b/uv.lock": "x\n", "requirements.txt": "x\n"}
    res, _, tree = _sca(tmp_path, monkeypatch, files, plan={"code": 127, "stderr": text})
    assert res["status"] == "ok", res
    assert _unread(res, tree) == ["a/uv.lock", "b/uv.lock"], res


@pytest.mark.parametrize("code", (0, 127, 128))
def test_unmatched_extraction_line_fails_the_lookup(tmp_path, monkeypatch, code):
    """Guard: an extraction line that names no known manifest fails the look-up."""
    line = ("Error during extraction: (extracting as python/uvlock) "
            "elsewhere/requirements.txt: could not extract\n")
    plan = {"code": code, "stderr": line}
    if code == 128:
        plan.update(stdout="", reads=[])
    files = {} if code == 128 else {"requirements.txt": "x\n"}
    res, _, _ = _sca(tmp_path, monkeypatch, files, plan=plan)
    assert res["status"] == "error", res
    assert "look-up of known vulnerabilities failed" in res["detail"], res


def test_new_since_compares_uv_lock(tmp_path, monkeypatch, capsys):
    """Guard: --new-since treats uv.lock as a readable manifest."""
    ops = tmp_path / "ops"
    _plant(ops)
    _env_path(monkeypatch, ops)
    base, head = _pair(tmp_path)
    _write(base, "uv.lock", "version = 1\n")
    _write(head, "package.json", _TABLES["package.json"][0])
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "sca,secrets",
        "--no-registry", "--quiet", "--fail-on", "HIGH", "--format", "json",
    ])
    doc = _json(capsys)
    leftover = doc["meta"]["compare"]["packages_no_longer_checked"]
    assert leftover == ["package.json"], leftover
    assert rc == 0, doc


def test_interpret_lockfiles_come_from_the_same_source():
    """Guard: the lockfile filter takes its names from engine_sca and stays as wide."""
    source = {name.lower() for name in engine_sca.OSV_READ_NAMES | engine_sca.OSV_KNOWN_NAMES}
    assert interpret._FILTERED_LOCKFILES <= source
    assert interpret._LOCKFILE_NAMES == interpret._FILTERED_LOCKFILES | {"flake.lock"}
    assert len(interpret._LOCKFILE_NAMES) == 19
    assert not interpret._is_lockfile("bun.lock")
    assert not interpret._is_lockfile("requirements.txt")


def _osv_on_path():
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = os.path.join(folder, "osv-scanner")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


_REAL_OSV = pytest.mark.skipif(_osv_on_path() is None, reason="osv-scanner is not in PATH")


@_REAL_OSV
def test_real_osv_reads_uv_lock(tmp_path):
    """Guard: real osv-scanner reads uv.lock."""
    tree = _tree(tmp_path)
    _write(tree, "uv.lock",
           'version = 1\nrequires-python = ">=3.10"\n\n'
           '[[package]]\nname = "pkg"\nversion = "1.0.0"\n')
    res = engine_sca.run(str(tree))
    assert res["status"] == "ok", res
    assert res["unread"] == [], res


@_REAL_OSV
def test_real_osv_broken_files_are_unread(tmp_path):
    """Guard: real osv-scanner extraction errors mark each broken file unread."""
    tree = _tree(tmp_path)
    _write(tree, "uv.lock",
           'version = 1\nrequires-python = ">=3.10"\n\n'
           '[[package]]\nname = "pkg"\nversion = "1.0.0"\n')
    _write(tree, "a/Cargo.lock", "[[[")
    _write(tree, "b/Cargo.lock", "[[[")
    _write(tree, "c/bom.json", "{bad")
    res = engine_sca.run(str(tree))
    assert res["status"] == "ok", res
    assert _unread(res, tree) == ["a/Cargo.lock", "b/Cargo.lock", "c/bom.json"], res


@_REAL_OSV
def test_real_osv_files_without_packages_are_read(tmp_path):
    """Guard: real osv-scanner reads these files with 0 packages, and none is unread."""
    tree = _tree(tmp_path)
    _write(tree, "bom.json", '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}')
    _write(tree, "app.spdx.json", '{"spdxVersion":"SPDX-2.3","packages":[]}')
    _write(tree, "app.csproj", '<Project Sdk="Microsoft.NET.Sdk"></Project>')
    _write(tree, "Package.resolved", '{"pins":[],"version":2}')
    res = engine_sca.run(str(tree))
    assert res["status"] == core.ENGINE_NOT_APPLICABLE, res
    assert res["unread"] == [], res
