"""
The bundled offline Semgrep rules must be findable however PRAETOR was obtained.

This regressed silently once. `RULES_DIR` was hardcoded to `<praetor.py dir>/../rules`,
which is correct from a clone and wrong from a wheel — installed, it resolves to the
environment's lib directory, where nothing exists. `--no-registry` then ran with no
rules at all.

⚠️ It degraded HONESTLY (the engine reported `[skipped] no rules available` rather
than a clean zero), which is why it survived: nothing was ever wrong-looking, the
feature was just absent. A test asserting "the scan succeeded" would still pass today
with the rules missing — so these assert the RESOLUTION, and the ordering that makes
a developer's edits win over an installed copy.
"""

import os
import re
import shutil
import subprocess
import sys

import pytest

import praetor


def test_clone_layout_resolves_to_the_repo_rules_dir():
    """From a checkout, the sibling rules/ directory must win."""
    d, f = praetor._find_bundled_rules()
    assert os.path.isfile(f), f"bundled rules not found from a clone: {f}"
    assert os.path.basename(d) == "rules"


def test_env_override_takes_precedence(tmp_path, monkeypatch):
    """A packager must be able to point at a location this list does not anticipate."""
    (tmp_path / "semgrep-praetor.yaml").write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setenv("PRAETOR_RULES_DIR", str(tmp_path))
    d, _f = praetor._find_bundled_rules()
    assert os.path.normpath(d) == os.path.normpath(str(tmp_path))


def test_missing_everywhere_returns_a_path_rather_than_raising(tmp_path, monkeypatch):
    """Absent rules are reported by the SAST engine, not raised here."""
    monkeypatch.delenv("PRAETOR_RULES_DIR", raising=False)
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "empty"))
    monkeypatch.setattr(praetor, "HERE", str(tmp_path / "nowhere" / "scripts"))

    d, f = praetor._find_bundled_rules()
    assert isinstance(d, str) and f.endswith("semgrep-praetor.yaml")
    assert not os.path.isfile(f)


def _installed(folder):
    """The files of a wheel, as an installer puts them into its folder for modules."""
    (folder / "praetor_security-2.2.0.dist-info").mkdir(parents=True)
    for name in os.listdir(praetor.HERE):
        if name.endswith(".py"):
            shutil.copy(os.path.join(praetor.HERE, name), folder)
    shutil.copytree(os.path.join(praetor.HERE, "..", "rules"), folder / "praetor_rules")


def _rules_of(folder):
    env = {**os.environ, "PYTHONPATH": str(folder)}
    env.pop("PRAETOR_RULES_DIR", None)
    code = ("import praetor, engine_sast; "
            "print(praetor.HERE, praetor.RULES_DIR, praetor.BUNDLED_SEMGREP, "
            "engine_sast._default_bundled_rules_path(), sep=chr(10))")
    here, rules, *files = subprocess.run(
        [sys.executable, "-c", code], env=env, cwd=str(folder.parent), capture_output=True,
        text=True, check=True).stdout.splitlines()
    assert here == str(folder) and files == [os.path.join(rules, "semgrep-praetor.yaml")] * 2
    return rules


@pytest.mark.parametrize("complete", [True, False])
def test_an_installed_program_uses_only_the_rules_beside_its_modules(tmp_path, complete):
    """`pip install --target .tools` in a project that has a `rules` folder of its own, and
    with the places that were searched before. Incomplete: an error, never other rules."""
    folder = tmp_path / "project" / "x" / ".tools"
    _installed(folder)
    for other in ("project/x/rules", "project/x/.tools/share/praetor/rules",
                  "project/share/praetor/rules"):
        shutil.copytree(folder / "praetor_rules", tmp_path / other)
    if not complete:
        shutil.rmtree(folder / "praetor_rules")
    assert _rules_of(folder) == str(folder / "praetor_rules")


@pytest.mark.parametrize("name, project, ours", [
    ("scripts", "praetor-security", True),
    ("Scripts", "praetor-security", True),      # Windows opens a folder in any spelling
    ("scripts", "other", False),        # modules without their rules, copied into a project
    ("scripts", None, False),
    ("tools", "praetor-security", False),
])
def test_only_a_source_tree_uses_the_rules_folder_beside_it(tmp_path, name, project, ours):
    root = tmp_path / "vendor"
    folder = root / name
    _installed(folder)
    (folder / "praetor_security-2.2.0.dist-info").rmdir()
    (folder / "praetor_rules").rename(root / "rules")
    if project == "other":
        project = 'other"\ndependencies = ["praetor-security'
        project += '"]\nx = "'
    if project:
        (root / "pyproject.toml").write_text(f'[project]\nname = "{project}"\n', encoding="utf-8")
    assert _rules_of(folder) == str(root / "rules" if ours else folder / "praetor_rules")


def test_the_wheel_holds_each_rule_file_that_the_program_reads():
    """The check of the real wheel is tests/wheel_install_check.sh."""
    root = os.path.join(praetor.HERE, "..")
    with open(os.path.join(root, "pyproject.toml"), encoding="utf-8") as fh:
        text = fh.read()
    listed, = re.findall(r"^praetor_rules = \[(.*)\]$", text, re.M)
    shipped = {name for name in os.listdir(os.path.join(root, "rules"))
               if name.endswith((".yaml", ".json"))}
    assert set(re.findall('"([^"]+)"', listed)) == shipped
    assert 'packages = ["praetor_rules", "praetor_ci"]' in text
    assert '"praetor_rules" = "rules"' in text and '"praetor_ci" = "ci"' in text
    listed_ci, = re.findall(r"^praetor_ci = \[(.*)\]$", text, re.M)
    shipped_ci = {name for name in os.listdir(os.path.join(root, "ci"))
                  if name.endswith(".sh")}
    assert set(re.findall('"([^"]+)"', listed_ci)) == shipped_ci


def _script_of(folder):
    env = {**os.environ, "PYTHONPATH": str(folder)}
    proc = subprocess.run(
        [sys.executable, "-c",
         "import praetor; print(praetor.only_new_script_path())"],
        env=env, cwd=str(folder.parent), capture_output=True, text=True, check=True,
    )
    return proc.stdout.strip()


def test_only_new_script_in_a_source_tree():
    """Guard: a source tree uses ci/only-new.sh beside scripts/."""
    path = praetor.only_new_script_path()
    assert os.path.isfile(path)
    assert os.path.basename(os.path.dirname(path)) == "ci"


def test_only_new_script_beside_the_modules(tmp_path):
    """Guard: an installed copy uses praetor_ci beside the modules."""
    folder = tmp_path / "site"
    folder.mkdir()
    _installed(folder)
    ci = folder / "praetor_ci"
    ci.mkdir()
    src = os.path.join(praetor.HERE, "..", "ci", "only-new.sh")
    shutil.copy(src, ci / "only-new.sh")
    assert _script_of(folder) == str(ci / "only-new.sh")


def test_only_new_script_never_uses_another_projects_ci(tmp_path):
    """Guard: a program in scripts/ of another project never uses that project's ci/."""
    root = tmp_path / "other"
    folder = root / "scripts"
    _installed(folder)
    (folder / "praetor_security-2.2.0.dist-info").rmdir()
    other = root / "ci"
    other.mkdir()
    (other / "only-new.sh").write_text("#!/bin/sh\necho other\n", encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nname = "other"\n', encoding="utf-8")
    path = _script_of(folder)
    assert path != str(other / "only-new.sh")
    assert path == str(folder / "praetor_ci" / "only-new.sh")

