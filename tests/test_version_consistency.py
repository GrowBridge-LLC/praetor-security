"""
The version sources this file NAMES must agree, and the CHANGELOG must describe
the current version.

🔴 WHY. The tool version lives in files that no code connects: `pyproject.toml`
(what pip installs), `scripts/praetor.py` (what `praetor --version` prints, and what
every report's `meta.version` carries), the Rust workspace, `action.yml` and documents.

Nothing asserted they matched. A release cut from a tree where they had drifted
would install as one version and report itself as another — and the report is the
artifact a dashboard stores, so the wrong number would be the one that persisted.

⚠️ THIS FILE USED TO OPEN "every place the version appears", WHICH WAS FALSE.
`references/PRD.md` carries the version too and nothing checked it, so the
sentence read as a completeness guarantee that no assertion backed. That is this
repository's own recurring shape: a guard that enumerates, described as though it
covered a class.

⇒ `_VERSION_MENTIONS` below is the enumeration, and it is checked. **What it
still cannot reach**, stated rather than left for a later audit to find: a
version written into prose anywhere else in `references/` or the wiki, a git tag,
and any published package metadata. Adding a new place to write the version means
adding it here.

`references/VERSIONING.md` is the policy this file enforces.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest
import yaml

_ROOT = pathlib.Path(__file__).resolve().parent.parent

sys.path.insert(0, str(_ROOT / "scripts"))

import praetor  # noqa: E402
import report  # noqa: E402

_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


def _pyproject_version():
    text = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    assert m, "pyproject.toml has no version -- read it, do not assume"
    return m.group(1)


def test_the_two_version_sources_agree():
    """🔴 THE LOAD-BEARING ONE. pip installs one number and the report carries
    the other; a drift means the artifact a dashboard stores is wrong."""
    assert praetor.VERSION == _pyproject_version(), (
        f"praetor.py says {praetor.VERSION!r}, pyproject.toml says "
        f"{_pyproject_version()!r} -- a release from this tree would install as "
        "one version and report itself as another"
    )


#: Documents that state the tool version in prose, and the pattern that finds it.
#: Each entry is (path, regex with one capture group).
_VERSION_MENTIONS = [
    ("references/PRD.md", re.compile(r"\*\*Version (\d+\.\d+\.\d+)\.?\*\*")),
]


def test_documents_that_state_the_version_agree_with_the_code():
    """⚠️ A DOCUMENT'S VERSION IS A CLAIM ABOUT WHICH BUILD IT DESCRIBES.

    The PRD opens by naming the version whose requirements it records. Left
    behind at a bump, it silently describes an older tool -- and a requirements
    document that describes the wrong build is worse than none, because it is
    read as authoritative.
    """
    for relpath, pattern in _VERSION_MENTIONS:
        path = _ROOT / relpath
        assert path.exists(), f"{relpath} is named here but missing from the tree"
        m = pattern.search(path.read_text(encoding="utf-8"))
        assert m, f"{relpath} no longer states a version in the expected form"
        assert m.group(1) == praetor.VERSION, (
            f"{relpath} says {m.group(1)}, the tool is {praetor.VERSION}")


def test_the_action_defaults_to_its_matching_pypi_release():
    """A tagged Action must not silently install another release or a moving
    source branch when the caller accepts its defaults."""
    text = (_ROOT / "action.yml").read_text(encoding="utf-8")
    block = text.split("  praetor-version:", 1)[1].split("  python-version:", 1)[0]
    match = re.search(r'^    default:\s*"==([^"]+)"$', block, re.M)
    assert match, "action.yml must default praetor-version to an exact release"
    assert match.group(1) == praetor.VERSION, (
        f"action.yml installs {match.group(1)!r} by default, but this Action is "
        f"version {praetor.VERSION!r}"
    )


def test_the_rust_crates_carry_the_same_version():
    """One main line, one version. A lock file that differs fails `cargo --locked`."""
    workspace = (_ROOT / "rust/Cargo.toml").read_text(encoding="utf-8")
    section = workspace.split("[workspace.package]", 1)[1].split("\n[", 1)[0]
    assert re.findall(r'^version = "([^"]+)"$', section, re.M) == [praetor.VERSION]
    members = re.findall(r'"([^"]+)"', re.search(r"^members = \[(.*)\]$", workspace, re.M)[1])
    for member in members:
        crate = (_ROOT / "rust" / member / "Cargo.toml").read_text(encoding="utf-8")
        assert "\nversion.workspace = true\n" in crate, f"{member} has a version of its own"
    # A package without a source is one of this workspace.
    lock = (_ROOT / "rust/Cargo.lock").read_text(encoding="utf-8").split("[[package]]")[1:]
    own = dict(re.search(r'name = "([^"]+)"\nversion = "([^"]+)"', block).groups()
               for block in lock if "\nsource = " not in block)
    assert own == dict.fromkeys(members, praetor.VERSION)


def test_no_install_text_names_another_version():
    """README and SKILL state no version today. One that is added must be this one."""
    pin = re.compile(r"praetor-security(?:\[[^]]*\])?(?:[=~>]=|@v)(\d+\.\d+\.\d+)"
                     r"|(?i:\bcurrent (?:version|release)\W+(\d+\.\d+\.\d+))")
    names = ["README.md", "SKILL.md", "AGENTS.md", "action.yml", ".pre-commit-hooks.yaml",
             "references/ARCHITECTURE.md", "references/CAPABILITIES.md",
             "references/LIMITS.md", "references/VERSIONING.md"]
    for extra in ("docs/WALKTHROUGHS.md", "docs/INSTALL-WITH-AN-AGENT.md", "llms.txt"):
        if (_ROOT / extra).is_file():
            names.append(extra)
    for name in names:
        for match in pin.finditer((_ROOT / name).read_text(encoding="utf-8")):
            assert (match[1] or match[2]) == praetor.VERSION, f"{name}: {match[0]}"
    action = (_ROOT / "action.yml").read_text(encoding="utf-8")
    examples = re.findall(r'"[=~>]=(\d+\.\d+\.\d+)"', action)
    assert examples and set(examples) == {praetor.VERSION}, "action.yml"


def test_the_release_notes_and_the_first_changelog_section_are_of_this_version():
    notes = _ROOT / f"references/RELEASE-NOTES-{praetor.VERSION}.md"
    assert notes.read_text(encoding="utf-8").startswith(f"# PRAETOR {praetor.VERSION} ")
    changelog = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    first = re.search(r"^## (\d+\.\d+\.\d+) .*$", changelog, re.M)
    assert first[1] == praetor.VERSION and f"references/{notes.name}" in first[0]


def test_python_floor_and_ci_matrix_cover_both_supported_edges():
    project = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    workflow = (_ROOT / ".github/workflows/invariants.yml").read_text(encoding="utf-8")
    assert 'requires-python = ">=3.10"' in project
    assert workflow.count("python-version: ['3.10', '3.14']") == 2


@pytest.mark.parametrize("required", ["invariants", "semgrep-live"])
def test_the_required_checks_report_under_their_exact_names(required):
    """The repository requires these two names. A matrix job reports as
    "invariants (3.10)", so a required matrix job would never report at all."""
    workflow = yaml.safe_load(
        (_ROOT / ".github/workflows/invariants.yml").read_text(encoding="utf-8"))
    job, matrix = workflow["jobs"][required], workflow["jobs"][required + "-matrix"]
    assert "strategy" not in job and "name" not in job, "the job would report under another name"
    assert matrix["strategy"]["matrix"]["python-version"] == ["3.10", "3.14"]
    assert not matrix.get("continue-on-error") and not job.get("continue-on-error")
    assert job["needs"] == required + "-matrix"
    # Without it a failed matrix SKIPS this job, and a skipped check counts as passed.
    assert job["if"] == "always()"
    step, = job["steps"]
    assert step["env"]["RESULT"] == "${{ needs.%s-matrix.result }}" % required
    # The last command decides the job. Anything but success is a failure.
    assert step["run"].splitlines()[-1] == '[ "$RESULT" = success ]'


def _publish_step(name, cwd, **env):
    """Run the real script of one step of the publish workflow, as the runner does."""
    from test_precommit_runtime import _bash
    workflow = yaml.safe_load((_ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8"))
    script, = [step["run"] for step in workflow["jobs"]["build"]["steps"]
               if step.get("name", "").startswith(name)]
    return subprocess.run([_bash(), "-e", "-c", script], cwd=cwd, env={**os.environ, **env},
                          capture_output=True, text=True, encoding="utf-8")


@pytest.mark.parametrize("tag,good", [
    ("v{}", True), ("v{}.1", False), ("v0.0.1", False), ("{}", False), ("", False)])
def test_a_tag_that_is_not_the_version_is_not_published(tag, good):
    done = _publish_step("Verify that the tag", _ROOT, GITHUB_REF_NAME=tag.format(praetor.VERSION))
    assert (done.returncode == 0) is good, done


#: Stands in for `python -m venv`, both pips and the installed program, by its own name and
#: arguments. An install puts the rules of the case and the only-new script beside the
#: modules. The program writes the report of the case and names the rules of its own
#: install, or those of the case. `--only-new-script` prints the script of its own install,
#: or that of the case.
_FAKE_INSTALL = r"""#!/bin/sh
modules() { mkdir -p "$1"; cp -r "$WHEEL_RULES" "$1/praetor_rules"; cp -r "$WHEEL_CI" "$1/praetor_ci"; }
case "${0##*/} $*" in
  "python -m venv "*)
    mkdir -p "$3/bin"
    for name in pip praetor python; do cp "$0" "$3/bin/$name"; done; exit ;;
  "pip install --target "*) modules "$3"; exit ;;
  "pip install "*) modules "${0%/bin/pip}/lib/python3.12/site-packages"; exit ;;
  "system-python -m pip install --root "*)
    modules "$5/usr/local/lib/python3.12/dist-packages"; exit ;;
  "python -c "*) exec "$REAL_PYTHON" "$@" ;;
  *"--version") exit ;;
  *"--only-new-script")
    echo "${OTHER_SCRIPT:-${PYTHONPATH:-$PWD/lib/python3.12/site-packages}}/praetor_ci/only-new.sh"
    exit ;;
esac
way="${0##*/}"; [ "$way" = python ] && way=folder
used="${OTHER_RULES:-${PYTHONPATH:-$PWD/lib/python3.12/site-packages}}/praetor_rules"
packs=packs
for out; do [ "$out" != --no-registry ] || packs=offline; done
report="$REPORT"
case "$way-$packs" in *"$BROKEN"*) report="$BROKEN_REPORT" ;; esac
case " $* " in *" --jobs "*) report="$WORKER_REPORT" ;; esac
mkdir "$out"
echo "$report" | sed "s|RULES|$used|" > "$out/praetor-report.json"
exit "$RC"
"""


@pytest.mark.skipif(os.name == "nt", reason="the step runs on a Linux runner only")
@pytest.mark.parametrize("case,good", [
    ("complete", True), ("no rules", False), ("one rule file missing", False),
    ("another rule file", False), ("one file too many", False), ("no script", False),
    ("another script", False), ("one file too many in praetor_ci", False),
    ("error", False), ("error with exit 0", False),
    ("unavailable", False), ("no finding", False), ("rules of another install", False),
    ("script of another install", False),
    ("worker secrets error", False), ("worker no finding", False),
    ("broken: packs", False), ("broken: system", False), ("broken: folder", False)])
def test_a_wheel_without_the_bundled_rules_is_not_published(tmp_path, case, good):
    """`error` passed here once: the check refused only the word `unavailable`."""
    rules, ci, fake = tmp_path / "wheel-rules", tmp_path / "wheel-ci", tmp_path / "path"
    shutil.copytree(_ROOT / "rules", rules, ignore=shutil.ignore_patterns("pending"))
    shutil.copytree(_ROOT / "ci", ci)
    if case == "no rules":
        for path in rules.glob("*.*"):
            path.unlink()
    elif case == "one rule file missing":
        (rules / "aisec-flag-allowlist.json").unlink()
    elif case == "another rule file":
        (rules / "semgrep-praetor.yaml").write_text("rules: []\n", encoding="ascii")
    elif case == "one file too many":
        (rules / ".note").write_text("x", encoding="ascii")
    elif case == "no script":
        (ci / "only-new.sh").unlink()
    elif case == "another script":
        (ci / "only-new.sh").write_text("#!/bin/sh\n", encoding="ascii")
    elif case == "one file too many in praetor_ci":
        (ci / ".note").write_text("x", encoding="ascii")
    fake.mkdir()
    for name in ("python", "system-python"):
        (fake / name).write_text(_FAKE_INSTALL, encoding="utf-8")
        (fake / name).chmod(0o755)
    status = case.split()[0] if case.startswith(("error", "unavailable")) else "ok"
    found = [{"rule_id": "praetor-py-eval-exec"}] if case != "no finding" and status == "ok" else []
    report = json.dumps({"meta": {"engines": {"sast": {
        "status": status, "detail": "configs=['RULES/semgrep-praetor.yaml']"}}}, "findings": found})
    worker_secrets = "error" if case == "worker secrets error" else "ok"
    worker_found = [] if case == "worker no finding" else [
        {"engine": "aisec", "rule_id": "aisec-fixture"}]
    worker_report = json.dumps({"meta": {"engines": {
        "secrets": {"status": worker_secrets}, "aisec": {"status": "ok"}}},
        "findings": worker_found})
    done = _publish_step(
        "Verify the bundled ruleset", _ROOT, RUNNER_TEMP=str(tmp_path), WHEEL_RULES=str(rules),
        WHEEL_CI=str(ci),
        PATH=f"{fake}{os.pathsep}{os.environ['PATH']}", REAL_PYTHON=sys.executable,
        SYSTEM_PYTHON=str(fake / "system-python"), RC="3" if case == "error" else "0",
        REPORT=report, WORKER_REPORT=worker_report,
        BROKEN_REPORT=report.replace('"ok"', '"error"'),
        BROKEN=case.partition("broken: ")[2] or "none",
        OTHER_RULES="/usr/share" if case == "rules of another install" else "",
        OTHER_SCRIPT="/usr/share" if case == "script of another install" else "")
    assert (done.returncode == 0) is good, done


def test_the_wheel_check_runs_on_pull_requests_and_without_semgrep():
    """Its first real run was the release itself. With semgrep there, docker is not tested."""
    steps = yaml.safe_load((_ROOT / ".github/workflows/invariants.yml").read_text(
        encoding="utf-8"))["jobs"]["semgrep-live-matrix"]["steps"]
    commands = [step.get("run", "") for step in steps]
    wheel, = [i for i, run in enumerate(commands) if "bash tests/wheel_install_check.sh" in run]
    assert "|" not in commands[wheel] and "continue-on-error" not in steps[wheel]
    assert not any("semgrep==" in run for run in commands[:wheel])


def test_every_tracked_semgrep_install_surface_uses_the_same_exact_pin():
    project = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    pin_match = re.search(r'sast\s*=\s*\["semgrep==([0-9.]+)"\]', project)
    assert pin_match, "the sast extra must use one exact Semgrep pin"
    pin = pin_match.group(1)
    surfaces = {
        "workflow": _ROOT / ".github/workflows/invariants.yml",
        "README": _ROOT / "README.md",
        "skill": _ROOT / "SKILL.md",
        "pre-commit hook": _ROOT / ".pre-commit-hooks.yaml",
    }
    for label, path in surfaces.items():
        text = path.read_text(encoding="utf-8")
        assert f"semgrep=={pin}" in text, f"{label} does not install semgrep=={pin}"


def test_the_version_is_semver():
    """The policy is semantic versioning; a version that cannot be parsed as one
    cannot be compared, sorted or pinned."""
    assert _SEMVER.match(praetor.VERSION), praetor.VERSION


def test_the_schema_version_is_major_minor():
    """`schema_version` is MAJOR.MINOR by policy -- it describes a contract, and
    a contract has no patch level."""
    assert re.match(r"^\d+\.\d+$", report.SCHEMA_VERSION), report.SCHEMA_VERSION


def test_capabilities_and_schema_docs_name_the_code_schema_version():
    """A document that names another schema number describes another report."""
    schema = report.SCHEMA_VERSION
    for relpath in ("references/CAPABILITIES.md", "references/SCHEMA.md"):
        path = _ROOT / relpath
        assert path.is_file(), f"{relpath} is named here but missing from the tree"
        text = path.read_text(encoding="utf-8")
        assert schema in text, (
            f"{relpath} does not name schema_version {schema}, which the code reports")
        found = re.findall(r"schema_version[`\s]*\*?\*?(\d+\.\d+)", text)
        assert found, f"{relpath} no longer states schema_version in a numbered form"
        assert schema in found, (
            f"{relpath} names {found}, the code reports {schema}")


_FOUR_ENGINES_DOCS = (
    "README.md", "SKILL.md", "AGENTS.md", "action.yml", ".pre-commit-hooks.yaml",
    "CONTRIBUTING.md", "references/ARCHITECTURE.md", "references/CAPABILITIES.md",
    "references/PRD.md", "references/ROADMAP.md", "references/ROADMAP-V1.md",
    "references/PLAN-TO-V1.md", "references/SCHEMA.md", "references/VERSIONING.md",
    "references/INTEROP-claude-security.md", "references/LIMITS.md",
)


def test_named_documents_do_not_say_four_engines():
    """This tree has five engines: sast, secrets, sca, aisec, model."""
    phrase = re.compile(r"four engines", re.I)
    for relpath in _FOUR_ENGINES_DOCS:
        path = _ROOT / relpath
        assert path.is_file(), f"{relpath} is named here but missing from the tree"
        text = path.read_text(encoding="utf-8")
        assert not phrase.search(text), f"{relpath} still says four engines"


def test_the_skill_description_is_at_most_1024_characters():
    skill = yaml.safe_load((_ROOT / "SKILL.md").read_text(encoding="utf-8").split("---", 2)[1])
    description = skill["description"]
    assert isinstance(description, str) and description.strip()
    assert len(description) <= 1024, len(description)


def test_the_changelog_has_a_section_for_this_version():
    """🔴 A RELEASE WITH NO CHANGELOG ENTRY IS A RELEASE NOBODY CAN EVALUATE.

    This is the check that would have caught shipping a version whose changes
    existed only in commit messages -- which is where they live until someone
    writes them down for a reader who was not here.
    """
    text = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = f"## {praetor.VERSION}"
    assert heading in text, (
        f"CHANGELOG.md has no '{heading}' section. Every version gets one before "
        "it is tagged -- see references/VERSIONING.md."
    )

    # 🔴 THE HEADING WAS THE WHOLE CHECK, AND A HEADING IS NOT AN ENTRY.
    # `## 1.1.0` followed immediately by the next version's heading satisfied
    # every assertion above while telling a reader nothing at all -- which is
    # precisely the failure this test claims to prevent. Assert the CONTENT.
    body = text.split(heading, 1)[1].split("\n## ", 1)[0]
    substantive = [ln for ln in body.splitlines()
                   if ln.strip() and not ln.strip().startswith("<!--")]
    assert len(substantive) >= 2, (
        f"the '{heading}' section is empty or a stub. A version heading with no "
        "entries under it is not a changelog -- it is a placeholder that passes "
        "a test."
    )


def test_the_current_version_section_is_not_left_under_Unreleased():
    """`Unreleased` must sit ABOVE the current version's section, never contain
    it. If the two are the same thing, the release was never actually cut."""
    text = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if "## Unreleased" not in text:
        return  # a tree with nothing pending is fine
    unreleased_at = text.index("## Unreleased")
    version_at = text.index(f"## {praetor.VERSION}")
    assert unreleased_at < version_at, (
        "the current version's section must come AFTER Unreleased; it appears "
        "before, which means the release heading was never moved"
    )


def test_the_versioning_policy_document_exists():
    """The rules for what MAJOR, MINOR and PATCH mean HERE are not obvious for a
    scanner -- a fixed false negative can turn a green CI job red, and this
    project calls that a PATCH on purpose. That decision has to be written down
    somewhere a maintainer will find it."""
    policy = _ROOT / "references" / "VERSIONING.md"
    assert policy.is_file()
    text = policy.read_text(encoding="utf-8")
    for required in ("MAJOR", "MINOR", "PATCH", "schema_version"):
        assert required in text, f"VERSIONING.md does not cover {required}"


def test_a_widened_suppression_is_never_minor_is_written_down():
    """🔴 THE RULE MOST LIKELY TO BE FORGOTTEN UNDER PRESSURE, so it is asserted
    rather than trusted to memory: widening a suppression makes the tool report
    LESS, which is the failure this project exists to prevent."""
    text = (_ROOT / "references" / "VERSIONING.md").read_text(encoding="utf-8")
    assert "WIDENED is never MINOR" in text
