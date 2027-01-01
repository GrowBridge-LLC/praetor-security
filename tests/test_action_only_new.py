"""
The Action input only-new must refuse bad values without putting event text
into a run: block.

This file reads action.yml with yaml.safe_load and takes each step by name.
It runs the check, fetch and run steps with environment values. It cannot run
a GitHub runner.
"""
import base64
import os
import pathlib
import re
import stat
import subprocess
import sys

import pytest
import yaml

_TESTS = pathlib.Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
import clean_git

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_ACTION = _ROOT / "action.yml"
_PRAETOR = _ROOT / "scripts" / "praetor.py"
_KEY = "AKIA" + "Q7RTZWMK" + "9L2VD4NB"
_TOKEN = "tok_" + "A1B2C3D4" + "E5F6G7H8"


@pytest.fixture(autouse=True)
def _clean_git_and_github_files(tmp_path, monkeypatch):
    clean_git.apply_to_process(monkeypatch, tmp_path)
    output = tmp_path / "github-output"
    summary = tmp_path / "github-summary"
    output.write_text("", encoding="utf-8")
    summary.write_text("", encoding="utf-8")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))


def _action():
    return yaml.safe_load(_ACTION.read_text(encoding="utf-8"))


def _step_named(name):
    for step in _action()["runs"]["steps"]:
        if step.get("name") == name:
            return step
    raise AssertionError("no step named %s" % name)


def _run_block(name):
    run = _step_named(name).get("run")
    assert isinstance(run, str) and run, name
    return run if run.endswith("\n") else run + "\n"


def _new_run_names():
    return ("Check only-new", "Fetch only-new", "Run only-new")


def test_git_helper_keeps_a_sentinel_project_untouched(tmp_path, monkeypatch):
    """Guard: GIT_* of a hook do not make _git write into that project."""
    sentinel = tmp_path / "sentinel"
    sentinel.mkdir()
    _git(sentinel, "init", "--initial-branch=main")
    _write(sentinel, "ok.py", "x = 1\n")
    _git(sentinel, "add", "ok.py")
    _git(sentinel, "commit", "-m", "init")
    before = clean_git.tree_bytes(sentinel)
    monkeypatch.setenv("GIT_DIR", str(sentinel / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(sentinel))
    monkeypatch.setenv("GIT_INDEX_FILE", str(sentinel / ".git" / "index"))
    monkeypatch.setenv("GIT_PREFIX", "sentinel/")
    clean_git.apply_to_process(monkeypatch, tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "--initial-branch=main")
    _git(other, "checkout", "-b", "side")
    _write(other, "a.py", "a = 1\n")
    _git(other, "add", "a.py")
    _git(other, "commit", "-m", "c")
    assert clean_git.tree_bytes(sentinel) == before
    assert (other / ".git").is_dir()
    assert _sha(other)


def test_only_new_defaults_to_false():
    """Guard: only-new defaults to false."""
    data = _action()
    assert data["inputs"]["only-new"]["default"] == "false"


def test_new_steps_do_not_interpolate_inputs_or_github_in_run():
    """Guard: new run blocks take inputs and event values only through env."""
    for name in _new_run_names():
        run = _run_block(name)
        assert "${{ inputs." not in run, run
        assert "${{ github." not in run, run


def test_default_false_leaves_the_old_scan_step():
    """Guard: the original Run PRAETOR step is still present."""
    text = _ACTION.read_text(encoding="utf-8")
    assert "name: Run PRAETOR" in text
    run = _run_block("Run PRAETOR")
    assert 'args=("${{ inputs.target }}" --format "${{ inputs.format }}"' in run
    assert "praetor \"${args[@]}\"" in run
    assert "steps.scan.outputs.report-sarif" in text


def test_only_new_checkout_does_not_persist_credentials():
    """Guard: the only-new checkout sets persist-credentials false."""
    found = False
    for step in _action()["runs"]["steps"]:
        uses = step.get("uses") or ""
        if uses.startswith("actions/checkout@") and step.get("if") == (
            "${{ inputs.only-new == 'true' }}"
        ):
            found = True
            assert step.get("with", {}).get("persist-credentials") is False
    assert found


def _check_env(**overrides):
    env = os.environ.copy()
    env.update({
        "ONLY_NEW": "true",
        "TARGET": ".",
        "ENGINES": "all",
        "EXCLUDE": "",
        "ALLOW_DEGRADED": "false",
        "HONOR_INLINE_IGNORES": "false",
        "FAIL_ON": "",
        "MIN_SEVERITY": "INFO",
        "FORMAT": "both",
        "EVENT_NAME": "pull_request",
        "DEFAULT_BRANCH": "main",
        "PR_BASE_REF": "main",
        "MERGE_BASE_REF": "refs/heads/main",
    })
    env.update(overrides)
    return env


def _run_check(env):
    return subprocess.run(
        ["bash", "-c", _run_block("Check only-new")],
        capture_output=True, text=True, env=env,
    )


def test_check_accepts_defaults_on_pull_request():
    """Guard: a well-formed only-new check on a pull request exits 0."""
    proc = _run_check(_check_env())
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "min-severity is not used" in proc.stdout
    assert "format is not used" in proc.stdout


def test_only_new_false_exits_0_without_event_checks():
    """Guard: only-new false leaves the old path alone."""
    proc = _run_check(_check_env(ONLY_NEW="false", EVENT_NAME="push"))
    assert proc.returncode == 0, proc.stderr


def test_only_new_other_value_exits_2():
    """Guard: any only-new value other than true or false exits 2."""
    proc = _run_check(_check_env(ONLY_NEW="yes"))
    assert proc.returncode == 2


def test_wrong_event_exits_2():
    """Guard: an event other than pull_request, pull_request_target or merge_group exits 2."""
    proc = _run_check(_check_env(EVENT_NAME="push"))
    assert proc.returncode == 2
    written = pathlib.Path(os.environ["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    assert "exit-code=2" in written


def test_target_branch_not_default_exits_2():
    """Guard: a target branch that is not the default branch exits 2."""
    proc = _run_check(_check_env(PR_BASE_REF="other"))
    assert proc.returncode == 2


def test_non_default_target_input_exits_2():
    """Guard: a non-default target input exits 2 and names the input."""
    proc = _run_check(_check_env(TARGET="src"))
    assert proc.returncode == 2
    assert "target" in (proc.stderr + proc.stdout)


def test_non_default_engines_input_exits_2():
    """Guard: a non-default engines input exits 2 and names the input."""
    proc = _run_check(_check_env(ENGINES="secrets"))
    assert proc.returncode == 2
    assert "engines" in (proc.stderr + proc.stdout)


def test_non_default_exclude_input_exits_2():
    """Guard: a non-default exclude input exits 2 and names the input."""
    proc = _run_check(_check_env(EXCLUDE="vendor"))
    assert proc.returncode == 2
    assert "exclude" in (proc.stderr + proc.stdout)


def test_allow_degraded_true_exits_2():
    """Guard: allow-degraded other than false exits 2 and names the input."""
    proc = _run_check(_check_env(ALLOW_DEGRADED="true"))
    assert proc.returncode == 2
    assert "allow-degraded" in (proc.stderr + proc.stdout)


def test_honor_inline_ignores_true_exits_2():
    """Guard: honor-inline-ignores other than false exits 2 and names the input."""
    proc = _run_check(_check_env(HONOR_INLINE_IGNORES="true"))
    assert proc.returncode == 2
    assert "honor-inline-ignores" in (proc.stderr + proc.stdout)


def test_fail_on_low_exits_2():
    """Guard: fail-on other than default or HIGH exits 2 and names the input."""
    proc = _run_check(_check_env(FAIL_ON="LOW"))
    assert proc.returncode == 2
    assert "fail-on" in (proc.stderr + proc.stdout)


def test_fail_on_high_is_allowed():
    """Guard: fail-on HIGH is allowed in only-new mode."""
    proc = _run_check(_check_env(FAIL_ON="HIGH"))
    assert proc.returncode == 0, proc.stderr


def test_merge_group_default_branch_is_accepted():
    """Guard: merge_group whose base is the default branch is accepted."""
    proc = _run_check(_check_env(
        EVENT_NAME="merge_group", MERGE_BASE_REF="refs/heads/main",
    ))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_fetch_mentions_update_the_branch():
    """Guard: the fetch step refuses a head that is not up to date."""
    run = _run_block("Fetch only-new")
    assert "update the branch" in run
    assert "refs/pull/" in run
    assert "gc.auto=0" in run
    assert "maintenance.auto=false" in run
    run_scan = _run_block("Run only-new")
    assert "praetor --only-new-script" in run_scan
    assert "stop-commands" in run_scan
    assert "PRAETOR 2.1.0 or later" in run_scan


def test_run_step_has_no_token_in_its_environment():
    """Guard: the step that starts PRAETOR has no token in its environment."""
    env = _step_named("Run only-new").get("env") or {}
    blob = " ".join("%s=%s" % (k, v) for k, v in env.items())
    assert "token" not in blob.lower()
    assert "TOKEN" not in env
    fetch_env = _step_named("Fetch only-new").get("env") or {}
    assert "TOKEN" in fetch_env
    assert "github.token" in str(fetch_env["TOKEN"])


def _git(repo, *args, check=True):
    env = clean_git.call_env()
    proc = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t",
         "-c", "commit.gpgsign=false", *args],
        cwd=str(repo), capture_output=True, env=env,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            "git %s failed: %s" % (args, proc.stderr.decode("utf-8", "replace"))
        )
    return proc


def _sha(repo, rev="HEAD"):
    return _git(repo, "rev-parse", rev).stdout.decode("ascii").strip()


def _write(repo, name, data):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf-8")
    return path


def _secret_line():
    return 'key = "%s"\n' % _KEY


def _praetor_bin(tmp_path):
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    path = folder / "praetor"
    path.write_text(
        "#!%s\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    sys.stdout.write('praetor 2.2.0\\n')\n"
        "    sys.exit(0)\n"
        "if args == ['--only-new-script']:\n"
        "    sys.stdout.write(%r + '\\n')\n"
        "    sys.exit(0)\n"
        "out = []\n"
        "i = 0\n"
        "while i < len(args):\n"
        "    if args[i] == '--engines' and i + 1 < len(args) and args[i + 1] == 'all':\n"
        "        out.extend(['--engines', 'secrets,aisec'])\n"
        "        i += 2\n"
        "        continue\n"
        "    out.append(args[i])\n"
        "    i += 1\n"
        "os.execv(sys.executable, [sys.executable, %r, *out])\n"
        % (sys.executable, str(_ROOT / "ci" / "only-new.sh"), str(_PRAETOR)),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return folder


def _report_praetor(tmp_path, body):
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    path = folder / "praetor"
    path.write_text(
        "#!%s\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "if args == ['--version']:\n"
        "    sys.stdout.write('praetor 2.2.0\\n')\n"
        "    sys.exit(0)\n"
        "if args == ['--only-new-script']:\n"
        "    sys.stdout.write(%r + '\\n')\n"
        "    sys.exit(0)\n"
        "out = args[args.index('--out') + 1] if '--out' in args else ''\n"
        "os.makedirs(out, exist_ok=True)\n"
        "open(os.path.join(out, 'praetor-report.txt'), 'w', encoding='utf-8').write(%r)\n"
        "open(os.path.join(out, 'praetor-report.json'), 'w').write('{}\\n')\n"
        "open(os.path.join(out, 'praetor-report.sarif'), 'w').write('{}\\n')\n"
        "sys.exit(0)\n"
        % (sys.executable, str(_ROOT / "ci" / "only-new.sh"), body),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return folder


def _origin_project(tmp_path, change="clean"):
    src = tmp_path / "src"
    src.mkdir()
    _git(src, "init", "--initial-branch=main")
    _write(src, "ok.py", "x = 1\n")
    _git(src, "add", "ok.py")
    _git(src, "commit", "-m", "init")
    _git(src, "checkout", "-b", "change")
    if change == "secret":
        _write(src, "n.py", _secret_line())
    elif change == "blob":
        _write(src, "n.py", "y = 2\n")
    else:
        _write(src, "n.py", "y = 2\n")
    _git(src, "add", "-A")
    _git(src, "commit", "-m", "change")
    head = _sha(src)
    if change == "behind":
        _git(src, "checkout", "main")
        _write(src, "later.py", "z = 3\n")
        _git(src, "add", "later.py")
        _git(src, "commit", "-m", "later")
        _git(src, "checkout", "change")
    origin = tmp_path / "origin.git"
    subprocess.run(
        ["git", "clone", "--bare", str(src), str(origin)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    _git(origin, "update-ref", "refs/pull/1/head", head)
    work = tmp_path / "work"
    subprocess.run(
        ["git", "clone", str(origin), str(work)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    _git(work, "checkout", "main")
    if change == "blob":
        blob = _git(src, "rev-parse", "HEAD:n.py").stdout.decode("ascii").strip()
        obj = origin / "objects" / blob[:2] / blob[2:]
        if obj.is_file():
            obj.unlink()
        # The working clone fetched the blob; drop it there too after fetch.
    return work, origin, head, _sha(work, "main")


def _parse_output(path):
    data = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                data[key] = value
    return data


def _fetch_env(tmp_path, work, head, extra=None):
    out = tmp_path / "fetch-output"
    out.write_text("", encoding="utf-8")
    env = os.environ.copy()
    env.update({
        "EVENT_NAME": "pull_request",
        "DEFAULT_BRANCH": "main",
        "PR_HEAD_SHA": head,
        "PR_NUMBER": "1",
        "MERGE_HEAD_SHA": "",
        "TOKEN": _TOKEN,
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_OUTPUT": str(out),
        "RUNNER_TEMP": str(tmp_path / "runner"),
    })
    pathlib.Path(env["RUNNER_TEMP"]).mkdir(exist_ok=True)
    if extra:
        env.update(extra)
    return env, out


def _run_fetch(work, env):
    return subprocess.run(
        ["bash", "-c", _run_block("Fetch only-new")],
        cwd=str(work), capture_output=True, text=True, env=env,
    )


def _run_scan(tmp_path, work, fetch_out, bindir, extra=None):
    parsed = _parse_output(fetch_out)
    out = tmp_path / "scan-output"
    out.write_text("", encoding="utf-8")
    summary = tmp_path / "summary.md"
    summary.write_text("", encoding="utf-8")
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    env.update({
        "MAIN_SHA": parsed.get("main-sha", ""),
        "HEAD_SHA": parsed.get("head-sha", ""),
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
        "RUNNER_TEMP": str(tmp_path / "runner"),
    })
    env.pop("TOKEN", None)
    if extra:
        env.update(extra)
    proc = subprocess.run(
        ["bash", "-c", _run_block("Run only-new")],
        cwd=str(work), capture_output=True, text=True, env=env,
    )
    return proc, out, summary, env


def _record_git(tmp_path):
    real = None
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = pathlib.Path(folder) / "git"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            real = str(candidate)
            break
    assert real
    folder = tmp_path / "gitbin"
    folder.mkdir()
    log = tmp_path / "git-args.txt"
    path = folder / "git"
    path.write_text(
        "#!%s\n"
        "import os, sys\n"
        "open(%r, 'a', encoding='utf-8').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "os.execv(%r, [%r, *sys.argv[1:]])\n"
        % (sys.executable, str(log), real, real),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return folder, log


def test_fetch_and_run_clean_change_exits_0(tmp_path):
    """Guard: a clean fetched change exits 0 and writes the step outputs."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    parsed = _parse_output(fetch_out)
    assert parsed["head-sha"] == head
    assert parsed["main-sha"] == _sha(origin, "main")
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _praetor_bin(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    written = _parse_output(scan_out)
    assert written["exit-code"] == "0"
    assert "TOKEN" not in scan_env


def test_fetch_and_run_new_secret_exits_1(tmp_path):
    """Guard: a fetched change with a new secret exits 1."""
    work, origin, head, main = _origin_project(tmp_path, "secret")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _praetor_bin(tmp_path),
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert _parse_output(scan_out)["exit-code"] == "1"


def test_fetch_branch_behind_main_exits_2(tmp_path):
    """Guard: a branch behind main exits 2 and says to update the branch."""
    work, origin, head, main = _origin_project(tmp_path, "behind")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 2, fetched.stderr + fetched.stdout
    blob = fetched.stderr + fetched.stdout
    assert "update the branch" in blob
    assert _parse_output(fetch_out).get("exit-code") == "2"


def test_fetch_head_hash_that_is_not_the_fetched_commit_exits_2(tmp_path):
    """Guard: a head hash that is not the fetched commit exits 2."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    env, fetch_out = _fetch_env(tmp_path, work, head, extra={
        "PR_HEAD_SHA": main,
    })
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 2, fetched.stderr + fetched.stdout
    blob = fetched.stderr + fetched.stdout
    assert "fetched commit is not the head of the event" in blob
    assert _parse_output(fetch_out).get("exit-code") == "2"


def test_token_is_not_in_git_arguments_or_output(tmp_path):
    """Guard: the token is not a git argument and does not appear in the output."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    gitbin, log = _record_git(tmp_path)
    env, fetch_out = _fetch_env(tmp_path, work, head)
    env["PATH"] = str(gitbin) + os.pathsep + env.get("PATH", "")
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    recorded = log.read_text(encoding="utf-8") if log.exists() else ""
    visible = []
    for line in (fetched.stdout + fetched.stderr).splitlines():
        if line.startswith("::add-mask::"):
            continue
        visible.append(line)
    blob = "\n".join(visible) + recorded + fetch_out.read_text(encoding="utf-8")
    basic = base64.b64encode(("x-access-token:" + _TOKEN).encode("ascii")).decode("ascii")
    assert _TOKEN not in blob
    assert basic not in blob
    assert basic not in recorded
    assert _TOKEN not in recorded
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _praetor_bin(tmp_path),
    )
    assert "TOKEN" not in scan_env
    assert _TOKEN not in (proc.stdout + proc.stderr)
    assert proc.returncode == 0, proc.stderr + proc.stdout


def _script_output_bounds(text):
    lines = text.splitlines()
    start = None
    word = None
    end = None
    for i, line in enumerate(lines):
        if line.startswith("::stop-commands::"):
            start = i
            word = line.split("::stop-commands::", 1)[1]
        elif word and line == "::%s::" % word:
            end = i
    assert start is not None and end is not None and start < end, text
    return start, end, word


def test_stop_commands_wrap_script_output_on_exit_1_and_2(tmp_path):
    """Guard: stop-commands wraps the script output when the script ends 1 or 2."""
    work, origin, head, main = _origin_project(tmp_path, "secret")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _praetor_bin(tmp_path),
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout
    start, end, word = _script_output_bounds(proc.stdout)
    inner = proc.stdout.splitlines()[start + 1:end]
    assert any("only-new:" in line for line in inner), proc.stdout
    assert word
    assert word not in _run_block("Run only-new")

    work2_root = tmp_path / "two"
    work2_root.mkdir()
    work2, origin2, head2, main2 = _origin_project(work2_root, "clean")
    env2, fetch_out2 = _fetch_env(work2_root, work2, head2)
    fetched2 = _run_fetch(work2, env2)
    assert fetched2.returncode == 0, fetched2.stderr + fetched2.stdout
    folder = work2_root / "bin2"
    folder.mkdir()
    fake = folder / "praetor"
    fake.write_text(
        "#!%s\n"
        "import sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    sys.stdout.write('praetor 2.2.0\\n')\n"
        "    sys.exit(0)\n"
        "if sys.argv[1:] == ['--only-new-script']:\n"
        "    sys.stdout.write(%r + '\\n')\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
        % (sys.executable, str(_ROOT / "ci" / "only-new.sh")),
        encoding="utf-8",
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    proc2, scan_out2, summary2, scan_env2 = _run_scan(
        work2_root, work2, fetch_out2, folder,
    )
    assert proc2.returncode == 2, proc2.stderr + proc2.stdout
    start2, end2, word2 = _script_output_bounds(proc2.stdout)
    inner2 = proc2.stdout.splitlines()[start2 + 1:end2]
    assert inner2, proc2.stdout
    assert word2 != word


def test_summary_fence_grows_and_long_report_is_cut(tmp_path):
    """Guard: a five-backtick row lengthens the fence; a long report is cut."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    ticks = "`" * 5
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _report_praetor(tmp_path, "row %s here\n" % ticks),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    text = summary.read_text(encoding="utf-8")
    fence = "`" * 6
    lines = text.splitlines()
    assert ticks in text
    opened = None
    found = False
    for i, line in enumerate(lines):
        if line != fence:
            continue
        if opened is None:
            opened = i
            continue
        inner = lines[opened + 1:i]
        if any(ticks in row for row in inner):
            found = True
            break
        opened = None
    assert found, text

    long_root = tmp_path / "long"
    long_root.mkdir()
    work2, origin2, head2, main2 = _origin_project(long_root, "clean")
    env2, fetch_out2 = _fetch_env(long_root, work2, head2)
    fetched2 = _run_fetch(work2, env2)
    assert fetched2.returncode == 0, fetched2.stderr + fetched2.stdout
    body = ("x" * 80 + "\n") * 4000
    assert len(body.encode("utf-8")) > 300000
    proc2, scan_out2, summary2, scan_env2 = _run_scan(
        long_root, work2, fetch_out2, _report_praetor(long_root, body),
    )
    assert proc2.returncode == 0, proc2.stderr + proc2.stdout
    shown = summary2.read_text(encoding="utf-8")
    assert "\ncut\n" in shown
    # The shown report is at most 300000 bytes of each file; three reports plus titles.
    assert shown.count("cut") >= 1


def test_shown_file_is_removed_after_use(tmp_path):
    """Guard: the step removes the shown file after it writes the summary."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _report_praetor(tmp_path, "ok\n"),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    runner = tmp_path / "runner"
    leftover = [p.name for p in runner.iterdir()
                if p.name.startswith("praetor-only-new-shown.")]
    assert leftover == []


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root can still write a file with mode 444",
)
def test_unwritable_summary_keeps_the_script_code(tmp_path):
    """Guard: a summary that cannot be written does not change the script code."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    env, fetch_out = _fetch_env(tmp_path, work, head)
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    blocked = tmp_path / "summary-ro.md"
    blocked.write_text("", encoding="utf-8")
    blocked.chmod(0o444)
    proc, scan_out, summary, scan_env = _run_scan(
        tmp_path, work, fetch_out, _report_praetor(tmp_path, "ok\n"),
        extra={"GITHUB_STEP_SUMMARY": str(blocked)},
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert _parse_output(scan_out)["exit-code"] == "0"
    blob = proc.stderr + proc.stdout
    assert "the summary was not written" in blob


def test_only_new_checkout_ref_is_the_default_branch():
    """Guard: the only-new checkout uses the default branch as ref."""
    found = False
    for step in _action()["runs"]["steps"]:
        uses = step.get("uses") or ""
        if uses.startswith("actions/checkout@") and step.get("if") == (
            "${{ inputs.only-new == 'true' }}"
        ):
            found = True
            assert step.get("with", {}).get("ref") == (
                "${{ github.event.repository.default_branch }}"
            )
    assert found


def test_unshallow_when_the_workspace_is_shallow(tmp_path):
    """Guard: a shallow workspace is fetched with --unshallow."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", "main",
         origin.as_uri(), str(shallow)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    assert _git(shallow, "rev-parse", "--is-shallow-repository").stdout.strip() == b"true"
    gitbin, log = _record_git(tmp_path)
    env, fetch_out = _fetch_env(tmp_path, shallow, head)
    env["PATH"] = str(gitbin) + os.pathsep + env.get("PATH", "")
    fetched = _run_fetch(shallow, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    recorded = log.read_text(encoding="utf-8")
    fetch_lines = [line for line in recorded.splitlines() if " fetch " in " " + line]
    assert fetch_lines, recorded
    assert any("--unshallow" in line for line in fetch_lines), recorded


def test_each_fetch_uses_no_tags(tmp_path):
    """Guard: each fetch of the only-new step uses --no-tags."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    gitbin, log = _record_git(tmp_path)
    env, fetch_out = _fetch_env(tmp_path, work, head)
    env["PATH"] = str(gitbin) + os.pathsep + env.get("PATH", "")
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    recorded = log.read_text(encoding="utf-8")
    fetch_lines = [line for line in recorded.splitlines() if " fetch " in " " + line]
    assert fetch_lines, recorded
    for line in fetch_lines:
        assert "--no-tags" in line, line


def test_token_and_derived_values_are_masked_before_the_first_git_call(tmp_path):
    """Guard: the token and both derived values are masked before the first git call."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    real = None
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = pathlib.Path(folder) / "git"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            real = str(candidate)
            break
    assert real
    stdout_path = tmp_path / "fetch-stdout.txt"
    seen = tmp_path / "stdout-at-first-git.txt"
    gitbin = tmp_path / "gitbin"
    gitbin.mkdir()
    wrapper = gitbin / "git"
    wrapper.write_text(
        "#!%s\n"
        "import os, sys\n"
        "seen = %r\n"
        "src = %r\n"
        "if not os.path.exists(seen):\n"
        "    data = open(src, encoding='utf-8').read() if os.path.exists(src) else ''\n"
        "    open(seen, 'w', encoding='utf-8').write(data)\n"
        "os.execv(%r, [%r, *sys.argv[1:]])\n"
        % (sys.executable, str(seen), str(stdout_path), real, real),
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
    env, fetch_out = _fetch_env(tmp_path, work, head)
    env["PATH"] = str(gitbin) + os.pathsep + env.get("PATH", "")
    with open(stdout_path, "w", encoding="utf-8") as fh:
        fetched = subprocess.run(
            ["stdbuf", "-oL", "-eL", "bash", "-c", _run_block("Fetch only-new")],
            cwd=str(work), stdout=fh, stderr=subprocess.PIPE, text=True, env=env,
        )
    assert fetched.returncode == 0, (fetched.stderr or "") + stdout_path.read_text(
        encoding="utf-8")
    first = seen.read_text(encoding="utf-8")
    basic = base64.b64encode(("x-access-token:" + _TOKEN).encode("ascii")).decode("ascii")
    value = "AUTHORIZATION: basic " + basic
    assert "::add-mask::" + _TOKEN in first, first
    assert "::add-mask::" + basic in first, first
    assert "::add-mask::" + value in first, first


def test_header_key_is_limited_to_the_server_address(tmp_path):
    """Guard: the extra header key is limited to the server address."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    real = None
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = pathlib.Path(folder) / "git"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            real = str(candidate)
            break
    assert real
    log = tmp_path / "header-key.txt"
    gitbin = tmp_path / "gitbin"
    gitbin.mkdir()
    wrapper = gitbin / "git"
    wrapper.write_text(
        "#!%s\n"
        "import os, sys\n"
        "open(%r, 'a', encoding='utf-8').write(os.environ.get('GIT_CONFIG_KEY_0', '') + '\\n')\n"
        "os.execv(%r, [%r, *sys.argv[1:]])\n"
        % (sys.executable, str(log), real, real),
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
    env, fetch_out = _fetch_env(tmp_path, work, head)
    env["PATH"] = str(gitbin) + os.pathsep + env.get("PATH", "")
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    keys = [line for line in log.read_text(encoding="utf-8").splitlines() if line]
    assert keys, log.read_text(encoding="utf-8")
    for key in keys:
        assert key == "http.https://github.com/.extraheader", key


def test_git_safe_sets_hooks_path_to_dev_null(tmp_path):
    """Guard: git_safe sets core.hooksPath=/dev/null."""
    work, origin, head, main = _origin_project(tmp_path, "clean")
    gitbin, log = _record_git(tmp_path)
    env, fetch_out = _fetch_env(tmp_path, work, head)
    env["PATH"] = str(gitbin) + os.pathsep + env.get("PATH", "")
    fetched = _run_fetch(work, env)
    assert fetched.returncode == 0, fetched.stderr + fetched.stdout
    recorded = log.read_text(encoding="utf-8")
    lines = [line for line in recorded.splitlines() if line.strip()]
    assert lines, recorded
    for line in lines:
        assert "core.hooksPath=/dev/null" in line, line


def test_exit_code_takes_the_first_only_new_value():
    """Guard: exit-code takes scan, then only_new_scan, only_new_fetch, only_new_check."""
    value = _action()["outputs"]["exit-code"]["value"]
    assert value == (
        "${{ steps.scan.outputs.exit-code || steps.only_new_scan.outputs.exit-code"
        " || steps.only_new_fetch.outputs.exit-code || steps.only_new_check.outputs.exit-code }}"
    )
