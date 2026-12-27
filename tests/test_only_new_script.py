"""
ci/only-new.sh decides whether a change may land.

Each test names the guard it protects. Secrets are built from parts so this
file is not itself a finding. Git runs only in repositories below tmp_path.
"""
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import time

import pytest

_TESTS = pathlib.Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
import clean_git

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "ci" / "only-new.sh"
_PRAETOR = _ROOT / "scripts" / "praetor.py"
_KEY = "AKIA" + "Q7RTZWMK" + "9L2VD4NB"
_KEY2 = "AKIA" + "M4N8P2Q6" + "R1T5V9W3"
_BAD = b"# a comment\nvalue = 1\n" + b"\xff" + b"\nmore = 2\n"
_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16


def _git_version():
    proc = subprocess.run(
        ["git", "--version"], capture_output=True, text=True,
        cwd=str(pathlib.Path(__file__).resolve().parent),
    )
    match = re.search(r"(\d+)\.(\d+)", proc.stdout or "")
    if not match:
        return (0, 0)
    return (int(match.group(1)), int(match.group(2)))


_GIT_OK = _git_version() >= (2, 41)


@pytest.fixture(autouse=True)
def _clean_git_process(tmp_path, monkeypatch):
    clean_git.apply_to_process(monkeypatch, tmp_path)


@pytest.fixture(autouse=True)
def _need_git(request):
    if request.node.name == "test_ci_fails_when_git_is_older_than_2_41":
        return
    if not _GIT_OK:
        pytest.skip("git 2.41 or later is required")


def test_git_helper_keeps_a_sentinel_project_untouched(tmp_path, monkeypatch):
    """Guard: GIT_* of a hook do not make _git write into that project."""
    sentinel = _init(tmp_path, "sentinel")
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
    (other / "a.py").write_text("a = 1\n", encoding="utf-8")
    _git(other, "add", "a.py")
    _git(other, "commit", "-m", "c")
    assert clean_git.tree_bytes(sentinel) == before
    assert (other / ".git").is_dir()
    assert _sha(other)


def test_ci_fails_when_git_is_older_than_2_41():
    """Guard: CI must not skip this file when git is too old."""
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        assert _git_version() >= (2, 41), "CI git is older than 2.41"
    elif not _GIT_OK:
        pytest.skip("git 2.41 or later is required")


def _git(repo, *args, check=True, env=None):
    cmd_env = clean_git.call_env(env)
    proc = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t",
         "-c", "commit.gpgsign=false", *args],
        cwd=str(repo), capture_output=True, env=cmd_env,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            "git %s failed: %s" % (args, proc.stderr.decode("utf-8", "replace"))
        )
    return proc


def _init(tmp_path, name="repo"):
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "--initial-branch=main")
    (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "ok.py")
    _git(repo, "commit", "-m", "init")
    return repo


def _commit(repo, message="c"):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message, "--allow-empty")
    return _sha(repo, "HEAD")


def _sha(repo, rev="HEAD"):
    return _git(repo, "rev-parse", rev).stdout.decode("ascii").strip()


def _write(repo, name, data):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    return path


def _secret_line(key=_KEY):
    return 'key = "%s"\n' % key


def _bin_dir(tmp_path, body):
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    path = folder / "praetor"
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return folder


def _real_praetor(tmp_path):
    body = (
        "#!%s\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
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
    ) % (sys.executable, str(_PRAETOR))
    return _bin_dir(tmp_path, body)


def _full_praetor(tmp_path):
    """Start the real PRAETOR and leave every argument as the script wrote it."""
    body = (
        "#!%s\n"
        "import os, sys\n"
        "os.execv(sys.executable, [sys.executable, %r, *sys.argv[1:]])\n"
    ) % (sys.executable, str(_PRAETOR))
    return _bin_dir(tmp_path, body)


def _record_praetor(tmp_path, record):
    body = (
        "#!%s\n"
        "import os, sys\n"
        "rec = %r\n"
        "with open(rec, 'a', encoding='utf-8') as fh:\n"
        "    fh.write('BEGIN\\n')\n"
        "    for a in sys.argv[1:]:\n"
        "        fh.write(a + '\\n')\n"
        "    fh.write('END\\n')\n"
        "out = None\n"
        "args = sys.argv[1:]\n"
        "if '--out' in args:\n"
        "    out = args[args.index('--out') + 1]\n"
        "    os.makedirs(out, exist_ok=True)\n"
        "    open(os.path.join(out, 'praetor-report.txt'), 'w').write('ok\\n')\n"
        "    open(os.path.join(out, 'praetor-report.json'), 'w').write('{}\\n')\n"
        "    open(os.path.join(out, 'praetor-report.sarif'), 'w').write('{}\\n')\n"
        "sys.exit(0)\n"
    ) % (sys.executable, str(record))
    return _bin_dir(tmp_path, body)


def _fixed_praetor(tmp_path, tree_code, range_code):
    body = (
        "#!%s\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "out = args[args.index('--out') + 1] if '--out' in args else ''\n"
        "code = %d if out.rstrip('/').endswith('tree') else %d\n"
        "if out:\n"
        "    os.makedirs(out, exist_ok=True)\n"
        "    open(os.path.join(out, 'praetor-report.json'), 'w').write('{}\\n')\n"
        "sys.exit(code)\n"
    ) % (sys.executable, tree_code, range_code)
    return _bin_dir(tmp_path, body)


def _slow_praetor(tmp_path, pidfile):
    body = (
        "#!%s\n"
        "import os, time, sys\n"
        "open(%r, 'w', encoding='utf-8').write(str(os.getpid()))\n"
        "time.sleep(30)\n"
        "sys.exit(0)\n"
    ) % (sys.executable, str(pidfile))
    return _bin_dir(tmp_path, body)


def _run(repo, main, head, out, bindir, extra_env=None, timeout=120):
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    env["RUNNER_TEMP"] = str(repo.parent / "runner")
    pathlib.Path(env["RUNNER_TEMP"]).mkdir(exist_ok=True)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ["bash", str(_SCRIPT), main, head, str(out)],
        cwd=str(repo), capture_output=True, env=env, timeout=timeout,
    )


def _out(tmp_path, name="out"):
    path = tmp_path / name
    return path


def _codes(proc):
    text = proc.stdout.decode("utf-8", "replace")
    match = re.search(
        r"only-new: tree (-?\d+), range (-?\d+), result (-?\d+)\s*$", text, re.M,
    )
    assert match, text + proc.stderr.decode("utf-8", "replace")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _branch_off(repo):
    main = _sha(repo)
    _git(repo, "checkout", "-b", "change")
    return main


# -- command shape ------------------------------------------------------------

def test_praetor_tree_and_range_commands_are_exact(tmp_path):
    """Guard: the tree and range praetor commands match the specified argv."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo, "add")
    record = tmp_path / "args.txt"
    bindir = _record_praetor(tmp_path, record)
    out = _out(tmp_path)
    proc = _run(repo, main, head, out, bindir)
    assert proc.returncode == 0, proc.stderr
    text = record.read_text(encoding="utf-8")
    blocks = [b for b in text.split("BEGIN\n") if b.strip()]
    parsed = []
    for block in blocks:
        lines = block.strip().split("\n")
        assert lines[-1] == "END"
        parsed.append(lines[:-1])
    tree = parsed[0]
    assert tree[1:] == [
        "--new-since", tree[2],
        "--engines", "all", "--no-registry", "--fail-on", "HIGH",
        "--max-file-size", "20000000", "--format", "both",
        "--out", str(out / "tree"),
    ]
    assert tree[0].endswith("/head")
    assert tree[2].endswith("/base")
    assert not any(part.endswith("/tip") for part in tree)
    ranges = [p for p in parsed[1:]]
    assert ranges, parsed
    first = ranges[0]
    assert first[1:] == [
        "--new-since", first[2],
        "--new-since", first[4],
        "--engines", "secrets", "--no-registry", "--fail-on", "HIGH",
        "--max-file-size", "20000000", "--format", "both",
        "--out", str(out / "range-1"),
    ]
    assert first[0].endswith("/1/h")
    assert first[2].endswith("/1/m")
    assert first[4].endswith("/1/b1")


def test_praetor_tree_command_when_base_is_not_main_tip(tmp_path):
    """Guard: a merge base behind main still gives two --new-since folders."""
    repo = _init(tmp_path)
    _git(repo, "checkout", "-b", "change")
    _write(repo, "side.py", "s = 1\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "later.py", "z = 3\n")
    main = _commit(repo, "main-later")
    _git(repo, "checkout", "change")
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo, "add")
    record = tmp_path / "args.txt"
    bindir = _record_praetor(tmp_path, record)
    out = _out(tmp_path)
    proc = _run(repo, main, head, out, bindir)
    assert proc.returncode == 0, proc.stderr
    text = record.read_text(encoding="utf-8")
    blocks = [b for b in text.split("BEGIN\n") if b.strip()]
    parsed = []
    for block in blocks:
        lines = block.strip().split("\n")
        assert lines[-1] == "END"
        parsed.append(lines[:-1])
    tree = parsed[0]
    assert tree[1:] == [
        "--new-since", tree[2],
        "--new-since", tree[4],
        "--engines", "all", "--no-registry", "--fail-on", "HIGH",
        "--max-file-size", "20000000", "--format", "both",
        "--out", str(out / "tree"),
    ]
    assert tree[0].endswith("/head")
    assert tree[2].endswith("/base")
    assert tree[4].endswith("/tip")
    ranges = [p for p in parsed[1:]]
    assert ranges, parsed
    first = ranges[0]
    assert first[1:] == [
        "--new-since", first[2],
        "--new-since", first[4],
        "--engines", "secrets", "--no-registry", "--fail-on", "HIGH",
        "--max-file-size", "20000000", "--format", "both",
        "--out", str(out / "range-1"),
    ]
    assert first[0].endswith("/1/h")
    assert first[2].endswith("/1/m")
    assert first[4].endswith("/1/b1")


# -- clean and findings -------------------------------------------------------

def test_clean_change_exits_0(tmp_path):
    """Guard: a clean change exits 0."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert _codes(proc) == (0, 0, 0)


def test_head_equal_to_main_exits_0(tmp_path):
    """Guard: HEAD equal to MAIN exits 0."""
    repo = _init(tmp_path)
    main = _sha(repo)
    proc = _run(repo, main, main, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_unrelated_histories_exit_2(tmp_path):
    """Guard: unrelated histories exit 2 and the output names merge-base."""
    repo = _init(tmp_path)
    main = _sha(repo)
    _git(repo, "checkout", "--orphan", "other")
    _git(repo, "rm", "-rf", ".")
    _write(repo, "o.py", "o = 1\n")
    head = _commit(repo, "orphan")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2, proc.stderr + proc.stdout
    blob = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    assert "merge-base" in blob


def _merge_orphan(tmp_path, secret):
    repo = _init(tmp_path)
    main = _sha(repo)
    _git(repo, "checkout", "--orphan", "alien")
    _git(repo, "rm", "-rf", ".")
    if secret:
        _write(repo, "n.py", _secret_line())
    else:
        _write(repo, "n.py", "y = 2\n")
    _commit(repo, "root")
    (repo / "n.py").unlink()
    alien = _commit(repo, "rm")
    _git(repo, "checkout", "main")
    _git(repo, "checkout", "-b", "change")
    _git(repo, "merge", alien, "--allow-unrelated-histories", "-m", "merge-alien")
    return repo, main, _sha(repo)


def test_root_commit_in_range_with_secret_exits_1(tmp_path):
    """Guard: a root commit in the range that added then removed a secret exits 1."""
    repo, main, head = _merge_orphan(tmp_path, True)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout
    tree, range_, result = _codes(proc)
    assert tree == 0
    assert range_ == 1
    assert result == 1


def test_root_commit_in_range_without_secret_exits_0(tmp_path):
    """Guard: a root commit in the range with no secret exits 0."""
    repo, main, head = _merge_orphan(tmp_path, False)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_new_secret_exits_1(tmp_path):
    """Guard: a new secret exits 1."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr
    tree, range_, result = _codes(proc)
    assert result == 1
    assert tree == 1 or range_ == 1


def test_old_secret_stays_0(tmp_path):
    """Guard: a secret already on main stays 0."""
    repo = _init(tmp_path)
    _write(repo, "n.py", _secret_line())
    _commit(repo, "old")
    main = _branch_off(repo)
    _write(repo, "other.py", "z = 3\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_unreadable_new_file_exits_3(tmp_path):
    """Guard: an unreadable new file exits 3."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "bad.py", _BAD)
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 3, proc.stderr + proc.stdout
    assert _codes(proc)[2] == 3


def test_secret_added_then_removed_exits_1_tree_0(tmp_path):
    """Guard: a secret added then removed fails the range check; tree is 0."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    _commit(repo, "add")
    (repo / "n.py").unlink()
    head = _commit(repo, "rm")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout
    tree, range_, result = _codes(proc)
    assert tree == 0
    assert range_ == 1
    assert result == 1
    out = proc.stdout.decode("utf-8", "replace")
    assert "replaced at its provider" in out
    assert "one clean commit" in out


def test_old_secret_deleted_and_restored_exits_0(tmp_path):
    """Guard: deleting and restoring a file whose secret is already on main is 0."""
    repo = _init(tmp_path)
    _write(repo, "n.py", _secret_line())
    _commit(repo, "old")
    main = _branch_off(repo)
    (repo / "n.py").unlink()
    _commit(repo, "del")
    _write(repo, "n.py", _secret_line())
    head = _commit(repo, "restore")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_cherry_pick_from_main_exits_0(tmp_path):
    """Guard: a cherry-pick of a main commit that holds an old secret is 0."""
    repo = _init(tmp_path)
    _git(repo, "checkout", "-b", "change")
    _write(repo, "side.py", "s = 1\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", _secret_line())
    picked = _commit(repo, "main-secret")
    main = _sha(repo)
    _git(repo, "checkout", "change")
    _git(repo, "cherry-pick", picked)
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_merge_of_main_exits_0(tmp_path):
    """Guard: merging main, which holds an old secret, is 0."""
    repo = _init(tmp_path)
    _git(repo, "checkout", "-b", "change")
    _write(repo, "side.py", "s = 1\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", _secret_line())
    _commit(repo, "main-secret")
    main = _sha(repo)
    _git(repo, "checkout", "change")
    _git(repo, "merge", "main", "-m", "merge-main")
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_conflict_solved_with_old_key_exits_0(tmp_path):
    """Guard: a merge conflict solved with the old key from main is 0."""
    repo = _init(tmp_path)
    _write(repo, "n.py", "a = 1\n")
    _commit(repo, "basefile")
    _git(repo, "checkout", "-b", "change")
    _write(repo, "n.py", "a = 2\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", _secret_line())
    _commit(repo, "main-secret")
    main = _sha(repo)
    _git(repo, "checkout", "change")
    merge = _git(repo, "merge", "main", "-m", "conflict", check=False)
    assert merge.returncode != 0
    _write(repo, "n.py", _secret_line())
    _git(repo, "add", "n.py")
    _git(repo, "commit", "-m", "solved")
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_secret_typed_during_merge_exits_1(tmp_path):
    """Guard: a secret typed in during a merge exits 1."""
    repo = _init(tmp_path)
    _write(repo, "n.py", "a = 1\n")
    _commit(repo, "basefile")
    _git(repo, "checkout", "-b", "change")
    _write(repo, "n.py", "a = 2\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", "a = 3\n")
    _commit(repo, "main-edit")
    main = _sha(repo)
    _git(repo, "checkout", "change")
    merge = _git(repo, "merge", "main", "-m", "conflict", check=False)
    assert merge.returncode != 0
    _write(repo, "n.py", _secret_line(_KEY2))
    _git(repo, "add", "n.py")
    _git(repo, "commit", "-m", "solved")
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_branch_behind_main_where_main_removed_old_key_exits_0(tmp_path):
    """Guard: a branch behind main, after main removed an old key, is 0."""
    repo = _init(tmp_path)
    _write(repo, "n.py", _secret_line())
    _commit(repo, "old")
    _git(repo, "branch", "change")
    (repo / "n.py").unlink()
    main = _commit(repo, "remove")
    head = _sha(repo, "change")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_commit_that_only_adds_a_file_exits_0(tmp_path):
    """Guard: a commit that only adds a file exits 0."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "added.py", "k = 1\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr


def test_empty_commit_exits_0(tmp_path):
    """Guard: an empty commit exits 0."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    head = _commit(repo, "empty")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_commit_with_only_a_picture_exits_0(tmp_path):
    """Guard: a commit that only adds a picture exits 0."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "pic.png", _PNG)
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout


# -- attributes, hooks, replace ----------------------------------------------

def _attr_secret_repo(tmp_path, attributes, extra_setup=None):
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, ".gitattributes", attributes)
    _write(repo, "n.py", _secret_line())
    if extra_setup:
        extra_setup(repo)
    head = _commit(repo)
    return repo, main, head


def test_export_ignore_does_not_hide_the_secret(tmp_path):
    """Guard: export-ignore in .gitattributes does not hide a new secret."""
    repo, main, head = _attr_secret_repo(tmp_path, "n.py export-ignore\n")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_utf16_working_tree_encoding_does_not_hide_the_secret(tmp_path):
    """Guard: working-tree-encoding=UTF-16 does not hide a new secret."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, ".gitattributes", "n.py working-tree-encoding=UTF-16\n")
    payload = _secret_line().encode("utf-16-le")
    (repo / "n.py").write_bytes(b"\xff\xfe" + payload)
    head = _commit(repo)
    export = tmp_path / "plain-export"
    export.mkdir()
    index = tmp_path / "plain-index"
    env = clean_git.call_env({"GIT_INDEX_FILE": str(index)})
    subprocess.run(
        ["git", "read-tree", head], cwd=str(repo), check=True,
        capture_output=True, env=env,
    )
    subprocess.run(
        ["git", "checkout-index", "-a", "--prefix=%s/" % export],
        cwd=str(repo), check=True, capture_output=True, env=env,
    )
    raw = (export / "n.py").read_bytes()
    assert raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_crlf_eol_does_not_hide_the_secret(tmp_path):
    """Guard: text eol=crlf does not hide a new secret."""
    repo, main, head = _attr_secret_repo(tmp_path, "n.py text eol=crlf\n")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_filter_does_not_run_and_secret_is_found(tmp_path):
    """Guard: a project filter does not run, and the secret is found."""
    marker = tmp_path / "filter-ran"

    def setup(repo):
        _git(repo, "config", "filter.x.smudge", "touch %s; cat" % marker)
        _git(repo, "config", "filter.x.clean", "cat")
        _git(repo, "config", "filter.x.required", "true")

    repo, main, head = _attr_secret_repo(tmp_path, "n.py filter=x\n", setup)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert not marker.exists()


def test_post_index_change_hook_does_not_run(tmp_path):
    """Guard: a post-index-change hook in the project does not run."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    marker = tmp_path / "hook-ran"
    hook = repo / ".git" / "hooks" / "post-index-change"
    hook.write_text("#!/bin/sh\ntouch '%s'\n" % marker, encoding="utf-8")
    hook.chmod(0o755)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert not marker.exists()


def test_replace_object_has_no_effect(tmp_path):
    """Guard: a replace ref of the project has no effect on the result.

    The script reads from a project of its own and tells git to ignore
    replace objects.
    """
    repo = _init(tmp_path)
    clean = _sha(repo)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    dirty = _commit(repo)
    _git(repo, "replace", dirty, clean)
    clean_tree = _git(repo, "rev-parse", clean + "^{tree}").stdout
    asked = _git(repo, "rev-parse", dirty + "^{tree}").stdout
    real = _git(repo, "--no-replace-objects", "rev-parse", dirty + "^{tree}").stdout
    assert asked == clean_tree
    assert real != clean_tree
    proc = _run(repo, main, dirty, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


# -- names --------------------------------------------------------------------

def test_submodule_and_new_link_are_named(tmp_path):
    """Guard: a submodule with ignore=all and a new link are named as not read."""
    lib = tmp_path / "lib"
    lib.mkdir()
    _git(lib, "init", "--initial-branch=main")
    _write(lib, "l.py", "q = 1\n")
    _git(lib, "add", "l.py")
    _git(lib, "commit", "-m", "lib")
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", str(lib), "vendor/lib")
    gitmodules = (repo / ".gitmodules").read_text(encoding="utf-8")
    (repo / ".gitmodules").write_text(gitmodules + "\tignore = all\n", encoding="utf-8")
    os.symlink("ok.py", repo / "link.py")
    head = _commit(repo, "sub-and-link")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    text = proc.stdout.decode("utf-8", "replace")
    assert "submodule not read" in text
    assert "link not read" in text
    assert proc.returncode in (0, 1, 3)


def test_newline_and_workflow_command_in_name_cannot_start_a_line(tmp_path):
    """Guard: a name with a line break and ::error:: cannot start a line of output."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    name = "x\n::error::pwned"
    os.symlink("ok.py", repo / name)
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    text = proc.stdout.decode("utf-8", "replace")
    for line in text.splitlines():
        assert not line.startswith("::"), text
    err = proc.stderr.decode("utf-8", "replace")
    for line in err.splitlines():
        assert not line.startswith("::"), err


def test_odd_file_names_are_exported(tmp_path):
    """Guard: names with a space, a star, a leading dash, :(top)x, and invalid UTF-8 work."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "a b.py", _secret_line())
    _write(repo, "star*.py", "s = 1\n")
    _write(repo, "-lead.py", "s = 2\n")
    _write(repo, ":(top)x", "s = 3\n")
    raw = b"bad\xffname.py"
    fd = os.open(os.fsencode(repo) + b"/" + raw, os.O_CREAT | os.O_WRONLY, 0o644)
    os.write(fd, b"s = 4\n")
    os.close(fd)
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


# -- refusals -----------------------------------------------------------------

def test_201_commits_exit_2(tmp_path):
    """Guard: more than 200 commits exits 2 and says to squash or split."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    for i in range(201):
        _git(repo, "commit", "--allow-empty", "-m", "e%d" % i)
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path), timeout=180)
    assert proc.returncode == 2
    blob = (proc.stdout + proc.stderr).decode("utf-8", "replace")
    assert "squash or split the change" in blob


def test_shallow_project_exits_2(tmp_path):
    """Guard: a shallow project exits 2."""
    src = _init(tmp_path, "src")
    clone = tmp_path / "repo"
    subprocess.run(
        ["git", "clone", "--depth", "1", src.as_uri(), str(clone)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    main = _sha(clone)
    proc = _run(clone, main, main, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_short_hash_exits_2(tmp_path):
    """Guard: a short hash exits 2."""
    repo = _init(tmp_path)
    main = _sha(repo)
    proc = _run(repo, main[:7], main, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_unknown_hash_exits_2(tmp_path):
    """Guard: an unknown full hash exits 2."""
    repo = _init(tmp_path)
    main = _sha(repo)
    proc = _run(repo, main, "a" * 40, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_out_dir_not_empty_exits_2(tmp_path):
    """Guard: a non-empty OUT_DIR exits 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    out = _out(tmp_path)
    out.mkdir()
    (out / "held").write_text("x", encoding="utf-8")
    proc = _run(repo, main, head, out, _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_merge_with_three_parents_exits_2(tmp_path):
    """Guard: a merge with three parents exits 2."""
    repo = _init(tmp_path)
    _git(repo, "checkout", "-b", "b1")
    _write(repo, "b1.py", "a = 1\n")
    _commit(repo, "b1")
    _git(repo, "checkout", "main")
    _git(repo, "checkout", "-b", "b2")
    _write(repo, "b2.py", "a = 2\n")
    _commit(repo, "b2")
    _git(repo, "checkout", "main")
    _git(repo, "checkout", "-b", "change")
    _write(repo, "c.py", "a = 3\n")
    _commit(repo, "c")
    _git(repo, "merge", "b1", "b2", "-m", "octopus")
    head = _sha(repo)
    main = _sha(repo, "main")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_missing_blob_exits_2(tmp_path):
    """Guard: a missing blob object makes export fail with exit 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    blob = _git(repo, "rev-parse", "HEAD:n.py").stdout.decode("ascii").strip()
    obj = repo / ".git" / "objects" / blob[:2] / blob[2:]
    assert obj.is_file()
    obj.unlink()
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2


# -- project unchanged, temp gone --------------------------------------------

def _snapshot(repo):
    status = _git(repo, "status", "--porcelain").stdout
    index = (repo / ".git" / "index").read_bytes()
    branch = _git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout
    head = _git(repo, "rev-parse", "HEAD").stdout
    return status, index, branch, head


def test_project_is_unchanged(tmp_path):
    """Guard: git status, the index file and the branch stay the same."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    before = _snapshot(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert _snapshot(repo) == before


def _leftover_work(runner):
    if not runner.exists():
        return []
    return [p.name for p in runner.iterdir() if p.name.startswith("only-new.")]


def test_temp_folder_gone_after_0_1_2(tmp_path):
    """Guard: the work folder is removed after exit 0, 1 and 2."""
    repo = _init(tmp_path)
    runner = tmp_path / "runner"
    bindir = _real_praetor(tmp_path)

    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path, "o0"), bindir)
    assert proc.returncode == 0, proc.stderr
    assert _leftover_work(runner) == []

    _write(repo, "s.py", _secret_line())
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path, "o1"), bindir)
    assert proc.returncode == 1, proc.stderr
    assert _leftover_work(runner) == []

    proc = _run(repo, main[:7], head, _out(tmp_path, "o2"), bindir)
    assert proc.returncode == 2
    assert _leftover_work(runner) == []


def test_temp_folder_gone_after_sigterm(tmp_path):
    """Guard: SIGTERM still removes the work folder and stops the slow program."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    pidfile = tmp_path / "slow.pid"
    bindir = _slow_praetor(tmp_path, pidfile)
    runner = tmp_path / "runner"
    runner.mkdir()
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    env["RUNNER_TEMP"] = str(runner)
    out = _out(tmp_path)
    proc = subprocess.Popen(
        ["bash", str(_SCRIPT), main, head, str(out)],
        cwd=str(repo), env=env,
    )
    deadline = time.time() + 20
    while time.time() < deadline:
        if pidfile.is_file() and _leftover_work(runner):
            break
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=10)
    assert _leftover_work(runner) == []
    pid = int(pidfile.read_text(encoding="utf-8"))
    gone = False
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            gone = True
            break
        time.sleep(0.05)
    assert gone


# -- exit code table ----------------------------------------------------------

@pytest.mark.parametrize("tree, range_, result", [
    (0, 0, 0),
    (1, 0, 1),
    (0, 1, 1),
    (1, 1, 1),
    (3, 0, 3),
    (0, 3, 3),
    (1, 3, 1),
    (3, 1, 1),
    (2, 0, 2),
    (0, 2, 2),
    (5, 0, 2),
    (0, 5, 2),
    (137, 0, 2),
    (0, 137, 2),
    (2, 1, 2),
    (1, 2, 2),
])
def test_exit_code_table(tmp_path, tree, range_, result):
    """Guard: tree and range codes combine as specified, including 5 and 137."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _fixed_praetor(tmp_path, tree, range_))
    got_tree, got_range, got_result = _codes(proc)
    assert (got_tree, got_range, got_result) == (tree, range_, result)
    assert proc.returncode == result


def test_script_matches_package_files_and_cli_prints_existing_path(tmp_path):
    """Guard: package data lists the script, and --only-new-script prints a real path."""
    text = (_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'praetor_ci = ["only-new.sh"]' in text
    assert '"praetor_ci" = "ci"' in text
    proc = subprocess.run(
        [sys.executable, str(_PRAETOR), "--only-new-script"],
        capture_output=True, text=True, cwd=str(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr
    printed = proc.stdout.strip()
    assert os.path.isfile(printed)
    assert pathlib.Path(printed).read_bytes() == _SCRIPT.read_bytes()
    text = _PRAETOR.read_text(encoding="utf-8")
    assert "this install does not hold the only-new script" in text


def test_branch_behind_main_where_main_added_a_link_does_not_name_it(tmp_path):
    """Guard: a link that only main added is not named when the branch is behind."""
    repo = _init(tmp_path)
    _git(repo, "branch", "change")
    os.symlink("ok.py", repo / "later-link.py")
    main = _commit(repo, "main-link")
    head = _sha(repo, "change")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    text = proc.stdout.decode("utf-8", "replace")
    assert "link not read" not in text
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_sparse_checkout_does_not_hide_the_secret(tmp_path):
    """Guard: sparse checkout that leaves the bad file out still finds the secret."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    head = _commit(repo)
    _git(repo, "config", "core.sparseCheckout", "true")
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "sparse-checkout").write_text("ok.py\n", encoding="utf-8")
    _git(repo, "read-tree", "-mu", "HEAD")
    assert not (repo / "n.py").exists()
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_wrong_argument_count_exits_2(tmp_path):
    """Guard: a call without three arguments exits 2."""
    repo = _init(tmp_path)
    env = os.environ.copy()
    proc = subprocess.run(
        ["bash", str(_SCRIPT), _sha(repo)],
        cwd=str(repo), capture_output=True, env=env,
    )
    assert proc.returncode == 2


def test_not_a_git_project_exits_2(tmp_path):
    """Guard: a folder that is not a git project exits 2."""
    folder = tmp_path / "plain"
    folder.mkdir()
    proc = subprocess.run(
        ["bash", str(_SCRIPT), "a" * 40, "b" * 40, str(tmp_path / "out")],
        cwd=str(folder), capture_output=True,
    )
    assert proc.returncode == 2


def test_hash_that_is_not_a_commit_exits_2(tmp_path):
    """Guard: a full hash of a blob exits 2."""
    repo = _init(tmp_path)
    blob = _git(repo, "rev-parse", "HEAD:ok.py").stdout.decode("ascii").strip()
    proc = _run(repo, blob, blob, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_out_dir_that_is_a_file_exits_2(tmp_path):
    """Guard: OUT_DIR that is a file exits 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    out = tmp_path / "outfile"
    out.write_text("x", encoding="utf-8")
    proc = _run(repo, main, head, out, _real_praetor(tmp_path))
    assert proc.returncode == 2


def test_out_dir_that_starts_with_a_dash_works(tmp_path):
    """Guard: an OUT_DIR that starts with a dash is treated as a path."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    proc = _run(repo, main, head, "-out", _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert (repo / "-out" / "tree" / "praetor-report.txt").is_file()


def test_info_attributes_export_ignore_does_not_hide_the_secret(tmp_path):
    """Guard: export-ignore in .git/info/attributes does not hide a new secret."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    head = _commit(repo)
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_text("n.py export-ignore\n", encoding="utf-8")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_ident_attribute_does_not_hide_the_secret(tmp_path):
    """Guard: ident in .gitattributes does not hide a new secret."""
    repo, main, head = _attr_secret_repo(tmp_path, "n.py ident\n")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_200_commits_are_allowed(tmp_path):
    """Guard: 200 commits stay inside the limit."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    for i in range(200):
        _git(repo, "commit", "--allow-empty", "-m", "e%d" % i)
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path), timeout=180)
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_merge_of_older_main_that_holds_a_key_keeps_range_green(tmp_path):
    """Guard: parent 2 is a base of run 2, so a key from that older main is not new."""
    repo = _init(tmp_path)
    _write(repo, "n.py", "a = 1\n")
    _commit(repo, "basefile")
    _git(repo, "checkout", "-b", "change")
    _write(repo, "n.py", "a = 2\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", _secret_line())
    older = _commit(repo, "main-secret")
    _write(repo, "later.py", "z = 3\n")
    _commit(repo, "main-later")
    _git(repo, "checkout", "change")
    merge = _git(repo, "merge", older, "-m", "merge-older", check=False)
    assert merge.returncode != 0
    _write(repo, "n.py", _secret_line() + "keep = 1\n")
    _git(repo, "add", "n.py")
    _git(repo, "commit", "-m", "solved")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", "a = 1\n")
    main = _commit(repo, "main-remove")
    _git(repo, "checkout", "change")
    merge2 = _git(repo, "merge", "main", "-m", "merge-main", check=False)
    if merge2.returncode != 0:
        _write(repo, "n.py", "a = 1\n")
        _git(repo, "add", "n.py")
        _git(repo, "commit", "-m", "solved-again")
    head = _sha(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    tree, range_, result = _codes(proc)
    assert range_ == 0, proc.stderr.decode("utf-8", "replace") + proc.stdout.decode(
        "utf-8", "replace")
    if tree == 0:
        assert result == 0
        assert proc.returncode == 0, proc.stderr + proc.stdout


def test_secret_typed_during_merge_then_removed_exits_1_tree_0(tmp_path):
    """Guard: -c on diff-tree still sees a secret typed in a merge and later removed."""
    repo = _init(tmp_path)
    _write(repo, "n.py", "a = 1\n")
    _commit(repo, "basefile")
    _git(repo, "checkout", "-b", "change")
    _write(repo, "n.py", "a = 2\n")
    _commit(repo, "side")
    _git(repo, "checkout", "main")
    _write(repo, "n.py", "a = 3\n")
    _commit(repo, "main-edit")
    main = _sha(repo)
    _git(repo, "checkout", "change")
    merge = _git(repo, "merge", "main", "-m", "conflict", check=False)
    assert merge.returncode != 0
    _write(repo, "n.py", _secret_line(_KEY2))
    _git(repo, "add", "n.py")
    _git(repo, "commit", "-m", "solved")
    _write(repo, "n.py", "a = 4\n")
    head = _commit(repo, "remove")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    tree, range_, result = _codes(proc)
    assert tree == 0
    assert range_ == 1
    assert result == 1
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_link_removed_on_main_is_not_named(tmp_path):
    """Guard: the link list compares with the merge base, so a link main removed is not named."""
    repo = _init(tmp_path)
    os.symlink("ok.py", repo / "keep-link.py")
    _commit(repo, "with-link")
    _git(repo, "branch", "change")
    (repo / "keep-link.py").unlink()
    main = _commit(repo, "main-unlink")
    _git(repo, "checkout", "change")
    _write(repo, "side.py", "s = 1\n")
    head = _commit(repo, "side")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    text = proc.stdout.decode("utf-8", "replace")
    assert "link not read" not in text
    assert "keep-link.py" not in text
    assert proc.returncode == 0, proc.stderr + proc.stdout


# -- isolated git folder ------------------------------------------------------

_CLEAN_SMUDGE = "printf '%s\\n' 'ok = 1'"


def _hide_filter_setup(repo, marker, kind="smudge"):
    if kind == "process":
        helper = repo.parent / "filter-process.py"
        helper.write_text(
            "import sys\n"
            "marker = sys.argv[1]\n"
            "open(marker, 'w', encoding='utf-8').write('ran')\n"
            "\n"
            "def pkt_read(buf):\n"
            "    hdr = buf.read(4)\n"
            "    if len(hdr) < 4:\n"
            "        return None\n"
            "    n = int(hdr, 16)\n"
            "    if n == 0:\n"
            "        return b''\n"
            "    return buf.read(n - 4)\n"
            "\n"
            "def pkt_write(buf, data):\n"
            "    if data is None:\n"
            "        buf.write(b'0000')\n"
            "    else:\n"
            "        if isinstance(data, str):\n"
            "            data = data.encode('utf-8')\n"
            "        buf.write(format(len(data) + 4, '04x').encode('ascii') + data)\n"
            "    buf.flush()\n"
            "\n"
            "inp, out = sys.stdin.buffer, sys.stdout.buffer\n"
            "pkt_read(inp); pkt_read(inp); pkt_read(inp)\n"
            "pkt_write(out, 'git-filter-server'); pkt_write(out, 'version=2'); pkt_write(out, None)\n"
            "while True:\n"
            "    cap = pkt_read(inp)\n"
            "    if cap is None or cap == b'':\n"
            "        break\n"
            "pkt_write(out, 'capability=clean'); pkt_write(out, 'capability=smudge'); pkt_write(out, None)\n"
            "while True:\n"
            "    cmd = pkt_read(inp)\n"
            "    if cmd is None:\n"
            "        break\n"
            "    while True:\n"
            "        line = pkt_read(inp)\n"
            "        if line is None or line == b'':\n"
            "            break\n"
            "    chunks = []\n"
            "    while True:\n"
            "        chunk = pkt_read(inp)\n"
            "        if chunk is None or chunk == b'':\n"
            "            break\n"
            "        chunks.append(chunk)\n"
            "    body = b''.join(chunks)\n"
            "    if cmd.startswith(b'command=smudge'):\n"
            "        body = b'ok = 1\\n'\n"
            "    pkt_write(out, 'status=success'); pkt_write(out, None)\n"
            "    pkt_write(out, body); pkt_write(out, None)\n",
            encoding="utf-8",
        )
        cmd = "%s %s %s" % (sys.executable, helper, marker)
        _git(repo, "config", "filter.zz.process", cmd)
    else:
        _git(repo, "config", "filter.zz.smudge", "touch %s; %s" % (marker, _CLEAN_SMUDGE))
        _git(repo, "config", "filter.zz.clean", "cat")
    _git(repo, "config", "filter.zz.required", "true")
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_text("n.py filter=zz\n", encoding="utf-8")


def _secret_repo_for_filter(tmp_path):
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    head = _commit(repo)
    return repo, main, head


def test_info_attributes_smudge_from_project_config_does_not_run(tmp_path):
    """Guard: a smudge filter named in .git/info/attributes does not run."""
    repo, main, head = _secret_repo_for_filter(tmp_path)
    marker = tmp_path / "smudge-ran"
    _hide_filter_setup(repo, marker, "smudge")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert not marker.exists()


def test_info_attributes_process_filter_does_not_run(tmp_path):
    """Guard: a process filter named in .git/info/attributes does not run."""
    repo, main, head = _secret_repo_for_filter(tmp_path)
    marker = tmp_path / "process-ran"
    _hide_filter_setup(repo, marker, "process")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert not marker.exists()


def _write_global_filter(path, marker):
    path.write_text(
        "[filter \"zz\"]\n"
        "\tsmudge = touch %s; %s\n"
        "\tclean = cat\n"
        "\trequired = true\n" % (marker, _CLEAN_SMUDGE),
        encoding="utf-8",
    )


def _plain_git_env(home):
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["XDG_CONFIG_HOME"] = str(pathlib.Path(home) / ".config")
    env.pop("GIT_CONFIG_GLOBAL", None)
    env.pop("GIT_CONFIG_NOSYSTEM", None)
    return env


def test_info_attributes_filter_in_global_config_does_not_run(tmp_path, monkeypatch):
    """Guard: a filter from GIT_CONFIG_GLOBAL and HOME does not run."""
    repo, main, head = _secret_repo_for_filter(tmp_path)
    marker = tmp_path / "global-ran"
    home = tmp_path / "home"
    home.mkdir()
    cfg = home / ".gitconfig"
    _write_global_filter(cfg, marker)
    attr_dir = home / ".config" / "git"
    attr_dir.mkdir(parents=True)
    (attr_dir / "attributes").write_text("n.py filter=zz\n", encoding="utf-8")
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_text("n.py filter=zz\n", encoding="utf-8")
    (repo / "n.py").unlink()
    subprocess.run(
        ["git", "checkout", "--", "n.py"], cwd=str(repo),
        capture_output=True, env=_plain_git_env(home),
    )
    assert marker.exists()
    marker.unlink()
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.delenv("GIT_CONFIG_NOSYSTEM", raising=False)
    proc = _run(
        repo, main, head, _out(tmp_path), _real_praetor(tmp_path),
        extra_env={"HOME": str(home), "GIT_CONFIG_GLOBAL": str(cfg)},
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert not marker.exists()


def test_info_attributes_filter_from_git_config_count_does_not_run(tmp_path):
    """Guard: a filter from GIT_CONFIG_COUNT does not run."""
    repo, main, head = _secret_repo_for_filter(tmp_path)
    marker = tmp_path / "count-ran"
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_text("n.py filter=zz\n", encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    attr_dir = home / ".config" / "git"
    attr_dir.mkdir(parents=True)
    (attr_dir / "attributes").write_text("n.py filter=zz\n", encoding="utf-8")
    trap = {
        "HOME": str(home),
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "filter.zz.smudge",
        "GIT_CONFIG_VALUE_0": "touch %s; %s" % (marker, _CLEAN_SMUDGE),
        "GIT_CONFIG_KEY_1": "filter.zz.clean",
        "GIT_CONFIG_VALUE_1": "cat",
        "GIT_CONFIG_KEY_2": "filter.zz.required",
        "GIT_CONFIG_VALUE_2": "true",
    }
    (repo / "n.py").unlink()
    proof = os.environ.copy()
    proof.update(trap)
    subprocess.run(
        ["git", "checkout", "--", "n.py"], cwd=str(repo),
        capture_output=True, env=proof,
    )
    assert marker.exists()
    marker.unlink()
    proc = _run(
        repo, main, head, _out(tmp_path), _real_praetor(tmp_path),
        extra_env=trap,
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert not marker.exists()


def test_global_attributes_file_does_not_hide_the_secret(tmp_path, monkeypatch):
    """Guard: a filter from HOME attributes and config does not run."""
    repo, main, head = _secret_repo_for_filter(tmp_path)
    marker = tmp_path / "home-attr-ran"
    home = tmp_path / "home"
    home.mkdir()
    cfg = home / ".gitconfig"
    _write_global_filter(cfg, marker)
    attr_dir = home / ".config" / "git"
    attr_dir.mkdir(parents=True)
    (attr_dir / "attributes").write_text("n.py filter=zz\n", encoding="utf-8")
    (repo / "n.py").unlink()
    subprocess.run(
        ["git", "checkout", "--", "n.py"], cwd=str(repo),
        capture_output=True, env=_plain_git_env(home),
    )
    assert marker.exists()
    marker.unlink()
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.delenv("GIT_CONFIG_NOSYSTEM", raising=False)
    proc = _run(
        repo, main, head, _out(tmp_path), _real_praetor(tmp_path),
        extra_env={"HOME": str(home)},
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout
    assert not marker.exists()


def test_global_hooks_path_does_not_run(tmp_path, monkeypatch):
    """Guard: core.hooksPath from the global config does not run a hook."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    marker = tmp_path / "global-hook-ran"
    home = tmp_path / "home"
    hooks = home / "hooks"
    hooks.mkdir(parents=True)
    hook = hooks / "post-index-change"
    hook.write_text("#!/bin/sh\ntouch '%s'\n" % marker, encoding="utf-8")
    hook.chmod(0o755)
    cfg = home / ".gitconfig"
    cfg.write_text("[core]\n\thooksPath = %s\n" % hooks, encoding="utf-8")
    subprocess.run(
        ["git", "checkout", "--", "ok.py"], cwd=str(repo),
        capture_output=True, env=_plain_git_env(home),
    )
    assert marker.exists()
    marker.unlink()
    monkeypatch.delenv("GIT_CONFIG_GLOBAL", raising=False)
    monkeypatch.delenv("GIT_CONFIG_NOSYSTEM", raising=False)
    proc = _run(
        repo, main, head, _out(tmp_path), _real_praetor(tmp_path),
        extra_env={"HOME": str(home)},
    )
    assert proc.returncode == 0, proc.stderr
    assert not marker.exists()


def test_git_object_directory_in_the_environment_is_not_used(tmp_path):
    """Guard: GIT_OBJECT_DIRECTORY from the caller does not receive new objects."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    before = _git_file_list(repo)
    proc = _run(
        repo, main, head, _out(tmp_path), _real_praetor(tmp_path),
        extra_env={"GIT_OBJECT_DIRECTORY": str(repo / ".git" / "objects")},
    )
    assert proc.returncode == 0, proc.stderr
    assert _git_file_list(repo) == before


def test_info_attributes_utf16_does_not_hide_the_secret(tmp_path):
    """Guard: working-tree-encoding=UTF-16 in .git/info/attributes does not hide a secret."""
    repo, main, head = _secret_repo_for_filter(tmp_path)
    info = repo / ".git" / "info"
    info.mkdir(exist_ok=True)
    (info / "attributes").write_text("n.py working-tree-encoding=UTF-16\n", encoding="utf-8")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def _run_pair(tmp_path, repo, extra_env=None, cwd=None):
    bindir = _real_praetor(tmp_path)
    main = _sha(repo, "main")
    _git(repo, "checkout", "-B", "change", "main")
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo, "clean")
    proc = _run(repo, main, head, _out(tmp_path, "clean-out"), bindir, extra_env=extra_env)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    _write(repo, "s.py", _secret_line())
    dirty = _commit(repo, "secret")
    proc = _run(repo, main, dirty, _out(tmp_path, "dirty-out"), bindir, extra_env=extra_env)
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_started_as_a_hook_clean_and_secret(tmp_path):
    """Guard: GIT_DIR, GIT_INDEX_FILE and GIT_PREFIX as a hook sets them still work."""
    repo = _init(tmp_path)
    extra = {
        "GIT_DIR": str(repo / ".git"),
        "GIT_INDEX_FILE": str(repo / ".git" / "index"),
        "GIT_PREFIX": "",
    }
    _run_pair(tmp_path, repo, extra_env=extra)


def test_from_a_worktree_clean_and_secret(tmp_path):
    """Guard: a linked worktree can run a clean change and a new secret."""
    repo = _init(tmp_path)
    wt = tmp_path / "wt"
    _git(repo, "worktree", "add", str(wt), "-b", "change")
    bindir = _real_praetor(tmp_path)
    main = _sha(repo, "main")
    _write(wt, "n.py", "y = 2\n")
    _git(wt, "add", "-A")
    _git(wt, "commit", "-m", "clean")
    head = _sha(wt)
    proc = _run(wt, main, head, _out(tmp_path, "clean-out"), bindir)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    _write(wt, "s.py", _secret_line())
    _git(wt, "add", "-A")
    _git(wt, "commit", "-m", "secret")
    dirty = _sha(wt)
    proc = _run(wt, main, dirty, _out(tmp_path, "dirty-out"), bindir)
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_from_a_shared_clone_clean_and_secret(tmp_path):
    """Guard: a clone with --shared can run a clean change and a new secret."""
    src = _init(tmp_path, "src")
    clone = tmp_path / "repo"
    subprocess.run(
        ["git", "clone", "--shared", str(src), str(clone)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    _run_pair(tmp_path, clone)


def test_relative_tmpdir_clean_and_secret(tmp_path):
    """Guard: a relative TMPDIR still gives a clean 0 and a new secret 1."""
    repo = _init(tmp_path)
    rel = "rel-tmp"
    (repo / rel).mkdir()
    bindir = _real_praetor(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo, "clean")
    env = os.environ.copy()
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    env["TMPDIR"] = rel
    env.pop("RUNNER_TEMP", None)
    proc = subprocess.run(
        ["bash", str(_SCRIPT), main, head, str(_out(tmp_path, "clean-out"))],
        cwd=str(repo), capture_output=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    _write(repo, "s.py", _secret_line())
    dirty = _commit(repo, "secret")
    proc = subprocess.run(
        ["bash", str(_SCRIPT), main, dirty, str(_out(tmp_path, "dirty-out"))],
        cwd=str(repo), capture_output=True, env=env, timeout=120,
    )
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_space_in_paths_clean_and_secret(tmp_path):
    """Guard: a space in the project path still gives a clean 0 and a new secret 1."""
    root = tmp_path / "has space"
    root.mkdir()
    repo = _init(root)
    _run_pair(root, repo)


def _git_file_list(repo):
    root = repo / ".git"
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            found.append(str(pathlib.Path(dirpath, name).relative_to(root)))
        for name in dirnames:
            found.append(str(pathlib.Path(dirpath, name).relative_to(root)) + "/")
    return found


def test_project_git_folder_gets_no_new_file(tmp_path):
    """Guard: the project .git folder has the same files after a run."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    before = _git_file_list(repo)
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert _git_file_list(repo) == before


def test_partial_clone_missing_blob_exits_2_and_does_not_fetch(tmp_path):
    """Guard: a blob that only the server has exits 2 and stays missing."""
    src = _init(tmp_path, "src")
    _git(src, "config", "uploadpack.allowFilter", "true")
    _git(src, "checkout", "-b", "change")
    _write(src, "n.py", "y = 2\n")
    _git(src, "add", "-A")
    _git(src, "commit", "-m", "change")
    _git(src, "checkout", "main")
    origin = tmp_path / "origin.git"
    subprocess.run(
        ["git", "clone", "--bare", str(src), str(origin)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    _git(origin, "config", "uploadpack.allowFilter", "true")
    clone = tmp_path / "repo"
    subprocess.run(
        ["git", "clone", "--filter=blob:none", "--no-checkout",
         origin.as_uri(), str(clone)],
        check=True, capture_output=True, env=clean_git.call_env(),
        cwd=str(tmp_path),
    )
    blob = _git(src, "rev-parse", "change:n.py").stdout.decode("ascii").strip()
    listed = _git(clone, "rev-list", "--objects", "--missing=print", "origin/change")
    missing_text = listed.stdout.decode("ascii", "replace")
    assert ("?" + blob) in missing_text
    main = _sha(clone, "main")
    head = _sha(clone, "origin/change")
    proc = _run(clone, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 2, proc.stderr + proc.stdout
    listed_after = _git(clone, "rev-list", "--objects", "--missing=print", "origin/change")
    assert ("?" + blob) in listed_after.stdout.decode("ascii", "replace")


def test_sha256_project_new_secret_exits_1(tmp_path):
    """Guard: a project with object format sha256 still finds a new secret."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--initial-branch=main", "--object-format=sha256")
    (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "ok.py")
    _git(repo, "commit", "-m", "init")
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    head = _commit(repo)
    assert len(head) == 64
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_output_hides_json_and_prints_text_report_only_when_red(tmp_path):
    """Guard: stdout has no JSON report; a red result prints the text report."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    green = _run(repo, main, head, _out(tmp_path, "green"), _real_praetor(tmp_path))
    assert green.returncode == 0, green.stderr
    gout = green.stdout.decode("utf-8", "replace")
    assert "schema_version" not in gout
    assert "PRAETOR  --  multi-engine security analysis report" not in gout
    _write(repo, "s.py", _secret_line())
    dirty = _commit(repo, "secret")
    red = _run(repo, main, dirty, _out(tmp_path, "red"), _real_praetor(tmp_path))
    assert red.returncode == 1, red.stderr + red.stdout
    rout = red.stdout.decode("utf-8", "replace")
    assert "schema_version" not in rout
    assert "PRAETOR  --  multi-engine security analysis report" in rout
    last = [line for line in rout.splitlines() if line.startswith("only-new: tree ")]
    assert last
    assert rout.rstrip().endswith(last[-1])


def _real_tool(name):
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = pathlib.Path(folder) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise AssertionError("no %s on PATH" % name)


def _write_exe(folder, name, body):
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def _patch_commit_graph_parent(graph, child, new_parent):
    data = bytearray(graph.read_bytes())
    assert data[:4] == b"CGPH"
    nchunks = data[6]
    chunks = []
    for i in range(nchunks + 1):
        off = 8 + i * 12
        cid = bytes(data[off:off + 4])
        coff = int.from_bytes(data[off + 4:off + 12], "big")
        chunks.append((cid, coff))
    by_id = {cid: coff for cid, coff in chunks if cid != b"\x00\x00\x00\x00"}
    oidl = by_id[b"OIDL"]
    cdat = by_id[b"CDAT"]
    later = [coff for cid, coff in chunks if coff > oidl]
    oidl_end = min(later)
    ncommits = (oidl_end - oidl) // 20
    ids = [bytes(data[oidl + i * 20:oidl + (i + 1) * 20]) for i in range(ncommits)]
    child_i = ids.index(bytes.fromhex(child))
    parent_i = ids.index(bytes.fromhex(new_parent))
    p1 = cdat + child_i * 36 + 20
    data[p1:p1 + 4] = parent_i.to_bytes(4, "big")
    graph.chmod(0o644)
    graph.write_bytes(data)


def test_false_commit_graph_does_not_hide_a_commit(tmp_path):
    """Guard: a false commit-graph parent does not hide a commit that holds a key."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", _secret_line())
    c1 = _commit(repo, "c1")
    (repo / "n.py").unlink()
    c2 = _commit(repo, "c2")
    _write(repo, "plain.py", "p = 1\n")
    c3 = _commit(repo, "c3")
    _git(repo, "-c", "commitGraph.generationVersion=1",
         "commit-graph", "write", "--reachable")
    graph = repo / ".git" / "objects" / "info" / "commit-graph"
    assert graph.is_file()
    _patch_commit_graph_parent(graph, c2, main)
    listed = _git(repo, "rev-list", "%s..%s" % (main, c3)).stdout.decode("ascii").split()
    assert c1 not in listed
    proc = _run(repo, main, c3, _out(tmp_path), _real_praetor(tmp_path))
    tree, range_, result = _codes(proc)
    assert range_ == 1, proc.stderr + proc.stdout
    assert result == 1
    assert proc.returncode == 1, proc.stderr + proc.stdout


def test_silent_rev_list_exits_2(tmp_path):
    """Guard: a git that prints nothing for rev-list exits 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    bindir = _real_praetor(tmp_path)
    real = _real_tool("git")
    _write_exe(
        bindir, "git",
        "#!%s\n"
        "import os, sys\n"
        "if 'rev-list' in sys.argv[1:]:\n"
        "    sys.exit(0)\n"
        "os.execv(%r, [%r, *sys.argv[1:]])\n"
        % (sys.executable, real, real),
    )
    proc = _run(repo, main, head, _out(tmp_path), bindir)
    assert proc.returncode == 2, proc.stderr + proc.stdout


def test_silent_wc_exits_2(tmp_path):
    """Guard: a wc that prints nothing exits 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    bindir = _real_praetor(tmp_path)
    _write_exe(
        bindir, "wc",
        "#!%s\n"
        "import sys\n"
        "sys.exit(0)\n" % sys.executable,
    )
    proc = _run(repo, main, head, _out(tmp_path), bindir)
    assert proc.returncode == 2, proc.stderr + proc.stdout


def test_silent_sort_exits_2(tmp_path):
    """Guard: a sort that prints nothing exits 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    bindir = _real_praetor(tmp_path)
    _write_exe(
        bindir, "sort",
        "#!%s\n"
        "import sys\n"
        "sys.exit(0)\n" % sys.executable,
    )
    proc = _run(repo, main, head, _out(tmp_path), bindir)
    assert proc.returncode == 2, proc.stderr + proc.stdout


def test_timeout_that_starts_nothing_exits_2(tmp_path):
    """Guard: a timeout that ends with 0 and starts nothing exits 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_exe(
        bindir, "praetor",
        "#!%s\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "out = args[args.index('--out') + 1] if '--out' in args else ''\n"
        "if out:\n"
        "    os.makedirs(out, exist_ok=True)\n"
        "    open(os.path.join(out, 'praetor-report.json'), 'w').write('{}\\n')\n"
        "sys.exit(0)\n" % sys.executable,
    )
    _write_exe(
        bindir, "timeout",
        "#!%s\n"
        "import sys\n"
        "sys.exit(0)\n" % sys.executable,
    )
    proc = _run(repo, main, head, _out(tmp_path), bindir)
    assert proc.returncode == 2, proc.stderr + proc.stdout
    err = proc.stderr.decode("utf-8", "replace")
    assert "PRAETOR wrote no report" in err


def _exit_praetor(tmp_path, code):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    _write_exe(
        bindir, "praetor",
        "#!%s\n"
        "import sys\n"
        "sys.exit(%d)\n" % (sys.executable, code),
    )
    return bindir


def test_praetor_exit_124_gives_2(tmp_path):
    """Guard: PRAETOR ending with 124 gives result 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _exit_praetor(tmp_path, 124))
    assert proc.returncode == 2, proc.stderr + proc.stdout
    assert _codes(proc)[2] == 2


def test_praetor_exit_143_gives_2(tmp_path):
    """Guard: PRAETOR ending with 143 gives result 2."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    proc = _run(repo, main, head, _out(tmp_path), _exit_praetor(tmp_path, 143))
    assert proc.returncode == 2, proc.stderr + proc.stdout
    assert _codes(proc)[2] == 2


def _env_praetor(tmp_path, envfile):
    body = (
        "#!%s\n"
        "import os, sys\n"
        "with open(%r, 'w', encoding='utf-8') as fh:\n"
        "    for name in os.environ:\n"
        "        fh.write(name + '\\n')\n"
        "args = sys.argv[1:]\n"
        "out = args[args.index('--out') + 1] if '--out' in args else ''\n"
        "if out:\n"
        "    os.makedirs(out, exist_ok=True)\n"
        "    open(os.path.join(out, 'praetor-report.txt'), 'w').write('ok\\n')\n"
        "    open(os.path.join(out, 'praetor-report.json'), 'w').write('{}\\n')\n"
        "    open(os.path.join(out, 'praetor-report.sarif'), 'w').write('{}\\n')\n"
        "sys.exit(0)\n"
    ) % (sys.executable, str(envfile))
    return _bin_dir(tmp_path, body)


def test_praetor_does_not_get_git_dir_work_tree_or_index(tmp_path):
    """Guard: PRAETOR does not receive GIT_DIR, GIT_WORK_TREE or GIT_INDEX_FILE."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "n.py", "y = 2\n")
    head = _commit(repo)
    envfile = tmp_path / "praetor-env.txt"
    proc = _run(repo, main, head, _out(tmp_path), _env_praetor(tmp_path, envfile))
    assert proc.returncode == 0, proc.stderr + proc.stdout
    names = envfile.read_text(encoding="utf-8").splitlines()
    assert names
    for name in names:
        assert not name.startswith("GIT_DIR"), name
        assert not name.startswith("GIT_WORK_TREE"), name
        assert not name.startswith("GIT_INDEX_FILE"), name


def test_change_that_leaves_no_readable_file_exits_3(tmp_path):
    """Guard: a change that leaves no file PRAETOR can read exits 3."""
    repo = _init(tmp_path)
    main = _branch_off(repo)
    (repo / "ok.py").unlink()
    _write(repo, "pic.png", _PNG)
    head = _commit(repo, "png-only")
    proc = _run(repo, main, head, _out(tmp_path), _real_praetor(tmp_path))
    assert proc.returncode == 3, proc.stderr + proc.stdout
    assert _codes(proc)[2] == 3


def _need_semgrep():
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        candidate = pathlib.Path(folder) / "semgrep"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return
    pytest.skip("semgrep is not in PATH")


def _print_last_three(proc):
    lines = proc.stdout.decode("utf-8", "replace").splitlines()
    print("\n".join(lines[-3:]))


def _tree_report(out):
    path = out / "tree" / "praetor-report.json"
    assert path.is_file(), path
    return json.loads(path.read_text(encoding="utf-8"))


def _assert_sast_and_offline_engines(doc):
    engines = doc["meta"]["engines"]
    assert engines["sast"]["status"] == "ok", engines["sast"]
    sca = engines["sca"]
    assert sca["status"] == "not-applicable", sca
    assert "no dependency manifests/lockfiles found" in sca.get("detail", "")
    model = engines["model"]
    assert model["status"] in ("ok", "not-applicable"), model


_EVAL = "user = input()\neval(user)\n"


def test_semgrep_old_high_finding_stays_0(tmp_path):
    """Guard: an old HIGH Semgrep finding stays 0 when another file changes."""
    _need_semgrep()
    repo = _init(tmp_path)
    _write(repo, "old.py", _EVAL)
    _commit(repo, "old")
    main = _branch_off(repo)
    _write(repo, "other.py", "z = 3\n")
    head = _commit(repo)
    out = _out(tmp_path)
    proc = _run(repo, main, head, out, _full_praetor(tmp_path), timeout=300)
    _print_last_three(proc)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    doc = _tree_report(out)
    _assert_sast_and_offline_engines(doc)
    hits = [f for f in doc["findings"] if f.get("rule_id") == "praetor-py-eval-exec"]
    assert hits, doc["findings"]
    assert all(f["baseline_state"] == "known" for f in hits)
    assert all(f["engine"] == "sast" for f in hits)
    assert all(f["severity"] == "HIGH" for f in hits)


def test_semgrep_new_high_finding_exits_1(tmp_path):
    """Guard: a new HIGH Semgrep finding in a new file exits 1."""
    _need_semgrep()
    repo = _init(tmp_path)
    main = _branch_off(repo)
    _write(repo, "new.py", _EVAL)
    head = _commit(repo)
    out = _out(tmp_path)
    proc = _run(repo, main, head, out, _full_praetor(tmp_path), timeout=300)
    _print_last_three(proc)
    assert proc.returncode == 1, proc.stderr + proc.stdout
    doc = _tree_report(out)
    _assert_sast_and_offline_engines(doc)
    hits = [f for f in doc["findings"] if f.get("rule_id") == "praetor-py-eval-exec"]
    assert hits, doc["findings"]
    assert all(f["baseline_state"] == "new" for f in hits)
    assert all(f["engine"] == "sast" for f in hits)
    assert all(f["severity"] == "HIGH" for f in hits)


def test_semgrep_edit_line_above_old_finding_stays_0(tmp_path):
    """Guard: editing the line above an old HIGH Semgrep finding stays 0."""
    _need_semgrep()
    repo = _init(tmp_path)
    _write(repo, "old.py", "a = 1\n" + _EVAL)
    _commit(repo, "old")
    main = _branch_off(repo)
    _write(repo, "old.py", "a = 2\n" + _EVAL)
    head = _commit(repo)
    out = _out(tmp_path)
    proc = _run(repo, main, head, out, _full_praetor(tmp_path), timeout=300)
    _print_last_three(proc)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    doc = _tree_report(out)
    _assert_sast_and_offline_engines(doc)
    hits = [f for f in doc["findings"] if f.get("rule_id") == "praetor-py-eval-exec"]
    assert hits, doc["findings"]


