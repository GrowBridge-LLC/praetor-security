"""Keep git calls of the tests inside the folder of the test."""
import os
import pathlib

_STATE = {"tmp_path": None}


def _folder(tmp_path):
    folder = pathlib.Path(tmp_path) / "clean-git"
    folder.mkdir(exist_ok=True)
    empty = folder / "empty-gitconfig"
    if not empty.exists():
        empty.write_text("", encoding="utf-8")
    return folder, empty


def _drop_git_vars(mapping):
    for name in list(mapping):
        if name.startswith("GIT_"):
            del mapping[name]


def apply_to_process(monkeypatch, tmp_path):
    """Drop every GIT_* name, then pin git config to an empty file."""
    folder, empty = _folder(tmp_path)
    _STATE["tmp_path"] = pathlib.Path(tmp_path)
    for name in list(os.environ):
        if name.startswith("GIT_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    return folder


def call_env(extra=None):
    """Environment for one git call of a test. Extra values win."""
    tmp_path = _STATE["tmp_path"]
    if tmp_path is None:
        raise AssertionError("clean git is not applied")
    folder, empty = _folder(tmp_path)
    env = os.environ.copy()
    _drop_git_vars(env)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = str(empty)
    env["HOME"] = str(folder)
    env["XDG_CONFIG_HOME"] = str(folder)
    env["GIT_AUTHOR_NAME"] = "t"
    env["GIT_AUTHOR_EMAIL"] = "t@t"
    env["GIT_COMMITTER_NAME"] = "t"
    env["GIT_COMMITTER_EMAIL"] = "t@t"
    if extra:
        env.update(extra)
    return env


def tree_bytes(root):
    """Names and bytes of every file below root, .git included."""
    root = pathlib.Path(root)
    found = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        here = pathlib.Path(dirpath)
        for name in sorted(filenames):
            path = here / name
            found[str(path.relative_to(root))] = path.read_bytes()
        for name in dirnames:
            found[str((here / name).relative_to(root)) + "/"] = b""
    return found
