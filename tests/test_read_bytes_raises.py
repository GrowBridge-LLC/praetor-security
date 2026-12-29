"""
core.read_bytes lets OSError go up. The caller in praetor.py records it.

A model file without read permission then gives exit 3. Each test names the
guard it protects.
"""
import json
import os
import pickle

import pytest

import core
import engine_sca
import praetor

_SKIP_ROOT = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0,
    reason="root can still open a file with mode 000",
)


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


def test_read_bytes_lets_oserror_go_up(tmp_path):
    """Guard: read_bytes does not swallow OSError."""
    missing = str(tmp_path / "missing.pkl")
    with pytest.raises(OSError):
        core.read_bytes(missing, 16)


def test_read_bytes_patched_open_raises(tmp_path, monkeypatch):
    """Guard: a patched open that raises OSError is not turned into empty bytes."""
    path = tmp_path / "weights.pkl"
    path.write_bytes(b"abc")

    def boom(*_args, **_kwargs):
        raise OSError("cannot open")

    monkeypatch.setattr("builtins.open", boom)
    with pytest.raises(OSError):
        core.read_bytes(str(path), 16)


@_SKIP_ROOT
def test_model_file_mode_000_exits_3(tmp_path, capsys):
    """Guard: a model file with mode 000 is recorded and the scan exits 3."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    held = _write(tree, "weights.pkl", pickle.dumps({"a": 1}, protocol=4))
    os.chmod(held, 0)
    try:
        with pytest.raises(OSError):
            core.read_bytes(held, 16)
        rc = praetor.main([
            str(tree), "--engines", "model", "--no-registry", "--quiet",
            "--fail-on", "HIGH", "--format", "json",
        ])
        doc = json.loads(capsys.readouterr().out)
    finally:
        os.chmod(held, 0o644)
    assert rc == 3, doc
    scope = doc["meta"]["scope"]
    assert scope["unreadable_binary_files"] == 1, scope
    assert "weights.pkl" in scope["not_read_in_full"]["files"], scope


def test_model_scan_with_patched_open_exits_3(tmp_path, monkeypatch, capsys):
    """Guard: the scan records an OSError that open raises for a model file."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    held = os.path.abspath(_write(tree, "weights.pkl", pickle.dumps({"a": 1})))
    real_open = open

    def refuse(path, mode="r", *args, **kwargs):
        if (isinstance(path, (str, os.PathLike)) and mode == "rb"
                and os.path.abspath(path) == held):
            raise PermissionError("cannot open")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(core, "open", refuse, raising=False)
    rc = praetor.main([
        str(tree), "--engines", "model", "--no-registry", "--quiet",
        "--fail-on", "HIGH", "--format", "json",
    ])
    doc = json.loads(capsys.readouterr().out)
    assert rc == 3, doc
    scope = doc["meta"]["scope"]
    assert scope["unreadable_binary_files"] == 1, scope
    assert "weights.pkl" in scope["not_read_in_full"]["files"], scope


def test_unreadable_text_names_person_and_agent(tmp_path, monkeypatch, capsys):
    """Guard: stderr says a person can exclude files and an agent must not."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    held = os.path.abspath(_write(tree, "requirements.txt", "pkg==1.0.0\n"))
    monkeypatch.setattr(engine_sca, "run", lambda *a, **kw: {
        "findings": [], "status": "ok", "detail": "osv-scanner", "unread": [held]})
    rc = praetor.main([
        str(tree), "--engines", "sca", "--no-registry", "--quiet",
        "--fail-on", "HIGH",
    ])
    err = capsys.readouterr().err
    assert rc == 3, err
    assert ("A person who knows the files can exclude them with --exclude or use "
            "--allow-degraded, and an agent must not do it alone.") in err, err
    assert "Exclude them deliberately" not in err, err
