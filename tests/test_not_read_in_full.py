"""
The result names how many selected files were not read in full.

A green --new-since result still has to show that known files could not be
read. Each test names the guard it protects. Secrets are built from parts so
this file is not itself a finding.
"""
import json
import os
import types

import pytest

import core
import engine_secrets
import praetor
import report

_BAD = b"# a comment\nvalue = 1\n" + b"\xff" + b"\nmore = 2\n"
_BIN = b"\x01" * 40
_PAD = "x" * 200
_MAX = 80
_KEY = "AKIA" + "Q7RTZWMK" + "9L2VD4NB"
_MCP_BROKEN = '{"mcpServers": { broken json'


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


def _args(target, engines="secrets,aisec", max_bytes=_MAX):
    return praetor.parse_args([
        target, "--engines", engines, "--quiet", "--no-registry",
        "--max-file-size", str(max_bytes),
    ])


def _scan(target, engines=("secrets", "aisec"), max_bytes=_MAX):
    target = os.path.abspath(target)
    flag = ",".join(engines)
    return praetor._scan_tree(target, _args(target, flag, max_bytes), list(engines))


def _bare(root, **kw):
    fields = dict(
        result={}, raw_findings=[], meta={"target": os.path.abspath(root)},
        engine_meta={}, scope_stats={}, walked_nothing=False, file_count=0,
        unreadable=[], unreadable_binary=[], refused={}, gaps={},
    )
    fields.update(kw)
    return praetor.TreeScan(**fields)


def _block(scan):
    return scan.meta["scope"]["not_read_in_full"]


def _main(target, *extra):
    return praetor.main([
        str(target), "--engines", "secrets,aisec", "--no-registry", "--quiet",
        *extra,
    ])


def test_unreadable_is_one_source(tmp_path):
    """Guard: an unreadable file is in the not-read-in-full list."""
    root = tmp_path / "tree"
    root.mkdir()
    path = _write(root, "bad.py", _BAD)
    scan = _bare(root, unreadable=[(path, "UnicodeDecodeError")])
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == ["bad.py"]
    assert unnamed is False


def test_unreadable_binary_is_one_source(tmp_path):
    """Guard: an unreadable model file is in the not-read-in-full list."""
    root = tmp_path / "tree"
    root.mkdir()
    path = _write(root, "weights.pkl", b"abc")
    scan = _bare(root, unreadable_binary=[(path, "OSError")])
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == ["weights.pkl"]
    assert unnamed is False


def test_named_gap_is_one_source(tmp_path):
    """Guard: a gap that names a file is in the not-read-in-full list."""
    root = tmp_path / "tree"
    root.mkdir()
    scan = _bare(root, gaps={"sast": [("missed.py", "not-opened")]})
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == ["missed.py"]
    assert unnamed is False


def test_refused_oversize_is_one_source(tmp_path):
    """Guard: a refused file whose kind is not binary is in the list."""
    root = tmp_path / "tree"
    root.mkdir()
    scan = _bare(root, refused={"big.py": "oversize"})
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == ["big.py"]
    assert unnamed is False


def test_partial_read_finding_is_one_source(tmp_path):
    """Guard: a partial-read finding names its file in the list."""
    root = tmp_path / "tree"
    root.mkdir()
    finding = types.SimpleNamespace(
        file="wide.py", rule_id="secrets-long-line-skip")
    scan = _bare(root, raw_findings=[finding])
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == ["wide.py"]
    assert unnamed is False


def test_unexamined_finding_is_one_source(tmp_path):
    """Guard: an unexamined finding names its file in the list."""
    root = tmp_path / "tree"
    root.mkdir()
    finding = types.SimpleNamespace(
        file=".mcp.json", rule_id="mcp-manifest-unparsed")
    scan = _bare(root, raw_findings=[finding])
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == [".mcp.json"]
    assert unnamed is False


def test_finding_file_dot_is_not_counted(tmp_path):
    """Guard: a partial-read finding whose file is '.' is not a file name."""
    root = tmp_path / "tree"
    root.mkdir()
    finding = types.SimpleNamespace(
        file=".", rule_id="crossfile-cap-reached")
    scan = _bare(root, raw_findings=[finding])
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == []
    assert unnamed is False


def test_one_file_from_two_sources_counts_one_time(tmp_path):
    """Guard: the same file from unreadable and from a gap counts one time."""
    root = tmp_path / "tree"
    root.mkdir()
    path = _write(root, "bad.py", _BAD)
    scan = _bare(
        root,
        unreadable=[(path, "UnicodeDecodeError")],
        gaps={"secrets": [("bad.py", "UnicodeDecodeError")]},
    )
    names, unnamed = praetor._not_read_in_full(scan)
    assert names == ["bad.py"]
    assert unnamed is False


def test_backslash_and_slash_are_two_paths(tmp_path):
    """Guard: a Linux name with a backslash is not the slash spelling."""
    root = tmp_path / "tree"
    root.mkdir()
    scan = _bare(
        root,
        refused={"pkg\\a.py": "oversize"},
        gaps={"sast": [("pkg/a.py", "not-opened")]},
    )
    names, unnamed = praetor._not_read_in_full(scan)
    if os.name == "nt":
        assert names == ["pkg/a.py"]
    else:
        assert names == ["pkg/a.py", "pkg\\a.py"]
    assert unnamed is False


def test_binary_content_is_not_in_the_count(tmp_path):
    """Guard: a file refused for binary content is not in this number."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "blob.py", _BIN)
    scan = _scan(str(root), max_bytes=core.DEFAULT_MAX_BYTES)
    assert scan.refused.get("blob.py") == "binary"
    assert _block(scan) == {"count": 0, "files": []}


def test_real_unreadable_file_is_counted(tmp_path):
    """Guard: a real undecodable file is counted after a scan."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "bad.py", _BAD)
    scan = _scan(str(root), max_bytes=core.DEFAULT_MAX_BYTES)
    assert "bad.py" in _block(scan)["files"]
    assert _block(scan)["count"] >= 1


def test_real_oversize_file_is_counted(tmp_path):
    """Guard: a real oversize file is counted after a scan."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "big.py", _PAD)
    scan = _scan(str(root))
    assert scan.refused.get("big.py") == "oversize"
    assert "big.py" in _block(scan)["files"]


def test_real_long_line_is_counted(tmp_path):
    """Guard: a real long-line skip names its file in the count."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "wide.py", "x" * 4201 + "\n")
    scan = _scan(str(root), engines=("secrets",), max_bytes=core.DEFAULT_MAX_BYTES)
    assert any(f.rule_id == "secrets-long-line-skip" for f in scan.raw_findings)
    assert "wide.py" in _block(scan)["files"]


def test_real_unparsed_manifest_is_counted(tmp_path):
    """Guard: a real unparsed MCP manifest names its file in the count."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, ".mcp.json", _MCP_BROKEN)
    scan = _scan(str(root), engines=("aisec",), max_bytes=core.DEFAULT_MAX_BYTES)
    assert any(f.rule_id == "mcp-manifest-unparsed" for f in scan.raw_findings)
    assert ".mcp.json" in _block(scan)["files"]


def test_twenty_five_files_give_twenty_names_and_count_twenty_five(tmp_path):
    """Guard: 25 unread files give count 25 and the first 20 names."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    names = []
    for i in range(25):
        name = "big%02d.py" % i
        names.append(name)
        _write(root, name, _PAD)
    scan = _scan(str(root))
    block = _block(scan)
    assert block["count"] == 25
    assert block["files"] == sorted(names)[:20]
    assert len(block["files"]) == 20


def test_count_zero_is_always_present(tmp_path, capsys):
    """Guard: a tree read in full still reports count 0 and an empty list."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    scan = _scan(str(root), max_bytes=core.DEFAULT_MAX_BYTES)
    assert _block(scan) == {"count": 0, "files": []}
    rc = _main(root, "--format", "json")
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert doc["schema_version"] == "5.4"
    assert doc["meta"]["scope"]["not_read_in_full"] == {"count": 0, "files": []}
    text = report.render_text(scan.result, scan.meta)
    assert "Not read in full: 0 file(s)" in text


def test_text_report_names_up_to_three_files(tmp_path, capsys):
    """Guard: the text report names up to three files and the rest as more."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    for i in range(5):
        _write(root, "big%02d.py" % i, _PAD)
    rc = _main(root, "--max-file-size", str(_MAX), "--format", "text")
    out = capsys.readouterr().out
    assert rc == 0
    assert "Not read in full: 5 file(s): big00.py, big01.py, big02.py and 2 more" in out
    files_at = out.find("Files (text):")
    unread_at = out.find("Not read in full:")
    assert files_at >= 0 and unread_at > files_at


@pytest.mark.skipif(os.name == "nt", reason="the file system refuses these names")
def test_name_with_a_line_break_cannot_forge_a_report_line(tmp_path, capsys):
    """Guard: a line break in a name is shown as in the rest of the report."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    name = "n\n::error::x.py"
    with open(os.path.join(os.fsencode(root), os.fsencode(name)), "wb") as fh:
        fh.write(_BAD)
    rc = _main(root, "--format", "text")
    out = capsys.readouterr().out
    assert rc in (0, 1, 3)
    assert "Not read in full:" in out
    assert not any(line.lstrip().startswith("::") for line in out.splitlines())
    assert "\n              | ::error::x.py" in out
    base = tmp_path / "base"
    base.mkdir()
    _write(base, "ok.py", "x = 1\n")
    rc = praetor.main([
        str(root), "--new-since", str(base), "--engines", "secrets,aisec",
        "--no-registry", "--quiet", "--fail-on", "HIGH",
    ])
    err = capsys.readouterr().err
    assert rc in (0, 1, 3)
    assert "NOT READ IN FULL" in err
    assert not any(line.lstrip().startswith("::") for line in err.splitlines())
    assert "\n              | ::error::x.py" in err


def test_name_that_holds_a_fake_key_is_treated_as_other_names(tmp_path, capsys):
    """Guard: a fake key in a name is treated as other names in this report."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    name = _KEY + ".py"
    _write(root, name, _BAD)
    rc = _main(root, "--format", "text")
    text = capsys.readouterr().out
    unread_line = [line for line in text.splitlines()
                   if line.startswith("Not read in full:")][0]
    other_name_lines = [
        line for line in text.splitlines()
        if not line.startswith("Not read in full:") and (
            _KEY in line or "********" in line or name in line)
    ]
    assert other_name_lines, text
    assert (_KEY in unread_line) == any(_KEY in line for line in other_name_lines)
    js = _main(root, "--format", "json")
    doc = json.loads(capsys.readouterr().out)
    assert name in doc["meta"]["scope"]["not_read_in_full"]["files"]
    sample = [row["file"] for row in doc["meta"]["scope"]["unreadable_sample"]]
    assert name in sample
    assert rc in (0, 1, 3)
    assert js in (0, 1, 3)
    base = tmp_path / "base"
    base.mkdir()
    _write(base, "ok.py", "x = 1\n")
    praetor.main([
        str(root), "--new-since", str(base), "--engines", "secrets,aisec",
        "--no-registry", "--quiet", "--fail-on", "HIGH",
    ])
    err = capsys.readouterr().err
    unread_err = [line for line in err.splitlines()
                  if "NOT READ IN FULL" in line]
    assert unread_err, err
    assert (_KEY in unread_err[0]) == (_KEY in unread_line)


def test_unnamed_gap_is_said_in_the_text_report(tmp_path, monkeypatch, capsys):
    """Guard: a gap with no file name is said beside the count."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")

    def boom(*_a, **_k):
        raise RuntimeError("stopped")

    monkeypatch.setattr(engine_secrets, "scan", boom)
    rc = praetor.main([
        str(root), "--engines", "secrets", "--no-registry", "--quiet",
        "--format", "text",
    ])
    out = capsys.readouterr().out
    assert "and at least one gap without a file name" in out
    assert rc in (0, 1, 3)


def test_stderr_line_with_new_since_exit_0_and_old_unreadable(tmp_path, capsys):
    """Guard: --new-since prints the stderr line on exit 0 for an old unread file."""
    base = tmp_path / "base"
    head = tmp_path / "head"
    base.mkdir()
    head.mkdir()
    _write(base, "ok.py", "x = 1\n")
    _write(head, "ok.py", "x = 1\n")
    _write(base, "bad.py", _BAD)
    _write(head, "bad.py", _BAD)
    rc = praetor.main([
        str(head), "--new-since", str(base), "--engines", "secrets,aisec",
        "--no-registry", "--quiet", "--fail-on", "HIGH",
    ])
    err = capsys.readouterr().err
    assert rc == 0, err
    assert (
        "praetor: NOT READ IN FULL -- 1 file(s) in this tree, changed or not: bad.py"
        in err
    )


def test_no_stderr_line_without_new_since(tmp_path, capsys):
    """Guard: without --new-since the stderr line is not printed."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "bad.py", _BAD)
    rc = _main(root, "--fail-on", "HIGH")
    err = capsys.readouterr().err
    assert "NOT READ IN FULL" not in err
    assert rc in (0, 1, 3)


def test_sarif_scope_does_not_gain_the_new_key(tmp_path, capsys):
    """Guard: SARIF stays unchanged and does not carry not_read_in_full."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    _write(root, "bad.py", _BAD)
    rc = _main(root, "--format", "sarif")
    doc = json.loads(capsys.readouterr().out)
    scope = doc["runs"][0]["properties"]["scope"]
    assert "not_read_in_full" not in scope
    assert rc in (0, 1, 3)


def test_json_lists_the_first_twenty_sorted_names(tmp_path, capsys):
    """Guard: JSON holds count and the first 20 sorted names."""
    root = tmp_path / "tree"
    root.mkdir()
    _write(root, "ok.py", "x = 1\n")
    names = []
    for i in range(25):
        name = "big%02d.py" % i
        names.append(name)
        _write(root, name, _PAD)
    rc = _main(root, "--max-file-size", str(_MAX), "--format", "json")
    doc = json.loads(capsys.readouterr().out)
    block = doc["meta"]["scope"]["not_read_in_full"]
    assert block["count"] == 25
    assert block["files"] == sorted(names)[:20]
    assert rc == 0
