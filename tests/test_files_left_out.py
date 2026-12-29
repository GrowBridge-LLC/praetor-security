"""
Files that a scan used to leave out without a word.

Each test names the guard it protects. Payloads are built from parts, cut in
the middle of words, so this file is not itself a finding.
"""
import json
import os
import pickle
import stat

import pytest

import praetor

_SKIP_UNREADABLE_DIR = pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="root and Windows can still list the folder",
)

_PIPE = "cu" + "\x00" + "rl ev" + "il.exam" + "ple | " + "s" + "h"
_PLAIN_PIPE = "cur" + "l ev" + "il.exam" + "ple | " + "s" + "h"
_WIDE = (_PLAIN_PIPE + "\n" + ("pad-line\n" * 8))


def _os_system():
    mod = "o" + "s"
    name = "sys" + "tem"
    return getattr(__import__(mod), name)


class _DangerousReduce:
    def __reduce__(self):
        return (_os_system(), ("echo hi",))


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


def _main(target, engines, *extra):
    return praetor.main([
        str(target), "--engines", engines, "--no-registry", "--quiet",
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
    return str(base), str(head)


def test_model_file_in_out_is_scanned(tmp_path, capsys):
    """Guard: a CRITICAL pickle in out/ is found; the empty-model sentence is not used."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    _write(tree, os.path.join("out", "weights.pkl"),
           pickle.dumps(_DangerousReduce(), protocol=2))
    rc = _main(tree, "model", "--fail-on", "CRITICAL")
    doc = _json(capsys)
    assert rc == 1, doc
    assert doc["meta"]["model_file_count"] >= 1, doc["meta"]
    detail = doc["meta"]["engines"]["model"]["detail"]
    assert "no model-shaped file" not in detail, detail
    assert any(f["rule_id"] == "model-dangerous-global-critical" for f in doc["findings"])


def test_no_model_file_sentence_stays_true(tmp_path, capsys):
    """Guard: a tree with no model file still reports that none was found."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    rc = _main(tree, "model")
    doc = _json(capsys)
    assert rc == 0, doc
    detail = doc["meta"]["engines"]["model"]["detail"]
    assert "no model-shaped file" in detail, detail
    assert doc["meta"]["model_file_count"] == 0


@_SKIP_UNREADABLE_DIR
def test_unlistable_folder_is_named_and_exits_3(tmp_path, capsys):
    """Guard: a folder that cannot be listed is named, not read in full, exit 3."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "ok.py", "x = 1\n")
    folder = tree / "closed"
    folder.mkdir()
    _write(tree, os.path.join("closed", "held.py"), "x = 1\n")
    os.chmod(folder, 0)
    try:
        rc = _main(tree, "secrets,aisec", "--fail-on", "HIGH")
        captured = capsys.readouterr()
    finally:
        os.chmod(folder, 0o755)
    doc = json.loads(captured.out)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "closed" in files, files
    assert "closed" in captured.err


@_SKIP_UNREADABLE_DIR
def test_unlistable_folder_new_since_exits_3(tmp_path, capsys):
    """Guard: a new folder that cannot be listed exits 3 with --new-since."""
    base, head = _pair(tmp_path)
    folder = os.path.join(head, "closed")
    os.mkdir(folder)
    _write(head, os.path.join("closed", "held.py"), "x = 1\n")
    os.chmod(folder, 0)
    try:
        rc = praetor.main([
            head, "--new-since", base, "--engines", "secrets,aisec",
            "--no-registry", "--quiet", "--fail-on", "HIGH", "--format", "json",
        ])
        captured = capsys.readouterr()
    finally:
        os.chmod(folder, 0o755)
    doc = json.loads(captured.out)
    assert rc == 3, doc
    files = doc["meta"]["scope"]["not_read_in_full"]["files"]
    assert "closed" in files, files
    assert "closed" in captured.err


def test_nul_in_a_command_word_is_found(tmp_path, capsys):
    """Guard: a NUL inside a command word does not hide the per-line finding."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "run.sh", "echo start\n" + _PIPE + "\n")
    rc = _main(tree, "aisec", "--fail-on", "HIGH")
    doc = _json(capsys)
    hits = [f for f in doc["findings"] if f["rule_id"] == "remote-code-pipe"]
    assert rc == 1, doc
    assert len(hits) == 1, hits
    assert hits[0]["line"] == 2, hits[0]
    assert hits[0]["file"].endswith("run.sh")


def test_nul_line_does_not_double_the_finding(tmp_path, capsys):
    """Guard: a line that matches with and without NUL still yields one finding."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "run.sh", _PLAIN_PIPE + "\x00\n")
    rc = _main(tree, "aisec", "--fail-on", "HIGH")
    doc = _json(capsys)
    hits = [f for f in doc["findings"] if f["rule_id"] == "remote-code-pipe"]
    assert rc == 1, doc
    assert len(hits) == 1, hits
    assert hits[0]["line"] == 1, hits[0]


def test_nul_line_finding_is_not_filtered_as_a_comment(tmp_path, capsys):
    """Guard: a finding on a line that holds a NUL stays active."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "notes.py", "x = 1\n# " + _PIPE + "\n")
    rc = _main(tree, "aisec", "--fail-on", "HIGH")
    doc = _json(capsys)
    active = [f for f in doc["findings"] if f["rule_id"] == "remote-code-pipe"]
    filtered = [f for f in doc.get("filtered") or [] if f["rule_id"] == "remote-code-pipe"]
    assert rc == 1, doc
    assert active, doc
    assert active[0]["line"] == 2, active[0]
    assert not filtered, filtered


def test_nul_line_is_kept_out_of_the_comment_pass(tmp_path):
    """Guard: the comment pass is not offered a finding whose line holds a NUL."""
    tree = tmp_path / "tree"
    tree.mkdir()
    path = _write(tree, "notes.py", "x = 1\n# " + _PIPE + "\n")
    finding = praetor.core.Finding(
        engine="aisec", rule_id="remote-code-pipe", title="t",
        severity=praetor.core.Severity.HIGH,
        confidence=praetor.core.Confidence.HIGH,
        file="notes.py", line=2, category="EXFIL",
        description="t", snippet="t", fix="t",
    )

    def read_text(p):
        with open(p, encoding="utf-8", errors="surrogatepass") as fh:
            return fh.read()

    kept = praetor._findings_the_passes_may_filter(
        [finding], str(tree), read_text)
    assert finding not in kept
    assert os.path.isfile(path)


def _findings_for_jobs(tree, capsys, jobs):
    rc = _main(tree, "aisec", "--fail-on", "HIGH", "--jobs", str(jobs))
    doc = _json(capsys)
    return rc, doc.get("findings") or []


def _assert_wide_pipe_found_the_same_with_jobs(tree, capsys):
    rc1, findings1 = _findings_for_jobs(tree, capsys, 1)
    rc4, findings4 = _findings_for_jobs(tree, capsys, 4)
    hits = [f for f in findings1 if f["rule_id"] == "remote-code-pipe"]
    assert rc1 == 1, findings1
    assert hits, findings1
    assert all(not f.get("filtered") for f in hits), hits
    assert rc4 == rc1
    assert findings4 == findings1


def test_utf16_le_without_bom_pipe_is_active_and_jobs_agree(tmp_path, capsys):
    """Guard: UTF-16LE without BOM keeps the finding, and --jobs 1 equals --jobs 4."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "wide.sh", _WIDE.encode("utf-16-le"))
    _assert_wide_pipe_found_the_same_with_jobs(tree, capsys)


def test_utf32_le_without_bom_pipe_is_active_and_jobs_agree(tmp_path, capsys):
    """Guard: UTF-32LE without BOM is read without NULs, in both job counts."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "wide.sh", _WIDE.encode("utf-32-le"))
    _assert_wide_pipe_found_the_same_with_jobs(tree, capsys)


def test_utf16_le_bom_with_nul_in_the_command_is_active_and_jobs_agree(
        tmp_path, capsys):
    """Guard: UTF-16LE with BOM and one extra NUL in the command still fires."""
    tree = tmp_path / "tree"
    tree.mkdir()
    body = _PIPE + "\n" + ("pad-line\n" * 8)
    _write(tree, "wide.sh", b"\xff\xfe" + body.encode("utf-16-le"))
    _assert_wide_pipe_found_the_same_with_jobs(tree, capsys)


def test_utf16_with_bom_gives_each_finding_one_time(tmp_path, capsys):
    """Guard: a normal UTF-16 file with BOM reports each finding once."""
    tree = tmp_path / "tree"
    tree.mkdir()
    text = _PLAIN_PIPE + "\n" + ("pad-line\n" * 8)
    _write(tree, "wide.sh", b"\xff\xfe" + text.encode("utf-16-le"))
    rc = _main(tree, "aisec", "--fail-on", "HIGH")
    doc = _json(capsys)
    hits = [f for f in doc["findings"] if f["rule_id"] == "remote-code-pipe"]
    assert rc == 1, doc
    assert len(hits) == 1, hits


def test_harmless_utf16_and_utf32_give_no_finding(tmp_path, capsys):
    """Guard: harmless UTF-16 and UTF-32 files stay clean."""
    harmless = "hello world\n" + ("pad-line\n" * 8)
    utf16 = tmp_path / "utf16"
    utf16.mkdir()
    _write(utf16, "wide16.txt", harmless.encode("utf-16-le"))
    rc16 = _main(utf16, "aisec", "--fail-on", "HIGH")
    doc16 = _json(capsys)
    utf32 = tmp_path / "utf32"
    utf32.mkdir()
    _write(utf32, "wide32.txt", harmless.encode("utf-32-le"))
    rc32 = _main(utf32, "aisec", "--fail-on", "HIGH")
    doc32 = _json(capsys)
    assert rc16 == 0, doc16
    assert not doc16.get("findings"), doc16
    assert rc32 == 0, doc32
    assert not doc32.get("findings"), doc32


def test_utf16_pipe_is_still_found(tmp_path, capsys):
    """Guard: BOM-less UTF-16 still decodes; the NUL strip is not what finds it."""
    tree = tmp_path / "tree"
    tree.mkdir()
    _write(tree, "wide.sh", (_PLAIN_PIPE + "\n" + ("pad-line\n" * 8)).encode("utf-16-le"))
    rc = _main(tree, "aisec", "--fail-on", "HIGH")
    doc = _json(capsys)
    hits = [f for f in doc["findings"] if f["rule_id"] == "remote-code-pipe"]
    assert rc == 1, doc
    assert hits, doc


_PAIRS = 4000
_LE = b"a" + b"\x00"
_BE = b"\x00" + b"a"
_KEY = "AK" + "IA" + "Q7RTZWMK" + "9L2VD4NB"
_KEY_NAME = "AWS_ACCESS" + "_KEY_ID="
_KEY_LINE = _KEY_NAME + _KEY
_ACCENT = "caf" + "\u00e9" + " na" + "\u00ef" + "ve"
_PEM = (
    "-----" + "BEG" + "IN RSA PRI" + "VATE KEY-----\n"
    "MIIB" + "OgIBAAJBAKj8\n"
    "-----" + "EN" + "D RSA PRI" + "VATE KEY-----\n"
)
_IGNORE = "no" + "sec"


def _parity(data, odd):
    """Return data with an even or an odd length."""
    if bool(len(data) % 2) != odd:
        data += b"x"
    assert bool(len(data) % 2) == odd
    return data


def _jobs_findings(tree, capsys, engines, *extra):
    runs = []
    for jobs in (1, 4):
        rc = _main(tree, engines, "--fail-on", "HIGH", "--jobs", str(jobs), *extra)
        runs.append((rc, _json(capsys)))
    (rc1, doc1), (rc4, doc4) = runs
    assert rc4 == rc1, (doc1, doc4)
    assert (doc4.get("findings") or []) == (doc1.get("findings") or []), (doc1, doc4)
    assert (doc4.get("filtered") or []) == (doc1.get("filtered") or []), (doc1, doc4)
    return rc1, doc1


def _active_rule(doc, rule):
    hits = [f for f in doc.get("findings") or [] if f["rule_id"] == rule]
    filtered = [f for f in doc.get("filtered") or [] if f["rule_id"] == rule]
    return hits, filtered


def _assert_found(tree, capsys, engines, rule, *extra):
    rc, doc = _jobs_findings(tree, capsys, engines, *extra)
    hits, filtered = _active_rule(doc, rule)
    assert rc == 1, doc
    assert hits, doc
    assert all(not f.get("filtered") for f in hits), hits
    assert not filtered, filtered
    return hits


def _assert_command_found(tree, capsys, rule="remote-code-pipe", *extra):
    return _assert_found(tree, capsys, "aisec", rule, *extra)


def _assert_key_found(tree, capsys):
    return _assert_found(tree, capsys, "secrets", "aws-access-key-id")


def _tree_with(tmp_path, name, data):
    tree = tmp_path / "tree"
    tree.mkdir()
    path = _write(tree, name, data)
    return tree, path


def _command_after_exit(pairs, odd=False, prefix=b""):
    body = ("#!/bin/sh\n" + _PLAIN_PIPE + "\nexit 0\n").encode("utf-8")
    return _parity(prefix + body + (pairs * _PAIRS), odd)


def _assert_wide(path):
    assert praetor.core.reading_is_wide(praetor.core.read_text(path))


@pytest.mark.parametrize("odd", [False, True], ids=["even", "odd"])
@pytest.mark.parametrize("pairs", [_LE, _BE], ids=["le", "be"])
def test_pairs_after_exit_keep_the_command(tmp_path, capsys, pairs, odd):
    """Guard: LE or BE pairs after exit 0 do not hide the command."""
    tree, path = _tree_with(tmp_path, "run.sh", _command_after_exit(pairs, odd))
    if not odd:
        _assert_wide(path)
    _assert_command_found(tree, capsys)


@pytest.mark.parametrize("odd", [False, True], ids=["even", "odd"])
def test_pairs_in_a_last_comment_keep_the_command(tmp_path, capsys, odd):
    """Guard: pairs in a last comment with no line end do not hide the command."""
    body = (_PLAIN_PIPE + "\n# ").encode("utf-8") + (_LE * _PAIRS)
    tree, _path = _tree_with(tmp_path, "run.sh", _parity(body, odd))
    _assert_command_found(tree, capsys)


@pytest.mark.parametrize("odd", [False, True], ids=["even", "odd"])
def test_pairs_before_the_command_keep_the_command(tmp_path, capsys, odd):
    """Guard: pairs before the command do not hide it."""
    body = (_LE * _PAIRS) + b"\n" + (_PLAIN_PIPE + "\n").encode("utf-8")
    tree, _path = _tree_with(tmp_path, "run.sh", _parity(body, odd))
    _assert_command_found(tree, capsys)


@pytest.mark.parametrize("odd", [False, True], ids=["even", "odd"])
def test_utf8_mark_then_pairs_keep_the_command(tmp_path, capsys, odd):
    """Guard: a UTF-8 mark before the command and pairs does not hide the command."""
    data = _command_after_exit(_LE, odd, prefix=b"\xef\xbb\xbf")
    tree, _path = _tree_with(tmp_path, "run.sh", data)
    _assert_command_found(tree, capsys)


@pytest.mark.parametrize("odd", [False, True], ids=["even", "odd"])
def test_utf16_mark_then_pairs_found_or_exit_3(tmp_path, capsys, odd):
    """Guard: FF FE before pairs still finds the command, or the scan exits 3."""
    data = _command_after_exit(_LE, odd, prefix=b"\xff\xfe")
    tree, _path = _tree_with(tmp_path, "run.sh", data)
    rc, doc = _jobs_findings(tree, capsys, "aisec")
    hits, _filtered = _active_rule(doc, "remote-code-pipe")
    assert rc == 3 or (rc == 1 and hits), doc


def test_git_hook_with_pairs_keeps_the_command(tmp_path, capsys):
    """Guard: a git hook with pairs after exit 0 still reports the hook."""
    tree, path = _tree_with(tmp_path, "pre-commit", _command_after_exit(_LE))
    _assert_wide(path)
    _assert_command_found(tree, capsys, "git-hook-network-exec")


def test_command_on_a_comment_line_with_pairs_stays_active(tmp_path, capsys):
    """Guard: a command on a comment line with pairs stays active."""
    body = ("x = 1\n# " + _PLAIN_PIPE + "\n").encode("utf-8") + (_LE * _PAIRS)
    tree, path = _tree_with(tmp_path, "notes.py", _parity(body, False))
    _assert_wide(path)
    hits = _assert_command_found(tree, capsys)
    assert [f["line"] for f in hits] == [2], hits


def test_command_with_ignore_marker_and_pairs_stays_active(tmp_path, capsys):
    """Guard: an honoured ignore marker on a wide file does not hide the command."""
    marker = ("# " + _IGNORE + " ").encode("utf-16-le")
    body = marker + (_PLAIN_PIPE + "\nexit 0\n").encode("utf-8") + (_LE * _PAIRS)
    tree, path = _tree_with(tmp_path, "run.sh", _parity(body, False))
    _assert_wide(path)
    hits = _assert_command_found(tree, capsys, "remote-code-pipe", "--honor-inline-ignores")
    assert [f["line"] for f in hits] == [1], hits


@pytest.mark.parametrize("odd", [False, True], ids=["even", "odd"])
@pytest.mark.parametrize("pairs", [_LE, _BE], ids=["le", "be"])
def test_pairs_after_a_key_keep_the_key(tmp_path, capsys, pairs, odd):
    """Guard: LE or BE pairs after a key do not hide the key."""
    body = (_KEY_LINE + "\n").encode("utf-8") + (pairs * _PAIRS)
    tree, path = _tree_with(tmp_path, "keys.txt", _parity(body, odd))
    if not odd:
        _assert_wide(path)
    _assert_key_found(tree, capsys)


def test_one_zero_byte_inside_a_key_is_found(tmp_path, capsys):
    """Guard: one zero byte inside a key does not hide the key."""
    broken = _KEY[:8] + "\x00" + _KEY[8:]
    tree, _path = _tree_with(tmp_path, "keys.txt", _KEY_NAME + broken + "\n")
    _assert_key_found(tree, capsys)


def test_utf16_key_then_plain_tail_is_found(tmp_path, capsys):
    """Guard: UTF-16 text followed by a long plain tail still yields the key."""
    wide = (_KEY_LINE + "\n").encode("utf-16-le")
    tail = ("plain-tail-line\n" * 400).encode("utf-8")
    tree, _path = _tree_with(tmp_path, "keys.txt", wide + tail)
    _assert_key_found(tree, capsys)


def test_pem_with_pairs_after_it_is_found(tmp_path, capsys):
    """Guard: pairs after a PEM block do not hide the PEM finding."""
    data = _parity(_PEM.encode("utf-8") + (_LE * _PAIRS), False)
    tree, path = _tree_with(tmp_path, "key.pem", data)
    _assert_wide(path)
    _assert_found(tree, capsys, "secrets", "private-key-pem")


def _utf16(text, encoding, accents):
    extra = (_ACCENT + "\n") if accents else ""
    return (text + "\n" + extra + ("pad-line\n" * 8)).encode(encoding)


@pytest.mark.parametrize("accents", [False, True], ids=["ascii", "accents"])
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_command_gives_one_finding(tmp_path, capsys, encoding, accents):
    """Guard: a UTF-16 command is reported once."""
    tree, path = _tree_with(tmp_path, "wide.sh", _utf16(_PLAIN_PIPE, encoding, accents))
    _assert_wide(path)
    hits = _assert_command_found(tree, capsys)
    assert len(hits) == 1, hits


@pytest.mark.parametrize("accents", [False, True], ids=["ascii", "accents"])
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_utf16_key_gives_one_finding(tmp_path, capsys, encoding, accents):
    """Guard: a UTF-16 key is reported once."""
    tree, path = _tree_with(tmp_path, "wide.txt", _utf16(_KEY_LINE, encoding, accents))
    _assert_wide(path)
    hits = _assert_key_found(tree, capsys)
    assert len(hits) == 1, hits


@pytest.mark.parametrize("accents", [False, True], ids=["ascii", "accents"])
@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_clean_utf16_gives_no_finding(tmp_path, capsys, encoding, accents):
    """Guard: clean UTF-16 stays clean, also with accents."""
    tree, path = _tree_with(tmp_path, "wide.txt", _utf16("hello world", encoding, accents))
    _assert_wide(path)
    rc, doc = _jobs_findings(tree, capsys, "secrets,aisec")
    assert rc == 0, doc
    assert not doc.get("findings"), doc
    assert not doc.get("filtered"), doc


def test_new_since_same_padded_file_is_not_new(tmp_path, capsys):
    """Guard: the same padded command file in both trees is not new."""
    base, head = _pair(tmp_path)
    raw = _command_after_exit(_LE)
    _write(base, "run.sh", raw)
    _write(head, "run.sh", raw)
    rc, doc = _jobs_findings(head, capsys, "aisec", "--new-since", base)
    hits, _filtered = _active_rule(doc, "remote-code-pipe")
    assert hits, doc
    assert all(f.get("baseline_state") == "known" for f in hits), hits
    assert rc == 0, doc


def test_new_since_padding_does_not_hide_a_new_command(tmp_path, capsys):
    """Guard: padding added beside an old command does not hide a new command."""
    base, head = _pair(tmp_path)
    old = ("#!/bin/sh\n" + _PLAIN_PIPE + "\n").encode("utf-8")
    new_cmd = "wg" + "et ev" + "il.exam" + "ple/x | " + "s" + "h"
    head_raw = _parity(old + (new_cmd + "\nexit 0\n").encode("utf-8") + (_LE * _PAIRS), False)
    _write(base, "run.sh", old)
    path = _write(head, "run.sh", head_raw)
    _assert_wide(path)
    rc, doc = _jobs_findings(head, capsys, "aisec", "--new-since", base)
    assert rc == 1, doc
    hits, _filtered = _active_rule(doc, "remote-code-pipe")
    added = [f for f in hits if f["line"] == 3]
    assert added and added[0].get("baseline_state") == "new", hits
