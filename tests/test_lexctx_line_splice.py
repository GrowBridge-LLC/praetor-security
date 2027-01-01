"""
A physical line joined by a trailing backslash is still one logical line.

`classify_lines` reads one line at a time. A joined line that starts with a
hash therefore looks like a comment. These tests pin the join: the joined
line stays code, and the finding stays active. A real comment also keeps
the finding.

Payload text is built from parts. Written whole, the pipe this file describes
would be a finding in the self-scan.
"""

import json
import os
import subprocess
import sys

import pytest

import lexctx

_BS = chr(92)
_PIPE = "cur" + "l ev" + "il.exam" + "ple | " + "s" + "h"
_TAIL = "#b; " + _PIPE
_RULE = "remote-code-pipe"
_PRAETOR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "praetor.py"
)


def test_shell_backslash_newline_does_not_label_the_next_line_a_comment():
    """Pins that a shell line joined by one trailing backslash is code."""
    src = "echo a" + _BS + "\n" + "#b\n"
    labels = lexctx.classify_lines(src, "sample.sh")
    assert labels[1] == lexctx.CODE


def test_python_backslash_newline_does_not_label_the_next_line_a_comment():
    """Pins that a Python line joined by one trailing backslash is code."""
    src = "x = 1 + " + _BS + "\n" + "#b\n"
    labels = lexctx.classify_lines(src, "sample.py")
    assert labels[1] == lexctx.CODE


def test_yaml_double_quoted_backslash_newline_does_not_label_the_next_line_a_comment():
    """Pins that a hash line joined inside a double-quoted YAML scalar is code."""
    src = 'note: "echo a' + _BS + "\n" + '#b"\n'
    labels = lexctx.classify_lines(src, "sample.yml")
    assert labels[1] == lexctx.CODE


def test_yaml_double_quoted_backslash_crlf_does_not_label_the_next_line_a_comment():
    """Pins that a hash line after a double-quoted YAML backslash and CRLF is code."""
    src = 'note: "echo a' + _BS + "\r\n" + '#b"\r\n'
    labels = lexctx.classify_lines(src, "sample.yml")
    assert labels[1] == lexctx.CODE


def test_even_backslash_run_does_not_splice():
    """Pins that an even run of backslashes is a literal backslash, not a join."""
    src = "echo a" + _BS + _BS + "\n" + "#b\n"
    labels = lexctx.classify_lines(src, "sample.sh")
    assert labels[0] == lexctx.CODE
    assert labels[1] == lexctx.CODE


def test_a_comment_ending_in_a_backslash_does_not_continue():
    """Pins that a comment ends at the newline, so its backslash does not join."""
    src = "# a" + _BS + "\n" + "# b\n"
    labels = lexctx.classify_lines(src, "sample.sh")
    assert labels == [lexctx.CODE, lexctx.CODE]


def test_a_spliced_line_that_also_splices_chains():
    """Pins that a joined line ending in an odd backslash run joins the line after it."""
    src = "a" + _BS + "\n" + "b" + _BS + "\n" + "#c\n"
    labels = lexctx.classify_lines(src, "sample.sh")
    assert labels[2] == lexctx.CODE


def test_plain_comment_after_a_plain_line_stays_comment():
    """Pins that a real Python comment after a line that does not splice stays a comment."""
    labels = lexctx.classify_lines("x = 1\n# b\n", "sample.py")
    assert labels[0] == lexctx.CODE
    assert labels[1] == lexctx.COMMENT


@pytest.mark.parametrize("file_identity", ["sample.sh", "sample.yml"])
def test_plain_hash_line_in_another_language_stays_code(file_identity):
    """Pins that a hash line outside Python is CODE, so the finding stays."""
    labels = lexctx.classify_lines("echo a\n# b\n", file_identity)
    assert labels[0] == lexctx.CODE
    assert labels[1] == lexctx.CODE


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, _PRAETOR, str(tmp_path), "--engines", "aisec",
         "--no-registry", "--format", "json", "--quiet"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"output is not valid JSON ({exc})\nstderr:\n{proc.stderr}"
        ) from exc


def _hits(data):
    active = [f for f in data["findings"] if f["rule_id"] == _RULE]
    filtered = [f for f in data["filtered"] if f["rule_id"] == _RULE]
    return active, filtered


@pytest.mark.parametrize("name", ["run.sh", "run.py", "run.yml"])
def test_spliced_pipe_line_stays_active(tmp_path, name):
    """Pins that a pipe joined by a backslash-newline stays an active finding."""
    active, filtered = _hits(_scan(tmp_path, name, "echo a" + _BS + "\n" + _TAIL + "\n"))
    assert [f["line"] for f in active] == [2], name
    assert filtered == [], name


def test_trailing_comment_ending_in_backslash_keeps_the_next_comment(tmp_path):
    """A hash line after a joined comment stays an active finding."""
    active, filtered = _hits(
        _scan(tmp_path, "run.py", "x = 1  # note" + _BS + "\n" + _TAIL + "\n")
    )
    assert [f["line"] for f in active] == [2]
    assert filtered == []


def test_the_same_pipe_text_as_a_standalone_comment_stays_active(tmp_path):
    """The same pipe text, written as a real Python comment, stays active."""
    active, filtered = _hits(_scan(tmp_path, "run.py", _TAIL + "\n"))
    assert [f["line"] for f in active] == [1]
    assert filtered == []


@pytest.mark.parametrize("name", ["run.sh", "run.yml"])
def test_the_same_pipe_text_as_a_hash_line_in_another_language_stays_active(
        tmp_path, name):
    """Pins that a hash line outside Python keeps the finding active."""
    active, filtered = _hits(_scan(tmp_path, name, _TAIL + "\n"))
    assert [f["line"] for f in active] == [1], name
    assert filtered == [], name
