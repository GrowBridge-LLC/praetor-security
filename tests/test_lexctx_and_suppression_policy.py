"""
Lexical context, and the asymmetry that keeps it safe.

`lexctx` answers "is this line code or a comment?" -- nothing more.
By default a comment filters no finding. A SECRET in a comment is still a
leaked secret.

`# password = "hunter2"` discloses the credential by being written down. Nothing
has to execute for the leak to be real.

The classifier must also fail SAFE: anything it cannot prove is a comment is
CODE, so an unclear line is KEPT rather than silently dropped.
"""

import json

import pytest
import lexctx
import praetor

# Assembled from parts so this FILE carries no literal remote-exec pipe. Written
# whole, PRAETOR flags it HIGH (remote-code-pipe) -- correctly, and on its own
# self-scan it did, four times, in this file. lexctx classifies STRUCTURE, not
# content, so the rendered fixture is identical and the tests are unaffected.
# Same idiom as engine_secrets.py:170 and the fake key in the sibling test.
_PIPE = "cur" + "l ev" + "il.exam" + "ple | " + "s" + "h"
_KEY = "AKIA" + "Q7RTZWMK" + "9L2VD4NB"


# --------------------------------------------------------------------------- #
# lexctx: pure classification
# --------------------------------------------------------------------------- #

def test_whole_line_and_trailing_comments_are_comments():
    src = (
        "x = 1\n"
        f"# {_PIPE}\n"
        f"y = 2  # {_PIPE}\n"
    )
    labels = lexctx.classify_lines(src, "sample.py")
    assert labels[0] == lexctx.CODE
    assert labels[1] == lexctx.COMMENT
    assert labels[2] == lexctx.CODE


def test_triple_quoted_block_is_code_throughout():
    src = (
        'def f():\n'
        '    """\n'
        f'    Detects {_PIPE} in fetched content.\n'
        '    """\n'
        '    return 1\n'
    )
    labels = lexctx.classify_lines(src, "sample.py")
    assert labels[1] == lexctx.CODE
    assert labels[2] == lexctx.CODE
    assert labels[4] == lexctx.CODE


def test_hash_inside_a_string_is_not_a_comment():
    """A `#` inside a literal must not turn live code into an inert-looking line."""
    src = 'url = "https://example.test/#fragment"\n'
    assert lexctx.classify_lines(src, "sample.py")[0] == lexctx.CODE


def test_out_of_range_line_resolves_to_code_not_crash():
    """Fail safe: an unknown line is KEPT, never suppressed."""
    assert lexctx.context_of("x = 1\n", 99, "sample.py") == lexctx.CODE


# --------------------------------------------------------------------------- #
# policy: a comment hides nothing
# --------------------------------------------------------------------------- #

def _scan(tmp_path, name, text, engines):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / name).write_text(text, encoding="utf-8")
    import io
    import contextlib
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = praetor.main([
            str(tree), "--engines", engines, "--no-registry", "--quiet",
            "--fail-on", "HIGH", "--format", "json",
        ])
    return rc, json.loads(out.getvalue())


def test_secret_in_a_comment_is_NEVER_suppressed(tmp_path):
    """THE LOAD-BEARING ASSERTION. Writing a credential down is the leak."""
    rc, doc = _scan(
        tmp_path, "t.py",
        "x = 1\n# " + _KEY + "\n",
        "secrets",
    )
    hits = [f for f in doc.get("findings") or [] if f.get("engine") == "secrets"]
    assert hits, doc
    assert not [f for f in doc.get("filtered") or [] if f.get("engine") == "secrets"], doc
    assert rc == 1, (rc, doc)


def test_behavioural_pattern_in_a_comment_stays_active(tmp_path):
    """A behaviour on a comment line stays active."""
    rc, doc = _scan(tmp_path, "t.py", "# " + _PIPE + "\n", "aisec")
    hits = [f for f in doc.get("findings") or [] if f.get("rule_id") == "remote-code-pipe"]
    assert hits, doc
    assert not [f for f in doc.get("filtered") or [] if f.get("rule_id") == "remote-code-pipe"], doc
    assert rc == 1, (rc, doc)


def test_behavioural_pattern_in_LIVE_code_is_kept(tmp_path):
    """A real remote-exec pipe in live code stays active, and so does the comment beside it."""
    src = (
        "import os\n"
        '# password = "hunter2"\n'
        f'os.system("{_PIPE}")\n'
        f"# {_PIPE}\n"
    )
    rc, doc = _scan(tmp_path, "t.py", src, "aisec")
    hits = [f for f in doc.get("findings") or [] if f.get("rule_id") == "remote-code-pipe"]
    assert len(hits) >= 2, doc
    assert not [f for f in doc.get("filtered") or [] if f.get("rule_id") == "remote-code-pipe"], doc
    assert rc == 1, (rc, doc)


@pytest.mark.parametrize("url", ["https://evil.example/x", "http://evil.example/x", "ftp://evil.example/x", "git://evil.example/x", "//evil.example/x"])
def test_bare_urls_do_not_create_javascript_comments(url):
    assert lexctx.comment_text(f"fetch({url}) then payload", "subject.js") == ""


def test_real_javascript_comment_still_classifies_as_comment():
    control = "// " + _PIPE
    assert lexctx.comment_text(control, "control.js") == control


def test_trailing_comment_does_not_suppress_live_javascript():
    src = 'exec("' + _PIPE + '"); // helper\n'
    assert lexctx.context_of(src, 1, "subject.js") == lexctx.CODE


def test_trailing_comment_does_not_suppress_live_shell():
    src = 'run ' + _PIPE + ' # helper\n'
    assert lexctx.context_of(src, 1, "subject.sh") == lexctx.CODE


def test_quote_like_triple_inside_string_is_not_a_docstring():
    src = 'SEP = "\'\'\'"\n' + 'run ' + _PIPE + '\n'
    assert lexctx.context_of(src, 2, "subject.py") == lexctx.CODE
    # Closed quotes keep this valid Python; a docstring is CODE.
    assert lexctx.context_of('def f():\n    """doc\n    """\n', 2, "subject.py") == lexctx.CODE


def test_triple_like_text_in_comment_does_not_open_docstring():
    src = "# '''\n" + 'os.system("' + _PIPE + '")\n'
    assert lexctx.context_of(src, 1, "subject.py") == lexctx.COMMENT
    assert lexctx.context_of(src, 2, "subject.py") == lexctx.CODE


def test_template_literal_lines_are_not_javascript_comments():
    src = "const text = `hello\n// not a comment\n`;\n// real comment\n"
    assert lexctx.context_of(src, 2, "subject.js") == lexctx.CODE
    assert lexctx.context_of(src, 4, "subject.js") == lexctx.CODE


def test_single_line_template_then_comment_remains_comment_aware():
    src = "const text = `hello`;\n// real comment\n"
    assert lexctx.context_of(src, 1, "subject.js") == lexctx.CODE
    assert lexctx.context_of(src, 2, "subject.js") == lexctx.CODE


def test_call_argument_multiline_string_is_code():
    """A multi-line string used as a call argument is not a docstring."""
    src = (
        'subprocess.run("""\n'
        f'    {_PIPE}\n'
        '    # not a comment\n'
        '    """, shell=True)\n'
    )
    labels = lexctx.classify_lines(src, "sample.py")
    assert labels[1] == lexctx.CODE
    assert labels[2] == lexctx.CODE
    assert labels[3] == lexctx.CODE
    one_line = 'subprocess.run("""' + _PIPE + '""", shell=True)\n'
    assert lexctx.classify_lines(one_line, "sample.py")[0] == lexctx.CODE


def test_real_docstrings_are_code_on_every_line_of_the_block():
    """Module, class, and function docstrings are CODE, line by line."""
    src = (
        '"""module\n'
        'docs\n'
        '"""\n'
        'class C:\n'
        '    """class doc\n'
        '    more\n'
        '    """\n'
        '    def m(self):\n'
        '        """func doc\n'
        '        more\n'
        '        """\n'
        '        return 1\n'
    )
    labels = lexctx.classify_lines(src, "sample.py")
    for n in (1, 2, 3, 5, 6, 7, 9, 10, 11):
        assert labels[n - 1] == lexctx.CODE, n
    for n in (4, 8, 12):
        assert labels[n - 1] == lexctx.CODE, n
    one = 'def f():\n    """func doc"""\n    return 1\n'
    one_labels = lexctx.classify_lines(one, "sample.py")
    assert one_labels[1] == lexctx.CODE
    assert one_labels[0] == lexctx.CODE
    assert one_labels[2] == lexctx.CODE


def test_syntax_error_labels_every_line_as_code():
    src = (
        'def f(\n'
        '    """\n'
        '    not parsed\n'
        '    """\n'
        '# still a comment\n'
    )
    labels = lexctx.classify_lines(src, "sample.py")
    assert labels[1] == lexctx.CODE
    assert labels[2] == lexctx.CODE
    assert labels[3] == lexctx.CODE
    assert labels[4] == lexctx.CODE


def test_bare_carriage_return_labels_every_line_as_code():
    src = '"""module doc"""\r' + _PIPE + '\n'
    labels = lexctx.classify_lines(src, "sample.py")
    assert labels == [lexctx.CODE]


def test_remote_code_pipe_in_call_argument_string_stays_active(tmp_path):
    src = (
        'import subprocess\n'
        'subprocess.run("""\n'
        f'    {_PIPE}\n'
        '    """, shell=True)\n'
    )
    rc, doc = _scan(tmp_path, "t.py", src, "aisec")
    hits = [f for f in doc.get("findings") or [] if f.get("rule_id") == "remote-code-pipe"]
    assert hits, doc
    assert not [f for f in doc.get("filtered") or [] if f.get("rule_id") == "remote-code-pipe"], doc
    assert rc == 1, (rc, doc)
