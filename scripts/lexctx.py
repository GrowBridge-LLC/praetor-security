"""
Lexical context of a source line: is a match live code, or is it being TALKED ABOUT?

WHY THIS EXISTS
---------------
This module answers one narrow question -- what KIND of text is this
line? -- and nothing else. It is pure: text in, label out, no file I/O and no
policy.

A comment is labelled only when Python's own reader proves it. Other languages
stay CODE: a line reader cannot prove a comment there. Unparseable Python files
get no COMMENT labels. Docstrings are CODE: another file, a decorator or a tool
can read and run them; no reader of one file can prove that nobody does.

This module never suppresses anything itself. By default no comment of a
scanned file filters a finding. `comment_text` still names the comment part
of a line for `--honor-inline-ignores`. `classify_lines` still names a
whole-line Python comment so a git-hook finding can point at a live match
when one exists. The finding stays active in both cases.

A SECRET in a comment is still a leaked secret. The credential is disclosed by
being written down, not by being executed. Callers must not hide a secret
because it sits in a comment.

⚠️ DELIBERATELY NOT IMPLEMENTED: "the match is inside a collection literal."
That predicate is true of PRAETOR's own rule tables, and it is ALSO true of
`API_KEYS = ["sk-ant-…"]` in someone else's code. It is safe as a
PRAETOR-self-scan classification and unsafe as a general engine rule. It stays
in tools/classify_baseline.py and does not come here.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize

# `split_lines` is the toolchain's single definition of a line. This module
# stays pure -- text in, label out, no I/O and no policy -- and importing that
# pure helper does not change that. `ast.parse` and `tokenize` only read
# Python's own comments; they do not execute scanned text.
from core import (has_hidden_line_end, python_reads_other_text,
                  python_shebang_runs_other_program, report_path, split_lines)

CODE = "code"
COMMENT = "comment"

_PARSE_ERRORS = (
    SyntaxError, IndentationError, tokenize.TokenError,
    ValueError, RecursionError, MemoryError,
)


def _strip_inline_strings(line: str) -> str:
    """
    Blank out single-line string literals so their contents cannot be mistaken
    for comment markers (and vice versa). Crude but predictable: it walks the
    line tracking one quote char at a time.
    """
    out, quote, i = [], None, 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(" ")
            if ch == quote and line[i - 1 : i] != "\\":
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


#: Comment introducers recognised by `comment_text`. 🔴 DELIBERATELY CONSERVATIVE.
#: This list decides where a SUPPRESSION marker is allowed to live, so the unsafe
#: direction here is recognising TOO MANY things as comments -- an over-generous
#: entry (`--`, `;`, `%`, `'`) would let an ordinary expression or a quoted value
#: introduce a "comment" and suppress a real finding.
#:
#: ⚠️ STATED IN FULL rather than implied: a marker written in SQL (`-- nosec`),
#: ini/asm (`; nosec`), MATLAB/TeX (`% nosec`) or VB (`' nosec`) is NOT honoured
#: and the finding is KEPT. That is the safe direction, and it is the whole
#: reason those are absent.
_HASH_COMMENT_EXTENSIONS = frozenset({
    ".py", ".pyi", ".pyw", ".sh", ".bash", ".zsh", ".fish", ".ps1",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".rb", ".pl", ".r",
})
_SLASH_COMMENT_EXTENSIONS = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".cs", ".go",
    ".java", ".js", ".jsx", ".ts", ".tsx", ".kt", ".kts", ".php",
    ".rs", ".swift",
})
_MARKUP_COMMENT_EXTENSIONS = frozenset({".html", ".htm", ".xml", ".svg", ".md", ".mdx"})
_PYTHON_EXTENSIONS = frozenset({".py", ".pyi", ".pyw"})


def _extension(file_identity: str) -> str:
    """Return a lower-case suffix without touching the scanned path."""
    name = report_path(str(file_identity or "")).rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""


def comment_introducers(file_identity: str) -> tuple:
    """Comment introducers this conservative lexer can prove for this file type.

    File identity is mandatory: deciding from the text alone made a Markdown
    heading and a YAML URL look like code comments. Unknown formats return
    no introducers, so ambiguous text is CODE and its finding is kept. Block
    comments are intentionally not recognised for C-like files because this
    line-oriented lexer cannot prove where a multi-line block ends.
    """
    ext = _extension(file_identity)
    if ext in _HASH_COMMENT_EXTENSIONS:
        return ("#",)
    if ext in _SLASH_COMMENT_EXTENSIONS:
        return ("//",)
    if ext in _MARKUP_COMMENT_EXTENSIONS:
        return ("<!--",)
    return ()


def _comment_can_end_here(line: str, ext: str) -> bool:
    """True when a comment on this raw line can end and leave code after it.

    Looks at the raw line, not at the line with strings blanked. A finding too
    many is accepted; a finding too few is not.
    """
    if ext in _SLASH_COMMENT_EXTENSIONS:
        if "*/" in line:
            return True
        if ext == ".php" and ("?>" in line or "</script" in line):
            return True
        return False
    if ext == ".ps1":
        return "#>" in line
    if ext in _MARKUP_COMMENT_EXTENSIONS:
        # A comment end is `-->` or `--!>`. `<!-->` and `<!--->` hold `-->`.
        if "-->" not in line and "--!>" not in line:
            return False
        # One ordinary close as the last text, and nothing after it but space,
        # is a whole-line comment. Anything else can hold code after the end.
        if "--!>" not in line and line.count("-->") == 1:
            idx = line.find("-->")
            if line[idx + 3:].strip() == "":
                return False
        return True
    return False


def comment_text(line: str, file_identity: str) -> str:
    """Return the COMMENT portion of a single line, or "" if it has none.

    This serves only the ignore marker, which is active only with
    --honor-inline-ignores. The user switches that on for a tree of their
    own, so a conservative line reader is enough here. `classify_lines`
    labels a comment only when Python's own reader proves it, and only in
    a Python file. The git-hook matcher uses that label to name a live
    match. It does not hide the finding.

    String literals are blanked first, so a marker inside a string -- `x = "# nosec"`,
    or a JSON value, or a key named `"nosec_note"` -- is not mistaken for a comment.
    That distinction is the entire point: a file format with no comment syntax at
    all (JSON) must not be able to carry a suppression marker.
    A line that holds a hidden line end is not a comment this lexer can trust.
    A comment that can end on this line is not a comment this lexer can trust.
    """
    if has_hidden_line_end(line) or "\r" in line:
        return ""
    if _comment_can_end_here(line, _extension(file_identity)):
        return ""
    bare = _strip_inline_strings(line)
    first = None
    for intro in comment_introducers(file_identity):
        search_from = 0
        while True:
            idx = bare.find(intro, search_from)
            if idx == -1:
                break
            # In C-like source, the two slashes in a URL are not a comment
            # introducer.  Keep ordinary ``// note`` comments intact, while
            # recognising scheme-position URLs and protocol-relative hosts.
            if intro == "//":
                before = bare[:idx]
                after = bare[idx + 2:]
                scheme_url = before.endswith(":")
                protocol_relative = (
                    (not before.strip() or before.rstrip().endswith(("(", "=", ",", "[", "{")))
                    and bool(re.match(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/|\s|$)", after))
                )
                if scheme_url or protocol_relative:
                    search_from = idx + 2
                    continue
            if first is None or idx < first:
                first = idx
            break
    return "" if first is None else bare[first:]


def _tokenize_python(text: str):
    """COMMENT tokens of `text`, or None when tokenize cannot read it to the end.

    The reader still walks every token. Only COMMENT tokens are kept.
    """
    comments = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                comments.append(tok)
        return comments
    except _PARSE_ERRORS:
        return None


def _comment_starts(tokens, lines: list) -> dict:
    """Whole-line COMMENT lines.

    A whole-line comment has only white space before the token. Columns
    follow tokenize, which counts characters of the decoded line.
    """
    whole = {}
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        lineno, col = tok.start
        if not (1 <= lineno <= len(lines)):
            continue
        line = lines[lineno - 1]
        if col < 0 or col > len(line):
            continue
        if line[:col].strip() == "":
            whole[lineno] = col
    return whole


def _line1_is_shebang(lines: list) -> bool:
    """True when line 1 starts with `#!`, also after a BOM."""
    if not lines:
        return False
    first = lines[0]
    if first.startswith("\ufeff"):
        first = first[1:]
    return first.startswith("#!")


def classify_lines(text: str, file_identity: str) -> list:
    """
    Return a per-line context label for `text` (1 label per line, index 0 = line 1).

    A file that is not `.py`, `.pyi` or `.pyw` is CODE on every line. A line
    reader cannot prove a comment in those languages.

    A Python line is CODE unless Python proves it. All of these must hold
    for the file, else each line is CODE: no hidden line end, no odd source
    encoding, a `#!` line that names Python or PyPy or no `#!` line,
    `ast.parse` accepts the text, and `tokenize` reads it to the
    end. COMMENT: a tokenize COMMENT token starts on this line and only
    white space stands before it. Line 1 that starts with `#!`, also after
    a BOM, is CODE. Every other line is CODE, including a docstring.

    Docstrings are CODE. Another file, a decorator or a tool can read and
    run them; no reader of one file can prove that nobody does.

    The file is read by ast and tokenize one time for each call.
    """
    lines = split_lines(text)
    n = len(lines)
    if _extension(file_identity) not in _PYTHON_EXTENSIONS:
        return [CODE] * n
    # A hidden line end can put live code on a line this lexer would call a
    # comment. An odd encoding means Python runs other text than we read.
    # A `#!` line that does not name Python means another program runs the
    # file.
    if (has_hidden_line_end(text) or python_reads_other_text(text)
            or python_shebang_runs_other_program(text)):
        return [CODE] * n
    try:
        ast.parse(text)
    except _PARSE_ERRORS:
        return [CODE] * n
    tokens = _tokenize_python(text)
    if tokens is None:
        return [CODE] * n

    labels = [CODE] * n
    whole_comments = _comment_starts(tokens, lines)
    for lineno in whole_comments:
        labels[lineno - 1] = COMMENT
    if _line1_is_shebang(lines):
        labels[0] = CODE
    return labels


def context_from_labels(labels: list, lineno: int) -> str:
    """Context label from an already-classified file; unknown lines are CODE."""
    if not (1 <= lineno <= len(labels)):
        return CODE
    return labels[lineno - 1]


def context_of(text: str, lineno: int, file_identity: str) -> str:
    """Context label for a single 1-based line. Out-of-range resolves to CODE."""
    return context_from_labels(classify_lines(text, file_identity), lineno)
