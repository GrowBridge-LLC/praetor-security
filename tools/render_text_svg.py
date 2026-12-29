#!/usr/bin/env python3
"""Render plain text as a deterministic terminal-window SVG.

Reads UTF-8 text from stdin. Writes one SVG document to stdout.
Python standard library only.
"""

from __future__ import annotations

import argparse
import sys
import unicodedata

# GitHub page content is about 1012 CSS pixels wide. 110 columns at this
# size stay inside that width.
_DEFAULT_WIDTH = 110
_FONT_SIZE = 13
_CHAR_W = 7.8
_LINE_H = 18
_PAD_X = 16
_PAD_Y = 14
_TITLE_H = 32
_RADIUS = 8

_BG = "#0d1117"
_TITLE_BG = "#161b22"
_FG = "#e6edf3"
_MUTED = "#8b949e"
_BORDER = "#30363d"

# Longer marks first so [ran+GAP] is not coloured as [ran].
_COLOURS = (
    ("[ran+GAP]", "#d29922"),
    ("[BLIND]", "#f85149"),
    ("CRITICAL", "#ff7b72"),
    ("MEDIUM", "#d29922"),
    ("[n/a]", "#8b949e"),
    ("[ran]", "#3fb950"),
    ("HIGH", "#ffa657"),
    ("known", "#8b949e"),
    ("KNOWN", "#8b949e"),
    ("new", "#79c0ff"),
    ("NEW", "#79c0ff"),
)

_FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, Liberation Mono, monospace"


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def _is_control_or_invisible(ch: str) -> bool:
    if ch in ("\t",):
        return True
    cat = unicodedata.category(ch)
    if cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
        return True
    cp = ord(ch)
    # Soft hyphen and other format marks already covered by Cf; keep BOM explicit.
    if cp in (0x00AD, 0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060):
        return True
    return False


def _visible_text(text: str) -> str:
    out = []
    for ch in text:
        if ch in ("\n", "\r"):
            out.append(ch)
            continue
        if _is_control_or_invisible(ch):
            cp = ord(ch)
            if cp <= 0xFFFF:
                out.append("U+%04X" % cp)
            else:
                out.append("U+%X" % cp)
            continue
        out.append(ch)
    return "".join(out)


def _cut_line(line: str, width: int) -> str:
    if width < 4:
        width = 4
    if len(line) <= width:
        return line
    return line[: width - 3] + "..."


def _split_lines(text: str) -> list:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.endswith("\n"):
        text = text[:-1]
    if text == "":
        return [""]
    return text.split("\n")


def _colour_spans(line: str) -> str:
    """Return escaped SVG text with optional tspans. Input is already visible."""
    pieces = []
    i = 0
    n = len(line)
    while i < n:
        matched = None
        for token, colour in _COLOURS:
            if line.startswith(token, i):
                before_ok = i == 0 or not (line[i - 1].isalnum() or line[i - 1] in "_-")
                after = i + len(token)
                after_ok = after == n or not (line[after].isalnum() or line[after] in "_-")
                # Marks that start with '[' are not words; skip the word-boundary test.
                if token.startswith("["):
                    before_ok = True
                    after_ok = True
                if before_ok and after_ok:
                    matched = (token, colour)
                    break
        if matched:
            token, colour = matched
            pieces.append(
                '<tspan fill="%s">%s</tspan>' % (colour, _xml_escape(token))
            )
            i += len(token)
        else:
            j = i + 1
            while j < n:
                hit = False
                for token, _colour in _COLOURS:
                    if line.startswith(token, j):
                        hit = True
                        break
                if hit:
                    break
                j += 1
            pieces.append(_xml_escape(line[i:j]))
            i = j
    return "".join(pieces)


def render_svg(text: str, title: str, width: int = _DEFAULT_WIDTH) -> bytes:
    visible = _visible_text(text)
    raw_lines = _split_lines(visible)
    lines = [_cut_line(line, width) for line in raw_lines]
    title_vis = _cut_line(_visible_text(title).replace("\n", " ").replace("\r", " "), width)

    cols = width
    inner_w = int(_PAD_X * 2 + cols * _CHAR_W)
    body_h = _PAD_Y * 2 + max(1, len(lines)) * _LINE_H
    svg_w = inner_w
    svg_h = _TITLE_H + body_h

    desc = "Terminal text titled %s, %d line(s)." % (title_vis, len(lines))

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>\n',
        '<svg xmlns="http://www.w3.org/2000/svg" role="img" width="%d" height="%d" '
        'viewBox="0 0 %d %d">\n' % (svg_w, svg_h, svg_w, svg_h),
        "<title>%s</title>\n" % _xml_escape(title_vis),
        "<desc>%s</desc>\n" % _xml_escape(desc),
        '<rect x="0" y="0" width="%d" height="%d" rx="%d" fill="%s" stroke="%s"/>\n'
        % (svg_w, svg_h, _RADIUS, _BG, _BORDER),
        '<rect x="0" y="0" width="%d" height="%d" rx="%d" fill="%s"/>\n'
        % (svg_w, _TITLE_H, _RADIUS, _TITLE_BG),
        '<rect x="0" y="%d" width="%d" height="%d" fill="%s"/>\n'
        % (_TITLE_H - _RADIUS, svg_w, _RADIUS, _TITLE_BG),
        '<circle cx="16" cy="16" r="5" fill="#f85149"/>\n',
        '<circle cx="32" cy="16" r="5" fill="#d29922"/>\n',
        '<circle cx="48" cy="16" r="5" fill="#3fb950"/>\n',
        '<text x="64" y="21" fill="%s" font-family="%s" font-size="12">%s</text>\n'
        % (_MUTED, _FONT, _xml_escape(title_vis)),
    ]

    y = _TITLE_H + _PAD_Y + _FONT_SIZE
    for line in lines:
        parts.append(
            '<text x="%d" y="%d" fill="%s" font-family="%s" font-size="%d" '
            'xml:space="preserve">%s</text>\n'
            % (_PAD_X, y, _FG, _FONT, _FONT_SIZE, _colour_spans(line))
        )
        y += _LINE_H

    parts.append("</svg>\n")
    return "".join(parts).encode("utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="render_text_svg.py",
        description="Render stdin text as a terminal-window SVG.",
    )
    parser.add_argument("--title", required=True, help="Title shown in the window bar.")
    parser.add_argument(
        "--width",
        type=int,
        default=_DEFAULT_WIDTH,
        help="Cut each line at this many characters (default 110).",
    )
    args = parser.parse_args(argv)
    if args.width < 4:
        sys.stderr.write("render_text_svg.py: --width must be at least 4\n")
        return 2
    data = sys.stdin.buffer.read()
    text = data.decode("utf-8", errors="replace")
    sys.stdout.buffer.write(render_svg(text, args.title, args.width))
    return 0


if __name__ == "__main__":
    sys.exit(main())
