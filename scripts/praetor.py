#!/usr/bin/env python3
"""
PRAETOR -- multi-engine security analysis.

A best-in-class, open-source security scanner. It runs five complementary engines
over a target path and fuses their output into one prioritized, deduplicated,
false-positive-filtered report (human-readable + JSON).

It is distributed as a Claude Code skill (see SKILL.md) but this file is a
standalone Python CLI with no assistant in the loop -- and the `aisec` engine is
deliberately vendor-neutral: a hostile `.cursorrules` or `.cursor/hooks.json` is
the same attack as a hostile `CLAUDE.md`, and PRAETOR must not see only one
vendor's spelling of it.

  sast     Semgrep (OSS)                 OWASP Top 10, injection, auth, many langs
  secrets  built-in                      provider patterns + entropy + base64 unwrap
  sca      osv-scanner / pip-audit / npm known-vulnerable dependencies
  aisec    built-in                      prompt injection, invisible-unicode, exfil,
                                         dangerous auto-run hooks, safety-bypass
  model    built-in                      pickle-opcode disassembly (pickletools.genops,
                                         never pickle.load) for .pkl/.pickle/.pt/.pth/
                                         .ckpt/.bin/.joblib/.dill/.npy/.npz/.h5/.hdf5/
                                         .keras/.model/.safetensors

SAFETY: PRAETOR is a STATIC analyzer. It reads files; it never executes, imports,
installs, or evaluates the code it scans. PRAETOR's own code makes no network
call. Two kinds of call happen through the tools it runs: Semgrep registry rules
(off with --no-registry), and the SCA backends, which send the package names and
versions read from the target's manifests to their advisory services (osv-scanner
to the OSV API, pip-audit to its vulnerability service, npm audit to the pinned
registry). There is no air-gapped SCA backend today. For a run that sends
nothing, use --no-registry, name no --semgrep-config except the absolute
path of a file or folder that exists, and leave sca out of --engines. A report can
hold a secret in clear (references/LIMITS.md): treat it as private.

Usage:
  python praetor.py <target> [options]

Exit codes:
  0  no active findings at/above --fail-on. NOT a certificate of coverage:
     without --fail-on, an unavailable runtime remains visible as [BLIND], but
     an enabled engine error is a malfunction and exits 3.
  1  active findings at/above --fail-on
  2  usage / internal error
  3  THE SCAN DID NOT COMPLETE safely enough to pass. An enabled engine error or
     unrecognised status reaches 3 even without --fail-on; an explicit findings gate also returns 3
     for these blind-spot routes:
       * an unavailable runtime;
       * zero files were examined (a byte cap or --exclude emptied the tree);
       * two components disagreed about scope -- PRAETOR enumerated code and
         semgrep opened none of it, which is how a file in the scanned repo
         switched an engine off;
       * every engine held a TRUSTED status and none of them measured
         ("NOTHING WAS MEASURED") -- the `--engines ""` family.
     (This list said THREE until an independent reviewer counted the fourth.)
     Suppress with --allow-degraded if you knowingly accept a partial scan.

  🔴 1 outranks 3: real findings are the more actionable signal. Both are
  non-zero, so a gate that only tests `if rc != 0` fails safe either way.
"""

from __future__ import annotations

# 🔴 ONLY `sys` AND `os` MAY BE IMPORTED ABOVE THE GUARD, AND THE ORDER OF THIS
# BLOCK IS A SECURITY PROPERTY, NOT STYLE. Under `python -m praetor`, the target
# directory is `sys.path[0]` for every import that runs before the guard. `sys`
# is built in and `os` is already in `sys.modules` at interpreter start, so
# neither can be shadowed by a file in the scanned tree. Nothing else qualifies.
#
# ⚠️ THIS WAS GOT WRONG ONCE, IN THE COMMIT THAT ADDED THE GUARD. The guard sat
# below `argparse, re, tempfile, time, traceback`, so a target containing any of
# those names had its code executed. Measured, with a planted `tempfile.py`:
#
#     rc=0  marker written  stdout=6113 bytes of valid JSON
#
# **Worse than the break it was fixing**, which at least returned 1 and printed
# nothing. This one returns a clean bill of health while running the target.
import os
import sys

# make sibling engine modules importable no matter the CWD
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def _drop_the_working_directory_from_the_import_path():
    """🔴 THE NEVER-EXECUTE INVARIANT, BROKEN THROUGH `python -m praetor`.

    PRAETOR installs as FOURTEEN FLAT TOP-LEVEL MODULES (`core`, `interpret`,
    every `engine_*`). `python -m <name>` puts the CURRENT WORKING
    DIRECTORY first on `sys.path`. So running

        cd <a repository you were asked to vet>
        python -m praetor .

    made PRAETOR's own `import core` resolve to **the target's** `core.py` and
    execute it. Measured, on an installed copy: a planted `core.py` wrote its
    marker file and the scan produced no output at all.

    ⚠️ AND THE EXIT CODE HID IT. That run returned 1 -- the same code as "found
    findings at or above --fail-on". A CI gate reading `$?` could not tell a real
    HIGH finding from "the scanner never ran and your target's code did".

    ⇒ Any `sys.path` entry that is the working directory is removed before the
    first first-party import. `HERE` is kept even when it happens to equal the
    working directory, because running `python praetor.py` from inside
    `scripts/` is a legitimate invocation and its imports must still resolve.

    ⚠️ WHAT THIS DOES NOT CLOSE, stated rather than left to a later audit: a
    target that plants a file named `praetor.py` pre-empts `python -m praetor`
    BEFORE any line of this file runs. Nothing inside this file can defend
    against that one. The complete fix is to stop installing flat top-level
    modules and ship a package instead, so no single-word module name is
    shadowable. That is recorded as work, not done.

    🔴 THIS PARAGRAPH USED TO ADD "and no ordering of these statements would",
    AND THAT WAS FALSE. The guard was placed below `argparse, re, tempfile,
    time, traceback`, so those five names were still importable from the target.
    Re-ordering closed all five. **The over-broad claim is what hid them**: a
    stated known-gaps list reads as exhaustive, so an incomplete one is worse
    than none -- this repository's own rule, violated in the commit that cited
    it.

    The console script (`praetor ...`) and `python scripts/praetor.py ...` were
    measured UNAFFECTED: neither puts the working directory on the path.
    """
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        return  # an unreadable CWD cannot shadow anything
    here = os.path.realpath(HERE)
    for entry in list(sys.path):
        if entry in ("", "."):
            sys.path.remove(entry)
            continue
        try:
            resolved = os.path.realpath(entry)
        except (OSError, ValueError):
            continue
        if resolved == cwd and resolved != here:
            sys.path.remove(entry)


_drop_the_working_directory_from_the_import_path()

import argparse            # noqa: E402  -- after the guard, deliberately
import copy                # noqa: E402
import hashlib             # noqa: E402
import json                # noqa: E402
import re                  # noqa: E402
import subprocess          # noqa: E402
import tempfile            # noqa: E402
import threading           # noqa: E402
import time                # noqa: E402
import traceback           # noqa: E402
from dataclasses import dataclass, fields  # noqa: E402

import core                      # noqa: E402
import engine_secrets            # noqa: E402
import engine_aisec             # noqa: E402
import engine_sast              # noqa: E402
import engine_sca               # noqa: E402
import engine_model             # noqa: E402
import interpret                # noqa: E402
import lexctx                   # noqa: E402
import report                   # noqa: E402
import sarif                    # noqa: E402
import crossfile                # noqa: E402


#: Counters that describe WHAT A WALK REFUSED, as opposed to the SHAPE of the
#: primary text scope.
#:
#: 🔴 THE DISTINCTION IS LOAD-BEARING AND SHARING THE WHOLE DICT BROKE IT. The
#: supplementary walks were given `scope_stats` directly so their drops would
#: stop being silent -- and they then also incremented `kept_code_files`, which
#: the "NO CODE WAS EXAMINED" floor reads. A tree whose only real code sat in
#: `dist/` started returning exit 0 because the aisec walk had admitted a
#: `package.json` at the root, so the floor concluded code had been measured.
#: Three tests caught it; without them the repair for one false clean would have
#: created another.
#:
#: `kept_code_files`, `skipped_code_files`, `skipped_dirs` and
#: `excluded_by_pattern` describe the PRIMARY walk's scope and must come from
#: that walk alone. The drop counters below are additive facts about refusals
#: and are merged from every walk.
_DROP_COUNTERS = ("oversize", "binary", "unstattable")


def _merge_drop_counters(into: dict, extra: dict) -> None:
    """Fold a supplementary walk's refusals into the reported scope.

    Counts are REFUSALS, not distinct files: the walks overlap, so one file
    refused by two of them counts twice. Stated in the report rather than
    deduplicated -- an over-count of "what I did not read" errs toward
    disclosure, and making it tidy is how the first version came to report zero.
    """
    for key in _DROP_COUNTERS:
        into[f"{key}_files"] = into.get(f"{key}_files", 0) + extra.get(f"{key}_files", 0)
        examples = into.setdefault(f"{key}_examples", [])
        for item in extra.get(f"{key}_examples", []):
            if len(examples) >= 20:
                break
            if item not in examples:
                examples.append(item)


def _emit_nothing_examined(target: str, args) -> None:
    """Explain a scan that opened zero files. Called from BOTH exit paths.

    It used to be written out inline at one of them. The gated path now checks
    the same condition earlier -- see the comment at that call site -- and two
    copies of an operator-facing explanation drift.
    """
    sys.stderr.write(
        "praetor: NOTHING WAS EXAMINED -- 0 files were opened, so --fail-on "
        "has no basis to pass.\n"
    )
    sys.stderr.write(
        f"  target: {target}\n"
        f"  --max-file-size: {args.max_file_size}\n"
        f"  --exclude: {args.exclude or '(none)'}\n"
    )
    sys.stderr.write(
        "  An empty file set is not a clean tree. Widen the filters, or pass "
        "--allow-degraded to gate on findings alone.\n"
    )


def _atomic_write_text(path: str, content: str) -> None:
    """Publish a complete report without exposing a partially-written file."""
    directory = os.path.dirname(path) or "."
    fd, temp_path = tempfile.mkstemp(prefix=".praetor-report-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(3):
            try:
                os.replace(temp_path, path)
                break
            except PermissionError as exc:
                if attempt == 2:
                    # Never fall back to open(path, "w"): that would reintroduce
                    # torn reports. A blocked atomic publish must fail loudly.
                    raise RuntimeError(
                        f"atomic report publish failed for {path}: destination is in use"
                    ) from exc
                time.sleep(0.01 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise

VERSION = "2.2.0"
def _find_bundled_rules():
    """
    Locate the bundled offline Semgrep rules: PRAETOR_RULES_DIR when it holds them, else
    the one place that belongs to this program (see engine_sast.bundled_rules_folder).

    Returns (rules_dir, rules_file). The file may not exist; the SAST engine
    already reports honestly when it is absent, and PRAETOR_RULES_DIR lets a
    packager point at a location of its own.
    """
    folder = os.environ.get("PRAETOR_RULES_DIR")
    if not folder or not os.path.isfile(os.path.join(folder, "semgrep-praetor.yaml")):
        folder = engine_sast.bundled_rules_folder(HERE)
    return folder, os.path.join(folder, "semgrep-praetor.yaml")


RULES_DIR, BUNDLED_SEMGREP = _find_bundled_rules()


def only_new_script_path() -> str:
    return os.path.join(
        engine_sast.bundled_rules_folder(HERE, "praetor_ci", "ci"), "only-new.sh")


#: Engines that find their own files instead of consuming a walk list. They
#: ignore --max-file-size and --exclude, so an empty walk says nothing about
#: whether they measured the target. See the `nothing_examined` comment.
_SELF_DISCOVERING_ENGINES = frozenset({"sast", "sca"})

ALL_ENGINES = ["sast", "secrets", "sca", "aisec", "model"]


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="praetor",
        description="Multi-engine static security analysis (SAST + secrets + SCA + AI-security + serialized-model).",
        # 🔴 argparse abbreviates long options BY DEFAULT, and one of ours disarms
        # the gate. With allow_abbrev left at True, `--allow` is an unambiguous
        # prefix of `--allow-degraded`, so seven characters turned exit 3 into
        # exit 0 on a scan that measured nothing. Measured 2026-08-13:
        #   praetor <clean> --engines sca --fail-on INFO          -> 3
        #   praetor <clean> --engines sca --fail-on INFO --allow  -> 0
        # An exit code is this tool's entire contract with CI, so no prefix of a
        # bypass flag may be spelled by accident. This also freezes the CLI
        # surface: adding any `--allow-*` sibling would silently have made
        # `--allow` ambiguous and started erroring on scripts that relied on it.
        allow_abbrev=False,
    )
    p.add_argument("target", nargs="?", default=".", help="File or directory to scan (default: current dir).")
    p.add_argument("--engines", default="all",
                   help="Comma list of engines to run: sast,secrets,sca,aisec,model (default: all).")
    p.add_argument("--format", choices=["text", "json", "both", "sarif"], default="text",
                   help="Report format (default: text).")
    p.add_argument("--out", default="", help="Directory to write praetor-report.txt / .json.")
    p.add_argument("--min-severity", default="INFO",
                   choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                   help="Hide active findings below this severity (default: INFO = show all).")
    p.add_argument("--fail-on", default="",
                   choices=["", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                   help="Exit 1 if any active finding is at/above this severity (default: never fail). "
                        "Exit 3 if the scan was not measured: an engine failed, zero files were "
                        "examined, or components disagreed about scope. An engine failure also exits "
                        "3 without --fail-on. See --allow-degraded.")
    p.add_argument("--allow-degraded", action="store_true",
                   help="Do NOT exit 3 for a degraded scan, with or without --fail-on. "
                        "Knowingly accepts an unmeasured blind spot.")
    p.add_argument("--sca-backend", default="auto",
                   choices=["auto", "osv", "pip-audit", "npm"],
                   help="SCA backend preference (default: auto = osv -> pip-audit -> npm).")
    p.add_argument("--semgrep-runtime", default="auto",
                   choices=["auto", "native", "wsl", "docker"],
                   help="How to run Semgrep (default: auto = native -> WSL -> Docker).")
    p.add_argument("--wsl-distro", default="Ubuntu", help="WSL distro for the WSL Semgrep runtime.")
    p.add_argument("--no-registry", action="store_true",
                   help="Do not fetch Semgrep registry packs; use only bundled offline rules.")
    p.add_argument("--semgrep-config", action="append", default=[],
                   help="Extra Semgrep --config (repeatable). A local file stays local. "
                        "A name such as p/... is fetched from the network.")
    # 🔴 PROVENANCE THE CALLER SUPPLIES OUTRANKS ANYTHING READ FROM THE TARGET.
    # CI already knows which commit it checked out, from its own environment,
    # and that source is trustworthy in a way the scanned tree is not. When
    # neither is given, PRAETOR reads `.git/HEAD` as TEXT -- it never invokes
    # git, because git would evaluate the target's own config. See
    # core.git_provenance.
    p.add_argument("--repo", default=None,
                   help="Repository identity to record in the report (e.g. owner/name). "
                        "Recorded verbatim; PRAETOR never contacts it.")
    p.add_argument("--commit", default=None,
                   help="Commit SHA this scan is of. Overrides anything read from "
                        ".git/HEAD. CI should pass its own checked-out SHA.")
    p.add_argument("--max-file-size", type=int, default=core.DEFAULT_MAX_BYTES,
                   help="Skip files larger than this many bytes (default: 3MB).")
    p.add_argument("--jobs", type=int, default=0,
                   help="Worker processes for secrets and aisec (default: 0 = automatic). "
                        "1 is one process. A negative value or a value over 64 is a usage error. "
                        "With any value but 1, Semgrep runs beside secrets and aisec.")
    p.add_argument("--exclude", action="append", default=[],
                   help="Regex of relative paths to exclude (repeatable).")
    p.add_argument("--semgrep-timeout", type=int, default=0,
                   help="Overall seconds allowed for Semgrep (default: 900, or "
                        "PRAETOR_SEMGREP_TIMEOUT). Raise it for a large tree: 900s is "
                        "not enough for several thousand files and the engine then "
                        "reports an error, which exits 3. A timeout can never "
                        "produce a passing scan.")
    p.add_argument("--no-default-skips", action="store_true",
                   help="Do not skip build-output and dependency directories "
                        "(dist, build, out, target, vendor, node_modules, ...). "
                        "Required to scan a DISTRIBUTED artifact such as an "
                        "unpacked npm tarball, where dist/ is the shipped code "
                        "rather than generated output. .git is still skipped.")
    p.add_argument("--no-redact", action="store_true",
                   help="Has no effect. Masking cannot be switched off. Kept so that old commands still run.")
    p.add_argument("--quiet", action="store_true", help="Suppress progress messages on stderr.")
    p.add_argument("--honor-inline-ignores", action="store_true",
                   help="The scanned tree's own `nosec` / `nosemgrep` / `praetor:ignore` comments "
                        "filter findings only when this flag is given; use it only on a tree you own.")
    p.add_argument("--new-since", action="append", default=[], metavar="DIR",
                   help="Folder of the older state (repeatable). Marks findings new or known. "
                        "With --fail-on, exit 1 only for a new finding. If the compare cannot "
                        "tell whether a finding is new, the scan exits 3.")
    p.add_argument("--only-new-script", action="store_true",
                   help="Print the full path of the installed only-new script and exit.")
    p.add_argument("--version", action="version", version=f"praetor {VERSION}")
    return p.parse_args(argv)


def _log(quiet, msg):
    if not quiet:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()


IGNORE_MARKERS = ("nosec", "nosemgrep", "praetor:ignore", "praetor-ignore")

#: 🔴 The marker must be a WHOLE WORD, inside an actual COMMENT.
#:
#: This was `any(m in low for m in IGNORE_MARKERS)` -- a bare substring test over
#: the entire line, with no word boundary and no comment requirement. Measured:
#:
#:     {"nosec_note": "x", "apiKey": "<a real key>"}   -> EXIT 0, finding suppressed
#:     {"note": "x",       "apiKey": "<a real key>"}   -> EXIT 1
#:
#: JSON has no comment syntax at all, so nothing on that line could possibly be an
#: authored suppression -- and `nosec` is a substring of `nosecret`, `nosecurity`,
#: `nosection`, and of any path or hostname containing it. The scanned tree is
#: attacker-controlled, which made this a suppression primitive rather than a
#: papercut.
_IGNORE_WORD_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + "|".join(re.escape(m) for m in IGNORE_MARKERS) + r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)


def _finding_source_path(target: str, finding_file: str) -> str:
    """Return the source path a suppression pass must reopen.

    The walker reports a finding path relative to the scan target for directory
    scans, but a single-file target is already the source file.  Joining its
    reported path again produces ``file/file`` and makes every suppression pass
    silently inert, so the passes that reopen source use this shared resolver.
    """
    if os.path.isfile(target):
        return target
    return os.path.join(target, finding_file.replace("/", os.sep))


#: Engines whose `f.line` is a BYTE OFFSET into a binary stream (currently:
#: `model`, from `pickletools.genops()`'s own `pos`), never a source line.
#:
#: `_apply_inline_ignores` below has NO allowlist -- it inspects every engine's
#: findings by design (an operator who owns the tree may still choose to honour
#: `# nosec` next to a hardcoded secret, so `secrets` is deliberately NOT
#: exempted). Filtering still happens only when
#: `--honor-inline-ignores` is given. That makes `model` a special case needing
#: its OWN explicit exemption, or `_apply_inline_ignores` would call
#: `read_text()` on a binary pickle/ZIP/HDF5/npy file and:
#:   1. very likely RAISE -- `core.read_text` raises on an invalid UTF-8 start
#:      byte by design (see its own docstring), and a binary model file is
#:      essentially arbitrary bytes, so this is the COMMON case, not an edge
#:      case. The caught exception feeds `unreadable` (the TEXT decode-failure
#:      accumulator secrets/aisec's blind-spot status depends on), so every
#:      scan with a non-COVERAGE model finding would spuriously degrade under
#:      `--fail-on` -- a model finding would make the SCAN LOOK LESS MEASURED,
#:      the opposite of what a real finding should do.
#:   2. even on the rare byte sequence that happened to decode without
#:      raising, resolve a byte OFFSET as if it were a 1-based source LINE
#:      INDEX against `split_lines()` output -- meaningless, and a suppression
#:      mechanism trusting meaningless input is exactly the "fails toward
#:      suppression" shape CLAUDE.md's suppression section warns against.
#: The safety is not a property of `_apply_inline_ignores`
#: itself, it is this exclusion made next to it, for a reason specific to what
#: `model` findings' `line` field actually means.
_BINARY_STREAM_ENGINES = ("model",)


def _is_markdown_permission_flag(finding):
    return (getattr(finding, "rule_id", "") == "dangerous-permission-flag"
            and (getattr(finding, "file", "") or "").lower().endswith(
                (".md", ".mdc", ".markdown", ".mdx")))


#: Line-oriented suppression on a line longer than this is unproven, so the
#: finding is KEPT. Length is never a reason to suppress. The value is
#: `engine_aisec._LINE_CAP`: that is the one definition of the aisec long-line
#: cap, and this module must not invent a second one.
def _finding_line_exceeds_aisec_cap(line: str) -> bool:
    return len(line) > engine_aisec._LINE_CAP


def _file_text_for_hidden_line_end(path, read_text):
    """Return the file text, or None when the file cannot be read.

    An empty readable file is text. A missing file, a decode failure, or a
    read that returns no text for a file that is not empty, is unreadable.
    """
    try:
        txt = read_text(path)
    except Exception:
        return None
    if txt is None:
        return None
    if txt == "":
        try:
            if (not os.path.isfile(path)) or os.path.getsize(path) > 0:
                return None
        except OSError:
            return None
    return txt


def _python_source_name(name: str) -> bool:
    """True when `name` is a Python source file this scanner classifies."""
    lower = core.report_path(str(name or "")).rsplit("/", 1)[-1].lower()
    return lower.endswith((".py", ".pyi", ".pyw"))


def _python_shebang_blocks_filter(text: str) -> bool:
    """True when a `#!` line is present and does not name Python or PyPy.

    A file whose first line is not `#!` is not split here: the shebang
    reader would split the file only to return False.
    """
    head = text[1:] if text.startswith("\ufeff") else text
    if not head.startswith("#!"):
        return False
    return core.python_shebang_runs_other_program(text)


def _findings_the_passes_may_filter(findings, target, read_text):
    """Findings the passes may still filter by the file's text.

    Apart from the reviewed heuristics and known example tokens, by default
    no comment, docstring, quotation or marker of a scanned file filters a
    finding. `--honor-inline-ignores` is a choice of the user.
    The reviewed exact-line flag allowlist is separate.

    A finding that no pass can filter by its text stays in the list, and
    its file is not read for it: an engine in `_BINARY_STREAM_ENGINES`,
    category COVERAGE, no file, or line <= 0. A hidden line end keeps every
    other finding of that file out of the passes. A wide file does the
    same: the line numbers of the two readings differ. A Python file whose
    coding cookie names another encoding does the same: Python then runs
    other text than we read. A Python file whose `#!` line does not name
    Python or PyPy does the same: another program runs it. Each file is
    read one time. A file that cannot be read counts as one with a hidden
    line end.
    """
    cache = {}
    kept = []
    for f in findings:
        if (getattr(f, "engine", "") in _BINARY_STREAM_ENGINES
                or getattr(f, "category", "") == "COVERAGE"
                or not getattr(f, "file", "")
                or getattr(f, "line", 0) <= 0):
            kept.append(f)
            continue
        ap = _finding_source_path(target, f.file)
        if ap not in cache:
            txt = _file_text_for_hidden_line_end(ap, read_text)
            blocked = (txt is None or core.has_hidden_line_end(txt)
                       or core.reading_is_wide(txt))
            if (not blocked and txt is not None
                    and _python_source_name(f.file)
                    and (core.python_reads_other_text(txt)
                         or _python_shebang_blocks_filter(txt))):
                blocked = True
            lines = core.split_lines(txt) if txt else []
            cache[ap] = (blocked, txt, lines)
        blocked, txt, lines = cache[ap]
        if blocked:
            continue
        # A line that holds a NUL is not a comment this pass can trust: a shell
        # drops the NUL and runs the rest, so a later pass must not hide the
        # finding.
        if txt:
            if 1 <= getattr(f, "line", 0) <= len(lines) and "\x00" in lines[f.line - 1]:
                continue
        kept.append(f)
    return kept


def _apply_inline_ignores(findings, target, read_text, *, honor=False):
    """
    Count findings whose flagged source line carries an inline ignore marker.

    The scanned tree writes its own comments, so a marker is not proof the
    operator asked to hide the finding. Markers filter only when `honor` is
    true (`--honor-inline-ignores`); otherwise every finding is left unchanged.
    The comment and whole-word test is the same in both modes. Returns the
    count of findings whose flagged line carries a marker. A line over the
    long-line cap is not examined: its finding is kept and not counted.
    """
    cache: dict = {}
    marker_findings = 0
    for f in findings:
        if _is_markdown_permission_flag(f):
            # Only the reviewed exact-line allowlist may silence this rule, also with
            # `honor`. Not counted either: the report says that the counted findings
            # are the ones that --honor-inline-ignores filters.
            continue
        if getattr(f, "category", "") == "COVERAGE":
            continue
        if f.engine in _BINARY_STREAM_ENGINES:
            continue
        if not f.file or f.line <= 0:
            continue
        ap = _finding_source_path(target, f.file)
        if ap not in cache:
            txt = read_text(ap)
            # A wide file is not examined: the line numbers of the two
            # readings differ, so a marker on one reading must not hide a
            # finding of the other.
            if core.reading_is_wide(txt):
                cache[ap] = None
            else:
                # core.split_lines, NEVER str.splitlines: `f.line` is \n-based, and
                # resolving it against a splitlines() list lets a U+2028 in the
                # scanned file shift the index onto an unrelated line. That is a
                # suppression primitive -- see core.split_lines.
                cache[ap] = core.split_lines(txt) if txt else []
        lines = cache[ap]
        if lines is None:
            continue
        if 1 <= f.line <= len(lines):
            line = lines[f.line - 1]
            # Cost on a long line: KEEP. Finding a comment marker on a line
            # over the cap is expensive, so this pass does not examine that
            # line. Length is never a reason to suppress.
            if _finding_line_exceeds_aisec_cap(line):
                continue
            # Only the COMMENT part of the line can carry a marker, and only as a
            # whole word. lexctx owns what a comment is -- praetor.py must not
            # grow a second, divergent idea of comment syntax.
            comment = lexctx.comment_text(line, f.file)
            if comment and _IGNORE_WORD_RE.search(comment):
                marker_findings += 1
                if honor:
                    f.filtered = True
                    f.filter_reason = "suppressed by inline ignore marker on the flagged line"
    return marker_findings


@dataclass
class TreeScan:
    result: dict
    raw_findings: list
    meta: dict
    engine_meta: dict
    scope_stats: dict
    walked_nothing: bool
    file_count: int
    unreadable: list
    unreadable_binary: list
    refused: dict
    gaps: dict
    identities: list | None = None
    unnamed_gap: bool = False


def _text_digest(text):
    if isinstance(text, core.FileText):
        return core.file_text_digest(text)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


_SCAN_WORKER = os.path.join(HERE, "scan_worker.py")
_JOBS_AUTO_BYTES = 2_000_000
_ANSWER_LIMIT = 64 * 1024 * 1024
_FINDING_FIELDS = tuple(f.name for f in fields(core.Finding))
_OK_ANSWER_KEYS = frozenset({"n", "ok", "digest", "findings"})
_READ_ANSWER_KEYS = frozenset({"n", "ok", "read_error"})
_ENGINE_ANSWER_KEYS = frozenset({"n", "ok", "engine_error"})
_FINDING_STR = (
    "engine", "rule_id", "title", "file", "category", "description", "snippet",
    "fix", "cwe", "owasp", "filter_reason", "dedup_key", "fingerprint",
    "baseline_state",
)
_FINDING_INT = ("line", "end_line", "specificity")
_FINDING_LIST = ("references", "corroborated_by")


def _usable_cores():
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        count = os.cpu_count()
        return count if count and count > 0 else 1


def _engine_jobs(args, files, *, force_one=False):
    if force_one:
        return 1
    jobs = getattr(args, "jobs", 0)
    if jobs == 1:
        return 1
    if jobs > 1:
        return jobs
    total = 0
    for sf in files:
        total += getattr(sf, "size", 0) or 0
        if total >= _JOBS_AUTO_BYTES:
            return min(4, _usable_cores())
    return 1


class _TreesFinder(core.ToolFinder):
    """A ToolFinder that refuses a folder inside any tree of this run."""

    def __init__(self, trees):
        trees = [os.path.abspath(t) for t in trees if t]
        super().__init__(trees[0] if trees else "")
        self._finders = [core.ToolFinder(t) for t in trees] or [self]

    def _refusal(self, path: str) -> str:
        for finder in self._finders:
            why = core.ToolFinder._refusal(finder, path)
            if why:
                return why
        return ""


def _finding_from_answer(raw, engine, rel):
    if not isinstance(raw, dict) or set(raw) != set(_FINDING_FIELDS):
        raise ValueError("finding")
    for name in _FINDING_STR:
        if type(raw[name]) is not str:
            raise ValueError("finding")
    for name in _FINDING_INT:
        if type(raw[name]) is not int:
            raise ValueError("finding")
    if type(raw["filtered"]) is not bool:
        raise ValueError("finding")
    for name in _FINDING_LIST:
        value = raw[name]
        if type(value) is not list or any(type(item) is not str for item in value):
            raise ValueError("finding")
    if raw["engine"] != engine or raw["file"] != rel:
        raise ValueError("finding")
    try:
        severity = core.Severity[raw["severity"]]
        confidence = core.Confidence[raw["confidence"]]
    except KeyError as exc:
        raise ValueError("finding") from exc
    if type(raw["severity"]) is not str or type(raw["confidence"]) is not str:
        raise ValueError("finding")
    finding = object.__new__(core.Finding)
    for name in _FINDING_FIELDS:
        if name == "severity":
            object.__setattr__(finding, name, severity)
        elif name == "confidence":
            object.__setattr__(finding, name, confidence)
        elif name in _FINDING_LIST:
            object.__setattr__(finding, name, list(raw[name]))
        else:
            object.__setattr__(finding, name, raw[name])
    return finding


def _read_answer_line(stream):
    line = stream.readline(_ANSWER_LIMIT + 1)
    if not line:
        return None
    if len(line) > _ANSWER_LIMIT or not line.endswith(b"\n"):
        raise ValueError("answer")
    return line


def _join(thread):
    # Windows Thread.join() without a time limit does not let Ctrl-C through.
    while thread.is_alive():
        thread.join(0.2)


class _ScanPool:
    """Worker processes for secrets and aisec. One pool for the whole run."""

    def __init__(self, trees, jobs):
        self.trees = list(trees)
        self.jobs = jobs
        self._workers = []
        self._threads_ready = False
        self._workdir_cm = None
        self._workdir = None
        self._lock = threading.Lock()
        self._started = False

    def start(self, count):
        if getattr(self, "_halted", False):
            raise RuntimeError("a scan worker stopped; use --jobs 1")
        if self._started:
            return
        finder = _TreesFinder(self.trees)
        self._workdir_cm = finder.workdir()
        try:
            self._workdir = self._workdir_cm.__enter__()
            env = finder.env()
            worker = os.path.abspath(_SCAN_WORKER)
            folder = os.path.abspath(HERE)
            argv = [sys.executable, "-I", "-S", worker, folder]
            for _ in range(count):
                proc = subprocess.Popen(
                    argv,
                    cwd=self._workdir,
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
                self._workers.append(proc)
        except Exception as exc:
            self.close()
            raise RuntimeError(
                "a scan worker could not start (%s); use --jobs 1"
                % type(exc).__name__)
        self._started = True

    def scan(self, engine, files, max_bytes, on_read_error, workers):
        if not files:
            return [], {}
        try:
            self.start(workers)
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(
                "a scan worker could not start (%s); use --jobs 1"
                % type(exc).__name__)
        n_workers = len(self._workers)
        if n_workers < 1:
            raise RuntimeError(
                "a scan worker stopped (file %s); use --jobs 1" % files[0].relpath)

        order = sorted(range(len(files)), key=lambda i: (-(files[i].size or 0), i))
        next_at = [0]
        results = [None] * len(files)
        failure = [None]
        stop = threading.Event()

        def take():
            with self._lock:
                if next_at[0] >= len(order):
                    return None
                index = order[next_at[0]]
                next_at[0] += 1
                return index

        def run_worker(proc):
            while not stop.is_set():
                index = take()
                if index is None:
                    return
                sf = files[index]
                job = {
                    "n": index,
                    "engine": engine,
                    "abs": sf.abspath,
                    "rel": sf.relpath,
                    "max_bytes": max_bytes,
                }
                try:
                    line = json.dumps(job, ensure_ascii=True) + "\n"
                    proc.stdin.write(line.encode("ascii"))
                    proc.stdin.flush()
                    raw = _read_answer_line(proc.stdout)
                    if raw is None:
                        raise RuntimeError(
                            "a scan worker stopped (file %s); use --jobs 1"
                            % sf.relpath)
                    answer = json.loads(raw.decode("ascii"))
                    results[index] = _check_answer(answer, index, engine, sf.relpath)
                except Exception as exc:
                    if failure[0] is None:
                        if isinstance(exc, RuntimeError) and str(exc).startswith(
                                "a scan worker stopped"):
                            failure[0] = exc
                        else:
                            failure[0] = RuntimeError(
                                "a scan worker stopped (file %s); use --jobs 1"
                                % sf.relpath)
                    stop.set()
                    return

        threads = [
            threading.Thread(target=run_worker, args=(proc,), daemon=True)
            for proc in self._workers
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            _join(thread)

        if failure[0] is not None:
            self.close()
            raise failure[0]
        if any(item is None for item in results):
            missing = next(i for i, item in enumerate(results) if item is None)
            self.close()
            raise RuntimeError(
                "a scan worker stopped (file %s); use --jobs 1"
                % files[missing].relpath)

        findings = []
        digests = {}
        engine_errors = []
        for index, sf in enumerate(files):
            kind, payload = results[index]
            if kind == "read_error":
                on_read_error(sf.abspath, payload[0], payload[1])
                continue
            if kind == "engine_error":
                engine_errors.append((sf.relpath, payload))
                continue
            digest, found = payload
            if digest:
                digests[sf.abspath] = digest
            findings.extend(found)
        if engine_errors:
            rel, text = engine_errors[0]
            raise RuntimeError("%s (file %s)" % (text, rel))
        return findings, digests

    def halt(self):
        self._halted = True
        self.close()

    def close(self):
        workers = list(self._workers)
        self._workers = []
        self._started = False
        for proc in workers:
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:
                pass
        deadline = time.monotonic() + 2
        for proc in workers:
            remaining = deadline - time.monotonic()
            try:
                proc.wait(timeout=max(0.0, remaining))
            except Exception:
                pass
        for proc in workers:
            if proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
                try:
                    proc.wait()
                except Exception:
                    pass
            for stream in (proc.stdout, proc.stderr):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        pass
        if self._workdir_cm is not None:
            try:
                self._workdir_cm.__exit__(None, None, None)
            except Exception:
                pass
            self._workdir_cm = None
            self._workdir = None


def _check_answer(answer, n, engine, rel):
    if not isinstance(answer, dict) or type(answer.get("n")) is not int:
        raise ValueError("answer")
    if answer["n"] != n or type(answer.get("ok")) is not bool:
        raise ValueError("answer")
    keys = set(answer)
    if answer["ok"] is True:
        if keys != _OK_ANSWER_KEYS:
            raise ValueError("answer")
        if type(answer["digest"]) is not str or type(answer["findings"]) is not list:
            raise ValueError("answer")
        findings = [
            _finding_from_answer(item, engine, rel) for item in answer["findings"]
        ]
        return "ok", (answer["digest"], findings)
    if keys == _READ_ANSWER_KEYS:
        err = answer["read_error"]
        if (type(err) is not list or len(err) != 2
                or type(err[0]) is not str or type(err[1]) is not str):
            raise ValueError("answer")
        return "read_error", err
    if keys == _ENGINE_ANSWER_KEYS:
        if type(answer["engine_error"]) is not str:
            raise ValueError("answer")
        return "engine_error", answer["engine_error"]
    raise ValueError("answer")


class _EqualFiles:
    """Reuse secrets and aisec findings when a later tree holds the same text.

    The digest comes from the read of the engine, not from the lookup read.
    A file can change between those two reads, so a lookup digest can name
    text the engine never saw and would then reuse the wrong findings.
    Only findings are kept, no text. A finding holds only the masked snippet.
    """

    def __init__(self):
        self._store = {}
        self._paths = {}

    def scan(self, name, engine_scan, files, read_text):
        rels = [sf.relpath for sf in files]
        if len(rels) != len(set(rels)):
            return engine_scan(files, read_text)

        stored_paths = self._paths.get(name) or set()
        reused = {}
        pending = []
        empty_paths = set()

        def remember(path, text):
            if not text:
                empty_paths.add(path)
            return text

        if stored_paths:
            for sf in files:
                if sf.relpath not in stored_paths:
                    pending.append(sf)
                    continue
                text = remember(sf.abspath, read_text(sf.abspath))
                if not text:
                    continue
                key = (name, sf.relpath, _text_digest(text))
                hit = self._store.get(key)
                if hit is None:
                    pending.append(sf)
                else:
                    reused[sf.relpath] = copy.deepcopy(hit)
        else:
            pending = list(files)

        noted = {}

        def noting_read(path):
            text = remember(path, read_text(path))
            if text:
                noted[path] = _text_digest(text)
            return text

        # An exception goes up unchanged, and nothing of this call is stored.
        pool_scan = getattr(self, "_pool_scan", None)
        if pool_scan is not None:
            call_findings, worker_digests = pool_scan(pending)
            noted.update(worker_digests)
        else:
            call_findings = engine_scan(pending, noting_read)

        pending_rels = {sf.relpath for sf in pending}
        grouped = {rel: [] for rel in pending_rels}
        bad = False
        for finding in call_findings:
            path = getattr(finding, "file", "") or ""
            if path not in grouped:
                bad = True
                break
            grouped[path].append(finding)

        if bad:
            def cached_read(path):
                if path in empty_paths:
                    return ""
                return remember(path, read_text(path))
            return engine_scan(files, cached_read)

        for sf in pending:
            digest = noted.get(sf.abspath)
            if not digest:
                continue
            self._store[(name, sf.relpath, digest)] = copy.deepcopy(
                grouped.get(sf.relpath, []))
            self._paths.setdefault(name, set()).add(sf.relpath)

        out = []
        for sf in files:
            if sf.relpath in reused:
                out.extend(reused[sf.relpath])
            else:
                out.extend(copy.deepcopy(grouped.get(sf.relpath, [])))
        return out


def _scan_tree(target, args, engines, identities=False, *, equal=None, pool=None):
    own_pool = pool is None
    if own_pool:
        pool = _ScanPool([target], getattr(args, "jobs", 0))
    try:
        return _scan_tree_body(
            target, args, engines, identities, equal=equal, pool=pool)
    except BaseException:
        pool.halt()
        raise
    finally:
        if own_pool:
            pool.close()


def _scan_tree_body(target, args, engines, identities=False, *, equal=None, pool=None):
    _scan_started = time.monotonic()

    # Enumerate scannable text files exactly once (shared by secrets + aisec).
    # `scope_stats` records what the walker REFUSED, so a scan that read almost
    # nothing cannot report itself as clean in silence. See the scope floor below
    # and core.walk_files' docstring for the measurement that produced it.
    scope_stats = {"refused": {}}
    # A pull request can hide code in a folder the default list skips.
    compare_walk = bool(getattr(args, "new_since", None))
    if compare_walk:
        scan_skip_dirs = {".git"}
        wide_skip_dirs = {".git"}
    else:
        scan_skip_dirs = set() if args.no_default_skips else None
        wide_skip_dirs = core.SECRETS_SKIP_DIRS
    scan_files = core.walk_files(target, skip_dirs=scan_skip_dirs,
                                 max_bytes=args.max_file_size,
                                 extra_excludes=args.exclude, stats=scope_stats)
    # 🔴 A SECOND, WIDER WALK FOR SECRETS ONLY -- see core.SECRETS_SKIP_DIRS.
    # `core.DEFAULT_SKIP_DIRS` is 36 directory names, and the SCANNED TREE CHOOSES
    # ITS OWN DIRECTORY NAMES, so it is an attacker-controlled scope boundary.
    # Skipping `vendor/` for SAST is right (its findings are third-party noise and
    # scanning it explodes semgrep's target count). Skipping it for SECRETS is
    # not: a credential committed there is disclosed exactly as much as one at the
    # root. Same target, same excludes, same size cap -- only the skip list differs.
    # ⚠️ ONLY WHEN THE ENGINE THAT USES IT IS SELECTED. This walk opens every
    # vendored and build file in the tree; doing it for `--engines sast` was pure
    # waste, and it also made the report claim `secret_file_count` for an engine
    # that never ran. Measured on a real repo: 111,605 files / 1,739 MB walked to
    # produce a number nothing consumed.
    #
    # Git status is deliberately NOT a secrets scope boundary. An ignored file is
    # a common place for a live credential, and `.gitignore` is target-controlled;
    # narrowing this walk to Git's tracked/unignored list turned a detectable
    # ignored config file into a successful clean result. The cost is real, but
    # recall is not an implicit speed trade an operator has authorized.
    #
    # 🔴 AISEC NEEDS THIS SAME WIDE WALK, FOR AGENT-CONFIG FILES ONLY. A breaker
    # audit put a `.cursor/hooks.json` that pipes a downloaded script into a
    # shell at `vendor/evil-pkg/`. PRAETOR reported zero findings,
    # `executes_on_load: no`, exit 0. The identical file at the repository root
    # was correctly reported HIGH. The only difference was a directory name the
    # SCANNED TREE chose.
    #
    # That is aisec's own threat model -- a malicious dependency planting hostile
    # agent instructions -- landing in exactly the blind spot this comment block
    # already described for secrets. The reasoning was written down and then not
    # carried to the second engine that needed it.
    #
    # ⚠️ ONLY the agent-config files, not the whole vendored tree. aisec's prose
    # rules over every vendored README would be cost and noise; its CONFIG rules
    # are keyed on specific basenames and directories, so the widening is cheap
    # and targeted. Vendored prose remains out of scope, stated rather than
    # implied.
    # ⚠️ TWO SEPARATE WIDE WALKS, NOT ONE SHARED ONE, and the difference is
    # cost. The secrets walk admits every text file and opens each to sniff for
    # binary content; doing that unconditionally was a measured mistake --
    # 111,605 files / 1,739 MB on a real repository, for an engine that never
    # ran. The aisec walk passes `admit=`, which `core._consider_file` applies
    # BEFORE getsize() and before the sniff, so it traverses the same
    # directories and opens almost nothing.
    # 🔴 EVERY WALK PASSES `stats`, AND THE FIRST REPAIR OF THIS DID NOT.
    # The oversize/binary bookkeeping in core._consider_file is guarded by
    # `if stats is not None`, and only THIS first walk was instrumented. The
    # wide secrets walk below is the only one that enters `vendor/`,
    # `node_modules/` and `dist/` -- so an oversized credential there dropped
    # exactly as silently as before, and `meta.scope.oversize_files` reported 0
    # while asserting the cap discloses itself. Two independent audits found it
    # the same day the disclosure shipped.
    #
    # ⇒ `scope_stats` is now shared by all four walks. The counters are additive
    # and the walks overlap, so a file inside `vendor/` that is refused by both
    # the text walk and the secrets walk is counted twice. That is stated in the
    # report rather than deduplicated: an over-count of "what I did not read"
    # errs toward disclosure, and dropping it to look tidy is how the first
    # version came to report zero.
    secrets_walk_stats: dict = {"refused": {}}
    secret_files = (
        core.walk_files(target, skip_dirs=wide_skip_dirs,
                        max_bytes=args.max_file_size, extra_excludes=args.exclude,
                        stats=secrets_walk_stats)
        if "secrets" in engines else []
    )
    _merge_drop_counters(scope_stats, secrets_walk_stats)
    aisec_walk_stats: dict = {"refused": {}}
    if "aisec" in engines:
        already = {sf.abspath for sf in scan_files}
        aisec_files = scan_files + [
            sf for sf in core.walk_files(
                target, skip_dirs=wide_skip_dirs,
                max_bytes=args.max_file_size, extra_excludes=args.exclude,
                admit=engine_aisec.is_agent_config_path, stats=aisec_walk_stats)
            if sf.abspath not in already
        ]
    else:
        aisec_files = scan_files
    _merge_drop_counters(scope_stats, aisec_walk_stats)
    # 🔴 A THIRD, DIFFERENTLY-SHAPED WALK FOR MODEL FILES ONLY -- mode="model"
    # on the SAME `core.walk_files`/`_consider_file` used above, not a second
    # implementation (see references/DESIGN-model-scanning.md §1.2). Gated
    # behind engine selection for the identical reason `secret_files` is: an
    # unconsumed enumeration is wasted cost (measured precedent: 111,605 files
    # walked to produce a number nothing consumed, above).
    #
    # `max_bytes` here is DELIBERATELY `core.DEFAULT_MODEL_MAX_ADMIT_BYTES`
    # (50 GB), NOT `args.max_file_size` (default 3 MB): a real checkpoint's
    # pickled object graph is KB-scale but the file on disk routinely runs
    # into the gigabytes (raw tensor storage this engine never opens), so the
    # operator's TEXT byte cap would reject essentially every real model file
    # from candidacy -- see design §1.2. The engine's OWN internal per-format
    # bounds (engine_model.py's MAX_RAW_PICKLE_BYTES_SCANNED etc.) are the
    # real scanning-cost controls, not this admission ceiling.
    model_walk_stats: dict = {"refused": {}}
    model_files = (
        core.walk_files(target, skip_dirs=wide_skip_dirs,
                        max_bytes=core.DEFAULT_MODEL_MAX_ADMIT_BYTES,
                        extra_excludes=args.exclude, mode="model", stats=model_walk_stats)
        if "model" in engines else []
    )
    _merge_drop_counters(scope_stats, model_walk_stats)
    refused = {}
    unlistable_dirs = []
    unopenable_files = []
    for walk_stats in (scope_stats, secrets_walk_stats, aisec_walk_stats, model_walk_stats):
        refused.update(walk_stats.get("refused") or {})
        for rel in walk_stats.get("unlistable_dirs") or ():
            if rel not in unlistable_dirs:
                unlistable_dirs.append(rel)
        for rel in walk_stats.get("unopenable_files") or ():
            if rel not in unopenable_files:
                unopenable_files.append(rel)

    # 🔴 THE WHOLE-SCAN MEASUREMENT, COMPUTED ONCE AND RECORDED.
    # `core.engines_that_measured`'s docstring states in capitals that a
    # per-engine trust check answers only half the question. SARIF's first
    # version re-derived the per-engine half in its own file and never asked the
    # other, so it reported `executionSuccessful: true` for a scan where
    # PRAETOR's own gate said "NOTHING WAS EXAMINED" and returned 3.
    #
    # One computation, read by everyone. A second consumer re-deriving a safety
    # question is how the two came to disagree.
    _walked_nothing = not (scan_files or secret_files or aisec_files or model_files)

    nul_text_files = {
        sf.abspath for sf in (scan_files + secret_files + aisec_files) if sf.contains_nul
    }
    _log(args.quiet, f"  enumerated {len(scan_files)} text file(s)"
                     f" ({len(secret_files)} for secrets, {len(aisec_files)} for aisec,"
                     f" {len(model_files)} for model)")

    # 🔴 --exclude MATCHING NOTHING IS INDISTINGUISHABLE FROM HAVING NOTHING TO
    # EXCLUDE, AND THE ONLY VISIBLE SYMPTOM WAS A TIMEOUT UNDER THE WRONG NAME.
    #
    # Measured 2026-08-24: a pattern that never fires (a shell mangled it, a typo,
    # a path-separator mismatch) produces the same silence as a pattern that
    # correctly matched zero files because there was nothing to remove. One is
    # ordinary; the other means every file the pattern was meant to skip got
    # scanned anyway, on a tree that can be tens of thousands of files larger
    # than the operator believes. This is that scope's mirror of the zero-files-
    # read floor below: an --exclude that did nothing is a blind spot, not a
    # clean result, and it stays silent otherwise.
    if args.exclude and scope_stats.get("excluded_by_pattern", 0) == 0 and (
            scope_stats.get("kept_code_files", 0) or scope_stats.get("skipped_code_files", 0)):
        sys.stderr.write(
            "praetor: WARNING -- --exclude was given %d pattern(s) but excluded 0 files.\n"
            "  Either there was genuinely nothing to exclude, or the pattern never matched --\n"
            "  a shell (Git Bash/MSYS path conversion is a known cause on Windows), a typo, or\n"
            "  a path-separator mismatch can all silently turn --exclude into a no-op. Verify\n"
            "  with the pattern against a real path before trusting the scan's scope.\n"
            % len(args.exclude))

    # 🔴 ONE UNDECODABLE FILE USED TO BLIND AN ENTIRE ENGINE.
    #
    # `core.read_text` raises on an invalid start byte, and that is the correct
    # design -- a `surrogateescape` fallback was added 2026-08-13 and REVERTED the
    # same day because it turned a LOUD failure into a SILENT MISS. That decision
    # stands and this does not touch it.
    #
    # What was wrong is the BLAST RADIUS. The engines read in a bare loop, so the
    # first unreadable file aborted the whole scan and the engine reported
    # `error` having examined nothing. Measured 2026-08-22 on a real container
    # image filesystem, 30,790 files:
    #     secrets -> error  "'utf-8' codec can't decode byte 0xb1 in position 81"
    #     aisec   -> error  "'utf-8' codec can't decode byte 0xff in position 163"
    # Two bytes, in two files, and nothing else in that tree was ever looked at.
    #
    # ⚠️ THE SILENCE IS THE DANGER, NOT THE SKIP. Recording the file and moving on
    # is only safe because `unreadable` is REPORTED and, below, DEGRADES the scan.
    # Returning "" without that record would be precisely the reverted fallback
    # wearing a different hat: engines reporting `ok` over files they never read.
    unreadable: list = []
    seen_unreadable = set()
    for rel in unlistable_dirs:
        folder = os.path.join(target, rel) if rel != "." else target
        if folder not in seen_unreadable:
            seen_unreadable.add(folder)
            unreadable.append((folder, "folder-not-listed"))
    for rel in unopenable_files:
        if os.path.isdir(target):
            path = os.path.join(target, rel.replace("/", os.sep))
        else:
            path = target
        if path not in seen_unreadable:
            seen_unreadable.add(path)
            unreadable.append((path, "file-not-opened"))
    decode_gaps = {"secrets": [], "aisec": []}
    decode_seen = {"secrets": set(), "aisec": set()}
    open_gaps = []
    open_seen = set()
    reading_for = None

    def _rel_of(path):
        root = target if os.path.isdir(target) else (os.path.dirname(target) or target)
        try:
            return core.report_path(os.path.relpath(path, root))
        except ValueError:
            return core.report_path(os.path.basename(path))

    def _record_read_error(path, exc_name, exc_text):
        unreadable.append((path, f"{exc_name}: {exc_text}"[:160]))
        if reading_for in decode_gaps:
            entry = (_rel_of(path), exc_name)
            if entry not in decode_seen[reading_for]:
                decode_seen[reading_for].add(entry)
                decode_gaps[reading_for].append(entry)

    def read_text(path):
        try:
            return core.read_text(path, args.max_file_size)
        except Exception as exc:  # noqa -- the reason is recorded, not swallowed
            _record_read_error(path, type(exc).__name__, str(exc))
            return ""

    # A SECOND, BINARY-FLAVORED accumulator for the model engine -- see
    # references/DESIGN-model-scanning.md §5.1. `core.read_bytes` lets OSError
    # go up. This wrapper records it. It stays separate from `unreadable` so a
    # model-engine read failure is never confused with a text-decode failure.
    unreadable_binary: list = []

    def read_bytes(path, max_bytes):
        try:
            return core.read_bytes(path, max_bytes)
        except Exception as exc:  # noqa -- the reason is recorded, not swallowed
            unreadable_binary.append((path, f"{type(exc).__name__}: {exc}"[:160]))
            entry = (_rel_of(path), type(exc).__name__)
            if entry not in open_seen:
                open_seen.add(entry)
                open_gaps.append(entry)
            return b""

    def _status_after_reading(name, before, ok_detail, unreadable_list=None, verb="decoded"):
        """Record `name`'s status, refusing to say `ok` about a file it could not read.

        🔴 THE EXIT CODE IS THE GATE; THE STATUS IS WHAT A HUMAN READS. Isolating
        the decode failure per file is only half the job -- an engine that then
        reports `ok` is claiming work it did not do, which is the same lie one
        layer up and survives any exit-code-only assertion.
        `tests/test_suppression_is_not_attacker_controlled.py` pins this, and it
        caught exactly this regression in the first version of the isolation.

        `unreadable_list` defaults to the TEXT accumulator (`unreadable`) so
        every existing call site is unchanged; the model engine passes
        `unreadable_binary` and `verb="opened"` instead -- a model file that
        could not be read failed to OPEN, not to decode (there is no decode
        step for raw bytes).
        """
        src = unreadable if unreadable_list is None else unreadable_list
        missed = src[before:]
        if not missed:
            return {"status": "ok", "detail": ok_detail}
        first = os.path.relpath(missed[0][0], target)
        return {"status": "error",
                "detail": (f"{len(missed)} file(s) could not be {verb} and were NOT "
                           f"scanned (first: {first}: {missed[0][1]}); "
                           f"the rest of the tree was scanned -- {ok_detail}")}

    all_findings = []
    engine_meta = {}
    semgrep_version = None

    def _run_text_engines(progress=True):
        nonlocal reading_for
        all_findings = []
        engine_meta = {}

        # -- secrets --------------------------------------------------------------
        secrets_raised = False
        if "secrets" in engines:
            if progress:
                _log(args.quiet, "  [secrets] scanning...")
            try:
                reading_for = "secrets"
                _unread_before = len(unreadable)
                secrets_jobs = _engine_jobs(args, secret_files)
                secrets_pool = None
                if secrets_jobs > 1:
                    def secrets_pool(pending, _jobs=secrets_jobs):
                        return pool.scan(
                            "secrets", pending, args.max_file_size,
                            _record_read_error, _jobs)
                if equal is not None:
                    equal._pool_scan = secrets_pool
                    fs = equal.scan(
                        "secrets", engine_secrets.scan, secret_files, read_text)
                    equal._pool_scan = None
                elif secrets_pool is not None:
                    fs, _digests = secrets_pool(secret_files)
                else:
                    fs = engine_secrets.scan(secret_files, read_text)
                all_findings.extend(fs)
                engine_meta["secrets"] = _status_after_reading(
                    "secrets", _unread_before,
                    f"{len(fs)} raw finding(s); provider patterns + entropy + base64-unwrap")
            except Exception as e:  # noqa
                secrets_raised = True
                engine_meta["secrets"] = {"status": "error", "detail": f"{e}"}
            finally:
                reading_for = None
        else:
            engine_meta["secrets"] = {"status": "disabled", "detail": "not selected"}

        # -- aisec ----------------------------------------------------------------
        aisec_raised = False
        if "aisec" in engines:
            if progress:
                _log(args.quiet, "  [aisec] scanning...")
            try:
                reading_for = "aisec"
                _unread_before = len(unreadable)
                trusted_allowlist_root = os.path.dirname(os.path.abspath(RULES_DIR))
                flag_allowlist_path = (
                    os.path.join(RULES_DIR, "aisec-flag-allowlist.json")
                    if os.path.realpath(target) == os.path.realpath(trusted_allowlist_root)
                    and trusted_allowlist_root != HERE    # installed: not PRAETOR's own tree
                    else None
                )

                def _aisec_scan(scan_files, reader):
                    return engine_aisec.scan(
                        scan_files, reader,
                        flag_allowlist_path=flag_allowlist_path,
                        flag_allowlist_root=trusted_allowlist_root,
                    )

                aisec_jobs = _engine_jobs(
                    args, aisec_files, force_one=bool(flag_allowlist_path))
                aisec_pool = None
                if aisec_jobs > 1:
                    def aisec_pool(pending, _jobs=aisec_jobs):
                        return pool.scan(
                            "aisec", pending, args.max_file_size,
                            _record_read_error, _jobs)
                if equal is not None and not flag_allowlist_path:
                    equal._pool_scan = aisec_pool
                    fs = equal.scan("aisec", _aisec_scan, aisec_files, read_text)
                    equal._pool_scan = None
                elif aisec_pool is not None:
                    fs, _digests = aisec_pool(aisec_files)
                else:
                    fs = _aisec_scan(aisec_files, read_text)
                all_findings.extend(fs)
                engine_meta["aisec"] = _status_after_reading(
                    "aisec", _unread_before,
                    f"{len(fs)} raw finding(s); injection/unicode/exfil/hooks/bypass")
            except Exception as e:  # noqa
                aisec_raised = True
                engine_meta["aisec"] = {"status": "error", "detail": f"{e}"}
            finally:
                reading_for = None
        else:
            engine_meta["aisec"] = {"status": "disabled", "detail": "not selected"}

        return all_findings, engine_meta, secrets_raised, aisec_raised

    def _run_sast_engine(progress=True):
        all_findings = []
        engine_meta = {}
        semgrep_version = None

        # -- sast (semgrep) -------------------------------------------------------
        sast_run_gaps = None
        coverage = None
        if "sast" in engines:
            sast_timeout = (
                args.semgrep_timeout
                if args.semgrep_timeout > 0
                else engine_sast._SEMGREP_TIMEOUT
            )
            # By content and not by name, and of every size: one that is too large for the
            # scan must be named, not dropped here.
            scripts = core.walk_files(
                target, skip_dirs=scan_skip_dirs, max_bytes=sys.maxsize,
                extra_excludes=args.exclude, mode="script")
            sast_deadline = engine_sast._monotonic() + sast_timeout
            try:
                coverage = engine_sast.language_coverage(
                    scan_files, BUNDLED_SEMGREP,
                    scripts=scripts,
                    target=target,
                    extra_configs=args.semgrep_config,
                    use_registry=not args.no_registry,
                    prefer=args.semgrep_runtime,
                    wsl_distro=args.wsl_distro,
                    timeout=sast_timeout,
                    deadline=sast_deadline,
                )
            except engine_sast.RulesetRuntimeUnavailable as e:
                coverage = None
                engine_meta["sast"] = {
                    "status": core.ENGINE_UNAVAILABLE,
                    "detail": str(e),
                }
            except engine_sast.RulesetEligibilityError as e:
                coverage = None
                engine_meta["sast"] = {"status": "error", "detail": str(e)}
            except Exception as e:  # noqa
                coverage = None
                engine_meta["sast"] = {
                    "status": "error",
                    "detail": f"could not derive SAST eligibility: {e}",
                }
            coverage_evidence = engine_sast.coverage_detail(coverage) if coverage else ""
            only_uncovered = bool(
                coverage and coverage["detected"] and not coverage["covered"]
            )
            if coverage:
                semgrep_version = coverage.get("runtime_version")
                if progress:
                    _log(args.quiet, "  [sast] running semgrep...")
                try:
                    res = engine_sast.run(
                        target, BUNDLED_SEMGREP,
                        use_registry=not args.no_registry,
                        extra_configs=args.semgrep_config,
                        prefer=args.semgrep_runtime, wsl_distro=args.wsl_distro,
                        excludes=args.exclude,
                        enumerated_code_files=coverage.get(
                            "expected_files", coverage["eligible_files"]),
                        eligible_paths=coverage.get("eligible_paths", ()),
                        scripts=coverage.get("scripts"),
                        unread=coverage.get("unread", ()),
                        filter_only=coverage.get("filter_only", ()),
                        # The SAME skip set the walker used. Passing it rather than
                        # letting the engine re-read the constant is what keeps the two
                        # components agreeing about scope under --no-default-skips.
                        skip_dirs=scan_skip_dirs,
                        honor_inline_ignores=bool(args.honor_inline_ignores),
                        # Coverage resolution and the scan share this one effective
                        # operator budget (CLI override, environment, or default).
                        timeout=sast_timeout,
                        deadline=sast_deadline,
                    )
                    all_findings.extend(res["findings"])
                    if "gaps" in res:
                        sast_run_gaps = list(res["gaps"])
                    semgrep_version = res.get("version") or semgrep_version
                    detail = f"{res['detail']} ({len(res['findings'])} finding(s)) via {res['runtime']}"
                    if coverage_evidence:
                        detail = f"{detail}; {coverage_evidence}"
                    if coverage.get("metadata_error"):
                        # Which files semgrep takes is not known, so a gap named from
                        # that is no measurement. The findings above stay.
                        engine_meta["sast"] = {"status": core.ENGINE_ERROR, "detail": detail}
                    elif only_uncovered and res["status"] == core.ENGINE_OK:
                        # Generic or path-filtered optional rules may add findings,
                        # but cannot establish language coverage. Keep the named gap.
                        engine_meta["sast"] = {
                            "status": core.ENGINE_NO_COVERAGE,
                            "detail": coverage_evidence,
                        }
                    else:
                        engine_meta["sast"] = {"status": res["status"], "detail": detail}
                    if coverage["eligible_files"] and "scanned_file_count" in res:
                        engine_meta["sast"]["scanned_file_count"] = res["scanned_file_count"]
                except Exception as e:  # noqa
                    sast_run_gaps = None
                    detail = f"{e}"
                    if coverage_evidence:
                        detail = f"{detail}; {coverage_evidence}"
                    engine_meta["sast"] = {"status": "error", "detail": detail}
            # Here and not where a text is made: each report and each message reads this one.
            engine_meta["sast"]["detail"] = engine_sast.hide_config_secrets(
                engine_meta["sast"]["detail"], args.semgrep_config)
        else:
            engine_meta["sast"] = {"status": "disabled", "detail": "not selected"}

        return all_findings, engine_meta, sast_run_gaps, coverage, semgrep_version

    beside = (
        getattr(args, "jobs", 0) != 1
        and "sast" in engines
        and ("secrets" in engines or "aisec" in engines)
    )
    if beside:
        if "secrets" in engines:
            _log(args.quiet, "  [secrets] scanning...")
        if "aisec" in engines:
            _log(args.quiet, "  [aisec] scanning...")
        _log(args.quiet, "  [sast] running semgrep...")
        helper_box = {"out": None, "exc": None}

        def _text_helper():
            try:
                helper_box["out"] = _run_text_engines(False)
            except BaseException as exc:
                helper_box["exc"] = exc

        helper = threading.Thread(target=_text_helper, daemon=True)
        helper.start()
        try:
            sast_out = _run_sast_engine(False)
        except BaseException:
            if pool is not None:
                pool.halt()
            raise
        _join(helper)
        if helper_box["exc"] is not None:
            raise helper_box["exc"]
        text_out = helper_box["out"]
    else:
        text_out = _run_text_engines(True)
        sast_out = _run_sast_engine(True)

    text_findings, text_meta, secrets_raised, aisec_raised = text_out
    sast_findings, sast_meta, sast_run_gaps, coverage, semgrep_version = sast_out
    all_findings.extend(text_findings)
    all_findings.extend(sast_findings)
    engine_meta.update(text_meta)
    engine_meta.update(sast_meta)

    # -- sca ------------------------------------------------------------------
    if "sca" in engines:
        _log(args.quiet, "  [sca] scanning dependencies...")
        try:
            res = engine_sca.run(target, backend=args.sca_backend, excludes=args.exclude)
            all_findings.extend(res["findings"])
            engine_meta["sca"] = {"status": res["status"],
                                  "detail": f"{res['detail']} ({len(res['findings'])} finding(s))"}
            # A manifest osv-scanner did not read is a file this scan did not cover.
            # Same list as a file PRAETOR cannot decode: named, not_read_in_full,
            # --fail-on exit 3, and --new-since treats old equal unread as exit 0.
            for path in res.get("unread") or ():
                if path not in seen_unreadable:
                    seen_unreadable.add(path)
                    why = ("folder-not-listed" if os.path.isdir(path) and not os.path.islink(path)
                           else "not read by osv-scanner")
                    unreadable.append((path, why))
        except Exception as e:  # noqa
            engine_meta["sca"] = {"status": "error", "detail": f"{e}"}
    else:
        engine_meta["sca"] = {"status": "disabled", "detail": "not selected"}

    # -- model ------------------------------------------------------------------
    # Pickle-opcode disassembly (pickletools.genops() only -- see engine_model.py's
    # own header for the never-execute argument). `not-applicable` mirrors how
    # `sca` reports "no dependency manifests": no model-shaped files existing in
    # the TARGET is a property of what was scanned, not something unmeasured --
    # see references/DESIGN-model-scanning.md §5.2, confirmed against
    # report.py's _STATUS_MARKS (ENGINE_NOT_APPLICABLE renders "[n/a]" and sits in
    # both GATE_TRUSTED_STATUSES and NON_MALFUNCTION_STATUSES).
    model_raised = False
    if "model" in engines:
        if not model_files:
            engine_meta["model"] = {"status": "not-applicable",
                                    "detail": "no model-shaped file (.pt/.pth/.ckpt/.pkl/.npy/"
                                              ".npz/.h5/.hdf5/.keras/.bin/.joblib/.dill/"
                                              ".safetensors) found in target"}
        else:
            _log(args.quiet, "  [model] scanning serialized-model files...")
            try:
                _unread_before = len(unreadable_binary)
                fs = engine_model.scan(model_files, read_bytes)
                all_findings.extend(fs)
                engine_meta["model"] = _status_after_reading(
                    "model", _unread_before,
                    f"{len(fs)} raw finding(s); pickle-opcode disassembly via pickletools.genops "
                    "(never pickle.load)",
                    unreadable_list=unreadable_binary, verb="opened")
            except Exception as e:  # noqa
                model_raised = True
                engine_meta["model"] = {"status": "error", "detail": f"{e}"}
    else:
        engine_meta["model"] = {"status": "disabled", "detail": "not selected"}

    # -- inline suppression ---------------------------------------------------
    # Count findings whose flagged line carries an in-source ignore marker
    # (# nosec / # nosemgrep / # praetor:ignore, and // variants). The scanned
    # tree writes those comments, so they filter a finding only when the
    # operator passed --honor-inline-ignores. Without that flag the finding
    # stays active. Filtered findings keep a stated reason -- never silently
    # dropped.
    # 🔴 DISCLOSE EVERY FILE THE WALKER REFUSED FOR SIZE. A breaker audit padded
    # a source file past --max-file-size and PRAETOR reported a complete, clean
    # scan over a live-shaped credential: the drop left no trace in the text
    # report, the JSON, or any stat, and one remaining small file kept the
    # whole-tree floor quiet. The cap stays; the silence does not.
    #
    # ⚠️ Reported at INFO, in the COVERAGE category, exactly like the other
    # coverage notes -- NOT raised to a gating severity. A repository with a
    # large asset has not done anything wrong, and a cap that failed builds
    # would be turned off, which is worse than one that reports. Gating on
    # reduced coverage is the operator's decision, and `--allow-degraded`
    # already exists for it.
    # 🔴 THERE ARE THREE WAYS THE WALKER DISCARDS A WHOLE FILE, and the first
    # version of this block disclosed one of them, on one of four walks. Two
    # independent audits demonstrated the same clean-looking scan over a
    # live-shaped credential through the two it missed.
    #
    # ⚠️ Reported at INFO in the COVERAGE category, exactly like the other
    # coverage notes -- NOT raised to a gating severity. A repository with a
    # large asset or a real binary has done nothing wrong, and a cap that failed
    # builds would be switched off, which is worse than one that reports.
    # Gating on reduced coverage is the operator's decision; --allow-degraded
    # and --fail-on INFO already exist for it.
    for key, rule_id, title, cap_text, remedy in (
        ("oversize", "file-too-large-skipped",
         "File(s) skipped: larger than the size cap",
         f"exceeded --max-file-size ({args.max_file_size} bytes)",
         "Raise --max-file-size, or scan the oversized files separately, if their content matters."),
        ("binary", "binary-file-skipped",
         "File(s) skipped: judged binary by the content sniff",
         "were judged binary (more than 30% control characters in the first 4 KB)",
         "If one of these is really text, re-encode it; the ratio that classified it is chosen by the scanned tree."),
        ("unstattable", "unstattable-file-skipped",
         "File(s) skipped: could not be measured",
         "could not be stat()ed",
         "Check permissions and path length, then re-run."),
    ):
        count = scope_stats.get(f"{key}_files", 0)
        if not count:
            continue
        examples = scope_stats.get(f"{key}_examples", [])
        shown = ", ".join(f"{rel} ({detail})" for rel, detail in examples[:5])
        more = f" (+{count - len(examples)} more not listed)" if count > len(examples) else ""
        all_findings.append(core.Finding(
            engine="praetor", rule_id=rule_id, title=title,
            severity=core.Severity.INFO, confidence=core.Confidence.HIGH,
            file=".", line=1, category="COVERAGE",
            description=(
                f"{count} file record(s) {cap_text} and were NOT scanned by any engine. "
                "Nothing was examined in them, so no finding from them can appear "
                "above -- and their absence is not evidence they are clean. "
                "⚠️ The walks overlap, so one file refused by two of them is counted "
                "twice; this is a count of REFUSALS, not of distinct files."
            ),
            snippet=f"{key}_refusals={count}; examples: {shown}{more}",
            fix=remedy,
        ))

    # 🔴 CROSS-FILE ANALYSIS, AND IT RUNS BEFORE THE SUPPRESSION PASSES ON
    # PURPOSE. Its findings are subject to the same filters as any other, and it
    # must not be able to smuggle a finding past them.
    #
    # ADD-ONLY: it constructs findings and touches nothing existing. A cross-file
    # pass that could suppress would have a whole-repository blast radius.
    if "aisec" in engines:
        def _payload_reason(value):
            """Reuse `aisec`'s OWN exfil table rather than a second rule list.

            Two tables describing "dangerous string" would drift, and the one in
            this file would be the one nobody remembered to update."""
            for rule_id, title, rx, *_rest in engine_aisec.EXFIL:
                if rx.search(value):
                    return f"matches `{rule_id}` ({title.lower()})"
            return None

        reading_for = "aisec"
        _cf_findings, _cf_note = crossfile.analyse(
            aisec_files, read_text, _payload_reason)
        reading_for = None
        all_findings.extend(_cf_findings)
        if _cf_note:
            all_findings.append(core.Finding(
                engine="aisec", rule_id="crossfile-cap-reached",
                title="Cross-file analysis did not cover every file",
                severity=core.Severity.INFO, confidence=core.Confidence.HIGH,
                file=".", line=1, category="COVERAGE",
                description=_cf_note + ". A payload split into a file beyond the "
                            "cap would not be joined to its use.",
                snippet=_cf_note,
                fix="Scan a narrower subtree, or raise crossfile.MAX_FILES.",
            ))

    # With --honor-inline-ignores, text of the target never filters a finding
    # in a file that holds a hidden line end, in a Python file whose coding
    # cookie names another encoding, or in a Python file whose `#!` line does
    # not name Python or PyPy.
    # A finding that no pass can filter by its text stays in the list, and
    # its file is not read for it. Each file is read one time here. A file
    # that cannot be read counts as one with a hidden line end. The full
    # list goes on as before.
    findings_for_passes = _findings_the_passes_may_filter(
        all_findings, target, read_text)
    marker_findings = _apply_inline_ignores(
        findings_for_passes, target, read_text,
        honor=bool(args.honor_inline_ignores))

    # Identities must be taken before the merge: interpret rewrites the survivor.
    ids = None
    if identities:
        cache = {}

        def read_raw(path):
            try:
                with core.open_regular(path) as fh:
                    return fh.read()
            except OSError:
                return None

        ids = [interpret.finding_identity(f, target, read_raw, cache)
               for f in all_findings]

    # -- interpretation -------------------------------------------------------
    _log(args.quiet, "  interpreting (dedup + rank + FP filter)...")
    result = interpret.interpret(all_findings)

    gaps = {}
    for name, status, _detail in core.engine_blind_spots(engine_meta):
        state = status or "?"
        named = []
        if name in ("secrets", "aisec"):
            if (name == "secrets" and secrets_raised) or (name == "aisec" and aisec_raised):
                named = [(None, "error")]
            else:
                named = list(decode_gaps.get(name) or [])
        elif name == "model":
            named = [(None, "error")] if model_raised else list(open_gaps)
        elif name == "sast":
            # No run, a raise after the scan, and no-coverage with an empty
            # run list, all become (None, state) from the None or empty path.
            if ((coverage and coverage.get("metadata_error"))
                    or sast_run_gaps is None):
                named = [(None, state)]
            else:
                named = list(sast_run_gaps)
        elif name == "sca":
            named = [(None, state)]
        if not named:
            named = [(None, state)]
        gaps[name] = named

    # Provenance: the caller's word first, then the target's own files, then
    # nothing. Absent keys mean "not known", never "not applicable".
    _prov = dict(core.git_provenance(target))
    if args.commit:
        _prov["commit"] = args.commit
    if args.repo:
        _prov["repo"] = args.repo
    _prov["provenance_source"] = (
        "caller" if (args.commit or args.repo)
        else ("target-git-files" if _prov else "none")
    )

    meta = {
        "target": target,
        "timestamp": report.now_iso(),
        "version": VERSION,
        # For a dashboard plotting findings against commits rather than against
        # wall-clock. `provenance_source` says WHERE this came from, because a
        # value read from the scanned tree is target-controlled and a value from
        # CI is not -- a consumer that treats them alike has lost that
        # distinction silently.
        "provenance": _prov,
        "duration_seconds": round(time.monotonic() - _scan_started, 3),
        "file_count": len(scan_files),
        # 🔴 WHAT THE WALKER REFUSED, reported rather than dropped. A reviewer can
        # now see "2 files read, 78 code files skipped in dist/" instead of a bare
        # zero-findings result that looks identical to a real clean scan.
        "scope": {
            "skipped_dirs": dict(sorted(scope_stats.get("skipped_dirs", {}).items())),
            "skipped_code_files": scope_stats.get("skipped_code_files", 0),
            "kept_code_files": scope_stats.get("kept_code_files", 0),
            # A file over --max-file-size used to leave no record at all, which
            # let padding a source file past the cap hide it from a scan that
            # then reported itself complete. The count is exact; the examples
            # are a bounded sample -- see core._consider_file.
            "oversize_files": scope_stats.get("oversize_files", 0),
            "oversize_examples": [
                {"file": rel, "bytes": size}
                for rel, size in scope_stats.get("oversize_examples", [])
            ],
            # The other two whole-file drop paths, reported for the same reason.
            # Counts are REFUSALS across four overlapping walks, not distinct
            # files -- an over-count errs toward disclosure.
            "binary_files": scope_stats.get("binary_files", 0),
            "binary_examples": [
                {"file": rel, "bytes": size}
                for rel, size in scope_stats.get("binary_examples", [])
            ],
            "unstattable_files": scope_stats.get("unstattable_files", 0),
            "unstattable_examples": [
                {"file": rel, "error": why}
                for rel, why in scope_stats.get("unstattable_examples", [])
            ],
            "max_file_size": args.max_file_size,
            # Read by the SARIF emitter so it cannot disagree with the gate.
            "walked_nothing": _walked_nothing,
            "default_skips_disabled": bool(args.no_default_skips) or compare_walk,
            # Files an engine asked for and could not decode. Reported so the
            # skip is never silent; see the unreadable floor below.
            "unreadable_files": len(unreadable),
            "unreadable_sample": [
                {"file": core.report_path(os.path.relpath(p, target)), "error": why}
                for p, why in unreadable[:5]
            ],
            # Same discipline, BINARY-flavored: model files the engine could not
            # open at all (permissions, a race with the walker). Kept as its own
            # field rather than merged into `unreadable_files` -- see
            # `unreadable_binary`'s own definition above for why the two
            # accumulators must never be confused with each other.
            "unreadable_binary_files": len(unreadable_binary),
            # Filled after TreeScan exists, from every source of a partial read.
            "not_read_in_full": {"count": 0, "files": []},
        },
        # None, not 0, when secrets did not run: "the engine read nothing" and
        # "the engine was not asked" are different facts, and reporting 0 for the
        # second is the same one-word-two-facts defect as `unavailable` was.
        "secret_file_count": (len(secret_files) if "secrets" in engines else None),
        "model_file_count": (len(model_files) if "model" in engines else None),
        "nul_text_file_count": len(nul_text_files),
        "engines": engine_meta,
        # Structured evidence of the Semgrep binary/image that established SAST
        # findings and coverage. None means SAST did not identify a runtime.
        "semgrep_version": semgrep_version,
        "min_severity": args.min_severity,
        # Always present, including when the count is 0. `honored` records
        # whether --honor-inline-ignores was given; `marker_findings` counts
        # raw findings (before de-duplication) whose flagged line carried a
        # marker, whether or not those markers were allowed to filter.
        "inline_ignores": {
            "honored": bool(args.honor_inline_ignores),
            "marker_findings": marker_findings,
        },
        "compare": None,
    }

    scan = TreeScan(
        result=result,
        raw_findings=all_findings,
        meta=meta,
        engine_meta=engine_meta,
        scope_stats=scope_stats,
        walked_nothing=_walked_nothing,
        file_count=len(scan_files),
        unreadable=unreadable,
        unreadable_binary=unreadable_binary,
        refused=refused,
        gaps=gaps,
        identities=ids,
    )
    paths, unnamed = _not_read_in_full(scan)
    scan.meta["scope"]["not_read_in_full"] = {
        "count": len(paths),
        "files": paths[:20],
    }
    scan.unnamed_gap = unnamed
    return scan


def _file_in_scan(scan, rel):
    target = os.path.abspath(scan.meta["target"])
    if os.path.isdir(target):
        return os.path.join(target, rel.replace("/", os.sep))
    return target


class _SameFiles:
    """Compare each pair of paths at most once in a run."""

    def __init__(self):
        self._seen = {}

    def __call__(self, left, right):
        key = (left, right)
        hit = self._seen.get(key)
        if hit is None:
            hit = core.same_regular_file(left, right)
            self._seen[key] = hit
        return hit


def _walk_refusals(target):
    """Relative paths the compare walk could not treat as ordinary entries.

    Links are not followed. Only `.git` is left out, at the top and below.
    A folder with a backslash in its name is listed and not entered. The
    test is on the name: a joined path holds `\\` on Windows even when no
    name does. A folder that cannot be listed is recorded too.
    """
    target = os.path.abspath(target)
    found = []
    if os.path.islink(target) or not os.path.isdir(target):
        return found

    def onerror(err):
        shown = core.unlistable_relpath(err, target)
        if not shown:
            return
        if shown == ".git" or shown.startswith(".git/"):
            return
        found.append((shown, "folder-not-listed"))

    for root, dirs, files in os.walk(target, followlinks=False, onerror=onerror):
        dirs[:] = [name for name in dirs if name != ".git"]
        kept = []
        for name in dirs:
            if "\\" in name:
                found.append((core.report_path(
                    os.path.relpath(os.path.join(root, name), target)),
                              "backslash-in-name"))
            else:
                kept.append(name)
        dirs[:] = kept
        for name in files:
            if "\\" in name:
                found.append((core.report_path(
                    os.path.relpath(os.path.join(root, name), target)),
                              "backslash-in-name"))
    return sorted(set(found))


def _new_refused(head, bases, same=None):
    """Sorted (path, kind) of head refusals that no base still holds unchanged."""
    same = same or core.same_regular_file
    found = []
    for path, kind in head.refused.items():
        old = False
        for base in bases or ():
            if base.refused.get(path) == kind:
                if same(_file_in_scan(head, path), _file_in_scan(base, path)):
                    old = True
                    break
        if not old:
            found.append((path, kind))
    return sorted(found)


def _named(paths, limit=20, count=None):
    return report.named(paths, limit=limit, count=count)


def _folder_or_link(path):
    if path == "":
        return "empty"
    # A trailing slash makes islink follow the target, so strip it first.
    trimmed = path.rstrip("/\\") or path
    if (os.path.islink(path) or os.path.islink(trimmed)
            or os.path.islink(os.path.abspath(trimmed))):
        return "link"
    if not os.path.isdir(path):
        return "missing"
    return ""


def _lies_inside(inner, outer):
    inner, outer = os.path.realpath(inner), os.path.realpath(outer)
    if inner == outer:
        return True
    try:
        return os.path.commonpath([inner, outer]) == outer
    except ValueError:
        return False


def _new_since_usage_error(args, target):
    if args.exclude:
        return "praetor: --new-since cannot be used with --exclude\n"
    if args.allow_degraded:
        return "praetor: --new-since cannot be used with --allow-degraded\n"
    if args.honor_inline_ignores:
        return "praetor: --new-since cannot be used with --honor-inline-ignores\n"
    why = _folder_or_link(args.target if args.target else target)
    if why == "link":
        return "praetor: --new-since needs a real folder as the target, not a link\n"
    if why:
        return "praetor: --new-since needs an existing folder as the target\n"
    for base in args.new_since:
        if base == "":
            return "praetor: --new-since was given an empty folder name\n"
        why = _folder_or_link(base)
        if why == "link":
            return f"praetor: --new-since base is a link: {base}\n"
        if why:
            return f"praetor: --new-since base is not an existing folder: {base}\n"
        if _lies_inside(base, target) or _lies_inside(target, base):
            return ("praetor: --new-since base and target must be separate folders; "
                    "one must not be the other or lie inside it\n")
    return ""


def _rel_unread(scan):
    target = scan.meta["target"]
    found = []
    seen = set()
    for path, _why in list(scan.unreadable) + list(scan.unreadable_binary):
        try:
            rel = core.report_path(os.path.relpath(path, target))
        except ValueError:
            rel = core.report_path(os.path.basename(path))
        if rel in seen:
            continue
        seen.add(rel)
        found.append(rel)
    return found


def _unread_is_old(head, bases, rel, unread_in_base, same):
    head_path = _file_in_scan(head, rel)
    for base, held in zip(bases, unread_in_base):
        if rel not in held:
            continue
        if same(head_path, _file_in_scan(base, rel)):
            return True
    return False


def _engine_blind_in_a_base(bases, name):
    for base in bases:
        blind = {n for n, _s, _d in core.engine_blind_spots(base.engine_meta)}
        if name not in blind:
            continue
        if any(path is None for path, _kind in (base.gaps.get(name) or ())):
            return True
    return False


def _file_changed_against_a_base(head, bases, rel, same):
    if not rel or rel == ".":
        return False
    head_path = _file_in_scan(head, rel)
    for base in bases:
        if not same(head_path, _file_in_scan(base, rel)):
            return True
    return False


def _gap_is_old(head, bases, path, kind, held, same):
    if path is None:
        return False
    for base, pairs in zip(bases, held):
        if (path, kind) in pairs and same(
                _file_in_scan(head, path), _file_in_scan(base, path)):
            return True
    return False


# These say that a file was not examined or that its examination stopped early.
_UNEXAMINED_RULES = (
    "mcp-manifest-unparsed",
    "model-scan-unrecognized-format",
    "model-scan-opcode-budget-exceeded",
    "model-scan-zip-bomb-guard-triggered",
)
# These are normal in lock files, data files and minified files.
_PARTIAL_READ_RULES = (
    "aisec-decode-budget-exceeded",
    "aisec-long-line-skip",
    "secrets-long-line-skip",
    "crossfile-cap-reached",
    "model-unknown-global-import-cap-exceeded",
    "model-scan-hdf5-heuristic-only",
)


def _as_rel_slash(path, target):
    """Relative path with '/' as separator, or None when there is no file name."""
    if path is None:
        return None
    text = str(path)
    if not text or text == ".":
        return None
    root = target if os.path.isdir(target) else (os.path.dirname(target) or target)
    if os.path.isabs(text):
        try:
            text = os.path.relpath(text, root)
        except ValueError:
            text = os.path.basename(text)
    return core.report_path(text) or None


def _not_read_in_full(scan):
    """Sorted distinct relative paths of the target that were not read in full.

    Sources: unreadable, unreadable_binary, every named gap, every refused path
    whose kind is not binary content, and the file of each partial-read or
    unexamined finding when that file is not ".". One path counts one time.
    A gap with path None is not a file; the second value is True when any such
    gap exists.
    """
    target = (scan.meta or {}).get("target") or ""
    found = set()
    unnamed = False

    def add(path):
        rel = _as_rel_slash(path, target)
        if rel:
            found.add(rel)

    for path, _why in list(scan.unreadable or ()) + list(scan.unreadable_binary or ()):
        add(path)
    for entries in (scan.gaps or {}).values():
        for path, _kind in entries or ():
            if path is None:
                unnamed = True
            else:
                add(path)
    for path, kind in (scan.refused or {}).items():
        if kind != "binary":
            add(path)
    rules = set(_PARTIAL_READ_RULES) | set(_UNEXAMINED_RULES)
    for finding in scan.raw_findings or ():
        if getattr(finding, "rule_id", "") not in rules:
            continue
        path = getattr(finding, "file", "") or ""
        if path and path != ".":
            add(path)
    # Distinct after the same slash form, so one file from two sources is one.
    return sorted(found), unnamed


def _emit_not_read_in_full(meta):
    block = ((meta.get("scope") or {}).get("not_read_in_full") or {})
    count = int(block.get("count") or 0)
    if count <= 0:
        return
    sys.stderr.write(report.printable(
        "praetor: NOT READ IN FULL -- %d file(s) in this tree, changed or not: %s"
        % (count, _named(block.get("files") or [], limit=3, count=count))) + "\n")


def _notes_for_rules(scan, rules):
    """(file, rule_id) from raw findings, so a filter cannot hide the note."""
    found = []
    seen = set()
    for finding in scan.raw_findings or ():
        rule = getattr(finding, "rule_id", "")
        if rule not in rules:
            continue
        path = finding.file or ""
        pair = (path, rule)
        if pair in seen:
            continue
        seen.add(pair)
        found.append(pair)
    return found


def _note_is_old(head, bases, path, rule, held, same):
    if not path or path == ".":
        for pairs in held:
            if (path, rule) in pairs:
                return True
        return False
    head_path = _file_in_scan(head, path)
    for base, pairs in zip(bases or (), held):
        if (path, rule) not in pairs:
            continue
        if same(head_path, _file_in_scan(base, path)):
            return True
    return False


def _split_notes(head, bases, rules, same):
    held = [set(_notes_for_rules(base, rules)) for base in (bases or ())]
    fresh, aged = [], []
    for path, rule in _notes_for_rules(head, rules):
        if _note_is_old(head, bases, path, rule, held, same):
            aged.append((path, rule))
        else:
            fresh.append((path, rule))
    return fresh, aged


def _split_gaps(head, bases, same):
    new_gaps, old_gaps = {}, {}
    for name in sorted(head.gaps):
        held = []
        for base in bases or ():
            held.append({(item[0], item[1]) for item in (base.gaps.get(name) or ())})
        fresh, aged = [], []
        seen = set()
        for path, kind in head.gaps.get(name) or ():
            pair = (path, kind)
            if pair in seen:
                continue
            seen.add(pair)
            if _gap_is_old(head, bases, path, kind, held, same):
                aged.append(pair)
            else:
                fresh.append(pair)
        if fresh:
            new_gaps[name] = fresh
        if aged:
            old_gaps[name] = aged
    return new_gaps, old_gaps


def _finding_rel(finding):
    return core.report_path(finding.file or "")


def _gone_rule_files(head, base):
    """(engine, rule_id, file) of base findings whose identity is gone from head."""
    head_idents = {ident for ident in (head.identities or []) if ident is not None}
    groups = interpret._groups(base.raw_findings)
    ids = interpret._id_map(base.raw_findings, base.identities or [])
    gone = set()
    for finding in base.result["active"]:
        members = interpret._members(finding, groups)
        member_ids = [ids.get(id(m)) for m in members]
        if not any(ident is not None and ident in head_idents for ident in member_ids):
            gone.add((finding.engine, finding.rule_id, _finding_rel(finding)))
    return gone


def _line_changed_new(head, bases, marks, extras):
    """True when a new finding is new because the bytes of its line changed."""
    gone_keys = set()
    for base in bases:
        gone_keys |= _gone_rule_files(head, base)
    if not gone_keys:
        return False
    active = head.result["active"]
    for finding, mark, extra in zip(active, marks, extras):
        if mark != "new" or extra:
            continue
        key = (finding.engine, finding.rule_id, _finding_rel(finding))
        if key in gone_keys:
            return True
    return False


def _manifest_rels(target, kind):
    hits = engine_sca._find_by_kind(target, {kind}, skip=engine_sca.OSV_SKIP_DIRS)
    return {engine_sca._rel_manifest(path, target) for path in hits}


def _folder_of(rel):
    rel = core.report_path(rel or "")
    if "/" not in rel:
        return ""
    return rel.rsplit("/", 1)[0]


def _packages_no_longer_checked(head, bases):
    """Unchecked manifests in a head folder whose readable base manifest is gone."""
    head_target = os.path.abspath(head.meta["target"])
    head_reads = _manifest_rels(head_target, "read")
    leftover_by_folder = {}
    for rel in _manifest_rels(head_target, "known"):
        leftover_by_folder.setdefault(_folder_of(rel), []).append(rel)
    found = []
    seen = set()
    for base in bases:
        base_target = os.path.abspath(base.meta["target"])
        for rel in _manifest_rels(base_target, "read"):
            if rel in head_reads:
                continue
            for leftover in leftover_by_folder.get(_folder_of(rel), ()):
                if leftover not in seen:
                    seen.add(leftover)
                    found.append(leftover)
    return sorted(found)


def _apply_new_since(head, bases, fail_on):
    same = _SameFiles()
    marks, extras, gone = interpret.mark_new(head, bases)
    active = head.result["active"]
    equal_counts = {}
    for finding, mark, extra in zip(active, marks, extras):
        if mark == "new":
            finding.baseline_state = "new"
        elif _file_changed_against_a_base(head, bases, finding.file, same):
            finding.baseline_state = "known-file-changed"
        else:
            finding.baseline_state = "known"
        if extra:
            equal_counts[id(finding)] = extra
    new_skipped = _new_refused(head, bases, same)
    # A name with a backslash is listed here so --new-since does not treat it
    # as the same file as the slash spelling. A folder that cannot be listed
    # is also never treated as old.
    seen_skip = set(new_skipped)
    for path, kind in _walk_refusals(head.meta["target"]):
        pair = (path, kind)
        if pair not in seen_skip:
            seen_skip.add(pair)
            new_skipped.append(pair)
    new_skipped = sorted(new_skipped)
    skipped_new = [{"file": path, "kind": kind} for path, kind in new_skipped]
    new_n = sum(1 for f in active if f.baseline_state == "new")
    known_n = sum(1 for f in active if f.baseline_state in ("known", "known-file-changed"))
    new_refused = {(item["file"], item["kind"]) for item in skipped_new}
    old_skipped = sorted(
        (path, kind) for path, kind in head.refused.items()
        if (path, kind) not in new_refused)
    unread_in_base = [set(_rel_unread(base)) for base in bases]
    head_unread = _rel_unread(head)
    new_unread = [rel for rel in head_unread
                  if not _unread_is_old(head, bases, rel, unread_in_base, same)]
    old_unread_files = [rel for rel in head_unread
                        if _unread_is_old(head, bases, rel, unread_in_base, same)]
    new_gaps, old_gaps = _split_gaps(head, bases, same)
    new_unexamined, old_unexamined = _split_notes(
        head, bases, _UNEXAMINED_RULES, same)
    # JSON skipped_new also names a new file that was not examined.
    seen_skip = {(item["file"], item["kind"]) for item in skipped_new}
    for path, rule in new_unexamined:
        pair = (path, rule)
        if pair not in seen_skip:
            seen_skip.add(pair)
            skipped_new.append({"file": path, "kind": rule})
    skipped_new = sorted(skipped_new, key=lambda item: (item["file"], item["kind"]))
    new_partial, _old_partial = _split_notes(
        head, bases, _PARTIAL_READ_RULES, same)
    names = set()
    for base in bases:
        for name, _s, _d in core.engine_blind_spots(base.engine_meta):
            names.add(name)
    blind_in_base = [name for name in sorted(names)
                     if _engine_blind_in_a_base(bases, name)]
    comparison = report.Comparison(
        equal_counts=equal_counts,
        gone=gone,
        new_gaps=new_gaps,
        old_gaps=old_gaps,
        new_skipped=list(new_skipped),
        old_skipped=old_skipped,
        new_unread=new_unread,
        old_unread=old_unread_files,
        blind_in_base=blind_in_base,
        fail_on=fail_on or "",
        new_unexamined=new_unexamined,
        old_unexamined=old_unexamined,
        new_partial=new_partial,
        line_changed_new=_line_changed_new(head, bases, marks, extras),
        packages_no_longer_checked=_packages_no_longer_checked(head, bases),
    )
    comparison.base_sca_error = any(
        ((base.engine_meta or {}).get("sca") or {}).get("status") == "error"
        for base in bases)
    old_unread = []
    for name in sorted(head.gaps):
        if _engine_excused(comparison, name):
            old_unread.extend(
                path for path, _kind in (comparison.old_gaps.get(name) or ())
                if path is not None)
    head.meta["compare"] = {
        "new": new_n,
        "known": known_n,
        "gone": gone,
        "old_unread_files": sorted(set(old_unread)),
        "skipped_new": skipped_new,
        "hidden": 0,
        "could_not_tell": False,
        "packages_no_longer_checked": list(
            comparison.packages_no_longer_checked or []),
        "base_engines": [
            {name: {"status": (info or {}).get("status"),
                    "detail": (info or {}).get("detail")}
             for name, info in (base.engine_meta or {}).items()}
            for base in bases
        ],
    }
    return comparison


def _engine_excused(comparison, name):
    return bool(comparison.old_gaps.get(name)) and not comparison.new_gaps.get(name)


def _compare_exit3_reasons(scan, comparison, gate_findings, fail_on):
    """Facts that make --new-since exit 3 with --fail-on. Built once for the gate and SARIF."""
    reasons = []
    named_pairs = set()
    named_paths = set()

    for name, status, detail in core.engine_blind_spots(scan.engine_meta):
        if not _engine_excused(comparison, name):
            old_gaps = comparison.old_gaps.get(name) or ()
            new_gaps = comparison.new_gaps.get(name) or ()
            # The detail names the first unread file of os.walk. That order
            # changes with the file system, so an old file can appear as the
            # cause when this engine also has a new unread file.
            name_new_files = (
                any(path is not None for path, _kind in old_gaps)
                and bool(new_gaps)
                and all(path is not None for path, _kind in new_gaps)
            )
            if name_new_files:
                n = len({path for path, _kind in new_gaps})
                line = (f"praetor: ENGINE BLIND -- {name} [{status}] did not measure "
                        f"the target, and the gap is not old: {n} new or changed "
                        f"file(s) were not read by this engine.")
            else:
                line = (f"praetor: ENGINE BLIND -- {name} [{status}] did not measure "
                        f"the target, and the gap is not old: {detail}")
            kinds = {kind for _path, kind in (scan.gaps.get(name) or ())}
            if name == "sast" and ("Timeout" in kinds or "timeout" in str(detail).lower()):
                line += " Raise PRAETOR_SEMGREP_TIMEOUT if the tree needs more time."
            fresh = []
            for path, kind in new_gaps:
                pair = (kind, path)
                if pair in named_pairs:
                    continue
                named_pairs.add(pair)
                if path is not None:
                    named_paths.add(path)
                fresh.append((path, kind))
            if fresh:
                line += " " + _named(report._gap_shown(name, path, kind)
                                     for path, kind in fresh)
            elif name_new_files:
                line += " They are named above."
            reasons.append(line)

    skipped = comparison.new_skipped
    if skipped:
        line = ("praetor: NEW OR CHANGED FILE WAS SKIPPED -- "
                + _named(f"{kind} {path}" for path, kind in skipped))
        if any(kind == "oversize" for _path, kind in skipped):
            line += " Raise --max-file-size to read a file skipped for size."
        if any(kind == "backslash-in-name" for _path, kind in skipped):
            line += (" The name cannot be compared; the file must be renamed.")
        reasons.append(line)

    unexamined = comparison.new_unexamined or []
    if unexamined:
        line = ("praetor: NEW FILE WAS NOT EXAMINED -- "
                + _named(dict.fromkeys(path for path, _rule in unexamined)))
        if any(rule == "mcp-manifest-unparsed" for _path, rule in unexamined):
            line += " Comments and last commas must go."
        reasons.append(line)

    if fail_on:
        threshold = core.Severity.parse(fail_on)
        new_at_level = [
            f for f in gate_findings
            if f.baseline_state == "new" and f.severity >= threshold
        ]
        sure_new = [f for f in new_at_level if f.engine not in comparison.blind_in_base]
        if new_at_level and not sure_new:
            reasons.append(
                "praetor: CANNOT TELL IF THEY ARE NEW -- every new finding at or "
                f"above {fail_on} is from an engine that was blind in a base.")
    else:
        new_at_level = []
        sure_new = []

    if (scan.scope_stats.get("skipped_code_files", 0) > 0
            and scan.scope_stats.get("kept_code_files", 0) == 0):
        reasons.append(
            "praetor: NO CODE WAS EXAMINED -- every source file in this target "
            "is inside a skipped directory, so --fail-on has no basis to pass.")

    new_unread = [path for path in comparison.new_unread if path not in named_paths]
    if new_unread:
        reasons.append(
            "praetor: NEW UNREADABLE FILE -- " + _named(new_unread))

    excused = any(_engine_excused(comparison, name)
                  for name, _s, _d in core.engine_blind_spots(scan.engine_meta))
    if not core.engines_that_measured(scan.engine_meta) and not excused:
        reasons.append(
            "praetor: NOTHING WAS MEASURED -- no engine examined this target, so "
            "--fail-on has no basis to pass.")

    if getattr(comparison, "base_sca_error", False):
        reasons.append(
            "praetor: ENGINE BLIND -- sca [error] did not measure a base, so "
            "the compare cannot tell whether a finding is new.")

    return reasons, sure_new


def _exit_new_since(args, target, scan, comparison, gate_findings, nothing_examined,
                    reasons=None, sure_new=None):
    """Exit code for --new-since with --fail-on. First matching row wins."""
    if nothing_examined:
        _emit_nothing_examined(target, args)
        return 3

    if reasons is None or sure_new is None:
        reasons, sure_new = _compare_exit3_reasons(
            scan, comparison, gate_findings, args.fail_on)

    for line in reasons:
        sys.stderr.write(report.printable(line) + "\n")

    partial = comparison.new_partial or []
    if partial:
        sys.stderr.write(report.printable(
            "praetor: READ ONLY IN PART -- "
            + _named(dict.fromkeys(path for path, _rule in partial))) + "\n")

    if sure_new:
        sys.stderr.write(report.printable(
            "praetor: NEW FINDING -- " + _named(f.file for f in sure_new)) + "\n")
        return 1
    if reasons:
        return 3
    return 0


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.only_new_script:
        path = os.path.abspath(only_new_script_path())
        if not os.path.isfile(path):
            sys.stderr.write("praetor: this install does not hold the only-new script\n")
            return 2
        sys.stdout.write(path + "\n")
        return 0
    run_started = time.monotonic()

    target = os.path.abspath(args.target)
    if args.new_since:
        usage = _new_since_usage_error(args, target)
        if usage:
            sys.stderr.write(usage)
            return 2
    elif not os.path.exists(target):
        sys.stderr.write(f"praetor: target not found: {target}\n")
        return 2

    engines = ALL_ENGINES if args.engines.strip().lower() == "all" else \
        [e.strip().lower() for e in args.engines.split(",") if e.strip()]
    for e in engines:
        if e not in ALL_ENGINES:
            sys.stderr.write(f"praetor: unknown engine '{e}' (valid: {', '.join(ALL_ENGINES)})\n")
            return 2
    # An empty selection is not a scan. `--engines ""` used to parse to [], leave
    # every engine `disabled` -- a gate-TRUSTED status -- and exit 0 on a tree
    # containing a live credential. A typo was rejected here; the empty string
    # sailed through, so `--engines "$ENGINES"` with the variable unset was a
    # silent false clean. This is the diagnostic; the guarantee is the
    # measured-engine floor in the exit-code block below.
    if not engines:
        sys.stderr.write(
            f"praetor: --engines selected nothing (valid: {', '.join(ALL_ENGINES)}, or 'all').\n"
            "  An empty selection scans nothing and is never a clean result. If a CI "
            "variable expanded to empty here, that is the bug.\n"
        )
        return 2

    # The SAME shape as `--engines ""`, one flag over, and it survived the fix
    # that was written to close the class. `--exclude ""` compiles to
    # `re.compile("")`, which matches every path, so the walker returns zero
    # files, every engine is handed an empty list, every engine returns without
    # raising, and every engine reports `ok` -- a MEASURED status. Measured
    # 2026-08-13 on a tree holding a live-shaped key: control `Files (text): 1`
    # / exit 1; with `--exclude ""` `Files (text): 0` / exit 0.
    # ⇒ Found by an independent reader AFTER this file's author had written a
    # comment claiming the class was closed. See the file-count floor below,
    # which is the guarantee; this is only the diagnostic.
    if any(pattern == "" for pattern in (args.exclude or [])):
        sys.stderr.write(
            "praetor: --exclude was given an empty pattern, which matches every path.\n"
            "  That excludes the entire tree and scans nothing, which is never a clean "
            "result. If a CI variable expanded to empty here, that is the bug.\n"
        )
        return 2
    if args.jobs < 0 or args.jobs > 64:
        sys.stderr.write(
            "praetor: --jobs must be between 0 and 64\n")
        return 2
    _log(args.quiet, f"praetor {VERSION}: scanning {target}")

    trees = [target]
    if args.new_since:
        trees.extend(os.path.abspath(base) for base in args.new_since)
    pool = _ScanPool(trees, args.jobs)
    equal = _EqualFiles() if args.new_since else None
    base_scans = []
    comparison = None
    try:
        if args.new_since:
            for base in args.new_since:
                base_scans.append(_scan_tree(
                    os.path.abspath(base), args, engines, identities=True,
                    equal=equal, pool=pool))
            scan = _scan_tree(
                target, args, engines, identities=True, equal=equal, pool=pool)
            comparison = _apply_new_since(scan, base_scans, args.fail_on)
            scan.meta["duration_seconds"] = round(time.monotonic() - run_started, 3)
        else:
            scan = _scan_tree(target, args, engines, pool=pool)
        return _main_after_scan(
            args, target, engines, scan, comparison, run_started)
    finally:
        pool.close()


def _main_after_scan(args, target, engines, scan, comparison, run_started):
    """The rest of main, after the trees are scanned. Pool close stays in main."""
    result = scan.result
    meta = scan.meta
    engine_meta = scan.engine_meta
    scope_stats = scan.scope_stats
    _walked_nothing = scan.walked_nothing
    file_count = scan.file_count
    unreadable = scan.unreadable
    unreadable_binary = scan.unreadable_binary

    # 🔴 What the GATE judges, captured BEFORE --min-severity edits the list.
    # --min-severity is a DISPLAY filter and --fail-on is a GATE, and they were
    # reading the same mutated list, so the display filter silently narrowed the
    # gate: `--min-severity CRITICAL --fail-on HIGH` removed every HIGH finding
    # from result["active"] and then found nothing at/above HIGH -- exit 0 on a
    # target with a live HIGH-severity leaked credential, with both flags doing
    # exactly what their help text says. Reproduced before this line existed.
    #
    # `--fail-on HIGH` means "fail if a HIGH exists", not "fail if a HIGH
    # survived the reporting threshold". Only findings the interpreter FILTERED
    # (false positives, suppressed with a stated reason) stay out of the gate --
    # that exclusion is auditable; this one was invisible.
    gate_findings = list(result["active"])

    # min-severity filtering (moves below-threshold active findings out of the active list)
    min_sev = core.Severity.parse(args.min_severity)
    hidden = 0
    if min_sev > core.Severity.INFO:
        keep, dropped = [], 0
        for f in result["active"]:
            if f.severity >= min_sev:
                keep.append(f)
            else:
                dropped += 1
        hidden = dropped
        result["active"] = keep
        result["total_active"] = len(keep)
        result["summary"] = {s.label: 0 for s in core.Severity}
        for f in keep:
            result["summary"][f.severity.label] += 1
    compare_reasons = None
    compare_sure_new = None
    if comparison is not None:
        comparison.hidden = hidden
        meta["compare"]["hidden"] = hidden
        # SARIF is written before the exit code, so the compare facts are
        # recorded here and read by both.
        self_discovered = any(
            getattr(f, "engine", "") in _SELF_DISCOVERING_ENGINES for f in gate_findings
        )
        nothing_for_compare = scan.walked_nothing and not self_discovered
        compare_reasons, compare_sure_new = _compare_exit3_reasons(
            scan, comparison, gate_findings, args.fail_on or "")
        meta["compare"]["could_not_tell"] = bool(
            nothing_for_compare or compare_reasons)

    # -- output ---------------------------------------------------------------
    text = report.render_text(
        result, meta, comparison=comparison, unnamed_gap=scan.unnamed_gap)
    js = report.render_json(result, meta)
    # `meta` is what render_json embeds; SARIF needs the same facts plus the
    # schema version, so it is read back out of the rendered document rather
    # than rebuilt -- two constructions of the same thing drift.
    # SARIF keeps the 5.3 scope keys: not_read_in_full is a JSON report key.
    sarif_meta = dict(meta, schema_version=report.SCHEMA_VERSION)
    sarif_scope = dict(sarif_meta.get("scope") or {})
    sarif_scope.pop("not_read_in_full", None)
    sarif_meta["scope"] = sarif_scope
    sarif_doc = sarif.render_sarif(result, sarif_meta)

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        # Concurrent scans sharing one --out use last-writer-wins semantics;
        # each artifact is nevertheless published atomically, so readers see
        # only a complete prior or complete new report, never a torn write.
        _atomic_write_text(os.path.join(args.out, "praetor-report.txt"), text)
        _atomic_write_text(os.path.join(args.out, "praetor-report.json"), js)
        _atomic_write_text(os.path.join(args.out, "praetor-report.sarif"), sarif_doc)
        _log(args.quiet, f"  reports written to {args.out}")

    # A console that cannot show a character must not cost the whole report.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.format in ("text", "both"):
        print(text)
    if args.format in ("json", "both"):
        print(js)
    if args.format == "sarif":
        print(sarif_doc)

    if args.new_since:
        _emit_not_read_in_full(meta)

    # -- exit code ------------------------------------------------------------
    # 🔴 "NOTHING WAS EXAMINED" MUST MEAN NOTHING, NOT NO TEXT FILE. This
    # condition was `not scan_files`, the TEXT walk alone. That was survivable
    # only because the floor sat after the findings check and a model-only scan
    # never reached it; moving the floor above `has_findings` exposed the
    # narrowness immediately, as two model-engine tests going red.
    #
    # A target holding one `.pkl` and no text file has been measured -- by the
    # model engine, over its own walk. Reporting "0 files were opened" there
    # would be false, and it would fail a legitimate scan. Every list an engine
    # actually reads is counted here, so adding a sixth engine with its own walk
    # means adding it to this line, and nothing else enforces that.
    # 🔴 "NOTHING WAS EXAMINED" MUST MEAN NOTHING, AND TWO ENGINES DO NOT USE
    # THESE LISTS AT ALL. `sast` is handed the target DIRECTORY and semgrep does
    # its own discovery; `sca` reads manifests it finds itself. Neither honours
    # --max-file-size or --exclude.
    #
    # An audit measured the consequence of leaving them out: a target with a
    # real `shell=True` and an `eval()` in it, scanned with `--engines sast
    # --fail-on LOW --max-file-size 1`, returned exit 1 before this block moved
    # and exit 3 after -- while the report above printed the same two real
    # findings, and stderr said "0 files were opened, so --fail-on has no basis
    # to pass." Both codes are non-zero so no gate was disarmed, but 1 means
    # "act on this finding" and 3 means "the environment was broken", and the
    # scan had measured the tree perfectly well.
    #
    # ⚠️ SAFE BECAUSE A SELF-DISCOVERING ENGINE THAT COULD NOT RUN IS CAUGHT
    # ELSEWHERE. An unavailable semgrep is a blind spot and `blind` returns 3 on
    # its own; this term only says that a walk finding no files is not evidence
    # about a scan those walks never fed.
    walked_nothing = _walked_nothing
    # 🔴 A FINDING, NOT A MEMBERSHIP TEST. The first version of this line read
    # `not (_SELF_DISCOVERING_ENGINES & set(engines))`, and `ALL_ENGINES` contains
    # both of them -- so the intersection was non-empty in EVERY DEFAULT SCAN and
    # `nothing_examined` was constant False. The floor, both `return 3` sites and
    # the diagnostic were unreachable by default. An audit measured it: a single
    # file holding a live-shaped AWS secret key, scanned with `--max-file-size 1
    # --fail-on HIGH`, went from exit 3 with "NOTHING WAS EXAMINED" to exit 0 with
    # no output at all.
    #
    # It failed for the exact reason `core.engines_that_measured` warns about in
    # its own docstring: an engine's PRESENCE, like its `ok` status, is a trust
    # token and not a measurement. `sca` reporting `not-applicable` disarmed the
    # floor while examining nothing.
    #
    # ⇒ A finding FROM one of those engines is evidence they examined something.
    # It cannot be satisfied by a silence, which is the property the floor needs.
    #
    # ⚠️ ERRS TOWARD 3, deliberately. An engine that examined the tree and found
    # nothing is indistinguishable here from one that examined nothing -- so a
    # scan whose walks opened ZERO files still reports "did not complete safely
    # enough to pass", which is true of the text engines regardless.
    self_discovered = any(
        getattr(f, "engine", "") in _SELF_DISCOVERING_ENGINES for f in gate_findings
    )
    nothing_examined = walked_nothing and not self_discovered

    # 🔴 The gate reads engine STATUS, not just findings. An engine that errored
    # or was unavailable produced zero findings for a reason that has nothing to
    # do with the target being clean -- and before 2026-08-12 this block consulted
    # result["active"] alone, so a scan whose SAST engine died returned exit 0,
    # byte-identical to a fully-measured clean run. The information already
    # existed in engine_meta and reached the report; it never reached the
    # decision. Found by an independent reader of this file, not by its author.
    if args.new_since and args.fail_on:
        return _exit_new_since(
            args, target, scan, comparison, gate_findings, nothing_examined,
            reasons=compare_reasons, sure_new=compare_sure_new)

    if args.fail_on:
        threshold = core.Severity.parse(args.fail_on)
        has_findings = any(f.severity >= threshold for f in gate_findings)
        # F40: blind-spot detection used to run only AFTER the findings check
        # returned, so a real finding sitting next to a blind engine printed
        # exit 1 with no stderr trace that anything else was also unmeasured --
        # even though meta.engines in the JSON report carried the truth the
        # whole time. Computed and printed here, BEFORE either return, so the
        # diagnostic always appears when something is blind. The exit code is
        # unchanged either way: 1 still outranks 3 (test_real_findings_outrank_
        # degradation asserts this is deliberate), this only fixes what a human
        # reading stderr can see.
        blind = core.engine_blind_spots(engine_meta)
        if blind and not args.allow_degraded:
            sys.stderr.write(
                "praetor: SCAN DEGRADED -- --fail-on cannot pass a scan that was not "
                "fully measured.\n"
            )
            for name, status, detail in blind:
                sys.stderr.write(report.printable(f"  [{status}] {name}: {detail}") + "\n")
            if has_findings:
                sys.stderr.write(
                    "  A real finding was also reported above -- that verdict stands "
                    "(exit 1), but other engines were blind and may be hiding more.\n"
                )
            else:
                sys.stderr.write(
                    "  A zero from an engine that did not run is not a clean result. "
                    "Re-run once the engine is available, or pass --allow-degraded to "
                    "gate on findings alone.\n"
                )
        # 🔴 THE ZERO-FILES FLOOR OUTRANKS `has_findings`, and ONLY it does.
        # "1 outranks 3" is the documented rule everywhere else in this block,
        # because a real finding is the more actionable signal. That reasoning
        # needs a real finding, and when the walker opened ZERO files no finding
        # can be about the target's content -- only about the coverage failure
        # itself.
        #
        # It became reachable when the oversized-file disclosure was added: a
        # byte cap below every file now emits a COVERAGE note, `--fail-on INFO`
        # saw a finding, and exit 3 ("nothing was examined") silently became
        # exit 1 ("a finding exists"). Both are non-zero, so no gate was
        # disarmed -- but 3 names the cause and 1 hides it behind a note about
        # the cause. The more specific diagnosis wins.
        if nothing_examined and not args.allow_degraded:
            _emit_nothing_examined(target, args)
            return 3
        if has_findings:
            return 1
        if blind and not args.allow_degraded:
            return 3
        # 🔴 THE ONLY TERM IN THIS BLOCK THAT IS A MEASUREMENT RATHER THAN A
        # STATUS WORD. An engine handed an empty file list returns without
        # raising and reports `ok` -- so "an engine measured" was itself just
        # another trust token, and `--exclude ""` walked straight through the
        # floor written one commit earlier to close exactly this class:
        #   control                 -> Files (text): 1, exit 1 (live key found)
        #   --exclude ""            -> Files (text): 0, exit 0
        #   --max-file-size 1       -> Files (text): 0, exit 0
        # `len(scan_files)` cannot be satisfied by a silence, so it catches the
        # routes that empty the tree ENTIRELY -- an empty exclude regex, a byte
        # cap below every file, an empty directory.
        #
        # 🔴 IT CATCHES EXACTLY-ZERO AND NOTHING ELSE, AND ONE FILE DEFEATS IT.
        # An earlier version of this comment claimed it covered "every route that
        # empties the tree ... including routes nobody has thought of yet." That
        # was false when written -- the third false safety claim in this area, all
        # by the author of the fix. Measured on unmutated HEAD, all four engines:
        #   credential in vendor/, nothing else       -> exit 3   (floor fires)
        #   same tree + ONE README.md at the root     -> exit 0   file_count=1
        #   same credential at the top level          -> exit 1
        # `core.DEFAULT_SKIP_DIRS` is 36 directory names the walker will not enter,
        # and THE SCANNED TREE CHOOSES ITS OWN DIRECTORY NAMES. So hiding code in a
        # directory called `vendor` and leaving one unrelated file at the root
        # satisfies this floor completely.
        # ⇒ This is a floor against a scan that measured NOTHING. It is NOT a
        # guarantee that anything meaningful was measured, and it must never be
        # described as one. The skip-list evasion is tracked separately; it is
        # older than this floor and is not closed by it.
        # Checked BEFORE the measured-engine floor because zero files examined
        # is the root cause and the more actionable diagnosis.
        # Reached only in a run WITHOUT --fail-on; the gated path checks the same
        # condition above, before `has_findings`. One emitter, called from both,
        # so the two paths cannot drift into saying different things.
        if nothing_examined and not args.allow_degraded:
            _emit_nothing_examined(target, args)
            return 3
        # 🔴 THE SCOPE FLOOR. The floor above catches a tree emptied ENTIRELY and
        # nothing else -- "one file defeats it" is stated in its own comment, and
        # that is precisely how this defect survived. Measured on a real npm
        # tarball 2026-08-22: 81 files, `dist/` pruned by DEFAULT_SKIP_DIRS, the
        # two files left at the root were `README.md` and `package.json`, and
        # `--fail-on HIGH` returned 0. Re-run with the directory renamed: 80 files
        # read, 10 findings. The clean result was an artefact of the skip list.
        #
        # The predicate is NOT a ratio. Measured across real trees, a ratio cannot
        # separate the two cases: this repository itself skips 3,721 files and
        # keeps 174 -- a 21x ratio that is entirely healthy, because `target/` and
        # `.git/` hold no source. The npm tarball skipped 78 and kept 2. What
        # actually distinguishes them is whether ANY CODE WAS READ:
        #
        #     this repo    kept_code=93   skipped_code=0     -> measured
        #     docker-zulip kept_code=19   skipped_code=0     -> measured
        #     npm tarball  kept_code=0    skipped_code=78    -> NOT measured
        #
        # ⚠️ FAIL-SAFE DIRECTION: an extension missing from core.CODE_EXTS makes a
        # tree look LESS measured, so an unclassified language degrades toward
        # "we did not read code", never toward a clean pass. That is why the set
        # is narrow and why `.json` and `.md` are deliberately absent from it.
        if (scope_stats.get("skipped_code_files", 0) > 0
                and scope_stats.get("kept_code_files", 0) == 0
                and not args.allow_degraded):
            skipped = scope_stats.get("skipped_dirs", {})
            worst = ", ".join(
                f"{d}/ ({n} files)"
                for d, n in sorted(skipped.items(), key=lambda kv: -kv[1])[:4]
            )
            sys.stderr.write(
                "praetor: NO CODE WAS EXAMINED -- every source file in this target "
                "is inside a skipped directory, so --fail-on has no basis to pass.\n"
            )
            sys.stderr.write(
                f"  target: {target}\n"
                f"  files read: {file_count}, of which code: 0\n"
                f"  code files skipped: {scope_stats.get('skipped_code_files', 0)}\n"
                f"  skipped directories: {worst or '(none)'}\n"
            )
            sys.stderr.write(
                "  If this is a DISTRIBUTED artifact (an unpacked npm tarball, a "
                "released bundle), dist/ is the shipped code and not build output: "
                "re-run with --no-default-skips. Pass --allow-degraded to gate on "
                "findings alone.\n"
            )
            return 3
        # 🔴 A BACKSTOP, NOT THE PRIMARY ENFORCEMENT -- stated plainly so nobody
        # mistakes which line is load-bearing.
        #
        # The primary enforcement is `_status_after_reading`, which refuses to
        # report `ok` for an engine that could not decode/open a file; the
        # existing degraded path then returns 3. All three engines that read
        # bytes off disk (secrets/aisec via `read_text`+`unreadable`, model via
        # `read_bytes`+`unreadable_binary`) are wrapped, so on today's code this
        # block is unreachable.
        #
        # It is kept because that wrapping is an ENUMERATION -- three call
        # sites, by hand, across TWO accumulators -- and this repository's whole
        # history is enumerations missing their next member (this block itself
        # grew from "two call sites" to "three, across two accumulators" when
        # `model` was added; the same fate awaits whichever engine comes after
        # it). A future engine that calls `read_text`/`read_bytes` without the
        # wrapper, or introduces a THIRD accumulator nobody adds here, would
        # otherwise reach the gate reporting `ok`. This catches it.
        # ⚠️ It cannot catch an engine that opens files WITHOUT `read_text`/
        # `read_bytes`; that route bypasses the recording entirely and nothing
        # here sees it.
        if (unreadable or unreadable_binary) and not args.allow_degraded:
            total_unreadable = len(unreadable) + len(unreadable_binary)
            sys.stderr.write(
                f"praetor: {total_unreadable} FILE(S) COULD NOT BE READ -- they were "
                "selected for scanning and no engine could decode/open them, so this "
                "scan did not cover its whole target.\n"
            )
            for path, why in (unreadable + unreadable_binary)[:5]:
                sys.stderr.write(
                    report.printable(f"  {os.path.relpath(path, target)}: {why}") + "\n")
            if total_unreadable > 5:
                sys.stderr.write(f"  ... and {total_unreadable - 5} more\n")
            sys.stderr.write(
                "  An undecodable/unopenable file is a BLIND SPOT, not a clean file. "
                "A person who knows the files can exclude them with --exclude or use "
                "--allow-degraded, and an agent must not do it alone.\n"
            )
            return 3
        # 🔴 A whole-scan floor, not a per-engine one. Reached only when every
        # engine holds an individually TRUSTED status and none of them looked at
        # anything -- `disabled` and `not-applicable` are trustworthy silences,
        # and a scan made entirely of trustworthy silences is not a measured
        # scan. Checked AFTER the degraded path so that case keeps its own
        # diagnosis. Keyed on the property, not on `--engines ""`, the spelling
        # that demonstrated it, so any future route to this state fails too.
        if not core.engines_that_measured(engine_meta) and not args.allow_degraded:
            sys.stderr.write(
                "praetor: NOTHING WAS MEASURED -- no engine examined this target, so "
                "--fail-on has no basis to pass.\n"
            )
            for name in sorted(engine_meta or {}):
                info = engine_meta[name] or {}
                sys.stderr.write(report.printable(
                    f"  [{info.get('status', '?')}] {name}: {info.get('detail', '')}") + "\n")
            sys.stderr.write(
                "  Every engine's silence was individually trustworthy and none of "
                "them ran. That is not a clean result.\n"
            )
            return 3
    elif not args.allow_degraded:
        # Report-only means findings do not choose the exit code. It does not mean
        # an enabled engine that launched and broke can be reported as a successful
        # run: `praetor . && deploy` must stop on that malfunction. Do NOT reuse
        # engine_blind_spots here -- an unavailable runtime is the deliberate normal
        # Windows carve-out in core.NON_MALFUNCTION_STATUSES and stays visible in
        # the report without forcing every report-only scan non-zero.
        broken = core.engine_malfunctions(engine_meta)
        if broken:
            sys.stderr.write("praetor: ENGINE MALFUNCTION -- the scan did not complete.\n")
            for name, status, detail in broken:
                sys.stderr.write(report.printable(f"  [{status}] {name}: {detail}") + "\n")
            sys.stderr.write(
                "  This is a report-only run, not permission to treat a broken engine "
                "as a successful scan. Re-run after repair, or pass --allow-degraded "
                "to knowingly accept the blind spot.\n"
            )
            return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
    except Exception:
        # Exit 1 means a completed scan found active findings.  Preserve the
        # traceback and reserve 2 for an entry-point failure that wrote no report.
        traceback.print_exc()
        sys.exit(2)
