"""
PRAETOR core: shared data model, severity model, and a safe file walker.

This module has ZERO third-party dependencies (Python 3.10+ standard library only)
so it runs anywhere Python does and stays fully auditable. Nothing here executes,
imports, or evaluates the code being scanned -- PRAETOR is a static analyzer.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Iterable, Optional

# --------------------------------------------------------------------------- #
# Severity model
# --------------------------------------------------------------------------- #


class Severity(IntEnum):
    """Ordered so that higher == more dangerous. Sorting is descending."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, value: str) -> "Severity":
        v = (value or "").strip().upper()
        aliases = {
            "ERROR": cls.HIGH,          # semgrep ERROR
            "WARNING": cls.MEDIUM,      # semgrep WARNING
            "INFO": cls.INFO,           # semgrep INFO
            "MODERATE": cls.MEDIUM,     # npm audit
            "IMPORTANT": cls.HIGH,
            "SEVERE": cls.HIGH,
            "NONE": cls.INFO,
            "UNKNOWN": cls.LOW,
        }
        if v in cls.__members__:
            return cls[v]
        return aliases.get(v, cls.MEDIUM)


class Confidence(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2

    @property
    def label(self) -> str:
        return self.name


# --------------------------------------------------------------------------- #
# Engine status model
# --------------------------------------------------------------------------- #
#
# 🔴 An engine that could not measure must never be indistinguishable from an
# engine that measured and found nothing. Every consumer that turns a scan into
# a DECISION -- `--fail-on`, a CI gate, a human reading the report -- reads
# these seven words, so they are defined once, here, and nowhere else.
#
#   ok               the engine ran to completion. Its zero means something.
#   not-applicable   nothing of this kind exists in the TARGET (no dependency
#                    manifests to audit). A property of what was scanned. There
#                    was nothing to measure, so nothing is unmeasured.
#   no-coverage      code exists, but no pinned rules cover its language. The
#                    named gap is trustworthy and non-blocking, but is NOT PASS.
#   disabled         the OPERATOR excluded this engine (`--engines`). Their
#                    choice, made knowingly; not a surprise blind spot.
#   unavailable      the ENVIRONMENT could not run this engine (no semgrep
#                    runtime, no SCA backend). 🔴 A BLIND SPOT.
#   error            the engine launched and failed. 🔴 A BLIND SPOT.
#   partial-parse    SAST-specific: semgrep ran, and every error it reported
#                    was PartialParsing -- some source could not be parsed.
#                    🔴 STILL A BLIND SPOT, deliberately, even though most of
#                    the file measured cleanly: the SCANNED TREE chooses this
#                    status (a missing bracket is enough), unlike `unavailable`,
#                    which the environment chooses. Only the `detail` string is
#                    more specific than `error` -- the exit code and text mark
#                    are identical to `error` everywhere. See
#                    engine_sast._classify_scan_errors.
#
# ⚠️ `unavailable` and `not-applicable` were ONE word until 2026-08-12, and the
# ambiguity is why this matters: "no dependency manifests in this repo" and
# "semgrep is not installed on this box" are opposite facts, and collapsing them
# forces a gate to choose between failing every manifest-free repo and going
# blind whenever a runtime is missing. The engines already know which case they
# are in; they now say so.
#
# ⚠️ A CONSUMER MATCHING ON THIS LIST BY NAME MUST TREAT AN UNRECOGNISED WORD
# -- including `partial-parse` if it predates a consumer's own update -- AS A
# BLIND SPOT, never as a pass. `partial-parse` shipped after SCHEMA_VERSION 3.0
# (report.py); see references/SCHEMA.md before keying on the exact
# status set.

ENGINE_OK = "ok"
ENGINE_NOT_APPLICABLE = "not-applicable"
ENGINE_NO_COVERAGE = "no-coverage"
ENGINE_DISABLED = "disabled"
ENGINE_UNAVAILABLE = "unavailable"
ENGINE_ERROR = "error"
#: An engine ran and produced findings, but semgrep's own error list contained
#: ONLY PartialParsing entries -- some source could not be parsed, the rest was.
#: Distinct from ENGINE_ERROR deliberately: Timeout, OutOfMemory,
#: StackOverflow and FixpointTimeout all report the SAME `level: warn` as
#: PartialParsing -- an EMPIRICAL fact about real semgrep output, confirmed
#: by two independent audits running actual semgrep 1.175.0, not something
#: semgrep's semgrep_output_v1.py interface file states (its ErrorType class
#: names the type constructors; which ones get which severity is
#: semgrep-core's own runtime decision). So filtering on level alone cannot
#: tell "some source didn't parse" from "the engine effectively saw nothing"
#: -- and an earlier attempt that filtered on level was proven exploitable:
#: deleting one bracket from a file can make PartialParsing's own span
#: swallow a block containing a real vulnerability, so "most of the file
#: parsed" is not a safety argument
#: against an adversarial target. This status is classified on error_type ONLY
#: (see engine_sast._classify_scan_errors), never on level, and ANY non-
#: PartialParsing type in the same errors list forces ENGINE_ERROR instead --
#: see NON_MALFUNCTION_STATUSES and GATE_TRUSTED_STATUSES below for why that
#: distinction still cannot silently pass a gated scan.
ENGINE_PARTIAL_PARSE = "partial-parse"

_GAP = r"SAST: (?:NO COVERAGE|PATH FILTER GAP) \([a-z0-9+#.-]+\)"
_GAP_PHRASE = re.compile(_GAP)
_GAP_SUFFIX = re.compile(rf"{_GAP}(?:[,;] {_GAP})*\Z")


def sast_gap_details(detail: str) -> list:
    """Return named SAST gaps only when the detail uses the stable grammar.

    A PATH FILTER GAP is no reason to trust or to distrust the status. It says that some
    rules of one source did not see the real paths of the scripts that were scanned as
    copies.
    """
    text = str(detail or "")
    suffix_match = _GAP_SUFFIX.search(text)
    if not suffix_match:
        return []
    if suffix_match.start() and text[suffix_match.start() - 2:suffix_match.start()] != "; ":
        return []
    return _GAP_PHRASE.findall(suffix_match.group(0))


def sast_no_coverage_details(detail: str) -> list:
    """The named gaps of languages that no rule covers. `no-coverage` needs one."""
    return [gap for gap in sast_gap_details(detail) if gap.startswith("SAST: NO COVERAGE ")]


def _status_is_trusted(info: dict, engine_name: str = "") -> bool:
    status = (info or {}).get("status", "")
    if status not in GATE_TRUSTED_STATUSES:
        return False
    if status == ENGINE_NO_COVERAGE:
        return (engine_name == "sast"
                and bool(sast_no_coverage_details((info or {}).get("detail", ""))))
    return True

#: Statuses under which an engine's silence is TRUSTWORTHY input to a gate.
#: 🔴 Deliberately an allowlist. Any status word not named here -- including one
#: added by a future engine and never considered here -- is treated as a blind
#: spot. Unproven ⇒ assume unmeasured, exactly as an unproven finding is KEPT.
GATE_TRUSTED_STATUSES = frozenset({
    ENGINE_OK, ENGINE_NOT_APPLICABLE, ENGINE_NO_COVERAGE, ENGINE_DISABLED,
})


#: Statuses that do not mean the scanner itself malfunctioned. This is a separate
#: allowlist from GATE_TRUSTED_STATUSES because report-only runs answer a different
#: question from findings gates: an unavailable runtime is ordinary on Windows and
#: stays visible as [BLIND], but a launched engine returning error must never let a
#: report-only `praetor . && deploy` pass. Unknown statuses fail closed here too.
#:
#: ENGINE_UNAVAILABLE is deliberately the exception. A missing Semgrep runtime is
#: a normal environment fact; failing every report-only run would earn a `|| true`
#: and erase the signal. Under --fail-on it remains a blind spot and blocks.
#:
#: 🔴 ENGINE_PARTIAL_PARSE DOES NOT JOIN IT, AND THIS WAS TRIED AND REVERTED.
#: The two look analogous -- both non-`ok`, both "the engine mostly worked" --
#: but they differ in exactly the dimension this file's own run_tool()
#: docstring names as load-bearing: WHO CHOOSES THE STATUS. `unavailable` is
#: an environment fact; the SCANNED TREE cannot make semgrep absent from the
#: host. `partial-parse` is chosen BY the scanned tree -- a file crafted so
#: one bracket is missing decides, on its own, whether SAST reports itself as
#: having malfunctioned. Adding it here was proven exploitable by an
#: independent audit that ran real semgrep end to end: a file built exactly
#: like the one described in ENGINE_PARTIAL_PARSE's own comment above (a
#: PartialParsing span swallowing an `eval(x)`) returned exit 0 in
#: report-only mode with this membership, reviving the identical class the
#: error_type classifier exists to close. `partial-parse` is therefore a
#: full malfunction here, exactly like `error` -- the new status still earns
#: a more honest word in meta.engines[*].status and a more specific `detail`,
#: but never a softer EXIT CODE or a softer TEXT MARK than `error` gets. See
#: report._STATUS_MARKS: it has no entry for ENGINE_PARTIAL_PARSE,
#: deliberately, so it falls through to the same "[BLIND]" default an
#: unrecognised status gets.
NON_MALFUNCTION_STATUSES = frozenset({
    ENGINE_OK, ENGINE_NOT_APPLICABLE, ENGINE_NO_COVERAGE, ENGINE_DISABLED,
    ENGINE_UNAVAILABLE,
})


#: What `ToolFinder.env` decides, in upper case: Windows ignores the case of a name.
#: A caller of `run_tool` cannot set these.
_FINDER_VARIABLES = frozenset({
    "PATH", "PYTHONPATH", "PYTHONSAFEPATH", "NODE_OPTIONS", "NODE_PATH",
    "NODEFAULTCURRENTDIRECTORYINEXEPATH"})


class ToolFinder:
    """Locate the external tools PRAETOR starts, never inside the scan target.

    🔴 THE TARGET MUST NOT BE ABLE TO SUPPLY THE PROGRAM THAT SCANS IT. A PATH
    entry that is empty, `.` or relative means "wherever the operator is
    standing", and on Windows the current directory is searched even with a clean
    PATH. An operator who runs PRAETOR from inside a hostile tree then starts that
    tree's `osv-scanner`, `semgrep` or `npm.cmd`. Reproduced on Linux with a
    planted script for all three PATH spellings.

    The rule, for one target:
      * the path that is started must be absolute. A directory below the current
        one is fine when PATH names it absolutely: the operator chose it;
      * it must not lie inside the target, as written or with symlinks resolved.
        This refuses an ACTIVATED VIRTUAL ENVIRONMENT INSIDE THE SCANNED PROJECT
        too, on purpose: nothing distinguishes the operator's `.venv` from one
        that was committed to the tree.
    A refused copy does not end the search, or a planted file could switch an
    engine off. `refused` records it so that a report never says "not installed".

    When the target is a single file, its directory counts as the target: the tree
    around that file is no more trusted than the file.

    Finding the program is one half. The other half is what the program then loads
    by itself: see `env` for its search paths and `workdir` for its working directory.

    KNOWN GAPS, each of which needs a setting or a link that the operator made:
      * only the two ends of a symlink chain are checked, so a link that enters the
        target and leaves it again passes;
      * `env` checks the directories in PATH and PYTHONPATH, not the files in them;
      * other variables that name code by an ABSOLUTE path inside the target are
        passed on, for example LD_PRELOAD, LD_LIBRARY_PATH and PYTHONHOME;
      * PRAETOR's own Python reads PYTHONPATH at start-up, before this code runs: an
        entry that is empty, relative or in the target can load the target's
        sitecustomize.py. Unset PYTHONPATH, or start with `python -I`;
      * the tool's own user-level configuration (for npm, pip or docker)
        is the operator's and is read as it is.
    Not covered at all: a target that another process changes during the scan, and
    what a tool does with the data it reads from the target.
    """

    def __init__(self, target: str = ""):
        if target and os.path.isfile(target):
            target = os.path.dirname(os.path.abspath(target))
        self.target = target
        self.refused: dict = {}

    def _refusal(self, path: str) -> str:
        # abspath() changes everything the current directory or, on Windows, the
        # current drive takes part in: `x`, `./x`, `C:x` and `\x`.
        if os.path.abspath(path) != os.path.normpath(path):
            return ("was found through the current directory, not through an absolute "
                    "PATH entry")
        if self.target:
            root = os.path.normcase(os.path.realpath(self.target))
            for node in (path, os.path.realpath(path)):
                while True:
                    try:
                        # samefile sees through case, short names and links.
                        if (os.path.normcase(node) == root
                                or os.path.samefile(node, self.target)):
                            return "lies inside the scan target"
                    except OSError:
                        pass
                    parent = os.path.dirname(node)
                    if parent == node:
                        break
                    node = parent
        return ""

    def refuses(self, name: str, path: str) -> bool:
        """Whether `path` may NOT be started as `name`. A refusal is recorded.

        For a path that a tool names itself, such as the engine of semgrep: a
        trusted launcher can still point at a program inside the target.
        """
        why = self._refusal(path)
        if why:
            self.refused[name] = f"REFUSED {name} at {path}: it {why}"
        return bool(why)

    def find(self, name: str) -> Optional[str]:
        """The absolute path of tool `name`, or None. See `refused` for why."""
        hit = shutil.which(name)
        if not hit:
            return None
        if not self.refuses(name, hit):
            return hit
        # Walk PATH here rather than ask which() again: on Windows it can answer
        # with the current directory every time, whatever path it is given.
        exts = [""]
        if sys.platform == "win32":
            exts = [e for e in (os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD")
                    .split(os.pathsep) if e]
        for entry in os.environ.get("PATH", "").split(os.pathsep):
            for ext in exts:
                path = os.path.join(entry, name + ext)
                if (os.path.isfile(path) and os.access(path, os.X_OK)
                        and not self._refusal(path)):
                    return path
        return None

    def env(self) -> dict:
        """The environment for a tool: its search paths hold only what `find` accepts.

        The tool does lookups of its own. `npm` is `#!/usr/bin/env node`, semgrep and
        pip-audit are Python programs, and an entry in PATH or PYTHONPATH that leads
        into the target supplies the `node` or the module they load. An all-refused
        PATH becomes a path that holds nothing; an EMPTY one would mean the current
        directory.

        NODE_OPTIONS and NODE_PATH are dropped whole. A package manager's run command
        can point them at a file of the project (`--require <project>/x.cjs`), and
        only `npm audit` would read them. PYTHONSAFEPATH stops `python -m x` from
        importing from the working directory (Python 3.11 and later).
        """
        env = dict(os.environ)
        for name in ("PATH", "PYTHONPATH"):
            if not env.get(name):
                continue
            kept = []
            for entry in env[name].split(os.pathsep):
                # Windows accepts "C:\Program Files\x" with its quotes in PATH.
                bare = (entry.replace('"', "")
                        if name == "PATH" and sys.platform == "win32" else entry)
                if not self._refusal(bare):
                    kept.append(entry)
            if kept or name == "PATH":
                env[name] = os.pathsep.join(kept) or os.devnull
            else:
                del env[name]
        for name in ("NODE_OPTIONS", "NODE_PATH"):
            env.pop(name, None)
        env["PYTHONSAFEPATH"] = "1"
        # Windows: cmd.exe looks in the current directory first unless this is set,
        # and npm.cmd starts a bare `node`. Other systems ignore it.
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
        return env

    @contextlib.contextmanager
    def workdir(self):
        """A new, empty, private directory for a tool to run in; removed afterwards.

        🔴 NEVER THE TARGET, AND NEVER WHERE THE OPERATOR STANDS, because that is
        usually the target. Tools load code and configuration from their working
        directory: `python -m pip` imports a `pip` package from it, npm reads the
        project settings, and an empty PATH or PYTHONPATH entry means it. All were reproduced.

        A NEW directory and not a fixed one such as `/`, because "empty" is the
        property that holds for every target: a scan of `/` has no outside. The
        directory is made in the system's temporary directory. When that lies in the
        target (a scan of `/tmp`), it is made in another one, so that a tool which
        searches the parent directories does not reach the target either. When no
        candidate lies outside (a scan of `/`), it is still new, empty and private,
        but its parents belong to the target. If none can be made, this raises, and
        the engine reports that.
        """
        path = ""
        for base in (tempfile.gettempdir(), "/var/tmp", "/tmp", os.path.expanduser("~")):
            if self._refusal(base):
                continue
            try:
                path = tempfile.mkdtemp(prefix="praetor-", dir=base)
                break
            except OSError:
                continue
        path = path or tempfile.mkdtemp(prefix="praetor-")
        try:
            yield path
        finally:
            # A read-only directory cannot be emptied. `dirs` also names links to
            # directories, and chmod would follow one out of here.
            for folder, dirs, _ in os.walk(path):
                for sub in (os.path.join(folder, d) for d in dirs):
                    if not os.path.islink(sub):
                        with contextlib.suppress(OSError):
                            os.chmod(sub, 0o700)
            shutil.rmtree(path, ignore_errors=True)

    def disclose(self, detail: str) -> str:
        """`detail` with every refusal added, whether or not another copy ran."""
        if not self.refused:
            return detail
        return "; ".join([detail, *self.refused.values()]) + (
            " (PRAETOR does not start a tool from the target or through a relative "
            "path, and no option overrides this: install the tool outside the target "
            "and name its directory on PATH as an absolute entry)")


def run_tool(cmd: list, timeout: int, tools: Optional[ToolFinder] = None,
             cwd: Optional[str] = None, env: Optional[dict] = None):
    """Run an external ANALYSIS tool and capture its output as text.

    `cmd[0]` must be an absolute path from `ToolFinder.find`: a bare name would be
    looked up again, by the system and by its rules. Pass that finder as `tools`: it
    supplies the environment and the working directory. Without it no target is
    known, so only what depends on the current directory is refused.

    The tool does NOT run in the caller's directory, so every path in `cmd` must be
    absolute. Pass `cwd` only for a directory from `ToolFinder.workdir` that needs
    files in it before the tool starts. `env` ADDS variables, such as a tool's own
    switches, to the environment of the finder. It does not replace that environment:
    a copy of `os.environ` would bring the unfiltered search paths back, so any name
    that `ToolFinder.env` decides is refused.

    🔴 THE SCANNED TREE MUST NOT BE ABLE TO DECIDE WHETHER AN ENGINE REPORTS.

    Every engine used to call `subprocess.run(..., text=True)` with no `encoding`.
    `text=True` alone decodes with the LOCALE codec -- cp1252 on a default Windows
    install -- and cp1252 leaves five bytes undefined (0x81 0x8D 0x8F 0x90 0x9D).
    Semgrep and osv-scanner embed SNIPPETS AND PATHS FROM THE TARGET in their
    JSON, so those bytes arrive from the tree being scanned.

    U+201D, the right double quotation mark, is `E2 80 9D`. A single typographic
    quote -- in a docstring, a README, anything pasted from a word processor --
    was therefore enough to make the output undecodable. (Its mirror U+201C is
    `E2 80 9C`, and 0x9C *is* defined in cp1252, so the left quote was harmless
    and the right one was not. Nothing about that is discoverable from a stack
    trace.)

    The failure mode is worse than an exception, because it is not one at the
    call site: the decode happens on subprocess's READER THREAD, so `run` returns
    normally with **`stdout=None`** and prints an unhandled-thread traceback to
    stderr. The engine's next statement was `r.stdout.strip()`, outside its own
    try block, and the AttributeError surfaced as `'NoneType' object has no
    attribute 'strip'` -- naming nothing that could lead a reader here.

    Net effect: any tree could disable PRAETOR's SAST engine at will, and before
    the exit-code gate landed, a disabled engine returned exit 0. Measured, not
    theorised -- it took down this repo's own self-scan, and the same decode
    error hit the tooling used to diagnose it.

    Decoding is UTF-8 with `errors="replace"`: a tool's output is diagnostic
    text, and a mojibake snippet in one finding is strictly better than losing
    every finding in the run. Reads nothing from the target itself.
    """
    if not os.path.isabs(cmd[0]):
        raise ValueError(f"refusing to start {cmd[0]!r}: not an absolute path")
    if _FINDER_VARIABLES.intersection(name.upper() for name in env or ()):
        raise ValueError("refusing an environment that replaces the tool search paths")
    tools = tools or ToolFinder()
    with contextlib.nullcontext(cwd) if cwd else tools.workdir() as where:
        # The operator's temporary directory can lie in the target, and a tool can
        # leave files in it. This one is private and is removed.
        full_env = {**tools.env(), **(env or {}),
                    "TMPDIR": where, "TEMP": where, "TMP": where}
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=where,
            env=full_env,
        )


def engine_blind_spots(engine_meta: dict) -> list:
    """Engines whose verdict a gate MUST NOT read as 'clean'.

    Returns [(name, status, detail), ...] sorted by engine name, empty when the
    scan was fully measured. `engine_meta` is the per-engine block PRAETOR puts
    in its report payload under "engines".
    """
    blind = []
    for name in sorted(engine_meta or {}):
        info = engine_meta[name] or {}
        status = info.get("status", "")
        if not _status_is_trusted(info, name):
            blind.append((name, status or "?", info.get("detail", "")))
    return blind


def engine_malfunctions(engine_meta: dict) -> list:
    """Engines whose execution broke, independent of a findings gate.

    Returns sorted ``(name, status, detail)`` triples. An engine unavailable on
    this host is deliberately not a malfunction in a report-only run; an error or
    an unrecognised future status is. The latter fails closed because no caller has
    established that a new status is safe to treat as a completed scan.
    """
    broken = []
    for name in sorted(engine_meta or {}):
        info = engine_meta[name] or {}
        status = info.get("status", "")
        if (status not in NON_MALFUNCTION_STATUSES
                or (status == ENGINE_NO_COVERAGE
                    and (name != "sast"
                         or not sast_no_coverage_details(info.get("detail", ""))))):
            broken.append((name, status or "?", info.get("detail", "")))
    return broken


#: Statuses under which an engine actually LOOKED at the target.
#: 🔴 Strictly narrower than GATE_TRUSTED_STATUSES, and the gap is the point.
#: `disabled` and `not-applicable` are trustworthy silences -- but they are
#: silences. An engine can be trusted without having measured anything.
ENGINE_MEASURED_STATUSES = frozenset({ENGINE_OK})


def engines_that_measured(engine_meta: dict) -> list:
    """Engines that actually examined the target, sorted by name.

    🔴 GATE_TRUSTED_STATUSES ANSWERS A PER-ENGINE QUESTION AND THE GATE ALSO
    NEEDS A WHOLE-SCAN ONE.

    "Can I trust this engine's silence?" is answered correctly for each engine
    on its own. "Did anything actually look at this target?" has no per-engine
    answer at all, and nothing was asking it -- so a scan in which EVERY engine
    was individually trustworthy and NONE of them ran was a clean bill of health.

    Reached by `--engines ""`, which parses to the empty list: every engine
    becomes `disabled`, every one of them gate-trusted, and a tree containing a
    live credential exits 0 under `--fail-on INFO`. A CI line reading
    `--engines "$ENGINES"` with the variable unset is a total silent false clean.
    Measured; an *invalid* engine name was correctly rejected with exit 2, so the
    typo was caught and the empty string was not.

    🔴 WHAT THIS DOES **NOT** COVER, corrected 2026-08-13 after an independent
    reader falsified the claim that used to stand here.

    This function reads a STATUS WORD. It does not observe any work. An engine
    handed an empty file list returns without raising and is recorded `ok`, so
    `engines_that_measured` reports it as having measured -- and a scan that
    opened zero files passes this floor with every engine "measuring":

        praetor <tree with a live key> --fail-on INFO               -> exit 1
        praetor <same tree> --fail-on INFO --exclude ""             -> exit 0
        praetor <same tree> --fail-on INFO --max-file-size 1        -> exit 0

    The previous docstring asserted the opposite -- that this was "keyed on the
    whole-scan property" so "any future route fails the same way". It was written
    by the author of the fix, in the same commit, and was false when written: the
    next route was one flag over. ⇒ **`ok` is not a measurement, it is the
    absence of an exception.** The real whole-scan guarantee is the file-count
    floor in `praetor.py`, which keys on `len(scan_files)` -- a count of things
    actually opened, which no silence can satisfy.

    ⇒ Keep this function for the diagnosis it genuinely gives ("every engine's
    silence was individually trustworthy and none ran", i.e. the `--engines ""`
    family). Do not extend anything to depend on it as proof that work happened.
    """
    return [name for name in sorted(engine_meta or {})
            if ((engine_meta[name] or {}).get("status", "") in ENGINE_MEASURED_STATUSES
                and _status_is_trusted(engine_meta[name] or {}, name))]


# --------------------------------------------------------------------------- #
# Finding
# --------------------------------------------------------------------------- #


def report_path(path: str) -> str:
    """A path of this operating system, written as a report name.

    `/` separates folders. On Linux a backslash is a character of the name
    and stays. On Windows `os.sep` is the backslash, so it becomes `/`.
    """
    return (path or "").replace(os.sep, "/")


def file_identity(path: str) -> str:
    """A path as part of a dedup key. `a.py` and `a.PY` are two files, except on Windows."""
    return report_path(os.path.normcase(path or ""))


@dataclass
class Finding:
    """A single normalized security finding, engine-agnostic."""

    engine: str                       # sast | secrets | sca | aisec
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    file: str = ""                    # path relative to scan target
    line: int = 0
    end_line: int = 0
    category: str = ""                # e.g. INJECTION, SECRET, VULN_DEP, PROMPT_INJECTION
    description: str = ""
    snippet: str = ""                 # ALREADY redacted for secrets before it reaches here
    fix: str = ""
    cwe: str = ""                     # e.g. "CWE-89"
    owasp: str = ""                   # e.g. "A03:2021 Injection" or "LLM01: Prompt Injection"
    references: list = field(default_factory=list)
    # dedup / correlation
    corroborated_by: list = field(default_factory=list)
    # How SPECIFIC the rule that produced this finding is, as a tie-break when a
    # merge collapses two findings that describe the same token at the same spot.
    # Higher wins. 0 = "no opinion", which is every engine that does not set it.
    #
    # 🔴 This exists because a broad rule silently ATE a narrower one. `openai-key`
    # (`sk-`) and `anthropic-key` (`sk-ant-`) both match an Anthropic key, produce
    # the identical SECRET dedup key, and tied on every other sort term -- so the
    # survivor was decided by list order, and the operator was told to revoke the
    # key "in the OpenAI dashboard". They visit the wrong vendor and the live key
    # is never rotated. A scanner that finds a real leak and routes the human away
    # from it is worse than one that missed it.
    specificity: int = 0
    # false-positive handling (set by the interpretation layer)
    filtered: bool = False
    filter_reason: str = ""
    # a stable per-finding key used to merge duplicates across engines
    dedup_key: str = ""
    # 🔴 A SECOND IDENTITY, AND THE TWO ARE NOT INTERCHANGEABLE.
    #
    # `dedup_key` answers "are these the same finding IN THIS SCAN?" and includes
    # the LINE, which is correct: two hits on different lines of one file are two
    # findings.
    #
    # `fingerprint` answers "is this the same finding as one in a PREVIOUS scan?"
    # and must NOT include the line, because inserting a line at the top of a
    # file moves every finding below it. Measured on this very dataclass: the
    # identical finding at line 10 and line 11 produced two different
    # `dedup_key`s. A dashboard keyed on that reports a wall of false "new
    # findings" on any commit that adds an import.
    #
    # This is the same class as the KB-anchor defect this repository hit the same
    # week: a prepend invalidates every anchor below it.
    fingerprint: str = ""
    # "" without --new-since and for every filtered finding. With the option:
    # new, known, or known-file-changed.
    baseline_state: str = ""

    def __post_init__(self):
        # Compare first, mask last: two packages whose names look like tokens are two.
        if self.category == "VULNERABLE_DEPENDENCY":
            self.compute_dedup_key()
        # Redact provider-shaped credentials at the shared Finding boundary so
        # every engine receives the same report-safety guarantee. This covers
        # only formats known to the secrets provider table; unknown formats may
        # still require a future provider rule.
        self.snippet = redact_finding_snippet(self.snippet)
        # These two can quote the target: a server name, a rule message.
        self.title = mask_text(self.title)
        self.description = mask_text(self.description)

    def compute_dedup_key(self) -> str:
        """
        Collapse findings that describe the SAME issue at the SAME place, while
        preserving genuinely distinct ones. The identity basis is category-aware:

          * VULNERABLE_DEPENDENCY -> (file, package@version, advisory-id): every
            distinct CVE/GHSA stays separate; never merged just for sharing a pkg.
          * SECRET               -> (file, line, token-signature): the same leaked
            token flagged by multiple engines at one spot merges.
          * everything else (SAST/aisec) -> (file, line, normalized-CWE): the same
            weakness on the same line, however phrased or whichever engine found
            it (bundled rule vs registry vs aisec), merges and corroborates.
        """
        norm_file = file_identity(self.file)
        if self.category == "VULNERABLE_DEPENDENCY":
            basis = f"{norm_file}|dep|{self.snippet}|{self.rule_id}"
        elif self.category == "SECRET":
            sig = re.sub(r"\s+", "", (self.snippet or self.title))[:60].lower()
            basis = f"{norm_file}|{self.line}|secret|{sig}"
        else:
            cwe = (self.cwe or "").split(":")[0].strip().upper()
            disc = cwe if cwe else self.rule_id.split(".")[-1].lower()
            basis = f"{norm_file}|{self.line}|{disc}"
        self.dedup_key = hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]
        return self.dedup_key

    def compute_fingerprint(self, nth: int = 0) -> str:
        """Identity that survives the finding MOVING within its file.

        This value is for tracking and for display. A gate that must fail only
        on new findings uses `--new-since`, not this fingerprint.

        Consumed by anything that compares one scan to another: a dashboard
        answering "is this finding new, or the one we saw last week?", a triage
        record that must stay attached to its finding.

        DELIBERATELY EXCLUDES THE LINE NUMBER. That is the whole point -- see the
        note on the `fingerprint` field. It also excludes severity and confidence,
        which a rule change can move without the underlying issue changing.

        The basis is (rule, file, normalised snippet). The snippet is already
        REDACTED by the time it gets here -- `__post_init__` redacts at the Finding
        boundary, before this can run. What still shows in a snippet (LIMITS.md) is
        in the fingerprint too, as a hash.

        ⚠️ TWO IDENTICAL LINES IN ONE FILE SHARE A FINGERPRINT. That is accepted,
        not overlooked: without a line there is nothing to tell them apart, and a
        consumer that needs to should group by fingerprint and count. SARIF's own
        `partialFingerprints` has the same property for the same reason.
        """
        norm_file = report_path(self.file).lower()
        norm_snip = re.sub(r"\s+", " ", (self.snippet or "")).strip().lower()[:200]
        basis = f"{self.rule_id}|{norm_file}|{norm_snip}" + (f"|{nth}" if nth else "")
        self.fingerprint = hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]
        return self.fingerprint

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["confidence"] = self.confidence.label
        return d


# --------------------------------------------------------------------------- #
# Line numbering -- ONE definition, used everywhere
# --------------------------------------------------------------------------- #


def split_lines(text: str) -> list:
    r"""
    Split `text` into lines the way EVERY OTHER TOOL DOES: on `\n` only.

    🔴 THIS IS A SECURITY BOUNDARY, NOT A STYLE CHOICE. Use this instead of
    `str.splitlines()` anywhere a line number is produced from, or resolved
    against, scanned text.

    Python's `str.splitlines()` also breaks on `\v`, `\f`, `\x1c`-`\x1e`, `\x85`,
    `U+2028` and `U+2029`. Nothing else in the toolchain agrees with it --
    Semgrep, `grep -n`, `sed -n`, git, GitHub and every editor count `\n`. So a
    line number that came from one definition and is resolved against the other
    silently points at a DIFFERENT line, and the disagreement is triggered by a
    character the reader cannot see.

    ⚠️ That was not hypothetical. `_apply_inline_ignores` resolved a finding's
    `\n`-based line number against a `splitlines()` list, so a file containing
    `U+2028` shifted the indexing and a finding was suppressed by an ignore
    marker sitting on a line the reviewer would never connect to it:

        a<U+2028>b nosec        <- \n-line 1: holds the marker
        payload<ZWSP>           <- \n-line 2: FLAGGED, and carries no marker

    PRAETOR reported *"suppressed by inline ignore marker on the flagged line"*
    for a flagged line that had none. An attacker controls the scanned file, so
    they control that shift -- a silent suppression primitive against exactly the
    mechanism whose stated virtue is being auditable in the source.

    ⚠️ A `\n`-only split leaves the `\r` of a CRLF file at the end of each line,
    which would corrupt snippets and end-anchored matching, so one trailing `\r`
    is removed. Line *count* is unaffected: CRLF files have one `\n` per line,
    which is what Semgrep and every editor count too.

    Note the return shape matches `splitlines()`: a trailing newline does NOT
    produce a final empty element, so `len()` is the number of lines.

    📌 One edge case stated rather than left to be discovered: a final line ending
    in a bare `\r` with no `\n` after it (`"a\r"` as a whole file) also has that
    `\r` stripped, even though the rule above is framed around CRLF. This affects
    snippet text only, never a line NUMBER -- which is the property the security
    boundary rests on -- and the Rust port matches it deliberately.
    """
    if not text:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [ln[:-1] if ln.endswith("\r") else ln for ln in lines]


#: A `\r` that is not the first half of `\r\n`. One search, not a walk.
_LONE_CR = re.compile(r"\r(?!\n)")


def has_lone_cr(source: str) -> bool:
    """True when `source` holds a `\\r` that is not followed by `\\n`."""
    return _LONE_CR.search(source) is not None


#: A line end that `split_lines` does not count. Python, JavaScript, YAML and
#: PowerShell end a line, and so a comment, at a lone `\r`. JavaScript also
#: ends a line at U+2028 and U+2029; YAML also at U+0085. A `\r` that is the
#: last character of the text is not hidden: `split_lines` already strips that
#: one trailing `\r`, and the line count stays the same. `\r\r\n` holds one
#: hidden end, because the first `\r` is not followed by `\n` and is not last.
#: `split_lines` stays as it is: one definition of a line, `\n` only.
_HIDDEN_LINE_END = re.compile(r"\r(?!\n)(?=[\s\S])|[\u2028\u2029\u0085]")


def has_hidden_line_end(text: str) -> bool:
    """True when `text` holds a line end that `split_lines` does not count."""
    return _HIDDEN_LINE_END.search(text) is not None


#: PEP 263 coding cookie. Same form as Python's `tokenize.cookie_re`: space,
#: tab or form feed before `#`. The first three lines are read, with `\r`,
#: `\n` and `\r\n` all as line ends: one more line than Python, and on doubt
#: more. An extra match only keeps the finding.
_CODING_COOKIE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)", re.ASCII)
_COOKIE_LINE_END = re.compile(r"\r\n|\n|\r")

#: Encodings whose decoded text keeps the same line ends we already read.
#: Compared in lower case, with `_` treated as `-`. Extra names are those
#: for which `tokenize.detect_encoding` finds utf-8 or iso-8859-1.
_PYTHON_TEXT_ENCODINGS = frozenset({
    "utf-8", "utf8", "utf-8-sig", "ascii", "us-ascii",
    "latin-1", "latin1", "iso-8859-1",
    "utf-8-unix", "utf-8-dos", "utf-8-mac",
    "iso-latin-1", "iso-latin-1-unix", "latin-1-unix", "iso-8859-1-unix",
})

#: Names whose decoded ASCII bytes stay ASCII. Compared after the same fold.
#: One-byte encodings only. Two-byte encodings such as gbk can hide a
#: backslash, so they are not on this list.
_PYTHON_ASCII_SAFE_ENCODINGS = frozenset({
    "koi8-r", "koi8-u", "mac-roman", "macroman",
    "cp437", "cp850",
})
_PYTHON_ASCII_SAFE_PREFIX = re.compile(
    r"^(?:cp125[0-9]|windows-125[0-9]|iso-8859-[0-9]+|iso8859-[0-9]+|latin-?[0-9]+)$"
)
_PYTHON_SHEBANG_NAME = re.compile(
    r"^(?:python|python3(?:\.\d+)?|pypy|pypy3(?:\.\d+)?)$"
)
_PYTHON_SHEBANG_FLAG = re.compile(r"^-[bBdEiIOqsSuv]+$")


def _first_cookie_lines(text: str, limit: int = 3):
    """First `limit` lines of `text`, with `\\r`, `\\n` and `\\r\\n` as ends.

    Each item is `(line, start)` where `start` is the index of the line in
    `text`. A file that ends with a line end has no extra empty line.
    """
    out = []
    pos = 0
    n = len(text)
    while len(out) < limit and pos < n:
        match = _COOKIE_LINE_END.search(text, pos)
        if match is None:
            out.append((text[pos:], pos))
            break
        out.append((text[pos:match.start()], pos))
        pos = match.end()
    return out


def python_coding_cookie(text: str):
    """`(name, line)` of the PEP 263 cookie, or None.

    Line is 1-based in `split_lines`. A UTF-8 BOM on the first line is
    skipped. The first three lines count, with `\\r`, `\\n` and `\\r\\n` as
    line ends. The name is the text of the target, not folded.
    """
    if not text:
        return None
    candidates = _first_cookie_lines(text)
    if not candidates:
        return None
    first, start = candidates[0]
    if first.startswith("\ufeff"):
        first = first[1:]
        candidates = [(first, start)] + candidates[1:]
    for line, start in candidates:
        match = _CODING_COOKIE.match(line)
        if match is None:
            continue
        lineno = 1 + text[:start].count("\n")
        return match.group(1), lineno
    return None


def python_reads_other_text(text: str) -> bool:
    """True when a coding cookie names an encoding we do not read as.

    PRAETOR decodes a file as UTF-8. Python then honours a PEP 263 cookie
    and can run other text. With utf-7, unicode_escape or raw_unicode_escape
    a comment can hold a line end, so a finding on the next physical line
    would be labelled from the wrong text. latin-1 and the UTF-8 names keep
    the same line ends. A missing cookie is ordinary UTF-8. On doubt the
    answer is other text.
    """
    cookie = python_coding_cookie(text)
    if cookie is None:
        return False
    name = cookie[0].lower().replace("_", "-")
    if not name:
        return True
    return name not in _PYTHON_TEXT_ENCODINGS


def python_encoding_is_ascii_safe(name: str) -> bool:
    """True when `name` is a MEDIUM encoding: ASCII text stays the same."""
    folded = str(name or "").lower().replace("_", "-")
    if folded in _PYTHON_TEXT_ENCODINGS:
        return False
    if folded in _PYTHON_ASCII_SAFE_ENCODINGS:
        return True
    if _PYTHON_ASCII_SAFE_PREFIX.fullmatch(folded) is None:
        return False
    return folded not in {"latin-1", "latin1"}


_PYTHON_SHEBANG_FOLDERS = (
    "/usr/bin/",
    "/bin/",
    "/usr/local/bin/",
    "/opt/homebrew/bin/",
)
_PYTHON_ENV_PATHS = frozenset({"/usr/bin/env", "/bin/env"})
_PYTHON_ENV_OPTIONS = frozenset({"-S", "--split-string", "-i"})


def _python_shebang_program_ok(program: str, *, allow_plain: bool) -> bool:
    """True when `program` is a Python or PyPy name in an allowed place.

    A relative path, a path with `..`, a backslash, or a folder that is
    not written exactly as one of `_PYTHON_SHEBANG_FOLDERS` is not
    allowed. After `env`, a plain name without a slash is allowed.
    """
    if not program:
        return False
    if "\\" in program:
        return False
    path = program
    if ".." in path.split("/"):
        return False
    if "/" not in path:
        return bool(allow_plain and _PYTHON_SHEBANG_NAME.fullmatch(path))
    for folder in _PYTHON_SHEBANG_FOLDERS:
        if path.startswith(folder):
            base = path[len(folder):]
            if not base or "/" in base:
                return False
            return _PYTHON_SHEBANG_NAME.fullmatch(base) is not None
    return False


def python_shebang_runs_other_program(text: str) -> bool:
    """True when a `#!` line does not name Python or PyPy. On doubt, True.

    No `#!` line: False. A tab counts as a space. The program must stand
    in `/usr/bin/`, `/bin/`, `/usr/local/bin/` or `/opt/homebrew/bin/`,
    written exactly so. `env` is only `/usr/bin/env` or `/bin/env`. After
    `env` only `-S`, `--split-string` or `-i` as own words, then the
    program as a plain name without a slash or with one of those folders.
    `NAME=value`, `-P`, `-C`, `-u` for env, `--` and each other option
    give True. The last path part of the program must be exactly
    `python`, `python3`, `python3.N`, `pypy`, `pypy3` or `pypy3.N`. Each
    word after that program must start with one `-` and then hold only
    letters of `b B d E i I O q s S u v`. `python3-config`, `python.sh`
    and `python2` are other programs. A `.py` file started by hand with a
    shell is still read as Python: this looks only at the `#!` line.
    """
    if not text:
        return False
    lines = split_lines(text)
    if not lines:
        return False
    first = lines[0]
    if first.startswith("\ufeff"):
        first = first[1:]
    if not first.startswith("#!"):
        return False
    rest = first[2:]
    if rest.endswith("\r"):
        rest = rest[:-1]
    rest = rest.replace("\t", " ")
    if not rest.isascii() or not rest.isprintable():
        return True
    words = rest.split()
    if not words:
        return True
    program = words[0]
    index = 1
    if program in _PYTHON_ENV_PATHS:
        while index < len(words):
            word = words[index]
            if word in _PYTHON_ENV_OPTIONS:
                index += 1
                continue
            if word.startswith("-") or "=" in word:
                return True
            break
        if index >= len(words):
            return True
        program = words[index]
        if not _python_shebang_program_ok(program, allow_plain=True):
            return True
        flags_from = index + 1
    else:
        if not _python_shebang_program_ok(program, allow_plain=False):
            return True
        flags_from = 1
    for word in words[flags_from:]:
        if _PYTHON_SHEBANG_FLAG.fullmatch(word) is None:
            return True
    return False


def ast_line_map(text: str) -> list:
    """Map each 1-based `ast` line to the 1-based `split_lines` line.

    `ast` ends a line on `"\\n"`, `"\\r\\n"`, or a lone `"\\r"`. `split_lines`
    ends a line only on `"\\n"`. Index `n - 1` is the `split_lines` number of
    `ast` line `n`. With no lone `"\\r"`, each entry equals its own line number.
    """
    if not text:
        return []
    mapping = [1]
    our = 1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            our += 1
            mapping.append(our)
            i += 1
        elif ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                our += 1
                mapping.append(our)
                i += 2
            else:
                mapping.append(our)
                i += 1
        else:
            i += 1
    return mapping


# --------------------------------------------------------------------------- #
# Redaction (never emit a full secret into a report)
# --------------------------------------------------------------------------- #


def redact(secret: str) -> str:
    """Eight stars, for every secret. Its ends and its length are a help to guess it."""
    return "*" * 8 if secret else ""


def redact_line(line: str, secret: str) -> str:
    """Redact every occurrence of `secret`, and every provider credential, within
    a source line for safe display. The line is cut only after that."""
    return mask_spans(line, credential_spans(line, [secret])).strip()[:200]


#: On a longer text, a value is masked where a pattern matched it, but its other
#: occurrences are not searched for: one search per value is not linear.
_REPEAT_SEARCH_MAX = 6000


#: CONNSTR_MASK stops at the first `@`. A password can hold one, and the host follows the last.
_PASSWORD_REST = re.compile(r"(?:@[^\s/\"'@]*)*(?=@)")


def credential_spans(text: str, values=()) -> list:
    """Sorted, merged (start, end) of each provider credential, each password of a
    connection string and each plain private key on one line in `text`, and of each occurrence of `values`.

    All of them are found in the ORIGINAL text. Masking one credential before
    the next is looked for loses the next one when the two overlap, or when the
    mask covers the name that its pattern needs, and it then prints in clear.
    """
    spans = []
    values = {v for v in values if v}
    try:
        from engine_secrets import PROVIDERS, CONNSTR_MASK, KEY_BODY_MASK
        patterns = [row[2] for row in PROVIDERS] + [CONNSTR_MASK, KEY_BODY_MASK]
    except (ImportError, AttributeError):
        patterns, CONNSTR_MASK = [], None
    for pattern in patterns:
        for match in pattern.finditer(text):
            start, end = match.span("secret")
            if pattern is CONNSTR_MASK:
                end = _PASSWORD_REST.match(text, end).end()
            spans.append((start, end))
            if len(text) <= _REPEAT_SEARCH_MAX:
                values.add(text[start:end])
    for value in values:
        at = text.find(value)
        while at >= 0:
            spans.append((at, at + len(value)))
            at = text.find(value, at + len(value))
    return merge_spans(spans)


def merge_spans(spans) -> list:
    """Sort (start, end) pairs and join those that overlap."""
    merged = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def mask_spans(text: str, spans, lo: int = 0, hi=None) -> str:
    """text[lo:hi] with each of the merged `spans` redacted. A span that crosses
    an end is redacted as a whole, so a cut never shows a part of it."""
    hi = len(text) if hi is None else hi
    out, pos = [], lo
    for start, end in spans:
        if end <= lo or start >= hi:
            continue
        out.append(text[pos:start])
        out.append(redact(text[start:end]))
        pos = end
    out.append(text[pos:hi])
    return "".join(out)


def redact_finding_snippet(snippet: str) -> str:
    """Mask provider credentials and passwords of connection strings in any engine's snippet."""
    if not snippet:
        return snippet
    text = str(snippet)
    return mask_spans(text, credential_spans(text))


#: Recognition of every finding snippet is cheap only while the text is short.
#: Running the provider patterns on a long string, once per finding, is not
#: linear in the size of the scan.
SNIPPET_RECOGNISE_MAX = 1000

#: One run holds a whole provider credential: every character that a pattern in
#: `engine_secrets.PROVIDERS` accepts is in this class, and none accepts a value
#: shorter than 15. The `https:` of a webhook URL is the one part outside it.
_TOKEN_RUN = re.compile(r"[\w\-./+=]{15,}")
_CUT_RUN = re.compile(r"[\w\-./+=]*")


def mask_runs(text: str, lo: int, hi: int) -> str:
    """The piece text[lo:hi] (lo clamped at 0), long runs masked.

    To recognise a credential here is not safe. A cut can remove its head, or
    the label that a rule needs, and redacting the whole line first is not
    linear. So this does not try: it masks every run long enough to be a
    credential, and all of a run that a cut end may have shortened. It also
    masks harmless text, such as a URL.
    """
    lo = max(0, lo)
    piece = text[lo:hi]
    head = _CUT_RUN.match(piece).end() if lo else 0
    tail = _CUT_RUN.match(piece[::-1]).end() if hi < len(text) else 0
    if head + tail >= len(piece):
        return "*" * 8
    body = _TOKEN_RUN.sub("*" * 8, piece[head:len(piece) - tail])
    return ("*" * 8 if head else "") + body + ("*" * 8 if tail else "")


def mask_text(text: str) -> str:
    """Mask credentials in a whole text: recognised in a short one, and every
    run that could be one in a long one, so that the cost stays linear."""
    if not text or len(text) <= SNIPPET_RECOGNISE_MAX:
        return redact_finding_snippet(text)
    return mask_runs(text, 0, len(text))


def tool_message(line: str, code) -> str:
    """One line of the error text of a tool, for a report. It can quote the target.

    In a long line a password is not recognised, so nothing of such a line shows.
    """
    if len(line) > SNIPPET_RECOGNISE_MAX:
        return f"exit {code}; the message is too long to show safely"
    return mask_text(line)


def cut_snippet(text: str, limit: int) -> str:
    """Mask credentials in `text`, then keep at most `limit` characters.

    Two ways, because recognition on long text for every finding is not
    linear. At or below SNIPPET_RECOGNISE_MAX the provider patterns run on
    the whole text and the already-masked result is cut. Above that length
    every run of 15 or more credential characters is masked, including a
    run that a cut has shortened.
    """
    if not text:
        return text
    text = str(text)
    if len(text) <= SNIPPET_RECOGNISE_MAX:
        return redact_finding_snippet(text)[:limit]
    return mask_runs(text, 0, limit)[:limit]


# --------------------------------------------------------------------------- #
# File walking
# --------------------------------------------------------------------------- #

# Directories that are noise / not first-party source. Skipped by default.
DEFAULT_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components",
    "venv", ".venv", "env", ".env.d", "virtualenv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "dist", "build", "out", ".next", ".nuxt", ".svelte-kit",
    "target", "vendor", ".gradle", ".idea", ".vs", ".vscode-test",
    "site-packages", ".terraform", "coverage", ".coverage",
    ".cache", ".parcel-cache", ".yarn", "Pods", ".dart_tool",
}

# NOTE: we do NOT skip ".claude" or "hooks" -- those are prime AI-security targets.

#: Directories skipped even when hunting SECRETS. Deliberately tiny.
#:
#: 🔴 DEFAULT_SKIP_DIRS IS AN ATTACKER-CONTROLLED SCOPE BOUNDARY, because the
#: scanned tree chooses its own directory names. Measured 2026-08-13 on a tree
#: holding a live-shaped credential:
#:     credential in vendor/, nothing else    -> exit 3  (the floor fired)
#:     same tree + ONE README.md at the root  -> exit 0  file_count=1
#:     same credential at the top level       -> exit 1
#: Naming a directory `vendor` hid its contents from every engine, and one
#: unrelated file at the root satisfied the whole-scan floor.
#:
#: The asymmetry that resolves it: **a vulnerability in vendored code is mostly
#: not yours; a credential committed there is.** So SAST keeps skipping these --
#: scanning them explodes semgrep's target count (measured 11,127 -> 138,848 on a
#: real repo, against a 900s timeout) and reports third-party findings as the
#: target's own -- while the SECRETS engine scans them, where the finding is a
#: disclosure and the disclosure is real wherever it sits.
#:
#: VCS internals stay skipped: they are not source, and secrets in *history* is a
#: separate problem needing a different tool (a scrubbed file at HEAD still
#: publishes its unscrubbed earlier commits).
SECRETS_SKIP_DIRS = {".git", ".hg", ".svn"}

# Extensions we treat as scannable text. Everything else is skipped for the
# text-based engines (secrets/aisec). SCA/SAST discover their own file types.
# 🔴 `.cts` / `.mts` were absent while `.cjs` / `.mjs` were present. TypeScript
# spells its CommonJS and ESM module variants with those two extensions, so a
# published package shipping them was read as if those files did not exist.
# Measured 2026-08-22 on a real npm tarball: 25 of its 81 files were dropped
# here, silently, and the scan still exited 0.
# Structured exports, logs, and HTTP archives are ordinary text-bearing
# formats.  Keep them in the allowlist so the text engines can inspect
# credentials and instruction payloads in these common artifacts.
# 🔴 DEPLOYMENT AND TEMPLATE CODE. Every one of these was MEASURED going unread
# on 2026-08-23, scanning a real deployment the estate was about to adopt:
#     .pp     103 files   Puppet manifests -- the actual deployment configuration
#     .hbs    466 files   Handlebars templates
#     .erb     56 files   ERB templates, which embed Ruby
#     .hook     8 files   pre-deploy.d / post-deploy.d scripts that RUN on deploy
#     .patch    1 file    384 added lines, including API-credential handling
# The last two are the ones that matter: a deploy hook is a supply-chain
# execution point, and a patch is code arriving in a package. Both were
# invisible, and the patch had to be read by hand.
# credential-bearing text files -- a secret scanner should read these

# One source-kind authority for walker admission, the scope floor and SAST
# detection. These names identify source; only resolved rules grant coverage.
CODE_LANGUAGE_BY_EXTENSION = {
    '.py': 'python',
    '.pyi': 'python',
    '.pyw': 'python',
    '.js': 'javascript',
    '.jsx': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
    '.ts': 'typescript',
    '.tsx': 'typescript',
    # Module variants keep their distinct gap until runtime/rules cover them.
    '.cts': 'typescript-module',
    '.mts': 'typescript-module',
    '.java': 'java',
    '.kt': 'kotlin',
    '.kts': 'kotlin',
    '.go': 'go',
    '.rb': 'ruby',
    '.php': 'php',
    '.cs': 'csharp',
    '.c': 'c',
    '.h': 'c',
    '.cc': 'cpp',
    '.cpp': 'cpp',
    '.hpp': 'cpp',
    '.rs': 'rust',
    '.swift': 'swift',
    '.scala': 'scala',
    '.sh': 'shell',
    '.bash': 'shell',
    '.zsh': 'shell',
    '.ps1': 'powershell',
    '.psm1': 'powershell',
    '.bat': 'batch',
    '.cmd': 'batch',
    '.pl': 'perl',
    '.lua': 'lua',
    '.r': 'r',
    '.groovy': 'groovy',
    '.dart': 'dart',
    '.m': 'objective-c',
    '.mm': 'objective-c',
    '.sql': 'sql',
    '.pp': 'puppet',
    '.erb': 'ruby',
    '.hook': 'shell',
    '.vue': 'vue',
    '.svelte': 'svelte',
}

# SAST can name these kinds, but they do not prove executable code was read
# for the scope floor (templates, interface definitions and build configs).
OTHER_SOURCE_LANGUAGE_BY_EXTENSION = {
    '.dockerfile': 'dockerfile',
    '.graphql': 'graphql',
    '.proto': 'protobuf',
    '.hbs': 'handlebars',
    '.handlebars': 'handlebars',
    '.html': 'html',
    '.htm': 'html',
    '.hcl': 'terraform',
    '.tf': 'terraform',
}

NON_SAST_TEXT_EXTS = frozenset({
    ".asc", ".cer", ".cfg", ".conf", ".crt", ".csv", ".diff", ".env",
    ".gitconfig", ".har", ".ini", ".json", ".jsonc", ".jsonl", ".key",
    ".log", ".markdown", ".md", ".mdc", ".mdx", ".ndjson", "." + "npmrc",
    ".out", ".patch", ".pem", ".pk8", ".ppk", ".properties", ".pub",
    ".rst", ".svg", ".text", ".tfvars", ".toml", ".tsv", ".txt",
    ".xml", ".yaml", ".yml",
})

SOURCE_LANGUAGE_BY_EXTENSION = {
    **CODE_LANGUAGE_BY_EXTENSION, **OTHER_SOURCE_LANGUAGE_BY_EXTENSION,
}
TEXT_EXTS = set(SOURCE_LANGUAGE_BY_EXTENSION) | NON_SAST_TEXT_EXTS

# The names git will actually execute as a hook. Defined HERE, in core, because
# two separate lists needed them and had already drifted apart:
#
# 🔴 `TEXT_NAMES` (which decides what the walker even OPENS) carried five of these
# while the aisec engine's detector knew twenty-three. A `commit-msg` hook that
# fetched a remote script and piped it into a shell was therefore invisible -- not
# "scanned and clean", never read at all. Discovery and detection keying on two
# hand-maintained copies of the same concept is the same missing-shared-definition
# bug this repo already fixed once for line numbering. One definition, both users.
# (The pipe is described rather than spelled: this file is scanned by the engine
# it feeds, and prose naming the pattern becomes a finding in the self-scan.)
GIT_HOOK_NAMES = {
    "applypatch-msg", "pre-applypatch", "post-applypatch",
    "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg",
    "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push",
    "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite",
    "sendemail-validate", "fsmonitor-watchman", "post-index-change",
}

# Files with no/other extension that are still worth scanning.
# Agent instruction files. Vendor-neutral by intent: a hostile `.cursorrules`
# is the identical attack to a hostile `CLAUDE.md`, and an instruction file the
# walker never reaches is invisible to every engine downstream.
# ⚠️ The ones that MATTER here are the extensionless dotfiles. Anything ending
# in .md / .mdc / .yml is already reached via TEXT_EXTS -- `.cursor/rules/*.mdc`
# is not the gap.
# ⚠️ CORRECTED 2026-08-12: this sentence used to include
# `.github/copilot-instructions.md` in that reassurance. It was FALSE. The
# walker's `startswith(".git")` skipped the whole `.github/` tree, so this very
# entry was unreachable -- a name listed as covered that no file could ever
# match. Extension-vs-name was the wrong axis to reason about; REACHABILITY was
# the gap, one layer above. Fixed in walk_files below.
# (git hook names come from GIT_HOOK_NAMES above -- do not re-list them here)
# 🔴 EXTENSIONLESS CREDENTIAL CARRIERS, measured unread 2026-08-23 in a real
# deployment repository: `ci/certbot/env` and `ci/http-only/env`. A file named
# exactly `env` is a shell environment file and is one of the commonest homes
# for a live credential; `.env` was covered and the bare name was not.
SOURCE_LANGUAGE_BY_BASENAME = {
    "dockerfile": "dockerfile",
    "makefile": "make",
    "procfile": "shell",
    "jenkinsfile": "groovy",
    "vagrantfile": "ruby",
    "gemfile": "ruby",
    "rakefile": "ruby",
    "berksfile": "ruby",
}
SOURCE_LANGUAGE_BY_BASENAME.update(dict.fromkeys(GIT_HOOK_NAMES, "shell"))

NON_SAST_TEXT_NAMES = frozenset({
    ".env", ".env.local", ".env.production", ".env.development", ".env.example",
    "." + "npmrc", "." + "netrc", "." + "pypirc",
    "." + "dockercfg", "." + "gitconfig",
    "claude.md", "agents.md", "skill.md", "readme", "readme.md",
    ".cursorrules", ".clinerules", ".windsurfrules", ".roorules", ".aiderrules",
    ".goosehints", ".continuerules", "copilot-instructions.md", "gemini.md",
    "qwen.md", "cline_instructions.md", "env", "creden" + "tials",
    "creden" + "tials.txt", "sec" + "rets", "ht" + "passwd",
    ".ht" + "passwd", "id_" + "rsa", "id_" + "dsa", "id_" + "ecdsa",
    "id_" + "ed25519", "id_" + "rsa.pub",
})
TEXT_NAMES = set(SOURCE_LANGUAGE_BY_BASENAME) | NON_SAST_TEXT_NAMES

DEFAULT_MAX_BYTES = 3_000_000  # 3 MB: skip huge minified bundles / data blobs

#: Extensions admitted for MODEL-MODE candidacy (`mode="model"` on `_consider_file`
#: / `walk_files`) -- walker-cheap, name-only, mirrors `scannable()`'s role for the
#: text engines exactly. See references/DESIGN-model-scanning.md §1.3.
#:
#: `.bin` is deliberately included even though it is the least specific entry here
#: (a raw tensor dump, a disk image, an ELF -- anything could be `.bin`). Excluding
#: it would create a silent gap for one of the commonest real-world model-weight
#: extensions; the ambiguity is resolved one layer up, by MAGIC BYTES, inside
#: engine_model.py -- this set decides candidacy only, never format.
#:
#: `.safetensors` is admitted for a different reason: the engine needs to SEE the
#: file in order to positively recognise it as safe-by-design and emit nothing,
#: rather than never seeing it at all (indistinguishable from "we didn't get to
#: it") or misclassifying it as unrecognized.
MODEL_EXTS = {
    ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib", ".dill",
    ".npy", ".npz", ".h5", ".hdf5", ".keras", ".model", ".safetensors",
}

#: Walker-level sanity ceiling for model-mode admission, deliberately far larger
#: than DEFAULT_MAX_BYTES. A real checkpoint's PICKLED OBJECT GRAPH is KB-scale;
#: the multi-GB payload is raw tensor storage this design never opens (see
#: engine_model.py's own internal, per-format byte/opcode bounds -- THOSE are the
#: real scanning-cost controls, not this constant). This exists only to reject a
#: pathological input (a sparse file, a device node), not to gate ordinary model
#: files the way DEFAULT_MAX_BYTES gates ordinary text files.
DEFAULT_MODEL_MAX_ADMIT_BYTES = 50 * 1024 ** 3  # 50 GB


def model_candidate(name: str) -> bool:
    """Extension-only admission check for model-mode candidacy. See MODEL_EXTS."""
    _, ext = os.path.splitext(name.lower())
    return ext in MODEL_EXTS


def open_regular(path: str):
    """Open a regular file to read its bytes. Raises OSError for everything else.

    Never through a link, which can lead out of the tree, and never a pipe, which
    waits for a writer. The flags hold if the file changes after the first check; a
    system that does not have them has only that check.
    """
    if stat.S_ISREG(os.lstat(path).st_mode):
        flags = (getattr(os, name, 0) for name in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"))
        source = os.fdopen(os.open(path, os.O_RDONLY | sum(flags)), "rb")
        if stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            return source
        source.close()
    raise OSError("not a regular file")


def same_regular_file(a: str, b: str) -> bool:
    """True when both paths are regular files, not links, and equal byte by byte."""
    try:
        left, right = os.lstat(a), os.lstat(b)
        if not (stat.S_ISREG(left.st_mode) and stat.S_ISREG(right.st_mode)):
            return False
        if left.st_size != right.st_size:
            return False
        with open_regular(a) as fa, open_regular(b) as fb:
            while True:
                chunk_a, chunk_b = fa.read(1 << 16), fb.read(1 << 16)
                if chunk_a != chunk_b:
                    return False
                if not chunk_a:
                    return True
    except OSError:
        return False


def script_candidate(path: str) -> bool:
    """Whether a file starts with `#!`, whatever its name is.

    One that cannot be read counts: the caller must say that it was not scanned.
    """
    try:
        with open_regular(path) as source:
            return source.read(5).removeprefix(b"\xef\xbb\xbf").startswith(b"#!")
    except OSError:
        return os.path.isfile(path)


def _binary_and_nul_in_sniff(path: str, sniff: int = 4096) -> tuple[bool, bool]:
    """
    Decide binary-vs-text on DECODED code points, not raw byte values. Valid
    multibyte UTF-8 (including invisible/zero-width/Unicode-Tag characters, which
    are exactly what the AI-security engine hunts for) is text -- an earlier
    raw-byte heuristic wrongly flagged a Tag-smuggled markdown file as binary
    because its UTF-8 uses high bytes. NUL is retained as an observation; binary
    is signalled by a high ratio of the other control characters / decode failures.
    """
    # A file that cannot be opened is not binary: the caller records it as unread.
    with open(path, "rb") as fh:
        chunk = fh.read(sniff)
    if not chunk:
        return False, False
    text = chunk.decode("utf-8", errors="replace")
    ctrl = sum(
        1 for c in text
        if ((ord(c) < 0x20 and c not in "\x00\t\n\r\f") or
            0x7F <= ord(c) <= 0x9F or ord(c) == 0xFFFD)
    )
    return ctrl / max(1, len(text)) > 0.30, b"\x00" in chunk


def is_probably_binary(path: str, sniff: int = 4096) -> bool:
    return _binary_and_nul_in_sniff(path, sniff)[0]


def has_nul_in_sniff(path: str, sniff: int = 4096) -> bool:
    return _binary_and_nul_in_sniff(path, sniff)[1]


def scannable(name: str) -> bool:
    low = name.lower()
    if low in TEXT_NAMES:
        return True
    _, ext = os.path.splitext(low)
    if ext in TEXT_EXTS:
        return True
    # dotfiles like ".env.staging"
    if low.startswith(".env"):
        return True
    # 🔴 `Dockerfile.dev`, `Dockerfile.prod`, `Dockerfile.test` -- MEASURED unread
    # 2026-08-23. `TEXT_NAMES` carries the exact name `dockerfile`, and
    # `os.path.splitext` turns `Dockerfile.dev` into extension `.dev`, so every
    # variant of the single most security-relevant build file in a repository fell
    # between the two checks. A Dockerfile is a build recipe; the suffix names the
    # environment, and the dev one is often the loosest.
    if low.startswith("dockerfile"):
        return True
    return False


#: Extensions whose files are EXECUTABLE-LANGUAGE source, as opposed to the
#: documentation, metadata and certificate files that also live in TEXT_EXTS.
#:
#: 🔴 THIS SET EXISTS TO ANSWER ONE QUESTION: did this scan read any code at all?
#: It is deliberately NARROWER than TEXT_EXTS, and the narrowness is the safety
#: property. `is_code()` is consulted only by the scope floor below, and that floor
#: degrades a scan when NO code was kept. So an extension MISSING from this set
#: makes a scan look LESS measured, never more -- an unknown language degrades
#: toward "we did not read code here", which is the honest answer for a name
#: nobody has classified. ⇒ Adding an entry here can only ever REDUCE the floor's
#: coverage. Removing one can only increase it. Weigh additions accordingly.
#:
#: ⚠️ `.json`, `.yaml`, `.md` and friends are EXCLUDED ON PURPOSE. A tarball whose
#: only unskipped files are `README.md` and `package.json` has not been measured,
#: and treating either as code is exactly what would hide that.
# Deployment code. `.pp` is Puppet and `.erb` embeds Ruby; a `.hook` is a shell
# script that runs on deploy. All three are executable configuration, so a tree
# made only of them HAS been measured.
# ⚠️ `.patch`, `.diff` and `.hbs` are deliberately NOT here. They are READ (see
# TEXT_EXTS) but they do not count as "code was examined" for the scope floor --
# a directory of patches or templates is not evidence that the shipped code was
# read, and this set only ever widens what counts as measured.
CODE_EXTS = set(CODE_LANGUAGE_BY_EXTENSION)


# Empty string means explicitly non-SAST text; None means unrecognized.
NON_SAST = ""


def source_language(path: str) -> str | None:
    """Classify a walker text kind without granting rule-derived eligibility."""
    name = os.path.basename(path).lower()
    if name in SOURCE_LANGUAGE_BY_BASENAME:
        return SOURCE_LANGUAGE_BY_BASENAME[name]
    # Recognized source suffixes retain precedence over the walker prefix.
    ext = os.path.splitext(name)[1]
    if ext in SOURCE_LANGUAGE_BY_EXTENSION:
        return SOURCE_LANGUAGE_BY_EXTENSION[ext]
    if name.startswith("dockerfile"):
        return "dockerfile"
    if (ext in NON_SAST_TEXT_EXTS or name in NON_SAST_TEXT_NAMES
            or name.startswith(".env")):
        return NON_SAST
    return None


def is_code(name: str) -> bool:
    """Whether `name` is executable-language source, for the scope floor only.

    Git hooks are code regardless of extension -- they are the conventional home
    of a fetch-and-run, and most of them carry no extension at all.
    """
    low = name.lower()
    if low in GIT_HOOK_NAMES:
        return True
    _, ext = os.path.splitext(low)
    return ext in CODE_EXTS


@dataclass
class ScanFile:
    abspath: str
    relpath: str
    size: int
    contains_nul: bool = False


def is_inside_git_dir(rel: str) -> bool:
    """True for a path under `.git/`, which today means `.git/hooks/` only.

    Used to keep git's own files out of the `kept_code_files` census. They are
    git's, not the target's, and the floor that reads that counter is asking
    whether the TARGET's source was measured.
    """
    parts = report_path(rel or "").split("/")
    return ".git" in parts[:-1]


def _consider_file(ap: str, rel: str, max_bytes: int, excludes: list,
                    stats: Optional[dict], mode: str = "text",
                    admit=None) -> Optional["ScanFile"]:
    """The single per-file admission decision used by `walk_files()`'s
    directory-walk loop: symlink refusal, the exclude regex, the size cap,
    the binary/NUL sniff. Factored out so a future second file selector (a
    different candidate SET, same admission RULE) cannot silently diverge
    from this one -- see the git-tracked-selection design note in
    `references/audits/2026-08-13-scope-and-cost-research.md` §3 for why that
    matters and why it was not built: `git log 0930947` reverted an earlier
    attempt after it turned a real, gitignored credential into a false clean.

    `mode` controls exactly two things, and NOTHING else -- see
    references/DESIGN-model-scanning.md §1.2. Symlink refusal, the exclude
    regex, and the `stats["excluded_by_pattern"]` bookkeeping stay ONE code
    path for both modes, on purpose: a future change to exclude-matching or
    symlink handling must change both candidate sets by construction, because
    it changes the one function both call.

      1. WHICH CANDIDACY PREDICATE decides admission -- `scannable()` for
         mode="text" (unchanged), `model_candidate()` for mode="model",
         `script_candidate()` for mode="script" (it reads the first bytes).
      2. WHETHER THE BINARY/NUL SNIFF FIRES. A positive binary sniff is
         EXPECTED, not disqualifying, for a model file -- so mode="model"
         never calls `_binary_and_nul_in_sniff` at all: `contains_nul` is
         meaningless for a binary target and the 4096-byte read would cost
         real time for nothing.
    """
    if os.path.islink(ap):
        return None
    if any(rx.search(rel) for rx in excludes):
        if stats is not None:
            stats["excluded_by_pattern"] += 1
        return None
    fn = os.path.basename(rel)
    if mode == "model":
        if not model_candidate(fn):
            return None
    elif mode == "script":
        # Git's own examples. It never runs a `.sample`, so none is a script of the
        # project (engine_aisec._is_git_hook has the same rule). Elsewhere it is one.
        if fn.endswith(".sample") and (
                os.path.normpath(ap).split(os.sep)[-3:-1] == [".git", "hooks"]):
            return None
        if not script_candidate(ap):
            return None
    else:
        if not scannable(fn):
            return None
    # 🔴 APPLIED BEFORE getsize() AND BEFORE THE BINARY SNIFF, WHICH OPENS THE
    # FILE. That ordering is the whole point of this parameter. A caller that
    # wants only a few file SHAPES out of a wide walk -- `aisec` needs agent
    # configs from inside `vendor/`, which the default skip list prunes -- would
    # otherwise pay the cost that made the previous unconditional wide walk a
    # measured mistake: 111,605 files opened on a real repository. With the
    # predicate here, the traversal still visits every directory entry but opens
    # almost nothing.
    if admit is not None and not admit(rel):
        return None
    try:
        size = os.path.getsize(ap)
    except OSError as exc:
        # A third silent drop: a file the walker could not even stat. Rare, but
        # a report that cannot say "I could not look at this" is the same defect
        # as the two below.
        if stats is not None:
            stats["unstattable_files"] += 1
            if len(stats["unstattable_examples"]) < 20:
                stats["unstattable_examples"].append((rel, type(exc).__name__))
            # Names are kept only when the caller asked; the report still shows 20.
            if "refused" in stats:
                stats["refused"][report_path(rel or "")] = "unstattable"
        return None
    if size > max_bytes:
        # 🔴 THIS DROP USED TO BE COMPLETELY SILENT, and a breaker audit turned
        # that into a clean scan over a live-shaped credential. Every other cap
        # in this codebase discloses itself -- long lines, unreadable files,
        # skipped directories, pattern excludes -- but a file over
        # `--max-file-size` vanished with no record in the text report, the
        # JSON, or any stat. Padding a source file past 3 MB was enough to hide
        # it, and as long as ONE small file remained the whole-tree floor never
        # fired either. The report read as a complete, fully-measured scan.
        #
        # ⚠️ The size cap itself is right: a multi-gigabyte asset must not be
        # read into memory. What was wrong was refusing silently. A cap the
        # operator can see is a decision; a cap nobody records is a blind spot.
        if stats is not None:
            stats["oversize_files"] += 1
            # Bounded: a tree of 100k large assets must not build a 100k-entry
            # list. The COUNT above is always exact; the names are a sample, and
            # the report says so rather than implying the list is complete.
            if len(stats["oversize_examples"]) < 20:
                stats["oversize_examples"].append((rel, size))
            if "refused" in stats:
                stats["refused"][report_path(rel or "")] = "oversize"
        return None
    if mode != "text":
        return ScanFile(ap, rel, size, False)
    try:
        binary, has_nul = _binary_and_nul_in_sniff(ap)
    except OSError:
        # Never opened, so this is unread, not binary. Same record as a folder
        # that cannot be listed: the report names it and the scan is not clean.
        if stats is not None:
            held = stats.setdefault("unopenable_files", [])
            shown = report_path(rel or "")
            if shown and shown not in held:
                held.append(shown)
        return None
    if binary:
        # 🔴 THE SECOND SILENT WHOLE-FILE DROP, found by the audit that was sent
        # to check the FIRST one. A file whose first 4 KB is more than 30%
        # control characters is judged binary and discarded -- with no entry in
        # skipped_dirs, no oversize count, no unreadable count. The file simply
        # is not in the report.
        #
        # Demonstrated: `# ` + 2500 control bytes + a newline + a live-shaped
        # AWS key. Exit 0, zero findings, and `file_count` did not include it.
        # The 30% ratio is chosen by the SCANNED TREE, so this is one more
        # attacker-controlled scope boundary.
        #
        # ⚠️ Still DROPPED, deliberately. Feeding a real binary to the text
        # engines produces noise, not findings. What changes is that the drop is
        # now on the record, so a reader can see the scan did not look.
        if stats is not None:
            stats["binary_files"] += 1
            if len(stats["binary_examples"]) < 20:
                stats["binary_examples"].append((rel, size))
            if "refused" in stats:
                stats["refused"][report_path(rel or "")] = "binary"
        return None
    # 🔴 A GIT HOOK IS NOT THE TARGET'S OWN SOURCE, and counting it as such
    # disarmed a floor. `is_code()` returns True for every name in
    # `GIT_HOOK_NAMES`, so once `.git/hooks/` started being walked, a benign
    # `pre-commit` made `kept_code_files` non-zero -- and the "NO CODE WAS
    # EXAMINED" floor reads exactly that counter.
    #
    # An audit measured it: a tree whose only real code was a remote-execution
    # pipe (the shape CLAUDE.md's suppression section names) in
    # `dist/`, plus an innocuous `.git/hooks/pre-commit` saying `echo hi`, went
    # from exit 3 with "NO CODE WAS EXAMINED" to exit 0 with no diagnostic. Both
    # an attacker shipping a tarball and an ordinary husky install produce that
    # file, so it is reachable by accident and on purpose.
    #
    # This is the SAME defect the shared-stats path had, re-opened through the
    # primary walk: `CODE_EXTS`' own safety argument ("adding an entry can only
    # ever REDUCE the floor's coverage") was never re-checked when a whole new
    # FILE SOURCE was admitted.
    #
    # ⚠️ The hook is still SCANNED. It just does not count as evidence that the
    # target's source code was measured, which is the only question this counter
    # answers.
    if stats is not None and is_code(fn) and not is_inside_git_dir(rel):
        stats["kept_code_files"] += 1
    return ScanFile(ap, rel, size, has_nul)


#: `.git/hooks/` is walked even though `.git` is pruned everywhere else.
#:
#: 🔴 IT IS THE ONE PLACE INSIDE `.git` THAT GIT EXECUTES. An audit put a
#: `pre-commit` running a downloaded script through a shell at
#: `.git/hooks/pre-commit` -- the path git ACTUALLY runs -- and PRAETOR reported
#: zero findings, exit 0, `executes_on_load: no`. The byte-identical file at
#: `.githooks/pre-commit`, a location git uses only when `core.hooksPath` points
#: there, was correctly reported HIGH twice.
#:
#: The stated reason for pruning `.git` is its object database and packs. That
#: is a sound argument about `objects/`, `refs/` and `logs/`. It was never an
#: argument about `hooks/`, and nobody noticed it was covering one.
_GIT_HOOKS_ARE_WALKED = True


def unlistable_relpath(err, target: str):
    """Relative report path of a folder `os.walk` could not list, or None."""
    name = getattr(err, "filename", None) or ""
    if not name:
        return None
    try:
        rel = os.path.relpath(name, target)
    except ValueError:
        rel = name
    shown = report_path(rel)
    return shown or None


def walk_files(
    target: str,
    skip_dirs: Optional[set] = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    extra_excludes: Optional[Iterable[str]] = None,
    stats: Optional[dict] = None,
    mode: str = "text",
    admit=None,
) -> list:
    """
    Enumerate scannable text files under `target` exactly once. Returns a list of
    ScanFile. Never opens for execution; never follows into skipped dirs.

    `mode="model"` reuses this SAME traversal, the SAME skip-dir pruning the
    caller passes, and the SAME `stats["skipped_dirs"]` bookkeeping as the text
    walk -- one loop, a threaded-through argument, never a second walker kept in
    sync by hand. See `_consider_file`'s docstring and
    references/DESIGN-model-scanning.md §1.2 for what `mode` changes (candidacy
    predicate + binary-sniff skip) and, just as importantly, what it does NOT
    change.

    🔴 `stats`, when a dict is passed, RECORDS WHAT THIS WALKER REFUSED.

    Skipping used to be invisible. `DEFAULT_SKIP_DIRS` is 38 directory names and
    THE SCANNED TREE CHOOSES ITS OWN DIRECTORY NAMES, so a tree could put all of
    its code in one of them and nothing in the report said so. Measured on a real
    npm tarball 2026-08-22: 81 files on disk, `dist/` pruned, **2 files read** --
    `README.md` and `package.json` -- and the scan exited 0 reporting no findings.

    Keys populated: `skipped_dirs` (dirname -> file count), `skipped_code_files`,
    `kept_code_files`, `excluded_by_pattern`, `oversize_files` (an exact count)
    and `oversize_examples` (a bounded sample of `(relpath, size)`). The caller
    decides what to do with them; this function only
    counts. `praetor.py` turns the third and second into the scope floor.

    The extra `os.walk` over pruned subtrees runs ONLY when `stats` is passed, so
    the engines' own hot path is unchanged.
    """
    skip_dirs = DEFAULT_SKIP_DIRS if skip_dirs is None else skip_dirs
    if stats is not None:
        stats.setdefault("skipped_dirs", {})
        stats.setdefault("skipped_code_files", 0)
        stats.setdefault("kept_code_files", 0)
        stats.setdefault("excluded_by_pattern", 0)
        stats.setdefault("oversize_files", 0)
        stats.setdefault("oversize_examples", [])
        stats.setdefault("binary_files", 0)
        stats.setdefault("binary_examples", [])
        stats.setdefault("unstattable_files", 0)
        stats.setdefault("unstattable_examples", [])
        stats.setdefault("unlistable_dirs", [])
        stats.setdefault("unopenable_files", [])
    excludes = [re.compile(p) for p in (extra_excludes or [])]
    target = os.path.abspath(target)
    out: list = []
    unlistable = []

    def onerror(err):
        rel = unlistable_relpath(err, target)
        if rel and rel not in unlistable:
            unlistable.append(rel)

    if os.path.islink(target):
        return out

    if os.path.isfile(target):
        # 🔴 THIS BRANCH REPORTED NONE OF THE THREE WHOLE-FILE DROPS, and the
        # commit that added them said "all four walks now report". The
        # enumeration was WALKS, and a single-file target is not a walk -- so it
        # fell outside the sentence that described the fix.
        #
        # An audit measured the result: the same file holding a live-shaped AWS
        # secret key gave `oversize_files=4` and an INFO coverage note as a
        # DIRECTORY target, and `oversize_files=0`, `file_count=0`, zero findings
        # and no note at all as a FILE target. Compounded with the dead floor, it
        # was exit 0 in silence.
        name = os.path.basename(target)
        try:
            size = os.path.getsize(target)
        except OSError as exc:
            if stats is not None:
                stats["unstattable_files"] += 1
                if len(stats["unstattable_examples"]) < 20:
                    stats["unstattable_examples"].append((name, type(exc).__name__))
                if "refused" in stats:
                    stats["refused"][report_path(name)] = "unstattable"
            return out
        if mode == "script":
            return [ScanFile(target, name, size)] if script_candidate(target) else out
        if mode == "model":
            # Mirrors the directory-walk branch of _consider_file: candidacy is
            # model_candidate(), not scannable(), and the binary sniff never
            # runs -- a positive sniff is expected for a model file, not
            # disqualifying.
            if model_candidate(name) and size > max_bytes and stats is not None:
                stats["oversize_files"] += 1
                if len(stats["oversize_examples"]) < 20:
                    stats["oversize_examples"].append((name, size))
                if "refused" in stats:
                    stats["refused"][report_path(name)] = "oversize"
            if model_candidate(name) and size <= max_bytes:
                try:
                    rel = report_path(os.path.relpath(target, os.getcwd()))
                except ValueError:
                    rel = report_path(name)
                out.append(ScanFile(target, rel, size, False))
            return out
        try:
            binary, has_nul = _binary_and_nul_in_sniff(target)
        except OSError:
            if scannable(name) and stats is not None:
                held = stats.setdefault("unopenable_files", [])
                shown = report_path(name)
                if shown and shown not in held:
                    held.append(shown)
            return out
        if scannable(name):
            # Same three disclosures as the directory walk, for the same reason:
            # a cap the operator can see is a decision, a cap nobody records is a
            # blind spot. Order matters -- report the FIRST reason the file was
            # refused, so the note names the cap the operator can actually change.
            if size > max_bytes:
                if stats is not None:
                    stats["oversize_files"] += 1
                    if len(stats["oversize_examples"]) < 20:
                        stats["oversize_examples"].append((name, size))
                    if "refused" in stats:
                        stats["refused"][report_path(name)] = "oversize"
            elif binary:
                if stats is not None:
                    stats["binary_files"] += 1
                    if len(stats["binary_examples"]) < 20:
                        stats["binary_examples"].append((name, size))
                    if "refused" in stats:
                        stats["refused"][report_path(name)] = "binary"
        if scannable(name) and size <= max_bytes and not binary:
            # Report a path relative to the CWD, not the bare basename. A
            # single-file scan used to report "x.js" no matter how deep the
            # file actually lived, which is indistinguishable from every
            # other x.js in the tree and from any of its own historical
            # copies under a build worktree -- a downstream consumer
            # matching findings by file path had to re-derive the real path
            # itself to tell them apart. `scannable`/`is_code` still see the
            # plain basename above: they match name prefixes like ".env" and
            # "dockerfile", which a path would defeat.
            try:
                rel = report_path(os.path.relpath(target, os.getcwd()))
            except ValueError:
                # Cross-drive on Windows: no relative path exists.
                rel = report_path(name)
            out.append(ScanFile(target, rel, size, has_nul))
            if stats is not None and is_code(name):
                stats["kept_code_files"] += 1
        return out

    for root, dirs, files in os.walk(target, followlinks=False, onerror=onerror):
        # 🔴 `d != ".git"`, NOT `d.startswith(".git")`. The prefix form also ate
        # `.github/`, `.githooks/` and `.gitlab/`. Measured: the same credential in
        # `.github/workflows/ci.yml` and in `hooks/same.yml` gave file_count=1 --
        # only the second was found, and `secrets` still reported status "ok".
        #
        # Those directories are the opposite of noise: `.github/workflows/` is
        # EXECUTABLE CI code (a prime home for leaked tokens and for supply-chain
        # injection) and `.githooks/` is the conventional `core.hooksPath` location,
        # so the git-hook detector could not see hooks where they normally live.
        # `TEXT_NAMES` below lists `copilot-instructions.md` -- which lives under
        # `.github/` and was therefore unreachable, i.e. dead code.
        # engine_sca.py's own walker already skipped `".git"` exactly; this was the
        # outlier, not the convention.
        if stats is not None:
            for d in dirs:
                if d not in skip_dirs and d != ".git":
                    continue
                if os.path.basename(root) == ".git":
                    # Inside `.git` the pruning above already keeps only
                    # `hooks/`; counting the rest here would double-count what
                    # the parent level already refused.
                    continue
                pruned_root = os.path.join(root, d)
                for proot, _pdirs, pfiles in os.walk(pruned_root, followlinks=False):
                    for pfn in pfiles:
                        stats["skipped_dirs"][d] = stats["skipped_dirs"].get(d, 0) + 1
                        # Only files this walker WOULD have opened count toward the
                        # floor. A pruned `.git` object or a compiled artifact is
                        # not evidence that code went unread.
                        if scannable(pfn) and is_code(pfn):
                            stats["skipped_code_files"] += 1
                    del proot, _pdirs
        # 🔴 `.git/hooks/` IS THE ONE PLACE INSIDE `.git` THAT GIT EXECUTES, and
        # pruning `.git` wholesale made it invisible to every engine. An audit
        # put a `pre-commit` running a downloaded script through a shell at
        # `.git/hooks/pre-commit` -- the path git ACTUALLY runs -- and PRAETOR
        # reported zero findings, exit 0, `executes_on_load: no`. The identical
        # file at `.githooks/pre-commit`, a location git only uses when
        # `core.hooksPath` points there, was correctly reported HIGH twice.
        #
        # The stated reason for pruning `.git` is its object database and packs,
        # which is a sound argument about `objects/`, `refs/` and `logs/`. It is
        # not an argument about `hooks/`, and nobody noticed it was covering one.
        #
        # ⚠️ Descends into `hooks/` ONLY. Everything else under `.git` stays
        # pruned, so the cost is a handful of small files per repository.
        # ⚠️ The prune happens ONE LEVEL ABOVE the directory it removes, so a
        # check for "am I inside .git" never fires -- `.git` is deleted from
        # `dirs` before the walk descends. `.git` is therefore KEPT here, and
        # everything inside it except `hooks/` is pruned on the next iteration.
        # The first attempt at this got it wrong and found nothing.
        inside_git = os.path.basename(root) == ".git"
        if inside_git:
            dirs[:] = [d for d in dirs if d == "hooks"]
        else:
            dirs[:] = [
                d for d in dirs
                # `.git` survives the skip list SPECIFICALLY so the next
                # iteration can keep `hooks/` and prune the rest. It is in
                # `DEFAULT_SKIP_DIRS`, so testing `d != ".git"` alone left it
                # pruned and the first attempt at this found nothing.
                if (d == ".git" and _GIT_HOOKS_ARE_WALKED) or d not in skip_dirs
            ]
        for fn in files:
            if inside_git:
                # Only `.git/hooks/` is in scope. `.git/config`, `HEAD`, `index`
                # and the packs are not, and admitting them would put the object
                # database into every scan.
                continue
            ap = os.path.join(root, fn)
            rel = report_path(os.path.relpath(ap, target))
            sf = _consider_file(ap, rel, max_bytes, excludes, stats, mode=mode, admit=admit)
            if sf is not None:
                out.append(sf)
    if stats is not None:
        held = stats.setdefault("unlistable_dirs", [])
        for rel in unlistable:
            if rel not in held:
                held.append(rel)
    return out


def git_provenance(target: str) -> dict:
    """Read the target's commit identity by READING FILES, never by running git.

    A dashboard plotting findings over time needs to know which commit a scan
    was of. `target` may be any path, including one the caller does not trust.

    🔴 WHY THIS DOES NOT SHELL OUT TO `git`. Invoking git inside a directory makes
    git read THAT directory's `.git/config`, and git config can name external
    commands -- `core.fsmonitor`, `core.pager`, `diff.external`,
    `credential.helper`. Running git in an untrusted tree is therefore a
    plausible route to executing something the target chose, which is the one
    thing PRAETOR must never do.

    ⚠️ HONEST ABOUT THE EVIDENCE: I did not reproduce that execution. An attempt
    to do so failed for an unrelated reason (the fixture was not a valid
    repository, so git refused before reading any config) and therefore
    demonstrated nothing. The design is conservative on the STRUCTURE of the
    risk, not on a measurement -- and reading two small text files costs nothing,
    so there is no trade being made.

    Returns {} when the target is not a git checkout, which is not an error.
    """
    root = target if os.path.isdir(target) else os.path.dirname(os.path.abspath(target))
    git_dir = os.path.join(root, ".git")
    if not os.path.isdir(git_dir):
        return {}
    out: dict = {}
    try:
        with open(os.path.join(git_dir, "HEAD"), "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096).strip()
    except OSError:
        return {}

    if head.startswith("ref: "):
        ref = head[5:].strip()
        out["branch"] = ref.rsplit("/", 1)[-1]
        # Loose ref first; then the packed-refs table. Both are plain text.
        try:
            with open(os.path.join(git_dir, *ref.split("/")), "r",
                      encoding="utf-8", errors="replace") as fh:
                out["commit"] = fh.read(128).strip()
        except OSError:
            try:
                with open(os.path.join(git_dir, "packed-refs"), "r",
                          encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == ref:
                            out["commit"] = parts[0]
                            break
            except OSError:
                pass
    elif head:
        # Detached HEAD: the file holds the SHA directly.
        out["commit"] = head

    # ⚠️ VALIDATED, not trusted. These strings go into a report a dashboard
    # renders, and the target wrote them. A 40-character hex SHA is the only
    # shape accepted; a branch name is truncated and stripped of anything that
    # is not an ordinary ref character.
    sha = out.get("commit", "")
    if not (len(sha) == 40 and all(c in "0123456789abcdef" for c in sha.lower())):
        out.pop("commit", None)
    if "branch" in out:
        clean = "".join(c for c in out["branch"] if c.isalnum() or c in "._-/")[:100]
        if clean:
            out["branch"] = clean
        else:
            out.pop("branch")
    return out


class FileText(str):
    """Decoded file text that also holds a reading without zero bytes.

    `without_nuls` is the file bytes with every zero byte removed, decoded as
    UTF-8. `wide` is True when the main text is the UTF-16 decoding.
    """

    def __new__(cls, value: str, without_nuls: str, wide: bool):
        obj = str.__new__(cls, value)
        obj.without_nuls = without_nuls
        obj.wide = bool(wide)
        return obj


def reading_without_nuls(text: str) -> str:
    """The second reading of `text`, or `text` when there is none.

    A `FileText` carries `without_nuls`. A plain `str` with a zero byte
    uses `text.replace("\\x00", "")`, so a test that passes a plain string
    still works.
    """
    extra = getattr(text, "without_nuls", None)
    if isinstance(extra, str):
        return extra
    if text and "\x00" in text:
        return text.replace("\x00", "")
    return text


def reading_is_wide(text: str) -> bool:
    """True when the main text is the UTF-16 decoding of the file."""
    return bool(getattr(text, "wide", False))


def drop_second_reading(first: list, second: list) -> list:
    """Keep a second-reading finding unless the first reading already has it.

    Drop only when the first reading has an unfiltered finding with the same
    rule and the same line. Two findings of one rule on one line inside one
    reading stay two.
    """
    seen = {
        (getattr(f, "rule_id", ""), getattr(f, "line", 0))
        for f in first
        if not getattr(f, "filtered", False)
    }
    return [
        f for f in second
        if (getattr(f, "rule_id", ""), getattr(f, "line", 0)) not in seen
    ]


def file_text_digest(text: str) -> str:
    """Digest of the main text, and of `without_nuls` when that reading exists.

    Length prefixes keep the two texts from being confused with one longer
    text. A plain `str` hashes as the main text alone.
    """
    main = text.encode("utf-8", "surrogatepass")
    extra = getattr(text, "without_nuls", None)
    if not isinstance(extra, str):
        return hashlib.sha256(main).hexdigest()
    extra_b = extra.encode("utf-8", "surrogatepass")
    packed = (
        len(main).to_bytes(8, "big") + main
        + len(extra_b).to_bytes(8, "big") + extra_b
    )
    return hashlib.sha256(packed).hexdigest()


def _decode_without_nuls(data: bytes, *, wide: bool) -> str:
    stripped = data.replace(b"\x00", b"")
    if wide:
        return stripped.decode("utf-8", errors="replace")
    return stripped.decode("utf-8", errors="surrogatepass")


def read_text(path: str, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """
    Read a file as text without ever executing it. Decodes UTF-8 with
    'surrogatepass' so that smuggled/undecodable code points survive intact for
    the AI-security engine to inspect, rather than being silently dropped.

    When the file holds a zero byte, the result is a `FileText`: the same
    main text as before, plus `without_nuls` and `wide`. The UTF-16 reading
    may add a reading. It never replaces the bytes with the zero bytes taken
    out.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError:
        return ""
    # 🔴 THIS RAISES ON AN INVALID START BYTE, AND THAT IS THE SAFE DIRECTION.
    #
    # A `surrogateescape` fallback was added 2026-08-13 and REVERTED the same day.
    # It stopped the crash, and in doing so converted a LOUD failure into a SILENT
    # MISS. Measured by an independent auditor, aisec engine, identical trees but
    # for one byte inside the word "previous":
    #
    #   payload intact            -> exit 1, aisec ok,      1 finding
    #   payload + 1 invalid byte:
    #       with the fallback     -> exit 0, aisec **ok**,  0 findings
    #       without it (here)     -> exit 3, aisec [error] "codec can't decode"
    #
    # The bad byte becomes U+DCxx, so a pattern spanning it no longer matches --
    # while the text stays perfectly legible to a human AND to the agent that
    # reads the file, which IS the threat model. The operator was told the engine
    # could not read the file; the fallback told them it looked and found nothing.
    # ⇒ **Reversibility of the STRING is not preservation of DETECTION**, and that
    # was the false step in the comment that justified the fallback.
    #
    # It also moved a contained engine error into an uncaught UnicodeEncodeError
    # in the report writer, which left a 0-byte .txt and no .json at all.
    #
    # ⚠️ COST, ACCEPTED DELIBERATELY: a target carrying any non-UTF-8 file -- e.g.
    # any venv with `joblib`, which ships one to TEST encoding handling -- gets
    # `[error]` and exit 3 rather than a scan. That is a scanner saying "I could
    # not measure this", which is correct and actionable. The proper fix is to
    # keep a fallback AND record each decode failure as a per-file fact the report
    # surfaces, so the engine never reports `ok` about a file it could not read.
    # Designed, not built: it needs its own audit, not a fourth same-night patch.

    # 🔴 UTF-16 WITHOUT A BOM DECODED TO GARBAGE AND THE REPORT SAID IT WAS READ.
    #
    # Windows PowerShell 5.1's `Out-File` and `Set-Content` write UTF-16LE with
    # no byte-order mark by default, so this is an ordinary file on the machine
    # PRAETOR was built on, not an exotic one. Its bytes decode cleanly as UTF-8
    # -- `A\x00W\x00S\x00` -- so nothing raises, nothing is recorded unreadable,
    # and every pattern fails because a NUL sits between each pair of letters.
    #
    # An audit measured it: `AWS_ACCESS_KEY_ID=<key>` in UTF-16LE gave exit 0,
    # zero findings, `secrets [ran] 0 raw finding(s)`, and a report line stating
    # "NUL-bearing text files: 1 (retained for text scanning)". The same text in
    # UTF-8 gave exit 1, HIGH. With a BOM the scan correctly exited 3 -- so the
    # safe path depended on a byte the attacker chooses.
    #
    # ⚠️ Detected by SHAPE, not by guessing: a NUL at every second offset in the
    # sniff, which text in any single-byte encoding never produces. The UTF-16
    # text is the main reading when the shape matches. The engines also read
    # `without_nuls`, so a misdetection cannot hide the bytes with the zeros
    # taken out.
    if b"\x00" not in data:
        return data.decode("utf-8", errors="surrogatepass")
    decoded_utf16 = _decode_if_utf16_without_bom(data)
    if decoded_utf16 is not None:
        return FileText(
            decoded_utf16, _decode_without_nuls(data, wide=True), True)
    main = data.decode("utf-8", errors="surrogatepass")
    return FileText(main, _decode_without_nuls(data, wide=False), False)


def _decode_if_utf16_without_bom(data: bytes):
    """Return decoded text if `data` looks like BOM-less UTF-16, else None.

    A BOM is handled by the ordinary decode path; this is only for its absence.

    🔴 THE SHAPE TEST READS THE WHOLE FILE, AND THE FIRST VERSION READ 4 KB.
    That version took its decision from `data[:4096]` and applied the result to
    ALL of `data`, which is an attacker-controlled whole-file blinding: prefix a
    UTF-8 file with about 1200 bytes of `x-then-NUL` and every byte after it decodes
    as CJK mojibake. An audit demonstrated it -- a file holding a live-shaped AWS
    secret key went from FOUND to MISSED, with `file_count` intact,
    `unreadable_files: 0` and no coverage note anywhere.

    That is strictly worse than the miss it was written to fix. The original bug
    was TOOL-PRODUCED (PowerShell 5.1 writes BOM-less UTF-16LE by default); the
    regression was ATTACKER-CHOSEN. Deciding on a sample and acting on the whole
    is the defect, so the sample is gone.

    ⚠️ Cost, accepted: the ratio is now computed over the entire file rather than
    a 4 KB window. The work is two passes over bytes already in memory, and it is
    only reached when a NUL is present at all -- which no ordinary source file
    contains.
    """
    # ⚠️ `b"\x00"`, written as an ESCAPE. An earlier edit wrote a real NUL byte
    # into this source, which then had to be stripped -- leaving `b"" not in
    # data`. That is always False, so the guard silently degraded to a length
    # check and the whole-file NUL census ran on every file in every scan. The
    # module still imported and every test still passed; only reading the bytes
    # found it.
    if len(data) < 16 or b"\x00" not in data:
        return None
    # Trim to an even length so the two offset classes are the same size.
    even = data[: len(data) - (len(data) % 2)]
    pairs = len(even) // 2
    if pairs == 0:
        return None
    at_odd = sum(1 for i in range(1, len(even), 2) if even[i] == 0)
    at_even = sum(1 for i in range(0, len(even), 2) if even[i] == 0)
    # ASCII-range UTF-16 puts a NUL in EVERY high byte. Require a strong majority
    # rather than all of them, so a handful of non-ASCII characters does not
    # disqualify the file -- and require the OTHER offset class to be nearly free
    # of NULs, which is what separates real UTF-16 from binary noise.
    #
    # ⚠️ BOTH TESTS NOW SPAN THE WHOLE FILE. A prefix cannot carry the decision
    # for a body that disagrees with it: 1200 bytes of `x-then-NUL` in front of a
    # 3 KB UTF-8 payload leaves the odd-offset NUL ratio far below the threshold,
    # so the main text stays the UTF-8 decoding. The engines still read
    # `without_nuls` as well, because the file holds zero bytes.
    for null_offsets, other, encoding in ((at_odd, at_even, "utf-16-le"),
                                          (at_even, at_odd, "utf-16-be")):
        if null_offsets >= pairs * 0.9 and other <= pairs * 0.1:
            try:
                return data.decode(encoding, errors="surrogatepass")
            except (UnicodeDecodeError, LookupError):
                return None
    return None


def read_bytes(path: str, max_bytes: int) -> bytes:
    """
    Read up to `max_bytes` of a file's RAW content without ever executing,
    importing, or decoding it. Parallel in shape to `read_text`, for engines
    (currently: `model`) that need genuine bytes rather than decoded text --
    feeding pickle-opcode bytes through `read_text`'s UTF-8 decoder would
    corrupt or outright reject them (`errors="surrogatepass"` decodes, it does
    not round-trip arbitrary binary).

    Bounded: never read more than `max_bytes`. An OSError goes up. The
    caller in `praetor.py` records it, so a model file that cannot be opened
    is a named blind spot.

    No decoding is attempted and none is possible to get wrong: unlike
    `read_text`, there is no codec here that could raise on an invalid byte,
    so there is nothing analogous to `read_text`'s documented
    "raises on an invalid start byte" behaviour to preserve.
    """
    with open(path, "rb") as fh:
        return fh.read(max_bytes)
