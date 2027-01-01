"""
PRAETOR SAST engine -- a thin, honest wrapper around Semgrep (OSS).

Semgrep is the industry-standard open-source static analyzer (OWASP Top 10,
injection, auth, many languages). PRAETOR does not reimplement it; it runs it,
parses its JSON, and normalizes the results into the shared Finding model.

Runtime detection, in order of preference. Each candidate is PROBED -- asked for
its version and required to answer -- and a candidate that fails falls through to
the next, so a broken install cannot mask a working runtime beside it:
  1. NATIVE   `semgrep` on PATH
  2. WSL      `wsl -d <distro> <abs path> ...`  (paths translated to /mnt/<drive>/...)
  3. DOCKER   `docker run --rm -v <target>:/src semgrep/semgrep ...`

⚠️ This block used to claim native Windows semgrep was "verified working,
v1.170.0+". A pip-installed `semgrep.EXE` that exits 1 and prints nothing is a
common enough state that this repo's own development box was in it, undetected,
while the docstring said otherwise. Runtime availability is a property of the
box in front of you; nothing stated here can establish it.

Rulesets: PRAETOR ships an offline baseline (rules/semgrep-praetor.yaml) that
always runs, and by default ALSO pulls Semgrep's curated registry packs
(p/owasp-top-ten, p/security-audit) when the network is reachable. Use
--no-registry for fully offline / reproducible scans.

Semgrep performs static analysis only; it never executes the scanned code.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil  # noqa: F401 -- unused here; tests patch shutil.which through this module
import subprocess
import time

import core
from core import (Finding, Severity, Confidence, split_lines, cut_snippet,
                   ENGINE_OK, ENGINE_PARTIAL_PARSE, ENGINE_ERROR)

#: Added 2026-09-02, per references/audits/2026-09-02-aisec-competitor-survey.md:
#: `p/ai-best-practices` is free, community-origin, unauthenticated (no
#: `semgrep login`, confirmed live), and covers MCP SSRF, MCP command
#: injection, unsanitized MCP tool-call returns, and unsafe LangChain
#: `exec` -- a real gap, since PRAETOR's aisec engine covers agentic threats
#: via pattern matching but SAST pulled nothing agent-code-specific before
#: this. Verified live before adding: `semgrep --config p/ai-best-practices`
#: loads 27 rules, zero rule-ID overlap with the two packs already below.
DEFAULT_REGISTRY_CONFIGS = ["p/owasp-top-ten", "p/security-audit", "p/ai-best-practices"]
#: Overall semgrep budget, in seconds.
#:
#: 🔴 THIS WAS A HARD-CODED CONSTANT WITH NO OPERATOR OVERRIDE, AND THAT IS A
#: COVERAGE CEILING NOBODY COULD RAISE. Measured 2026-08-23 on a real 7,369-file
#: target: semgrep exceeded 900s and the engine returned `error` twice -- once in
#: a four-engine run and once running alone. PRAETOR correctly returned exit 3
#: rather than a clean result, so it was never a false clean. But the only way to
#: get any static analysis at all was to PARTITION the tree by hand and scan 20
#: directories separately, which is not something a CI caller can do.
#:
#: ⇒ The failure mode of an unraisable ceiling is a silent absence of SAST on
#: exactly the largest and most interesting codebases -- the ones most worth
#: scanning. A budget is an operator decision, so it is now one.
#:
#: ⚠️ RAISING IT IS SAFE; LOWERING IT IS ALSO SAFE. A timeout produces an engine
#: `error`, which the exit-code floor already turns into 3. There is no setting
#: of this value that converts a timeout into a passing scan.
_SEMGREP_TIMEOUT_DEFAULT = 900
_SEMGREP_TIMEOUT = int(os.environ.get("PRAETOR_SEMGREP_TIMEOUT") or _SEMGREP_TIMEOUT_DEFAULT)
_SEMGREP_VERSION = "1.177.0"
_SEMGREP_DOCKER_IMAGE = f"semgrep/semgrep:{_SEMGREP_VERSION}"

#: Disables semgrep's own `.semgrepignore` handling, so the SCANNED TREE cannot
#: decide what gets scanned. See the long note at the call site.
#:
#: ⚠️ IT IS AN EXPERIMENTAL FLAG (`--x-` prefix), so it is not a stable contract.
#: Measured through this code path 2026-08-13: if semgrep DROPS the flag entirely
#: the run errors (`unknown option`) and PRAETOR reports `error` -> exit 3, which
#: fails SAFE. The dangerous case is the other one: the flag surviving as an
#: ACCEPTED NO-OP (deprecated-but-tolerated, or renamed in meaning). Then semgrep
#: succeeds, honours the ignore file again, and nothing errors.
#: ⇒ That is why the flag is NOT the guarantee. The guarantee is `_scanned_count()`
#: below, which measures what semgrep actually opened.
_SEMGREPIGNORE_OFF = "--x-ignore-semgrepignore-files"
_DISABLE_NOSEM = "--disable-nosem"
_RETRYABLE_FLAGS = (_SEMGREPIGNORE_OFF, _DISABLE_NOSEM)

#: Product names that semgrep takes in `--config`, alone or in a comma list
#: (`is_product_names` in config_resolver.py, 1.189.0).
_SEMGREP_PRODUCTS = frozenset({"policy", "supply-chain", "code", "secrets"})


def _is_registry_config(config: str) -> bool:
    """Will semgrep read this `--config` as a registry name or a URL, not as a path?

    🔴 IT DECIDES FROM THE TEXT, BEFORE IT LOOKS FOR A FILE, and so must this. The
    tree can hold a file under any of these spellings: `https://host/x.yaml` is also
    the path `https:/host/x.yaml`. Taking one for a file would let the scanned tree
    replace the operator's ruleset, or stop it from counting as coverage.
    """
    value = os.fspath(config)
    return (value[:2] in ("p/", "r/", "s/") or "://" in value
            or value in ("auto", "r2c")
            or set(value.split(",")) <= _SEMGREP_PRODUCTS)


def _shown_url(url: str) -> str:
    """A URL without the parts that can hold a password or a signature."""
    scheme, mark, rest = url.partition("://")
    if not mark:
        return url
    if "@" in rest:
        # A password can hold any character, so nothing says where it ends.
        return scheme + mark + "***"
    place = re.split("[?#]", rest, maxsplit=1)[0]
    return scheme + mark + place + ("?***" if place != rest else "")


def hide_config_secrets(detail: str, configs) -> str:
    """`detail` without the private parts of the operator's config URLs.

    A presigned URL is a credential, and the detail goes to every report and to the CI
    log. The config itself is replaced first, because it can hold a space or a quote.
    Then each other URL: a tool can print the config in another spelling.
    """
    urls = sorted((config for config in configs or [] if "://" in config), key=len, reverse=True)
    if not urls:
        return detail
    for url in urls:
        for spelling in (url, repr(url)[1:-1]):
            detail = detail.replace(spelling, _shown_url(url))
    # The punctuation after a URL belongs to the sentence.
    return re.sub(r"([A-Za-z][\w+.-]*://[^\s'\"<>]*?)([;,)\]]*(?=[\s'\"<>]|\Z))",
                  lambda match: _shown_url(match[1]) + match[2], detail)


def _without_config_folder(rule_id: str, folders) -> str:
    """semgrep's rule id without the path of the folder that `--config` named.

    semgrep builds the id of a local rule from the path of its file. PRAETOR gives it
    absolute paths, so the id would carry the operator's directories, user name
    included, into the report. Same steps as `convert_config_id_to_prefix`.
    """
    for folder in sorted(folders, key=len, reverse=True):
        dotted = re.sub(r"[\\/]+", ".", folder).lstrip(".")
        prefix = re.sub(r"[^a-zA-Z0-9._-]", "", dotted) + "."
        if prefix != "." and rule_id.startswith(prefix):
            return rule_id[len(prefix):]
    return rule_id

#: Ignore files that live in the SCANNED TREE and can shrink semgrep's scope.
#: ⚠️ Used ONLY to enrich an error message. It is deliberately NOT part of the
#: scope guard's condition any more -- gating the guard on this list is exactly
#: what made the first version miss two total-shrink routes. See the guard.
_TARGET_CONTROLLED_IGNORE_FILES = (".semgrepignore",)

# Detection and walker admission share core's source-kind authority. These
# compatibility views do not declare eligibility; rules and runtime admission do.
_LANGUAGE_BY_EXTENSION = core.SOURCE_LANGUAGE_BY_EXTENSION
_CODE_EXTENSIONS = frozenset(_LANGUAGE_BY_EXTENSION)


_INLINE_LANGUAGES = re.compile(r"^    languages\s*:\s*\[([^]]*)\]\s*(?:#.*)?$")
_RULE_START = re.compile(r"^  -\s+id\s*:\s*(\S.*?)\s*$")
_RULE_KEY = re.compile(r"^    ([A-Za-z][A-Za-z0-9_-]*)\s*:")
_DUMP_RULE_START = re.compile(
    r'(?:  \[| {3,4})\{ Rule\.id\s*=\s*\(\s*"[^"]+"\s*,\s*_\s*\)\s*;'
)
_DUMP_INVALID_RULES_FIELD = re.compile(r"  invalid_rules\s*=")
_DUMP_RECORD_START = re.compile(r"\{ Rule_fetching\.rules\s*=")
_DUMP_RULES_HEADER = re.compile(r"(?:Rule_fetching\.rules|\brules)\s*=")
# Each token starts with its plain text: that is what makes a search in 70 MB fast.
_DUMP_TARGET_TOKEN = re.compile(r"target_selector\s*=")
_DUMP_TARGET_FIELD = re.compile(
    r"target_selector\s*=\s*(?:(?:\(Some\s*\[([^]]+)\]\))|None)\s*;\s*"
    r"target_analyzer\s*=",
)
_DUMP_PATH_TOKEN = re.compile(r"paths(?<=\bpaths)\s*=")
_DUMP_PATH_FIELD = re.compile(
    r"paths\s*=\s*(?:(None\s*;)|\(Some\s*\{\s*Rule\.require\s*=\s*"
    r"(\[\]|\[)(\s*;\s*exclude\s*=\s*\[\])?)",
)

#: The one eligibility alias authority. Keys are PRAETOR's detected-language
#: names; values are the Semgrep language IDs PRAETOR recognizes.
#: Recognition does not imply coverage: an empty alias set (currently
#: Objective-C), or a future detected language absent from this table, cannot
#: be covered.
SAST_LANGUAGE_ALIASES = {
    "shell": frozenset({"bash", "sh"}),
    "python": frozenset({"python", "python3", "py"}),
    "javascript": frozenset({"javascript", "js"}),
    "typescript": frozenset({"typescript", "ts"}),
    "java": frozenset({"java"}),
    "kotlin": frozenset({"kotlin", "kt"}),
    "go": frozenset({"go", "golang"}),
    "ruby": frozenset({"ruby"}),
    "php": frozenset({"php"}),
    "csharp": frozenset({"csharp", "c#"}),
    "c": frozenset({"c"}),
    "cpp": frozenset({"cpp", "c++"}),
    "rust": frozenset({"rust"}),
    "swift": frozenset({"swift"}),
    "scala": frozenset({"scala"}),
    "lua": frozenset({"lua"}),
    "dart": frozenset({"dart"}),
    "objective-c": frozenset(),
    "terraform": frozenset({"terraform", "hcl", "tf"}),
    "vue": frozenset({"vue"}),
}

#: Analyzers that read every file. A match of one says nothing about a parser.
_ANY_LANGUAGE_IDS = frozenset({"generic", "regex", "none"})

_monotonic = time.monotonic

#: What the scan switches off with flags, for the commands that have no such flags.
#: Native takes these in the environment. WSL and docker cannot see that
#: environment, so `_semgrep_command` writes the same pairs into argv.
_SEMGREP_QUIET = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}


def _semgrep_command(mode, prefix, arguments, *, program=None, network="host",
                     volumes=()):
    """The whole argument list that starts Semgrep in this runtime.

    Native without `program` is `[*prefix, *arguments]`, as before. WSL puts
    the two settings after `/usr/bin/env`, because the Windows environment
    does not reach the distro. Docker passes them with `-e`.
    """
    settings = [f"{name}={value}" for name, value in _SEMGREP_QUIET.items()]
    if mode == "native":
        return [*prefix[:-1], program or prefix[-1], *arguments]
    if mode == "wsl":
        return [*prefix[:-1], "/usr/bin/env", *settings,
                program or prefix[-1], *arguments]
    if mode == "docker":
        command = [*prefix, "run", "--rm", "--network", network]
        for item in settings:
            command += ["-e", item]
        for volume in volumes:
            command += ["-v", volume]
        command += [_SEMGREP_DOCKER_IMAGE, program or "semgrep", *arguments]
        return command
    raise ValueError(mode)


class RulesetEligibilityError(RuntimeError):
    """Pinned rules cannot establish a trustworthy eligibility population."""


class RulesetRuntimeUnavailable(RuntimeError):
    """The rules are locally well-formed but Semgrep is unavailable to resolve them."""


class FilenameMetadataQueryError(RuntimeError):
    """The engine-path or extension-list query did not prove filename admission."""

    def __init__(self, query: str, reason: str):
        super().__init__(f"SAST {query} failed: {reason}")


#: Linux BINPRM_BUF_SIZE. The kernel cuts a longer first line, so it proves nothing.
_SHEBANG_LINE_LIMIT = 256
#: The size limit of every scan, and of a script that a second scan reads.
_MAX_TARGET_BYTES = 3_000_000
#: Bytes copied for one language. The target decides how many scripts it has.
_COPY_BOUND = 500_000_000
#: Entries read in an operator rules folder. A larger folder grants no coverage.
_CONFIG_WALK_BOUND = 20_000
#: One wording for a SAST process that had no time left or ran out of it.
_BUDGET_ENDED = "SAST time budget ended"
_NOTHING_SCANNED = "not scanned: every file of this run"


def _detected_language_for_id(name: str):
    value = name.strip().strip("'\"").lower()
    for detected, aliases in SAST_LANGUAGE_ALIASES.items():
        if value in aliases:
            return detected
    return None


def _normalized_config_source(config: str, *, force_local: bool = False) -> str:
    """One identity for every config, from coverage resolution through scanning.

    The operator wrote a path relative to their own directory, and the tool runs in
    another one, so a file becomes absolute here. `~` is expanded here too, and not
    left to semgrep: the trust check and the docker mount need the same path. Text
    that names no file stays as it is, and semgrep then rejects it in an empty
    directory. Making it absolute would name a place in the current directory, which
    is usually the target.
    """
    value = os.fspath(config)
    if not force_local:
        if _is_registry_config(value):
            return value
        value = os.path.expanduser(value)
        if value.startswith("~") or not os.path.exists(value):
            return value
    return os.path.abspath(value)


def _is_local_config(config: str) -> bool:
    """Whether a NORMALIZED config is a file or folder of this machine.

    `isabs` first: a registry name must not match a file in the current directory.
    """
    return os.path.isabs(config) and os.path.exists(config)


def bundled_rules_folder(modules: str, beside_name: str = "praetor_rules",
                       source_name: str = "rules") -> str:
    """The one place of a bundled folder for the program in the folder `modules`.

    A wheel installs it as `beside_name` beside the modules, whatever the way of the
    install. Only a source tree has it in `../source_name`, and its own `pyproject.toml`
    proves that it is one. An installed program never looks there: `pip install --target`
    can put it into a project that has a folder of that name of its own, and the bundled
    files are trusted without a further check.
    """
    beside = os.path.join(modules, beside_name)
    root, folder = os.path.split(modules)
    if folder.lower() != "scripts" or os.path.isdir(beside) or glob.glob(os.path.join(
            glob.escape(modules), "praetor_security-*.dist-info")):
        return beside
    try:
        with open(os.path.join(root, "pyproject.toml"), encoding="utf-8") as fh:
            ours = re.search(r'^name = "praetor-security"$', fh.read(), re.M)
    except (OSError, UnicodeError):
        ours = None
    return os.path.join(root, source_name) if ours else beside


def _default_bundled_rules_path() -> str:
    folders = [os.environ.get("PRAETOR_RULES_DIR"),
               bundled_rules_folder(os.path.dirname(os.path.abspath(__file__)))]
    paths = [os.path.join(folder, "semgrep-praetor.yaml") for folder in folders if folder]
    return next(filter(os.path.isfile, paths), paths[-1])


def pinned_rule_languages(bundled_rules: str) -> frozenset:
    """Detected-language names declared by the pinned bundled rules.

    A malformed, unreadable, or missing file raises rather than collapsing to an
    empty declaration population.

    Compatibility/introspection API only. It does not implement ``covers(L)``:
    it cannot validate rules or account for path filters and operator configs.
    ``language_coverage`` is the eligibility authority and resolves rules with
    Semgrep itself.
    """
    declared = set()
    try:
        with open(bundled_rules, encoding="ascii") as fh:
            lines = fh.readlines()
    except (OSError, UnicodeError) as exc:
        raise RulesetEligibilityError(
            f"pinned SAST rules unavailable: {bundled_rules}: {exc}"
        ) from exc

    content = [line.rstrip("\r\n") for line in lines
               if line.strip() and not line.lstrip().startswith("#")]
    if not content or content[0] != "rules:" or content.count("rules:") != 1:
        raise RulesetEligibilityError("pinned SAST rules are malformed: missing top-level rules")

    starts = [i for i, line in enumerate(lines) if _RULE_START.match(line)]
    if not starts:
        raise RulesetEligibilityError("pinned SAST rules are malformed: no rules found")
    starts.append(len(lines))
    for start, end in zip(starts, starts[1:]):
        block = lines[start:end]
        keys = [match.group(1) for line in block if (match := _RULE_KEY.match(line))]
        matches = [_INLINE_LANGUAGES.match(line) for line in block]
        matches = [match for match in matches if match]
        if (len(matches) != 1
                or not {"languages", "message", "severity"}.issubset(keys)
                or not any(key.startswith("pattern") for key in keys)):
            rule_id = _RULE_START.match(lines[start]).group(1)
            raise RulesetEligibilityError(
                f"pinned SAST rule {rule_id!r} is malformed"
            )
        raw_items = [item.strip().strip("'\"")
                     for item in matches[0].group(1).split(",")]
        if (not raw_items or any(not item for item in raw_items)
                or any(not re.fullmatch(r"[A-Za-z0-9_+#.-]+", item)
                       for item in raw_items)):
            raise RulesetEligibilityError("pinned SAST rule has an empty languages list")
        declared.update(map(_detected_language_for_id, raw_items))
    return frozenset(declared - {None})


def _dump_lines(output: str, word: str, line):
    """Where the lines start that match `line`, or None if `word` is anywhere else as well.

    🔴 THE TEXT OF A RULE CAN LOOK LIKE ANY LINE OF THE DUMP. Semgrep prints a compiled glob
    or regex as it is, with its line breaks. So brackets and quotes cannot be counted, and
    the look of a line proves nothing. But semgrep prints the source of that text as a
    string, too. There a line break is an escape and the word stays, in a place where no
    line starts. So one word that is not at its place makes the whole dump ambiguous.
    """
    starts = []
    at = output.find(word)
    while at >= 0:
        start = output.rfind("\n", 0, at) + 1
        if start in starts[-1:] or not line.match(output, start):
            return None
        starts.append(start)
        at = output.find(word, at + 1)
    return starts


def _dump_rule_blocks(output: str, end: int):
    """The text of each rule before `end`, or None when the list is not understood."""
    header = _DUMP_RULES_HEADER.search(output, 0, end)
    starts = _dump_lines(output, "Rule.id", _DUMP_RULE_START)
    if header is None or starts is None:
        return None
    if not starts:
        empty = re.fullmatch(r"\s*\[\s*\]\s*;\s*", output[header.end():end])
        return [] if empty else None
    if output[header.end():starts[0]].strip() or [
            start for start in starts if output.startswith("  [", start)] != starts[:1]:
        return None
    blocks = [output[start:stop] for start, stop in zip(starts, [*starts[1:], end])]
    closed = [re.search(r"\}\s*(\]?)\s*;\s*\Z", block[-200:]) for block in blocks]
    if not all(closed) or [bool(match[1]) for match in closed] != (
            [False] * (len(blocks) - 1) + [True]):
        return None
    return blocks


def _dump_field(block: str, token, field):
    """The one field of this name in a rule, or None. A second one can be text of the rule."""
    places = [match.start() for match in token.finditer(block)]
    return field.match(block, places[0]) if len(places) == 1 else None


def _rules_from_semgrep_dump_record(output: str):
    """Parse one validated Rule_fetching record, or fail it closed."""
    invalid_fields = _dump_lines(output, "invalid_rules", _DUMP_INVALID_RULES_FIELD)
    if invalid_fields is None or len(invalid_fields) != 1:
        return None
    invalid_at = invalid_fields[0]
    if not re.fullmatch(
            r"  invalid_rules\s*=\s*\[\s*\]\s*;\s*(?:origin\s*=.*)?\}\s*",
            output[invalid_at:], flags=re.DOTALL):
        return None
    blocks = _dump_rule_blocks(output, invalid_at)
    if blocks is None:
        # Partial parsing is more dangerous than total failure: a surviving
        # subset could falsely establish coverage for an optional source.
        return None
    rules = []
    for block in blocks:
        # Rule-controlled pattern, fix, and metadata text can contain strings
        # shaped like resolved fields on either side of the real fields. There
        # is no trustworthy way to choose among duplicates in this textual dump
        # format, so ambiguity invalidates the whole source fail-closed.
        target_match = _dump_field(block, _DUMP_TARGET_TOKEN, _DUMP_TARGET_FIELD)
        paths_match = _dump_field(block, _DUMP_PATH_TOKEN, _DUMP_PATH_FIELD)
        if target_match is None or paths_match is None:
            # A future dump shape cannot safely establish coverage either.
            return None
        # generic, regex, and none resolve with target_selector=None. Preserve
        # the validated rule in the population, but give it no language IDs so
        # it cannot count for any detected language.
        raw_languages = target_match.group(1)
        language_ids = frozenset(
            item.strip().lower() for item in raw_languages.split(";")
            if item.strip()
        ) if raw_languages is not None else frozenset()
        has_include = paths_match.group(1) is None and paths_match.group(2) != "[]"
        # Any text that does not prove two empty lists is a filter.
        has_filter = has_include or (
            paths_match.group(1) is None and paths_match.group(3) is None)
        rules.append({"languages": language_ids, "has_include": has_include,
                      "has_filter": has_filter})
    return rules


def _rules_from_semgrep_dump(output: str):
    """Extract rules only when every resolved config record validates.

    Semgrep emits one ``Rule_fetching`` record per loaded local config file.
    Each record owns its own final ``invalid_rules`` field; accepting a valid
    subset while another record is malformed would falsely establish coverage.
    Older Semgrep dump shapes are one implicit record and remain supported.
    """
    record_starts = _dump_lines(output, "Rule_fetching.rules", _DUMP_RECORD_START)
    if record_starts is None:
        return None
    if not record_starts:
        records = [output]
    else:
        if output[:record_starts[0]].strip():
            return None
        records = [
            output[start:stop]
            for start, stop in zip(record_starts, [*record_starts[1:], len(output)])
        ]
    resolved = []
    for record in records:
        rules = _rules_from_semgrep_dump_record(record)
        if rules is None:
            return None
        resolved.extend(rules)
    return resolved


def _resolves_through(path: str, folder: str) -> bool:
    """Whether the system enters `folder` anywhere on its way to `path`.

    Raises OSError when `path` leads nowhere. `here` never contains a link, so a path
    into `folder` must pass `folder` itself, and "is this the same folder" is enough.
    """
    goal = os.stat(folder)
    drive, tail = os.path.splitdrive(path)
    here, rest, links = drive + os.sep, tail.split(os.sep), 0
    while not os.path.samestat(os.stat(here), goal):
        if not rest:
            return False
        name = rest.pop(0)
        if name == "..":
            here = os.path.dirname(here)
        elif name not in ("", "."):
            step = os.path.join(here, name)
            if not os.path.islink(step):
                here = step
                continue
            links += 1
            if links > 40:
                raise OSError(f"too many links: {path}")
            text = os.readlink(step).replace("/", os.sep)
            drive, tail = os.path.splitdrive(text)
            rest = tail.split(os.sep) + rest
            if os.path.isabs(text):
                here = drive + os.sep
    return True


def _config_crosses_target_trust_boundary(config: str, target: str) -> bool:
    """Whether the target has a say in which rules this local config holds.

    🔴 EVERY STEP COUNTS, NOT ONLY WHERE THE PATH ENDS. Who owns one link of the
    chain chooses the file behind it, and can choose one outside the target.
    `os.walk` follows links to folders, because semgrep could load rules from behind
    them. A loop, an unreadable folder, a dead link and the bound are "not proven".
    """
    config = _normalized_config_source(config)
    if not target or not _is_local_config(config):
        return False

    def owned(path):
        # realpath as well: it also resolves what is not a link, as a Windows junction.
        return any(_resolves_through(way, target) for way in {path, os.path.realpath(path)})

    def unproven(error):
        raise error

    seen = 0
    try:
        if not os.path.isdir(config):
            return owned(config)
        # A folder that holds the target leads into it, too.
        for root, _dirs, files in os.walk(config, onerror=unproven, followlinks=True):
            seen += 1 + len(files)
            if seen > _CONFIG_WALK_BOUND or owned(root) or any(
                    owned(os.path.join(root, name)) for name in files):
                return True
    except (OSError, ValueError):
        return True
    return False


def _docker_local_config_mount(config: str):
    """Return one stable, read-only Docker binding for an exact local source."""
    source = _normalized_config_source(config, force_local=True)
    identity = hashlib.sha256(os.fsencode(os.path.realpath(source))).hexdigest()[:20]
    target = f"/praetor-config-{identity}"
    return source, target, f"{source}:{target}:ro"


def _dump_config_command(runtime: dict, config: str):
    """Build config resolution for the same Semgrep runtime used by the scan."""
    resolved = _normalized_config_source(config)
    is_local = _is_local_config(resolved)
    mode = runtime["mode"]
    arguments = ["show", "dump-config"]
    if mode == "native":
        return _semgrep_command(mode, runtime["prefix"], [*arguments, resolved])
    if mode == "wsl":
        # Absolute: the distro would look a bare name up on its own PATH.
        config_arg = _win_to_wsl(resolved) if is_local else resolved
        return _semgrep_command(mode, runtime["prefix"], [*arguments, config_arg])
    if mode == "docker":
        if is_local:
            _source, mount_target, binding = _docker_local_config_mount(resolved)
            return _semgrep_command(
                mode, runtime["prefix"], [*arguments, mount_target],
                volumes=(binding,))
        return _semgrep_command(mode, runtime["prefix"], [*arguments, resolved])
    return []


def _resolve_rule_source(config: str, runtime: dict, timeout: int = 60, tools=None):
    """Resolve one config with Semgrep; return validated rules or ``None``."""
    command = _dump_config_command(runtime, config)
    if not command:
        return None
    try:
        completed = core.run_tool(command, timeout=timeout, tools=tools, env=_SEMGREP_QUIET)
        if completed.returncode != 0:
            return None
        return _rules_from_semgrep_dump(completed.stdout or "")
    except (OSError, subprocess.SubprocessError, MemoryError):
        return None


def _source_rule_counts(rules, counts_if=lambda rule: not rule["has_include"]) -> dict:
    counts = {}
    for detected, aliases in SAST_LANGUAGE_ALIASES.items():
        count = sum(
            1 for rule in rules
            if counts_if(rule) and aliases.intersection(rule["languages"])
        )
        if count:
            counts[detected] = count
    return counts


def _resolved_language_population(rules):
    """Return canonical resolved languages and unrecognized dump tokens."""
    canonical = set()
    unknown = set()
    for rule in rules:
        for language_id in rule["languages"]:
            normalized = str(language_id).strip().strip("'\"").lower()
            # These validated analyzers deliberately never establish language
            # coverage, but they are known rather than dump-format drift.
            if normalized in _ANY_LANGUAGE_IDS:
                continue
            detected = _detected_language_for_id(normalized)
            if detected is None:
                unknown.add(str(language_id))
            else:
                canonical.add(detected)
    return frozenset(canonical), frozenset(unknown)


def _runtime_filename_extensions(runtime: dict, timeout: float = 60, tools=None) -> dict:
    """Ask the selected engine for its filename metadata, without a target.

    Neither invocation reads/imports target code. Remote commands use argv, no
    shell; Docker needs no target mount or network. A failed or unparseable
    query raises FilenameMetadataQueryError so the scan can still run and the
    report can name the query. Shebang-only admission is deliberately not
    inferred from a failed query.

    The launcher names the engine binary, and that binary is started here and by
    the scan. One that lies inside the target raises: the scan must not start.

    `timeout` is for both commands together. In docker the first one may have to pull
    the image, so there it is all that the scan has left. Elsewhere each command gets a
    quarter of what is left, so that a query that hangs does not take the time of the scan.
    """
    tools = tools or core.ToolFinder()
    deadline = _monotonic() + timeout
    mode = runtime.get("mode")
    if mode not in ("native", "wsl", "docker"):
        raise FilenameMetadataQueryError(
            "engine-path query", f"runtime mode {mode!r} cannot be queried")
    # Docker keeps the queries off the network; the scan still uses host.
    query_network = "none" if mode == "docker" else "host"

    def ask(query, command):
        left = _seconds_left(deadline) / (1 if mode == "docker" else 4)
        if left <= 0:
            raise FilenameMetadataQueryError(query, _BUDGET_ENDED)
        try:
            done = core.run_tool(command, timeout=left, tools=tools, env=_SEMGREP_QUIET)
        except subprocess.TimeoutExpired as exc:
            raise FilenameMetadataQueryError(query, "timed out") from exc
        except (OSError, subprocess.SubprocessError) as exc:
            raise FilenameMetadataQueryError(query, str(exc)) from exc
        if done.returncode:
            raise FilenameMetadataQueryError(query, f"exit {done.returncode}")
        return done.stdout or ""

    unreadable = "output that cannot be parsed"
    binary = ask("engine-path query", _semgrep_command(
        mode, runtime["prefix"], ["scan", "--dump-engine-path"],
        network=query_network)).strip()
    # The engine, not PATH or a target-relative filename, supplies this path.
    absolute = (binary.startswith("/") if mode != "native"
                else os.path.isabs(binary))
    if not absolute or "\n" in binary:
        raise FilenameMetadataQueryError("engine-path query", unreadable)
    # In docker the path is one of the image, and no part of the target is there.
    if (mode == "native" and tools.refuses("the semgrep engine", binary)
            or mode == "wsl" and _refuses_in_wsl(tools, "the semgrep engine", binary)):
        raise RulesetRuntimeUnavailable("semgrep names an engine that was refused")
    lines = core.split_lines(ask("extension-list query", _semgrep_command(
        mode, runtime["prefix"], ["-dump_extensions"],
        program=binary, network=query_network)))
    if not lines or lines[0] != "Language to supported file extension mappings:":
        raise FilenameMetadataQueryError("extension-list query", unreadable)
    extensions = {}
    for line in lines[1:]:
        language, separator, values = line.strip().partition("->")
        suffixes = tuple(value.strip() for value in values.split(","))
        if not separator or not language or not all(suffixes) or language in extensions:
            raise FilenameMetadataQueryError("extension-list query", unreadable)
        extensions[language] = suffixes
    return extensions


def _runtime_suffixes(language: str, extensions: dict) -> set:
    return {suffix for alias in SAST_LANGUAGE_ALIASES.get(language, ())
            for suffix in extensions.get(alias, ())}


def _filename_admitted(path: str, language: str, extensions: dict) -> bool:
    # Semgrep's suffix matching is case-sensitive, unlike source discovery.
    return any(map(path.endswith, _runtime_suffixes(language, extensions)))


def _suffix_says(path: str, language: str, extensions: dict) -> bool:
    """The same in any letter case. Semgrep opens such a file only as a copy."""
    return path.casefold().endswith(tuple(
        suffix.casefold() for suffix in _runtime_suffixes(language, extensions)))


def _suffix_for_copy(path: str, language: str, extensions: dict) -> str:
    """A suffix that semgrep admits for `language`: the file's own in other case, if it has one."""
    suffixes = sorted(_runtime_suffixes(language, extensions), key=lambda s: (len(s), s))
    folded = path.casefold()
    return next((s for s in suffixes if folded.endswith(s.casefold())), suffixes[0])


_SHEBANG_INTERPRETERS = {
    "python": "python", "python2": "python", "python3": "python",
    "bash": "shell", "sh": "shell", "zsh": "shell",
    "node": "javascript", "nodejs": "javascript",
    "ruby": "ruby", "pwsh": "powershell", "powershell": "powershell",
}


#: Folders where a scanned tree cannot put a program of its own.
_SHEBANG_FOLDERS = frozenset({"/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"})
#: One option that cannot name other code. `-c`, `-m` and `-r` can: `ruby -rname`.
_SHEBANG_OPTION = re.compile(r"-(?:I|[BEOSeilpsuvwx]+)|--[a-z][a-z-]*")


def _proven_interpreter(line: bytes) -> str | None:
    """The language that a `#!` line proves, or None.

    🔴 THE ANSWER CAN REMOVE A NAMED GAP, AND THE SCANNED FILE WROTE THE LINE. So
    this accepts the forms whose interpreter is certain, and does not try to list
    the forms that lie. After `env` that is one optional `-S`, then a name:
    `env -S -u node python3` runs Python. After the interpreter it is at most one
    option: `sh wrapper` runs another file, which can hand this one to anything.

    ⚠️ IT PROVES THE INTERPRETER AND NOT THE CONTENT. A shell script can start
    Python on its own text (`exec python3 "$0"`); this cannot see that.
    """
    if (len(line) > _SHEBANG_LINE_LIMIT or not line.startswith(b"#!")
            or not line.endswith(b"\n")):
        return None
    try:
        text = line[2:-1].decode("ascii").replace("\t", " ")
    except UnicodeError:
        return None
    # The kernel splits at space and tab only. CR or NUL is part of a name there.
    if not text.isprintable():
        return None
    program, *arguments = text.split() or [""]
    folder, _, interpreter = program.rpartition("/")
    if folder not in _SHEBANG_FOLDERS:
        return None
    if interpreter == "env":
        if arguments[:1] == ["-S"]:
            arguments = arguments[1:]
        if not arguments:
            return None
        interpreter, *arguments = arguments
    if len(arguments) > 1 or not all(map(_SHEBANG_OPTION.fullmatch, arguments)):
        return None
    if re.fullmatch(r"python3\.\d+", interpreter):
        interpreter = "python3"
    return _SHEBANG_INTERPRETERS.get(interpreter)


def _shebang(path: str) -> tuple:
    """(the language that the `#!` line proves or None, all languages that it mentions).

    Only the first line is read, and nothing is run. A mention is no evidence of
    coverage, but the file is scanned for that language. Raises OSError when the file
    cannot be read.
    """
    with core.open_regular(path) as source:
        line = source.readline(4096)
    # `#![allow(...)]` opens many Rust files. It is an attribute there.
    if (not re.match(rb"(\xef\xbb\xbf)?#!", line)
            or path.endswith(".rs") and line.startswith(b"#![")):
        return None, frozenset()
    words = re.findall(r"[a-z]+", line.decode("latin-1").lower())
    return _proven_interpreter(line), frozenset(
        _SHEBANG_INTERPRETERS[word] for word in words if word in _SHEBANG_INTERPRETERS)


def _path_filters_of_copies(scripts: dict, resolved, extensions: dict) -> tuple:
    """({language: evidence}, languages whose copies meet only rules with a path filter).

    `resolved` is (label, rules) of EVERY source that semgrep runs, or (label, None) for
    one that is not resolved. The language id of a rule does not have to be one that
    PRAETOR knows: `python2` opens a `.py` copy as well, and a regex or generic rule opens
    every copy. An id without a suffix list counts for every copy, because nothing shows
    that it does not open it.
    """
    evidence, filter_only = {}, set()
    for language, members in scripts.items():
        suffixes = {suffix for _path, suffix in members}

        def meets(rule):
            return not rule["languages"] or any(
                suffix.endswith(extensions.get(name, ""))
                for name in rule["languages"] for suffix in suffixes)

        found, unfiltered = [], False
        for label, rules in resolved:
            met = [rule["has_filter"] for rule in rules or () if meets(rule)]
            if rules is None or any(met):
                found.append({"source": label, "count": None if rules is None else sum(met)})
            unfiltered = unfiltered or rules is None or not all(met)
        if found:
            evidence[language] = tuple(found)
            if not unfiltered:
                filter_only.add(language)
    return evidence, frozenset(filter_only)


def _root_of(scan_files) -> str:
    """The directory that `relpath` counts from, or "" when no file says so."""
    for sf in (scan_files or []):
        relative = os.path.normpath(getattr(sf, "relpath", None) or "")
        absolute = os.path.abspath(getattr(sf, "abspath", None) or "")
        if relative != "." and absolute.endswith(os.sep + relative):
            return absolute[:-len(relative)]
    return ""


def _seconds_left(deadline) -> float:
    """What is left of the ONE time budget that all SAST processes of a scan share."""
    return deadline - _monotonic()


def language_coverage(scan_files, bundled_rules: str, *, scripts=(), target=None,
                      extra_configs=None, use_registry=False, prefer="auto",
                      wsl_distro="Ubuntu", timeout=_SEMGREP_TIMEOUT,
                      deadline=None) -> dict:
    """Resolve in-effect rules and report coverage for each detected language.

    This starts semgrep several times, so it needs the target for the same reason
    as `run`: nothing may be started from there. A caller that gives no target gets
    the directory that its own files count from. `scripts` are files that start with
    `#!`; one that is not in `scan_files` counts for that line and not for its name.
    """
    tools = core.ToolFinder(target or _root_of(scan_files))
    try:
        return _language_coverage(
            scan_files, scripts, bundled_rules, tools, target, extra_configs,
            use_registry, prefer, wsl_distro, timeout, deadline)
    except (RulesetEligibilityError, RulesetRuntimeUnavailable) as exc:
        # The scan does not start after this, so nothing else reports a refusal.
        raise type(exc)(tools.disclose(str(exc))) from exc


def _language_coverage(scan_files, scripts, bundled_rules, tools, target,
                       extra_configs, use_registry, prefer, wsl_distro, timeout,
                       deadline=None) -> dict:
    # Validate the pinned artifact before runtime detection.  Runtime absence is
    # an ordinary ENGINE_UNAVAILABLE fact; a missing, unreadable, or malformed
    # trust root remains a scanner error even on a host without Semgrep.
    declared_pinned_languages = pinned_rule_languages(bundled_rules)

    if deadline is None:
        deadline = _monotonic() + timeout
    runtime = detect_runtime(prefer, wsl_distro, tools=tools, deadline=deadline)
    if not runtime["available"]:
        if _seconds_left(deadline) <= 0:
            raise RulesetEligibilityError(
                f"{_BUDGET_ENDED}; {_NOTHING_SCANNED} ({runtime['detail']})")
        raise RulesetRuntimeUnavailable(runtime["detail"])

    metadata_error = None
    try:
        left = _seconds_left(deadline)
        if left <= 0:
            raise FilenameMetadataQueryError("engine-path query", _BUDGET_ENDED)
        extensions = _runtime_filename_extensions(runtime, timeout=left, tools=tools)
        unlisted = [language for language in sorted(declared_pinned_languages)
                    if not _runtime_suffixes(language, extensions)]
        if unlisted:
            raise FilenameMetadataQueryError(
                "extension-list query", "no suffix for " + ", ".join(unlisted))
    except FilenameMetadataQueryError as exc:
        extensions = {}
        metadata_error = str(exc)

    def located(sf):
        # Absolute: semgrep does not run where the operator stands.
        return os.path.abspath(getattr(sf, "abspath", None) or os.path.join(
            target or ".", getattr(sf, "relpath", None) or str(sf)))

    files = dict.fromkeys(map(located, scan_files or ()), True)
    for script in scripts:
        files.setdefault(located(script), False)
    # Three sets of (path, language). In a dict, so that the order is that of the walk.
    claimed, walked, copied = {}, {}, {}
    unread = []
    for path, listed in files.items():
        named = core.source_language(path) if listed else None
        proven, mentioned = None, frozenset()
        if extensions:
            try:
                proven, mentioned = _shebang(path)
            except OSError:
                unread.append(path)
        if "javascript" in mentioned and _suffix_says(path, "typescript", extensions):
            # Node runs TypeScript too. The JavaScript parser rejects some of its syntax.
            proven = "typescript" if proven == "javascript" else proven
            mentioned = frozenset("typescript" if language == "javascript" else language
                                  for language in mentioned)
        # A name such as pre-commit is a hint, and a proven line replaces it. A mapped
        # suffix stays: a file can be both.
        if proven and (os.path.splitext(os.path.basename(path))[1].casefold()
                       not in core.SOURCE_LANGUAGE_BY_EXTENSION):
            named = None
        states = {named, proven} - {None, core.NON_SAST}
        # The scan of the folder leaves out .git, and the walk lists the hooks in it. So a
        # file there is always scanned as a copy, whatever its suffix is.
        admitted = {language for language in states | mentioned
                    if _filename_admitted(path, language, extensions)
                    and not core.is_inside_git_dir(path)}
        if not listed:
            # The walker dropped it for its size or its bytes, and the report says so.
            states -= admitted
        claimed.update(((path, language), True) for language in states)
        walked.update(((path, language), True) for language in states & admitted)
        for language in (states | mentioned) - admitted:
            if language in mentioned or _suffix_says(path, language, extensions):
                copied[path, language] = True
    detected = {language for _path, language in claimed}
    mentions = {language for _path, language in copied}

    source_specs = [(
        "pinned rules", _normalized_config_source(bundled_rules, force_local=True), True
    )]
    if use_registry:
        source_specs.extend(
            (f"registry config {config}", _normalized_config_source(config), False)
            for config in DEFAULT_REGISTRY_CONFIGS
        )
    source_specs.extend(
        (f"operator config {config}", _normalized_config_source(config), False)
        for config in (extra_configs or [])
    )

    sources = {language: [] for language in detected | mentions}
    # The same for the copies: a rule with a path filter sees the name of the copy and
    # not the real path, so it says nothing about the script.
    copy_sources = {language: [] for language in mentions}
    resolved = []
    unresolved = []
    ignored_target_configs = []
    resolved_optional = []
    pinned_languages = set()
    optional_deadline = None
    for label, config, pinned in source_specs:
        # `tools.target`, because the tree around a single scanned file is no more
        # trusted than the file.
        if not pinned and _config_crosses_target_trust_boundary(config, tools.target):
            ignored_target_configs.append(label)
            continue
        if not pinned and optional_deadline is None:
            # An answer about a source that the scan can do without. All of them together
            # may not take the time of the scan itself.
            optional_deadline = _monotonic() + _seconds_left(deadline) / 2
        remaining = _seconds_left(deadline if pinned else optional_deadline)
        if pinned and remaining <= 0:
            raise RulesetEligibilityError("; ".join(filter(None, [
                metadata_error, f"SAST rule resolution timeout before {label}",
                _NOTHING_SCANNED])))
        rules = (_resolve_rule_source(config, runtime, timeout=remaining, tools=tools)
                 if remaining > 0 else None)
        if rules is None and pinned:
            raise RulesetEligibilityError(
                f"SAST rule source unresolved: {label}; {_NOTHING_SCANNED}")
        if rules is None:
            # Semgrep runs it all the same. It grants no coverage and its path filters
            # are not known.
            unresolved.append(label)
            continue
        if pinned and not rules:
            raise RulesetEligibilityError(
                f"pinned SAST rules are malformed or empty: {bundled_rules}"
            )
        if pinned:
            resolved_pinned_languages, unknown_dump_languages = (
                _resolved_language_population(rules)
            )
            missing_languages = declared_pinned_languages - resolved_pinned_languages
            if unknown_dump_languages or missing_languages:
                details = []
                if unknown_dump_languages:
                    details.append(
                        "unrecognized resolved language id(s): "
                        + ", ".join(sorted(unknown_dump_languages))
                    )
                if missing_languages:
                    details.append(
                        "declared language(s) absent after resolution: "
                        + ", ".join(sorted(missing_languages))
                    )
                raise RulesetEligibilityError(
                    "pinned SAST rule language resolution drift: " + "; ".join(details)
                )
        resolved.append((label, rules))
        if not pinned:
            resolved_optional.append(label)
        rule_counts = _source_rule_counts(rules)
        if pinned:
            pinned_languages.update(rule_counts)
        for evidence, counts in (
                (sources, rule_counts),
                (copy_sources, _source_rule_counts(rules, lambda r: not r["has_filter"]))):
            for language, count in counts.items():
                if language in evidence:
                    evidence[language].append({"source": label, "count": count})

    scripts = {
        language: tuple((path, _suffix_for_copy(path, language, extensions))
                        for path, wanted in sorted(copied) if wanted == language)
        for language in sorted(mentions)
        if sources[language] and _runtime_suffixes(language, extensions)}
    # Semgrep runs the ignored sources too, so their path filters are a gap for the copies.
    # They are named and NOT resolved: a resolved rule is up to 1000 times larger than its
    # source, so a rule file of the target could use up the time or the memory of the scan.
    resolved.extend((label, None) for label in ignored_target_configs + unresolved)
    path_filters, filter_only = _path_filters_of_copies(scripts, resolved, extensions)
    # A mention without any rule that counts for the copy is a gap as well: the file may
    # be what it says. The same without any suffix that semgrep takes for the language.
    gaps = {language for language in mentions
            if language not in scripts or not copy_sources[language]}
    eligible = [entry for entry in claimed if sources[entry[1]] and (
        entry in walked or entry in copied and entry[1] not in gaps)]
    covered = frozenset(language for _path, language in eligible)
    uncovered = gaps | {language for _path, language in claimed.keys() - set(eligible)}
    # For the scope guard in `run`: what the scan of the folder must open. Without
    # filename metadata that is not known, and a guard that compares with 0 is off: a
    # semgrep that opened nothing would pass. Then the count is by language alone.
    expected = tuple(dict.fromkeys(
        path for path, language in (walked if extensions else claimed) if sources[language]))
    # One language may have both admitted and omitted source kinds.
    by_name = {language for _path, language in walked}
    sources = {language: [] if language not in covered
               else evidence if language in by_name else copy_sources[language]
               for language, evidence in sources.items()}
    return {
        "detected": frozenset(detected | gaps),
        "covered": covered,
        "uncovered": frozenset(uncovered),
        "eligible_files": len({path for path, _language in eligible}),
        "expected_files": len(expected),
        "eligible_paths": expected if extensions else (),
        "scripts": scripts,
        "path_filters": path_filters,
        "filter_only": filter_only,
        "unread": tuple(unread),
        "pinned": frozenset(pinned_languages),
        "sources": sources,
        "unresolved": tuple(unresolved),
        "ignored_target_configs": tuple(ignored_target_configs),
        "resolved_optional": tuple(resolved_optional),
        "rules_loaded": True,
        "runtime_version": runtime.get("version"),
        "metadata_error": metadata_error,
    }


def coverage_detail(coverage: dict) -> str:
    """Stable per-language coverage evidence, including unresolved sources."""
    details = []
    if coverage.get("metadata_error"):
        details.append(coverage["metadata_error"])
    unresolved = coverage.get("unresolved", ())
    ignored = coverage.get("ignored_target_configs", ())
    uncovered = []
    for language in sorted(coverage.get("detected", ())):
        language_sources = coverage.get("sources", {}).get(language, ())
        if language_sources:
            for source in language_sources:
                noun = "rule" if source["count"] == 1 else "rules"
                details.append(
                    f"SAST: {language} covered by {source['source']} "
                    f"({source['count']} {noun})"
                )
        if language in coverage.get("uncovered", ()) or not language_sources:
            uncovered.append(f"SAST: NO COVERAGE ({language})")
    if unresolved:
        details.append("unresolved: " + ", ".join(unresolved))
    if ignored:
        details.append("ignored scanned-target config: " + ", ".join(ignored))
    unseen = coverage.get("path_filters", {})
    for language, language_sources in unseen.items():
        copies = len(coverage["scripts"][language])
        details.extend(
            f"SAST: the path filters of {source['source']} were not checked for the "
            f"copies of {copies} {language} file(s)" if source["count"] is None else
            f"SAST: {source['count']} rule(s) of {source['source']} applied a path filter to "
            f"the name of a copy, not to the real path, for {copies} {language} file(s)"
            for source in language_sources)
    # Named gaps stay at the end in the stable grammar consumed by the
    # fail-closed exit gate. Evidence may precede them, never follow them.
    if unseen:
        details.append(", ".join(f"SAST: PATH FILTER GAP ({name})" for name in unseen))
    if uncovered:
        details.append(", ".join(uncovered))
    return "; ".join(details)


def no_coverage_detail(languages) -> str:
    """Compatibility formatter for callers without source-resolution evidence."""
    return "; ".join(f"SAST: NO COVERAGE ({name})" for name in sorted(languages))


def count_code_files(scan_files, bundled_rules: str = None) -> int:
    """Count files eligible under the pinned bundled ruleset.

    This is a compatibility API used by downstream receipt adapters, not a
    second eligibility authority.  The CLI passes its already-resolved rules
    path explicitly; ``bundled_rules_folder`` says where they are.
    """
    if bundled_rules is None:
        bundled_rules = _default_bundled_rules_path()
    coverage = language_coverage(scan_files, bundled_rules)
    if coverage.get("metadata_error"):
        # A 0 from here would read as "no code".
        raise RulesetEligibilityError(coverage["metadata_error"])
    return coverage["eligible_files"]


def _target_ignore_files(target: str) -> list:
    """Ignore files inside the target that semgrep would otherwise honour.

    Cheap and shallow-ish by design: semgrep resolves `.semgrepignore` from the
    scan root, so the root copy is the one that matters, but a nested one is
    reported too rather than assumed harmless.
    """
    found = []
    if not os.path.isdir(target):
        return found
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        for name in files:
            if name in _TARGET_CONTROLLED_IGNORE_FILES:
                found.append(os.path.join(root, name))
        if len(found) > 20:
            break
    return found


def _scanned_count(data: dict) -> int:
    """How many files semgrep actually OPENED, per its own JSON.

    🔴 A COUNT, NOT A STATUS. `scan errors=0` and exit 0 are both satisfied by a
    run that opened nothing, which is exactly what an in-tree ignore file
    produces. This number is the only term in the SAST path that a silence
    cannot satisfy. Returns -1 when semgrep did not report it, so "absent" is
    never confused with "zero".
    """
    paths = data.get("paths")
    if not isinstance(paths, dict):
        return -1
    scanned = paths.get("scanned")
    if not isinstance(scanned, list):
        return -1
    return len(scanned)


def _win_to_wsl(path: str) -> str:
    """Map a Windows path to the /mnt/<drive> form WSL reports under.

    🔴 THE DRIVE LETTER MUST BE READ BEFORE `abspath`, NOT AFTER.

    `os.path.abspath` is platform-dependent, and on a NON-Windows interpreter it
    does not recognise `C:\\projects\\X` as absolute -- it treats the whole thing
    as a relative name and prepends the current directory:

        Windows: abspath('C:\\projects\\P') -> 'C:\\projects\\P'      -> /mnt/c/projects/P
        Linux:   abspath('C:\\projects\\P') -> '/home/runner/…/C:\\projects\\P'

    So `p[1] == ":"` was False on Linux, the drive branch never ran, and the
    function silently returned a path anchored under the caller's cwd. Every
    finding's `file` would then be wrong for anyone running `--semgrep-runtime
    wsl` from a non-Windows host, and `_relative_to_report_root` would hand the
    raw path straight through -- which four later passes read as a file to open.

    Found by CI, on the push that fixed the failure masking it: this test had
    been red on Linux since it was written and no Windows run could see it.
    Same shape as the interpreter pin it sat behind -- a gate that only ever runs
    on the platform where the assertion happens to hold is not a check.
    """
    raw = path.replace("\\", "/")
    if len(raw) >= 2 and raw[1] == ":" and raw[0].isalpha():
        return f"/mnt/{raw[0].lower()}{raw[2:]}"
    p = os.path.abspath(path).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        return f"/mnt/{p[0].lower()}{p[2:]}"
    return p


def _slash_for_report(path: str, from_tool: bool) -> str:
    """Turn a path into the slash form the report uses.

    `from_tool` is true for a Windows, WSL or Docker path that Semgrep
    reported. Those keep the old turn of `\\` into `/`. A path of this
    operating system uses `core.report_path`, so a Linux name that holds
    a backslash stays one name.
    """
    if from_tool:
        return (path or "").replace("\\", "/")
    return core.report_path(path or "")


def _relative_to_report_root(raw_path: str, report_root: str,
                             from_tool: bool = False) -> str:
    """A finding's path as it sits inside the scanned tree.

    🔴 THE ROOT SEMGREP REPORTS UNDER IS NOT ALWAYS THE ROOT WE ASKED ABOUT.
    Under WSL we hand it `/mnt/c/projects/X` and it answers in those terms; under
    Docker the tree is mounted at `/src`. The caller used `os.path.relpath(path,
    <Windows abspath>)` for all three runtimes, so every WSL finding came back as

        ../../mnt/c/projects/PRAETOR/.github/workflows/invariants.yml

    That is not cosmetic. `f.file` is the key every later pass uses: inline
    `# nosec` suppression reopens the file by that path, and the self-scan
    baseline classifier matches on it. A path that resolves to nothing degrades each of them silently -- and
    "cannot open ⇒ keep the finding" means the failure hides as noise rather than
    as an error. It went unseen because the only runtime anyone exercised was
    native, and the runtime probe defect meant SAST was not running at all here.

    Never invents a path: anything that does not sit under the expected root is
    returned as semgrep reported it.
    """
    p = _slash_for_report(raw_path, from_tool)
    root = _slash_for_report(report_root, from_tool).rstrip("/")
    if root and p.startswith(root + "/"):
        return p[len(root) + 1:]
    if root and p == root:
        return p.rsplit("/", 1)[-1]
    try:
        rel = _slash_for_report(os.path.relpath(p, root), from_tool) if root else p
    except ValueError:  # different drives on Windows
        return p
    # An escaping relpath means our root assumption was wrong. Semgrep's own
    # answer is worth more than a computed path that points outside the tree.
    return p if rel.startswith("..") else rel


def _report_root(mode: str, target: str) -> str:
    """The prefix semgrep will use when reporting paths, for each runtime."""
    if mode == "wsl":
        return _win_to_wsl(target)
    if mode == "docker":
        return "/src"
    return os.path.abspath(target)


def detect_runtime(prefer: str = "auto", wsl_distro: str = "Ubuntu", tools=None,
                   deadline=None) -> dict:
    """Return {mode, prefix, available, detail, version}. mode is native|wsl|docker|none.

    `tools` is the core.ToolFinder that knows where a program may not come from.
    It locates programs and decides their environment and working directory; it never
    adds text to an argv.

    🔴 EVERY BRANCH MEASURES THE RUNTIME. None infers a working semgrep from a
    file existing somewhere on a PATH -- see `_probe_semgrep`, and
    tests/test_runtime_probe_checks_the_runtime.py.

    In `auto`, a branch that fails to measure FALLS THROUGH to the next rather
    than reporting unavailable, so one broken install cannot mask a healthy
    runtime beside it. Every rejection is accumulated into `why` and reported
    together: an operator with three possible runtimes needs to know what was
    wrong with each, not merely that none worked.
    """
    why = []
    tools = tools or core.ToolFinder()

    def _probe_budget(default):
        return default if deadline is None else min(default, max(0, _seconds_left(deadline)))

    if prefer in ("native", "auto"):
        exe = tools.find("semgrep")
        if exe:
            probe_for = _probe_budget(60)
            if probe_for <= 0:
                why.append(f"{_BUDGET_ENDED} before the native runtime probe")
                return {"mode": "none", "prefix": [], "available": False,
                        "detail": "; ".join(why), "version": None}
            ok, detail = _probe_semgrep([exe], timeout=probe_for, tools=tools,
                                        mode="native")
            if ok:
                return {"mode": "native", "prefix": [exe], "available": True,
                        "detail": detail, "version": detail.removeprefix("semgrep ")}
            why.append(f"native semgrep at {exe} {detail}")
        else:
            why.append("semgrep on PATH was refused" if "semgrep" in tools.refused
                       else "no semgrep on PATH")
        if prefer == "native":
            return {"mode": "none", "prefix": [], "available": False,
                    "detail": "; ".join(why), "version": None}

    wsl = tools.find("wsl") if prefer in ("wsl", "auto") else None
    if wsl:
        path_for = _probe_budget(60)
        exe = _wsl_semgrep_path(wsl, wsl_distro, timeout=path_for, tools=tools) if path_for > 0 else ""
        if _refuses_in_wsl(tools, f"semgrep in wsl:{wsl_distro}", exe):
            why.append(f"semgrep in wsl:{wsl_distro} was refused")
        elif exe:
            prefix = [wsl, "-d", wsl_distro, exe]
            probe_for = _probe_budget(60)
            ok, detail = ((False, _BUDGET_ENDED) if probe_for <= 0
                          else _probe_semgrep(prefix, timeout=probe_for, tools=tools,
                                              mode="wsl"))
            if ok:
                return {"mode": "wsl", "prefix": prefix, "available": True,
                        "detail": f"{detail} (wsl:{wsl_distro})",
                        "version": detail.removeprefix("semgrep ")}
            why.append(f"wsl:{wsl_distro} semgrep at {exe} {detail}")
        else:
            why.append(f"no semgrep on the login PATH of wsl:{wsl_distro}")
        if prefer == "wsl":
            return {"mode": "none", "prefix": [], "available": False,
                    "detail": "; ".join(why), "version": None}

    docker = tools.find("docker") if prefer in ("docker", "auto") else None
    if docker:
        # 🔴 `shutil.which` proves the CLI is INSTALLED. It does not prove the
        # DAEMON is REACHABLE, and it is the daemon that decides whether semgrep
        # can run. Docker Desktop installed-but-stopped reported available:True
        # here; the run then died with a connect error PRAETOR surfaced as
        # "Run 'docker run --help' for more information" -- naming the wrong
        # layer, so it read as a malformed command rather than a dead daemon.
        # Found by an outside user running a real scan, not by this repo's tests.
        #
        # ⚠️ When this was fixed it was recorded here, and in that test file, that
        # "the native and WSL branches already probe the capability itself" and
        # docker "was the sole branch that asserted one". BOTH HALVES WERE FALSE,
        # and saying so in a comment is what stopped anyone looking:
        #   * native called `_native_version`, which IGNORED the exit code and
        #     swallowed every exception, so it could not fail;
        #   * WSL ran `which semgrep` in a NON-login shell, answering about a PATH
        #     it would not use.
        # Fixing the demonstrated case and then generalising from it in prose is
        # how a defect class survives its own repair.
        daemon_for = _probe_budget(10)
        ready, reason = ((False, _BUDGET_ENDED) if daemon_for <= 0
                         else _docker_daemon_ready(docker, timeout=daemon_for, tools=tools))
        if ready:
            # We do not pull here; caller runs with -v mount. Report as available-if-image.
            return {"mode": "docker", "prefix": [docker], "available": True,
                    "detail": f"docker (image {_SEMGREP_DOCKER_IMAGE} will be used)",
                    "version": _SEMGREP_VERSION}
        why.append(f"docker CLI present but {reason}")

    return {"mode": "none", "prefix": [], "available": False,
            "detail": "; ".join(why) if why else "no semgrep runtime found (native/WSL/Docker)",
            "version": None}


def _docker_daemon_ready(docker: str, timeout: int = 10, tools=None) -> tuple:
    """(ready, reason) -- probe the Docker DAEMON, not the `docker` binary.

    `docker version` queries the daemon and exits non-zero when it is
    unreachable. It reads nothing from the scan target and starts no container,
    so it does not widen the never-execute-the-target invariant.
    """
    try:
        r = core.run_tool([docker, "version", "--format", "{{.Server.Version}}"],
                          timeout=timeout, tools=tools)
    except subprocess.TimeoutExpired:
        return False, f"the daemon did not respond within {timeout:g}s"
    except Exception as e:  # noqa -- probe must never take the scan down
        return False, f"the daemon could not be probed ({e})"
    if r.returncode != 0 or not r.stdout.strip():
        said = ((r.stderr or "") + (r.stdout or "")).strip().splitlines()
        why = core.tool_message(said[0], r.returncode)[:160] if said else f"exit {r.returncode}"
        return False, f"the daemon is unreachable ({why})"
    return True, ""


def _without_home_folder(line: str) -> str:
    """`line` with the home folder written as `~`, including the other slash."""
    home = os.path.expanduser("~")
    if len(home) <= 1:
        return line
    seen = []
    for spelling in (home, home.replace("\\", "/"), home.replace("/", "\\")):
        if spelling not in seen and len(spelling) > 1:
            seen.append(spelling)
    for spelling in sorted(seen, key=len, reverse=True):
        line = re.sub(re.escape(spelling) + r"(?![A-Za-z0-9._-])", "~", line)
    return line


def _probe_semgrep(cmd: list, timeout: int = 60, tools=None, mode: str = "native") -> tuple:
    """(ok, detail) -- ask semgrep for its version and REQUIRE a real answer.

    🔴 A PROBE MUST MEASURE THE CAPABILITY, NOT ASSERT IT.

    This replaces `_native_version`, which ran the same command and then discarded
    everything it learned: it ignored the exit code, and `except Exception: return
    "semgrep"` turned a failure into a version string. `detect_runtime` reported
    `available: True` from `shutil.which` alone and used that string only as a
    label, so the branch had a probe in it that could not fail.

    MEASURED CONSEQUENCE, on the box this repo is developed on: a pip-installed
    Windows `semgrep.EXE` sat on PATH, exiting 1 and printing nothing at all --
    a broken install. PRAETOR reported it available, chose it in preference to a
    healthy WSL semgrep, ran a scan, got no output, and reported `[error] sast`.
    The engine covering OWASP and injection had not run in this repo's own
    self-scan, and the number that scan produced was quoted repeatedly as
    evidence before anyone noticed the banner above it.

    An empty stdout counts as failure even on exit 0: `--version` that prints
    nothing is not a runtime that will produce parseable JSON.

    Reads nothing from the scan target -- the command asks semgrep about itself.
    """
    try:
        # `--version` still asks semgrep.dev unless these are off. `--no-registry`
        # does not stop that call. Native takes them in the environment. WSL does
        # not see the environment of Windows, so they sit in the argv, as for
        # dump-config. The prefix that detect_runtime returns stays unchanged.
        # The caller names the mode; the length of cmd does not.
        r = core.run_tool(_semgrep_command(mode, cmd, ["--version"]),
                          timeout=timeout, tools=tools, env=_SEMGREP_QUIET)
    except subprocess.TimeoutExpired:
        return False, f"did not answer --version within {timeout:g}s"
    except Exception as e:  # noqa -- a probe must never take the scan down
        return False, f"could not be launched ({e})"
    lines = [ln for ln in split_lines((r.stdout or "").strip()) if ln.strip()]
    if r.returncode != 0 or not lines:
        # The cause is the last line, not "Traceback (most recent call last):".
        source = r.stderr if (r.stderr or "").strip() else (r.stdout or "")
        said = [ln for ln in split_lines(source) if ln.strip()]
        if said:
            last = _without_home_folder(said[-1])
            detail = core.tool_message(last, r.returncode)[:160]
            if "PermissionError" in last and ".semgrep" in last:
                detail += (
                    ". semgrep must write to its settings folder: set HOME, or "
                    "SEMGREP_SETTINGS_FILE, SEMGREP_LOG_FILE and "
                    "SEMGREP_VERSION_CACHE_PATH, to a place that can be written to"
                )
        else:
            detail = f"exit {r.returncode}, no output"
        return False, f"is present but not runnable ({detail})"
    return True, f"semgrep {lines[0].strip()}"


def _refuses_in_wsl(tools, name: str, path: str) -> bool:
    """`ToolFinder.refuses` for a path inside a WSL distro.

    The distro sees the host's drives, so its PATH can lead into the target.
    """
    root = _win_to_wsl(tools.target).rstrip("/") + "/" if tools.target else ""
    inside = bool(root) and path.lower().startswith(root.lower())
    if inside:
        tools.refused[name] = f"REFUSED {name} at {path}: it lies inside the scan target"
    return inside


def _wsl_semgrep_path(wsl: str, distro: str, timeout: int = 60, tools=None) -> str:
    """Absolute path to semgrep inside `distro`, or "" if it is not installed.

    Resolved through a LOGIN shell so the operator's own PATH setup is honoured
    -- `~/.profile`, `~/.bashrc`, `~/.local/bin`, a venv, a version manager. The
    previous probe ran `wsl -d <distro> which semgrep`, which starts a NON-login
    shell whose PATH is the bare system default. On a box where semgrep was
    installed per-user it answered "not installed" about a semgrep that ran fine
    in every terminal the operator opened.

    🔴 The resolved path is ABSOLUTE and is used verbatim in the argv prefix. The
    old prefix invoked bare `semgrep` through `wsl -d <distro> semgrep`, which
    repeats the non-login PATH lookup AT RUN TIME -- so even had the probe been
    fixed alone, a probe that passed could be followed by a run that could not
    find the binary. Probe and invocation must resolve the same thing.

    The login shell is used ONLY to resolve this path. The scan itself is argv,
    never a shell string, so no target path is ever handed to a shell to parse.
    """
    try:
        r = core.run_tool([wsl, "-d", distro, "bash", "-lc", "command -v semgrep"],
                          timeout=timeout, tools=tools)
    except Exception:  # noqa -- absence of a runtime is not an error
        return ""
    if r.returncode != 0:
        return ""
    # A login shell may emit profile output before the answer, so take the LAST
    # absolute path printed rather than the first line.
    for line in reversed(split_lines((r.stdout or "").strip())):
        line = line.strip()
        if line.startswith("/"):
            return line
    return ""


def _map_severity(sev: str, md: dict) -> Severity:
    # Prefer explicit metadata impact if present.
    impact = (md.get("impact") or "").upper()
    if impact in ("CRITICAL",):
        return Severity.CRITICAL
    if impact in ("HIGH",):
        return Severity.HIGH
    base = Severity.parse(sev)
    return base


def _confidence(md: dict) -> Confidence:
    c = (md.get("confidence") or "").upper()
    if c == "HIGH":
        return Confidence.HIGH
    if c == "LOW":
        return Confidence.LOW
    return Confidence.MEDIUM


def _first(x):
    if isinstance(x, list):
        return x[0] if x else ""
    return x or ""


def _source_line(path: str, line_no: int, cache: dict) -> str:
    """Read a single source line; the shared Finding boundary masks known providers."""
    if line_no <= 0:
        return ""
    if path not in cache:
        try:
            with open(path, "r", encoding="utf-8", errors="replace",
                      newline="") as fh:
                # Semgrep's line numbers are \n-based; resolving them against a
                # splitlines() list would show the wrong source line. See
                # core.split_lines. newline="" keeps a lone \r, so split_lines
                # counts the same lines as Semgrep. A \r\n file still loses the
                # trailing \r of each line, as split_lines always does.
                cache[path] = split_lines(fh.read())
        except OSError:
            cache[path] = []
    lines = cache[path]
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def _error_type_name(err: dict) -> str:
    """The error_type constructor name, whether semgrep serialized it as a
    bare string (a unit variant, e.g. "Timeout") or as a [name, payload] pair
    (a variant carrying data, e.g. PartialParsing's list of locations)."""
    t = err.get("type") if isinstance(err, dict) else None
    if isinstance(t, list) and t and isinstance(t[0], str):
        return t[0]
    if isinstance(t, str):
        return t
    return ""


def _classify_scan_errors(errors: list) -> str:
    """core.ENGINE_OK / core.ENGINE_PARTIAL_PARSE / core.ENGINE_ERROR, by TYPE.

    🔴 CLASSIFIED ON error_type, NEVER ON level. An earlier version of this
    classifier filtered on `level` alone and was proven exploitable: Timeout,
    OutOfMemory, StackOverflow and FixpointTimeout all report `level: warn`,
    identically to PartialParsing, so a slow or obfuscated function could hide
    behind the one status meant only for "some source didn't parse."

    Fails toward ENGINE_ERROR: only an errors list containing ONE OR MORE
    PartialParsing entries and NOTHING ELSE downgrades. A single non-
    PartialParsing entry anywhere in the list -- a known hard-failure type, or
    an unrecognised future one -- forces ENGINE_ERROR for the whole run. An
    adversarial file cannot bury a real timeout behind a see-nothing partial
    parse; the harsher classification wins.
    """
    if not errors:
        return ENGINE_OK
    names = {_error_type_name(e) for e in errors}
    if names == {"PartialParsing"}:
        return ENGINE_PARTIAL_PARSE
    return ENGINE_ERROR


def run(target: str, bundled_rules: str, use_registry: bool = True,
        extra_configs=None, prefer: str = "auto", wsl_distro: str = "Ubuntu",
        timeout: int = _SEMGREP_TIMEOUT, excludes=None,
        enumerated_code_files: int = -1, skip_dirs=None,
        eligible_paths=(), scripts=None, unread=(), filter_only=(),
        honor_inline_ignores: bool = False, deadline=None) -> dict:
    """
    Returns {findings: [...],
             status: 'ok'|'unavailable'|'error'|'partial-parse', detail: str,
             runtime: str}. 'partial-parse' is SAST-specific -- see
             core.ENGINE_PARTIAL_PARSE and _classify_scan_errors below.
             honor_inline_ignores is the operator's --honor-inline-ignores
             choice: when Semgrep rejects --disable-nosem and that flag was
             not given, status is 'error' because Semgrep itself dropped
             findings on nosemgrep lines. When the flag was given, status
             stays as the scan errors classified, and detail records that
             Semgrep dropped those findings before PRAETOR saw them.
             `eligible_paths` are the files that the scan of the folder must open.
             `scripts` is {language: ((path, suffix), ...)}, files that it does not
             open for that language: they get a scan of their own, as copies with
             that suffix. `unread` are files whose first line could not be read.
             `filter_only` are the languages of `scripts` for which every rule has a
             path filter, so that semgrep can leave out all copies.
    """
    tools = core.ToolFinder(target)
    if deadline is None:
        deadline = _monotonic() + timeout
    rt = detect_runtime(prefer, wsl_distro, tools=tools, deadline=deadline)
    rt["detail"] = tools.disclose(rt["detail"])
    if not rt["available"]:
        if _seconds_left(deadline) <= 0:
            return {"findings": [], "status": "error", "runtime": "none",
                    "detail": f"{_BUDGET_ENDED}; {_NOTHING_SCANNED} ({rt['detail']})"}
        return {"findings": [], "status": "unavailable", "detail": rt["detail"], "runtime": "none"}

    configs = []
    if bundled_rules and os.path.exists(bundled_rules):
        configs.append(_normalized_config_source(bundled_rules, force_local=True))
    if use_registry:
        configs.extend(DEFAULT_REGISTRY_CONFIGS)
    configs.extend(_normalized_config_source(c) for c in (extra_configs or []))
    if not configs:
        configs = ["p/security-audit"] if use_registry else []
    if not configs:
        return {"findings": [], "status": "unavailable",
                "detail": "no rules available (offline and no bundled rules found)", "runtime": rt["mode"]}

    mode = rt["mode"]
    rule_folders = [c if os.path.isdir(c) else os.path.dirname(c)
                    for c in configs if _is_local_config(c)]
    if mode == "docker":
        # There semgrep only sees the place where the config is mounted.
        rule_folders = [_docker_local_config_mount(f)[1] for f in rule_folders]
    if mode == "wsl":
        rule_folders = [_win_to_wsl(f) for f in rule_folders]
    common = ["--json", "--quiet", "--metrics", "off", "--disable-version-check",
              "--timeout", "60", "--max-target-bytes", str(_MAX_TARGET_BYTES),
              # 🔴 Semgrep honours .gitignore by default. PRAETOR's own walker already
              # decides scope (--exclude, size limits), so letting semgrep apply a
              # SECOND, invisible filter made the engines disagree about what was
              # scanned -- and the report presented that as one result.
              #
              # Measured: pointed at the repo's own deliberately-vulnerable corpus,
              # which is gitignored, secrets+aisec returned 27 findings (6 CRITICAL)
              # while sast reported "ran ... 0 findings". Not a skip -- a successful
              # clean scan of a directory full of vulnerabilities. That is the exact
              # false-clean this tool exists to prevent, and it broke the README's own
              # "Verifying it works" procedure.
              #
              # If you scan it, scan it. Exclusion is the caller's call, not git's.
              "--no-git-ignore",
              # 🔴 AND THE SAME CLASS AGAIN, ONE FILENAME OVER. `--no-git-ignore`
              # disables `.gitignore`. It does NOT disable `.semgrepignore`, which
              # is a SEPARATE mechanism semgrep honours by default and which lives
              # in the scanned tree. Measured 2026-08-13 on a target with one
              # os.system-concat finding:
              #     control                            -> [ran] 1 finding,  exit 1
              #     + .semgrepignore containing "*"    -> [ran] 0 findings, exit 0
              #     + .semgrepignore naming the file   -> [ran] 0 findings, exit 0
              # `scan errors=0`, status `ok`, gate-trusted, and it passes the
              # file-count floor too -- that floor counts PRAETOR's OWN walker,
              # which still enumerated the file. ⇒ **A file committed to the
              # scanned repository silently disabled the entire SAST engine.**
              #
              # Neither `--include` (applied AFTER semgrepignore filtering) nor
              # relocating cwd helps -- measured: semgrep resolves the ignore file
              # from the SCAN ROOT, not the working directory.
              _SEMGREPIGNORE_OFF, _DISABLE_NOSEM]
    # 🔴 `--exclude` IS DOCUMENTED AND IMPLEMENTED AS REGEX EVERYWHERE ELSE IN
    # THIS TOOL -- `core.walk_files()` and `engine_sca.py` both compile it with
    # `re.compile()` and match with `.search()` against a relative path.
    # Semgrep's OWN `--exclude` flag is a glob, not a regex. This function used
    # to forward the same strings straight through to semgrep's flag, on the
    # claim that doing so "honors the same exclusions as the built-in engines."
    # It does not: a regex like `test_.*\.py$` is a valid glob only by
    # coincidence, and most real patterns (anchors, alternation, char classes)
    # either match nothing under glob semantics or match something unintended
    # -- silently. That is a scope disagreement between SAST and the other
    # three engines on every scan that passes a nontrivial `--exclude`, which
    # is exactly the failure class the `.gitignore`/`.semgrepignore` comments
    # above this one exist to prevent for a different cause.
    #
    # Fix: never ask semgrep to interpret PRAETOR's regex. Let it scan
    # normally (still excluding DEFAULT_SKIP_DIRS below, which are literal
    # directory names -- glob and regex agree on those), then drop matching
    # results ourselves below, with the SAME predicate `core.walk_files()`
    # uses, against the SAME relative-path form. Cost: semgrep spends time
    # analysing files the operator excluded rather than skipping them at
    # open-time. Correctness of scope outranks that; a future optimisation
    # could pass an explicit `--include` file list instead, but that risks an
    # argv-length regression on very large trees and is not this fix.
    exclude_rxs = [re.compile(p) for p in (excludes or [])]

    # 🔴 `_SEMGREPIGNORE_OFF` DOES NOT ONLY DISABLE `.semgrepignore`. It also
    # disables semgrep's BUILT-IN default ignore set, which is how `node_modules`,
    # `vendor`, `dist`, `build` and `.venv` stop being scanned. Measured on the
    # tree that motivated the flag: scanned went 7 -> 14, and on a synthetic
    # 3000-file `node_modules`, findings went 1 -> 3001 with elapsed 1.6s -> 4.1s.
    #
    # That is the SAME defect the `--no-git-ignore` note above describes, inverted:
    # PRAETOR's own walker skips these directories (core.DEFAULT_SKIP_DIRS), so
    # semgrep was scanning a tree the other engines refuse to open, and the report
    # printed one `Files (text): N` header over findings from both. Third-party
    # vendored code was being reported as the target's own.
    #
    # ⇒ Restore the scope explicitly, from PRAETOR's list rather than semgrep's,
    # so exactly one component decides what is in scope and the engines agree.
    # 🔴 `skip_dirs` MUST come from the caller, not from the constant.
    #
    # This loop used to read `core.DEFAULT_SKIP_DIRS` directly. When
    # `--no-default-skips` was added to praetor.py so a DISTRIBUTED artifact could
    # be scanned, PRAETOR's walker started reading `dist/` while this line kept
    # excluding it -- so the header printed `Files (text): 80` over a semgrep run
    # that had opened almost none of them. Measured on the same npm tarball, same
    # bytes, only the directory NAME differing:
    #     directory named `dist/`     -> semgrep 0 findings
    #     directory named `shipped/`  -> semgrep 10 findings
    # ⇒ That is the very desynchronisation the comment above exists to prevent,
    # reintroduced by the fix for a different scope defect. One component decides
    # scope; this line must follow it rather than re-derive it.
    scope = []
    for d in sorted(core.DEFAULT_SKIP_DIRS if skip_dirs is None else skip_dirs):
        scope += ["--exclude", d]

    cfg_args, config_vols = [], []
    for c in configs:
        if mode == "wsl" and _is_local_config(c):
            c = _win_to_wsl(c)
        elif mode == "docker" and _is_local_config(c):
            _source, c, binding = _docker_local_config_mount(c)
            config_vols.append(binding)
        cfg_args += ["--config", c]

    def _command(folder, options):
        """The scan of one folder. It names no file: the target chooses how many it has."""
        arguments = [*cfg_args, *options]
        if mode == "native":
            return _semgrep_command(
                mode, rt["prefix"], [*arguments, os.path.abspath(folder)])
        if mode == "wsl":
            # Windows environment does not reach the distro.
            return _semgrep_command(
                mode, rt["prefix"], [*arguments, _win_to_wsl(folder)])
        # Docker, and any other mode, as today.
        return _semgrep_command(
            "docker", rt["prefix"], [*arguments, "/src"],
            volumes=(f"{os.path.abspath(folder)}:/src:ro", *config_vols))

    def _invoke(folder, options):
        """Run semgrep; returns (completed, reason). Exactly one is None."""
        left = _seconds_left(deadline)
        if left <= 0:
            return None, _BUDGET_ENDED
        try:
            return core.run_tool(_command(folder, options), timeout=left, tools=tools,
                                 env=_SEMGREP_QUIET), None
        except subprocess.TimeoutExpired:
            return None, "semgrep timed out"
        except Exception as e:  # noqa
            return None, f"semgrep failed to launch: {e}"

    rejected_flag = None

    def _scan(folder, options):
        """(the JSON of one scan or None, why it cannot be trusted or "")."""
        nonlocal rejected_flag
        r, failed = _invoke(folder, [o for o in options if o != rejected_flag])
        if failed:
            return None, failed

        # 🔴 AN EXPERIMENTAL FLAG MUST NOT BE ABLE TO BREAK THE ENGINE ON EVERY SCAN.
        # `_SEMGREPIGNORE_OFF` is `--x-` prefixed and therefore not a stable contract.
        # Measured: a semgrep that does not know it exits 2 with `unknown option`, no
        # stdout -- which this function then reports as `error`, so **every SAST scan
        # returns exit 3 under --fail-on**. That is a hard availability break for
        # anyone on an older semgrep, caused entirely by our own hardening flag, and
        # it is exactly the shape that earns a tool a `|| true` in someone's CI.
        #
        # So: detect that specific rejection and retry once WITHOUT the flag. We then
        # run with semgrep honouring `.semgrepignore` again -- degraded, not blind,
        # because the scope guard below compares two independent counts and does not
        # depend on this flag. The degradation is recorded in `detail` so it is
        # visible in the report rather than silent.
        err_text = (r.stderr or "")
        if not rejected_flag and r.returncode not in (0, 1) and "unknown option" in err_text:
            rejected_flag = next((flag for flag in _RETRYABLE_FLAGS if flag in err_text), None)
            if rejected_flag:
                r, failed = _invoke(folder, [o for o in options if o != rejected_flag])
                if failed:
                    return None, failed

        # semgrep exit codes: 0 = ran (findings or not), 1 = findings, 2+ = error, also
        # beside complete JSON. Its findings stay.
        # `r.stdout or ""` is not defensive noise: a decode fault on subprocess's
        # reader thread returns a CompletedProcess with stdout=None while raising
        # nothing here, and the bare `.strip()` that used to be on this line failed
        # with an AttributeError naming nothing an operator could act on. core.run_tool
        # now fixes the encoding, and this keeps the failure legible if it ever
        # returns None for a reason we have not met yet.
        out = (r.stdout or "").strip()
        if not out:
            err = (r.stderr or "").strip()
            if err and any("://" in c and _shown_url(c) != c for c in configs):
                # semgrep breaks long lines, so a part of the URL can be on this one.
                return None, (f"exit {r.returncode}, no output; the message of semgrep is not "
                              "shown, because it can hold the private part of a config URL")
            return None, (core.tool_message(split_lines(err)[-1], r.returncode) if err
                          else f"exit {r.returncode}, no output")
        try:
            return json.loads(out), ("" if r.returncode in (0, 1)
                                     else f"semgrep ended with exit {r.returncode}")
        except json.JSONDecodeError:
            return None, "unparseable semgrep JSON"

    # The scan of the target is first, so no script in it can use up the time for this.
    data, untrusted = _scan(target, common + scope)
    if data is None:
        return {"findings": [], "status": "error",
                "detail": f"{untrusted}; {_NOTHING_SCANNED}", "runtime": mode}

    # 🔴 THE GUARANTEE FOR SCOPE: TWO INDEPENDENT COUNTS THAT MUST NOT DISAGREE.
    # `enumerated_code_files` is what PRAETOR's OWN walker found here.
    # `scanned` is what semgrep says it actually opened. If ours is positive and
    # semgrep's is zero, something decided the scope that neither of us chose,
    # and the SAST engine's silence carries no information.
    #
    # ⚠️ THIS REPLACED A CONJUNCTION THAT WAS THE BUG, and the correction is the
    # whole lesson. The first version fired on "opened nothing" AND "a file named
    # `.semgrepignore` exists INSIDE the target" -- and a comment claimed its only
    # gap was PARTIAL shrink. An independent auditor found two TOTAL-shrink routes
    # it missed, hours later:
    #   * `.semgrepignore` at the GIT ROOT, above the scan target -- the ordinary
    #     CI shape `praetor $REPO/src`. The walk inside `target` cannot see it.
    #   * code living in a directory semgrep ignores by default -- no attacker
    #     file exists anywhere, so there was nothing for the walk to find.
    # ⇒ The measurement was real; it was GATED BEHIND AN ENUMERATION OF SPELLINGS,
    # which made it an enumeration. Same defect as `engines_that_measured` reading
    # a status word, one commit later, in a different file. **The conjunction was
    # the bug.** Comparing the two counts needs no filename and covers all three.
    #
    # `> 0` on our side, not `>= 0`: a genuinely empty or docs-only tree gives 0
    # on both sides and must stay quiet, or the guard false-alarms on every repo
    # semgrep has no language for -- and a gate that cries wolf gets disabled by
    # whoever it blocks.
    #
    # ⚠️ STATED GAP, still real: this catches scope shrunk to NOTHING. An ignore
    # rule that removes only PART of a tree leaves scanned > 0 and passes here.
    scanned = _scanned_count(data)
    blind = scanned == 0 and enumerated_code_files > 0
    if blind:
        ignore_files = _target_ignore_files(target)
        because = ""
        if ignore_files:
            rels = ", ".join(os.path.relpath(p, target) for p in ignore_files[:5])
            because = f" the target carries an ignore file semgrep honours ({rels});"
        # Carry the fallback note into THIS path too. Found while testing the live
        # CI check: when semgrep rejects the flag we retry without it, semgrep then
        # honours the tree's ignore file, and the scope guard fires. The operator
        # saw "scope disagreement" and never learned their semgrep was too old,
        # which is the actionable half of the diagnosis.
        stale = ("" if rejected_flag != _SEMGREPIGNORE_OFF else
                 f" NOTE this semgrep rejected {_SEMGREPIGNORE_OFF}, so the target's own"
                 " .semgrepignore was honoured -- upgrade semgrep and re-run before"
                 " treating this as an attack.")
        # Not a return: the scripts still get their scan, or a tree could lose their
        # findings with one file that semgrep does not open.
        untrusted = "; ".join(filter(None, [untrusted, (
            f"scope disagreement: PRAETOR enumerated {enumerated_code_files} "
            f"code file(s) here and semgrep opened 0.{because} a zero from an "
            f"engine that opened nothing is not a clean result.{stale}")]))

    findings = []
    report_root = _report_root(mode, target)
    tool_paths = mode != "native"
    scanned_relpaths = {
        _relative_to_report_root(path, report_root, from_tool=tool_paths)
        for path in data.get("paths", {}).get("scanned", [])
        if isinstance(path, str)
    }
    root = os.path.abspath(target)
    missing_paths = sorted({_relative_to_report_root(os.path.join(root, path), root)
                            for path in eligible_paths} - scanned_relpaths) if not blind else []
    for rel in missing_paths:
        findings.append(Finding(
            engine="sast", rule_id="sast-file-not-scanned",
            title="SAST eligible file was not scanned",
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            file=rel, line=1, category="COVERAGE",
            description="PRAETOR selected this file for SAST, but Semgrep did not report opening it.",
            snippet="", fix="Inspect Semgrep target admission and rerun before trusting this scan.",
        ))
    line_cache: dict = {}

    def _add(res, rel, source):
        """Add one result of semgrep as a finding in `rel`; `source` has its text."""
        if any(rx.search(rel) for rx in exclude_rxs):
            return
        extra = res.get("extra", {}) or {}
        md = extra.get("metadata", {}) or {}
        rid = res.get("check_id", "semgrep-rule")
        short = rid.split(".")[-1]
        refs = md.get("references", []) or []
        cwe = _first(md.get("cwe", ""))
        owasp = _first(md.get("owasp", ""))

        # robust fix extraction: never stringify a bool/None
        fix_text = extra.get("fix")
        if not isinstance(fix_text, str) or not fix_text.strip():
            fix_text = md.get("fix")
        if not isinstance(fix_text, str) or not fix_text.strip():
            fix_text = "See rule message and references for remediation."

        line_no = int(res.get("start", {}).get("line", 0) or 0)
        # Prefer the real source line -- semgrep redacts extra.lines to
        # "requires login" for unauthenticated registry rules.
        snippet = (extra.get("lines", "") or "").strip()
        if (not snippet) or snippet.lower() == "requires login":
            # Read through OUR OWN filesystem, not the path semgrep reported.
            # `raw_path` is `/mnt/c/...` under WSL and `/src/...` under Docker;
            # neither opens on the host, and `_source_line` swallows the failure
            # and returns "". The snippet then silently vanished for exactly the
            # registry rules this fallback exists to serve.
            snippet = _source_line(source, line_no, line_cache)

        findings.append(Finding(
            engine="sast", rule_id=short, title=(md.get("shortDescription") or short.replace("-", " ")),
            severity=_map_severity(extra.get("severity", "WARNING"), md),
            confidence=_confidence(md),
            file=rel, line=line_no,
            end_line=int(res.get("end", {}).get("line", 0) or 0),
            category=(_first(md.get("category", "")) or "SAST").upper(),
            description=core.mask_text((extra.get("message", "") or "").strip())[:600],
            snippet=cut_snippet(snippet, 200),
            fix=core.mask_text(str(fix_text))[:400],
            cwe=(cwe if str(cwe).upper().startswith("CWE") else ""),
            owasp=str(owasp),
            references=refs[:5] + [f"semgrep:{_without_config_folder(rid, rule_folders)}"],
        ))

    for res in data.get("results", []):
        rel = _relative_to_report_root(res.get("path", ""), report_root,
                                       from_tool=tool_paths)
        _add(res, rel, os.path.join(root, rel))
    scan_errors = list(data.get("errors", []) or [])

    def _scan_scripts(language, members):
        """Scan copies of these files as `language`. Returns those not scanned, with a reason.

        Semgrep chooses the parser by the suffix, so a copy has one of that language.
        A copy is data like the original: the directory is private, and nothing in it
        is run.
        """
        nonlocal copies_opened
        rels = {f"{number}{suffix}": _relative_to_report_root(path, root)
                for number, (path, suffix) in enumerate(members)}
        left, copies, room = [], {}, _COPY_BOUND
        with tools.workdir() as spare:
            for (name, rel), (path, _suffix) in zip(rels.items(), members):
                try:
                    if _seconds_left(deadline) <= 0:
                        raise OSError(_BUDGET_ENDED)
                    with core.open_regular(path) as source:
                        text = source.read(_MAX_TARGET_BYTES + 1)
                    room -= len(text)
                    if len(text) > _MAX_TARGET_BYTES or room < 0:
                        raise OSError("too large")
                    with open(os.path.join(spare, name), "xb") as copy:
                        copy.write(text)
                except OSError as exc:
                    left.append((rel, f"{rel} ({exc.strerror or exc})"))
                else:
                    copies[name] = rel
            found, why = _scan(spare, common) if copies else ({}, "")
            found = found or {}
            for res in found.get("results", []):
                name = os.path.basename(res.get("path", ""))
                _add(res, rels.get(name, name), os.path.join(spare, name))
            copy_errors = list(found.get("errors", []) or [])
            scan_errors.extend(copy_errors)
            copy_error_batches.append((copy_errors, os.path.abspath(spare), dict(copies)))
            opened = {os.path.basename(path)
                      for path in (found.get("paths") or {}).get("scanned") or []}
        copies_opened |= {rel for name, rel in copies.items() if name in opened}
        # A list that is there and empty: a missing one says nothing.
        if copies and not why and language in filter_only and _scanned_count(found) == 0:
            left_out[language] = len(copies)
            return left
        return left + [(rel, f"{rel} ({why or 'semgrep did not open it'})")
                       for name, rel in copies.items() if why or name not in opened]

    copies_opened: set = set()
    left_out: dict = {}
    copy_error_batches = []
    # Nothing says that these are scripts: the first line is not known.
    # Each item is (path, text for detail): a name can hold brackets, so the
    # path is never cut back out of that text.
    not_scanned = {None: [
        (rel, rel) for rel in (_relative_to_report_root(path, root) for path in unread)]}
    for language, members in (scripts or {}).items():
        try:
            not_scanned[language] = _scan_scripts(language, members)
        except Exception as exc:  # noqa -- such as no place for the copies
            # Whatever it is, what the first scan found must stay.
            not_scanned[language] = [
                (rel, f"{rel} ({exc})")
                for path, _suffix in members
                for rel in [_relative_to_report_root(path, root)]]
    if scanned >= 0:
        scanned += len(copies_opened - scanned_relpaths)
    n_errors = len(scan_errors)
    error_status = _classify_scan_errors(scan_errors)
    if missing_paths or untrusted or any(not_scanned.values()):
        error_status = ENGINE_ERROR
    opened = f"Semgrep opened {scanned} file(s)" if scanned >= 0 else "Semgrep opened file count unavailable"
    detail = (f"{rt['detail']}; ran configs={configs}; scan errors={n_errors}; "
              f"{opened}")
    if missing_paths:
        detail += f"; {len(missing_paths)} eligible file(s) not scanned"
    if untrusted:
        detail += f"; {untrusted}"
    for language, entries in not_scanned.items():
        if entries:
            names = [shown for _rel, shown in entries]
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            what = f"as {language}" if language else "and not readable, first line unknown"
            detail += (f"; {len(names)} file(s) not scanned {what}: "
                       + ", ".join(sorted(names)[:5]) + more)
    for language, number in left_out.items():
        # No error: the coverage names both gaps, NO COVERAGE and PATH FILTER GAP.
        detail += (f"; {number} file(s) not scanned as {language}: every rule for it has a "
                   "path filter, and semgrep opened no copy")
    if n_errors:
        # 🔴 A COUNT, NOT A STATUS ON ITS OWN. `scan errors=N` used to sit in
        # `detail` next to an unconditional `status: "ok"` -- printed,
        # gate-trusted, and never read. Semgrep can return valid JSON and a
        # positive file count while admitting it could not parse or analyse
        # specific files (a NUL-bearing source, a syntax error in an unrelated
        # dialect, a truncated read, a timeout); a non-empty findings list
        # proves SOME files were measured, not that every opened file was.
        if error_status == ENGINE_PARTIAL_PARSE:
            detail += ("; ALL reported errors are PartialParsing -- some source could not "
                       "be parsed, the rest was scanned; --fail-on still refuses to certify "
                       "this clean (see core.GATE_TRUSTED_STATUSES)")
        else:
            detail += ("; Semgrep reported file/analysis errors -- "
                       "SAST coverage cannot be certified")
    if rejected_flag:
        # Visible, not silent: this semgrep did not accept the flag. Status
        # stays as classified for `--x-ignore-semgrepignore-files`, and for
        # `--disable-nosem` only with `--honor-inline-ignores`. A default scan
        # on a semgrep that rejects `--disable-nosem` is `error`, because
        # semgrep itself drops nosemgrep lines before PRAETOR sees them.
        # `test_a_semgrep_that_rejects_the_flag_does_not_break_every_scan`
        # still pins that rejecting `--x-ignore-semgrepignore-files` does not
        # turn every scan into `error`. The scope guard above still applies
        # and catches the dangerous case (a .semgrepignore hiding EVERYTHING,
        # so semgrep opens zero files); a partial hide agrees with PRAETOR's
        # count and is reported here, visibly.
        if rejected_flag == _SEMGREPIGNORE_OFF:
            detail += (f"; NOTE this semgrep rejected {rejected_flag}; retry omitted exactly "
                       "that flag, so the target's own .semgrepignore was honoured -- "
                       "upgrade semgrep for full protection")
        else:
            detail += (f"; NOTE this semgrep rejected {rejected_flag}; retry omitted exactly "
                       "that flag -- upgrade semgrep for full protection")
            # Without --disable-nosem, Semgrep itself drops every finding whose
            # line carries a nosemgrep comment. PRAETOR's default is that those
            # comments do not hide a finding, so a default scan on this path
            # cannot certify SAST coverage. `error` is already a blind spot in
            # core.engine_blind_spots / GATE_TRUSTED_STATUSES; --fail-on then
            # refuses to treat the scan as measured. With --honor-inline-ignores
            # the operator asked for the old marker behaviour, so status stays
            # whatever the scan errors classified.
            if not honor_inline_ignores:
                if error_status == ENGINE_OK:
                    error_status = ENGINE_ERROR
                detail += ("; --disable-nosem was rejected and --honor-inline-ignores "
                           "was not given, so SAST cannot certify that findings on "
                           "nosemgrep lines were reported")
            else:
                # Honoured mode keeps the retry and the previous status. Semgrep
                # still dropped every finding on a nosemgrep line before PRAETOR
                # saw it, so those findings are in neither active nor FILTERED.
                detail += ("; --honor-inline-ignores was given, and Semgrep dropped "
                           "findings on nosemgrep lines before PRAETOR saw them, so "
                           "they appear in neither active nor FILTERED")

    def _error_path(err):
        if not isinstance(err, dict):
            return None
        path = err.get("path")
        if isinstance(path, str) and path:
            return path
        return None

    def _inside(raw, folder):
        if not isinstance(raw, str) or not raw:
            return None
        raw = _slash_for_report(raw, tool_paths)
        folder_slash = _slash_for_report(folder or "", tool_paths).rstrip("/")
        if folder_slash and (raw == folder_slash or raw.startswith(folder_slash + "/")):
            rel = raw[len(folder_slash):].lstrip("/")
        elif not os.path.isabs(raw) and not raw.startswith("../") and raw != "..":
            rel = raw
        else:
            rel = _relative_to_report_root(raw, folder, from_tool=tool_paths)
        if not rel or rel.startswith("../") or rel == ".." or os.path.isabs(rel):
            return None
        joined = os.path.normpath(os.path.join(os.path.abspath(folder), rel.replace("/", os.sep)))
        root_abs = os.path.abspath(folder)
        if joined != root_abs and not joined.startswith(root_abs + os.sep):
            return None
        return rel

    gaps = [(rel, "not-opened") for rel in missing_paths]
    for entries in not_scanned.values():
        for rel, _shown in entries:
            gaps.append((rel, "script-not-scanned"))
    for err in data.get("errors", []) or []:
        kind = _error_type_name(err) if isinstance(err, dict) else ""
        gaps.append((_inside(_error_path(err), report_root), kind))
    for copy_errors, spare_root, copies in copy_error_batches:
        for err in copy_errors:
            kind = _error_type_name(err) if isinstance(err, dict) else ""
            copy_rel = _inside(_error_path(err), spare_root)
            original = copies.get(os.path.basename(copy_rel)) if copy_rel else None
            gaps.append((original, kind))
    if untrusted:
        gaps.append((None, "untrusted"))
    if rejected_flag == _DISABLE_NOSEM and not honor_inline_ignores:
        gaps.append((None, "nosem-rejected"))
    return {"findings": findings, "status": error_status, "detail": detail,
            "runtime": mode, "version": rt.get("version"),
            "scanned_file_count": scanned, "gaps": gaps}
