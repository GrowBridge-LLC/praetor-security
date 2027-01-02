"""
PRAETOR SCA (Software Composition Analysis) engine -- pluggable, honest.

Flags known-vulnerable dependencies. Rather than hard-requiring one tool, PRAETOR
prefers the strongest cross-ecosystem option available and degrades gracefully:

  1. osv-scanner (Google OSV)  -- PREFERRED. Language-agnostic; reads lockfiles
     for pip/npm/go/cargo/maven/composer/... against the OSV.dev database.
  2. pip-audit                 -- Python projects (pure-Python, pip-installable).
  3. npm audit                 -- Node projects (bundled with npm).

Static-by-construction dependency reads -- the SCA subprocess boundary:

  * osv-scanner statically reads lockfiles. Its call analysis, which starts `go`
    for a tree with a go.mod, is switched off.
  * pip-audit is invoked with --disable-pip (together with --no-deps), which
    forbids pip from resolving OR BUILDING the target's requirements. This is the
    load-bearing safety flag: --no-deps alone does NOT stop pip-audit from doing a
    full pip resolve of the requirements, which builds source distributions and
    executes attacker-controlled setup.py / PEP517 backends (arbitrary code
    execution). --disable-pip removes that resolve step entirely, so no target
    code is ever executed. It requires fully-pinned requirements; when a file
    cannot be audited that way, PRAETOR reports an ERROR and NEVER falls back to
    any resolving mode.
  * npm audit reads a copy of the lockfile and the dependency fields of package.json,
    in a private directory outside the target. npm runs code that a project's own
    configuration names, so it never runs in the target and never sees its .npmrc.
    The registry is pinned on the command line as well.

A non-zero exit WITH parseable output means "vulnerabilities found". A non-zero
exit (or empty/unparseable output) WITHOUT parseable results is a tool ERROR and
is surfaced as status="error" -- never laundered into a clean "0 findings" result.
"""

from __future__ import annotations

import json
import os
import re
import stat
import shutil  # noqa: F401 -- unused here; tests patch shutil.which through this module
import subprocess

import core
from core import Finding, Severity, Confidence, ENGINE_NOT_APPLICABLE

_TIMEOUT = 300

#: Largest npm lockfile or package.json that is copied. A lockfile of a very large
#: monorepo is some 10 MB. A larger file gives an engine error, not a smaller scan.
_MAX_NPM_FILE = 64 * 1024 * 1024

#: The only package.json fields that npm gets to see. Others choose what runs: with
#: `packageManager` or `volta` a version manager starts the npm version that the
#: target names, and `devEngines` makes npm stop.
_NPM_FIELDS = ("name", "version", "dependencies", "devDependencies",
               "optionalDependencies", "peerDependencies", "overrides", "workspaces")

#: What osv-scanner says about a flag it does not know, with exit code 127 (2.7.1).
_OSV_USAGE_ERROR = 127
_OSV_NO_SUCH_FLAG = re.compile(
    r"(?:Incorrect Usage: )?flag provided but not defined: -{1,2}no-call-analysis\b")

#: Exact names osv-scanner 2.7.1 reads. Names are case sensitive.
OSV_READ_NAMES = frozenset({
    "Cargo.lock", "Gemfile.lock", "gems.locked", "Package.resolved", "Pipfile.lock",
    "buildscript-gradle.lockfile", "gradle.lockfile", "bun.lock",
    "cabal.project.freeze", "stack.yaml.lock", "composer.lock", "conan.lock",
    "go.mod", "mix.lock", "npm-shrinkwrap.json", "package-lock.json",
    "packages.config", "packages.lock.json", "pdm.lock", "pnpm-lock.yaml",
    "poetry.lock", "pom.xml", "pubspec.lock", "renv.lock", "uv.lock", "yarn.lock",
    "bom.json", "pylock.toml",
})
_OSV_READ_LOWER = frozenset(name.lower() for name in OSV_READ_NAMES)
_OSV_READ_CASED_LOWER = frozenset(name.lower() for name in OSV_READ_NAMES
                                  if name != name.lower())
_OSV_READ_SUFFIXES = (".spdx.json", ".csproj", ".deps.json")

#: Always named when found. The exit code does not change.
_OSV_NAME_ALWAYS = frozenset({
    "requirements.in", "bun.lockb", "deno.lock", "conda-lock.yml", "Podfile.lock",
    "go.sum", "build.gradle", "build.gradle.kts", "pyproject.toml",
})

#: Named only when no file that osv-scanner reads stands in the same folder or a parent.
_OSV_NAME_IF_NO_LOCK = frozenset({
    "setup.py", "setup.cfg", "Pipfile", "package.json", "environment.yml",
    "Cargo.toml", "Gemfile", "composer.json",
    "Directory.Packages.props", "libs.versions.toml", "constraints.txt",
})

#: Names PRAETOR knows and osv-scanner 2.7.1 does not read.
OSV_KNOWN_NAMES = _OSV_NAME_ALWAYS | _OSV_NAME_IF_NO_LOCK

#: These three are named only when they hold a dependency table, or cannot be read.
_OSV_DEP_TABLE_NAMES = frozenset({"package.json", "pyproject.toml", "Cargo.toml"})

#: Largest project file read to judge a dependency table.
_MAX_DEP_FILE = 1024 * 1024

_PYLOCK_WORD = re.compile(r"pylock\.[^.]+\.toml")


def _parent_name(path: str) -> str:
    folder = os.path.dirname(path)
    name = os.path.basename(folder)
    if name in ("", ".", ".."):
        name = os.path.basename(os.path.dirname(os.path.abspath(path)))
    return name


def _osv_reads_name(base: str, path: str, names=OSV_READ_NAMES, fold=False) -> bool:
    if base in names or base.endswith(_OSV_READ_SUFFIXES):
        return True
    if base.endswith(".txt"):
        return "requirements" in base[:-4]
    if base.startswith("pylock."):
        return _PYLOCK_WORD.fullmatch(base) is not None
    if base == "verification-metadata.xml":
        parent = _parent_name(path)
        return (parent.lower() if fold else parent) == "gradle"
    return False


def _read_name_other_case(base: str, path: str) -> bool:
    low = base.lower()
    if (low == base and low != "verification-metadata.xml"
            and low not in _OSV_READ_CASED_LOWER):
        return False
    return _osv_reads_name(low, path, _OSV_READ_LOWER, fold=True)


def _in_requirements_folder(base: str, path: str) -> bool:
    return base.endswith((".in", ".txt")) and _parent_name(path) == "requirements"


def manifest_kind(path: str) -> str:
    """Return "read", "known" or "none" for one path.

    "read": osv-scanner reads this name. "known": a dependency file that
    osv-scanner does not read. "none": no manifest. Names are case sensitive.
    """
    base = os.path.basename(path)
    if _osv_reads_name(base, path):
        return "read"
    if (base in OSV_KNOWN_NAMES or _read_name_other_case(base, path)
            or _in_requirements_folder(base, path)):
        return "known"
    return "none"


#: osv-scanner 2.7.1 reads manifests in vendor, node_modules, hidden folders, and
#: the other names PRAETOR's own walker leaves out. Only the VCS folders stay out.
OSV_SKIP_DIRS = frozenset({".git", ".hg", ".svn"})

#: pip-audit and npm start a tool on each manifest, so they keep the narrower list.
LOCAL_SKIP_DIRS = frozenset({
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor",
})

#: Manifests pip-audit reads. Other kinds, and these kinds in a skipped folder,
#: are named, not checked.
PIP_AUDIT_READS = frozenset({
    "requirements.txt", "requirements-dev.txt", "requirements.in",
})

#: Manifests npm audit reads. Other kinds, and these kinds in a skipped folder,
#: are named, not checked.
NPM_READS = frozenset({"package-lock.json", "npm-shrinkwrap.json"})

#: Characters at which str.splitlines splits, plus DEL and the C1 controls.
_SPLITLINES_BREAKS = frozenset({
    "\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029",
})

_EXTRACT_PREFIX = "Error during extraction: ("
_VULNMATCH_PREFIX = "Error during extraction: (extracting as vulnmatch/"
_TRANSITIVE_MARK = "(extracting as transitivedependency/"
_OSV_NO_FILES = "osv-scanner found no dependency files"


def _find_by_kind(target: str, kinds, skip=None, unlistable=None) -> list:
    """Walk with manifest_kind. kinds is a set of 'read' and/or 'known'."""
    hits = []
    kinds = set(kinds)
    if os.path.isfile(target):
        if manifest_kind(target) in kinds:
            hits.append(target)
        return hits
    skip = LOCAL_SKIP_DIRS if skip is None else skip
    abs_target = os.path.abspath(target)

    def onerror(err):
        rel = core.unlistable_relpath(err, abs_target)
        if not rel or unlistable is None:
            return
        folder = abs_target if rel == "." else os.path.join(abs_target, rel)
        if folder not in unlistable:
            unlistable.append(folder)

    # Walk the tree. Git ignore rules are not a scope boundary for this list.
    for root, dirs, files in os.walk(target, onerror=onerror):
        dirs[:] = [d for d in dirs if d not in skip]
        for fn in files:
            path = os.path.join(root, fn)
            if manifest_kind(path) in kinds:
                hits.append(path)
    return hits


def _read_dep_bytes(path: str):
    try:
        with core.open_regular(path) as fh:
            data = fh.read(_MAX_DEP_FILE + 1)
    except (OSError, ValueError):
        return None
    return None if len(data) > _MAX_DEP_FILE else data


def _json_has_dep_table(data: bytes) -> bool:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return True
    if not isinstance(obj, dict):
        return True
    return any(key in obj for key in (
        "dependencies", "devDependencies", "optionalDependencies", "peerDependencies"))


_CARGO_TABLES = ("dependencies", "dev-dependencies", "build-dependencies",
                 "dev_dependencies", "build_dependencies")
_TOOL_DEP_KEYS = frozenset({
    "dependencies", "dev-dependencies", "optional-dependencies",
    "override-dependencies", "constraint-dependencies", "extra-dependencies",
})


def _tool_has_dep_table(tool) -> bool:
    """A dependency table of poetry, pdm, uv, hatch or a like tool."""
    stack = [tool]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict):
            continue
        for key, value in node.items():
            if key in _TOOL_DEP_KEYS and isinstance(value, (dict, list)):
                return True
            if isinstance(value, dict):
                stack.append(value)
    return False


def _toml_has_dep_table(data: bytes, kind: str) -> bool:
    try:
        import tomllib
        obj = tomllib.loads(data.decode("utf-8"))
    except (ImportError, ValueError, RecursionError):
        # Without a parser, or with a broken file, the file is named.
        return True
    if kind == "Cargo.toml":
        blocks = [obj, obj.get("workspace")]
        target = obj.get("target")
        if isinstance(target, dict):
            blocks.extend(target.values())
        return any(isinstance(block, dict) and any(k in block for k in _CARGO_TABLES)
                   for block in blocks)
    project = obj.get("project")
    if isinstance(project, dict):
        if "dependencies" in project or "optional-dependencies" in project:
            return True
        dynamic = project.get("dynamic")
        if isinstance(dynamic, list) and (
                "dependencies" in dynamic or "optional-dependencies" in dynamic):
            return True
    if "dependency-groups" in obj:
        return True
    return _tool_has_dep_table(obj.get("tool"))


def _has_dep_table(path: str) -> bool:
    """True when the file has a dependency table, or cannot be read as data."""
    data = _read_dep_bytes(path)
    if data is None:
        return True
    base = os.path.basename(path)
    if base == "package.json":
        return _json_has_dep_table(data)
    return _toml_has_dep_table(data, base)


def _folder_chain(rel: str) -> list:
    folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
    chain = [folder]
    while folder:
        folder = folder.rsplit("/", 1)[0] if "/" in folder else ""
        chain.append(folder)
    return chain


def _osv_named_paths(target, excludes, reads=None, known=None) -> list:
    """Files the detail names as not checked. Links are not named."""
    if reads is None:
        reads = _apply_excludes(
            _find_by_kind(target, {"read"}, skip=OSV_SKIP_DIRS), target, excludes)
    if known is None:
        known = _apply_excludes(
            _find_by_kind(target, {"known"}, skip=OSV_SKIP_DIRS), target, excludes)
    read_folders = {_folder_chain(_rel_manifest(path, target))[0]
                    for path in reads if not os.path.islink(path)}
    named = []
    for path in known:
        if os.path.islink(path):
            continue
        base = os.path.basename(path)
        if base in _OSV_NAME_IF_NO_LOCK:
            folders = _folder_chain(_rel_manifest(path, target))
            if any(folder in read_folders for folder in folders):
                continue
        elif not (base in _OSV_NAME_ALWAYS or _read_name_other_case(base, path)
                  or _in_requirements_folder(base, path)):
            continue
        if base in _OSV_DEP_TABLE_NAMES and not _has_dep_table(path):
            continue
        named.append(path)
    return named


def _apply_excludes(manifests, target, excludes):
    if not excludes:
        return list(manifests)
    rxs = [re.compile(p) for p in excludes]
    tabs = os.path.abspath(target)
    kept = []
    for m in manifests:
        rel = core.report_path(os.path.relpath(m, tabs))
        if not any(rx.search(rel) for rx in rxs):
            kept.append(m)
    return kept


def _has_control(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 32 or 127 <= code <= 159 or ch in _SPLITLINES_BREAKS:
            return True
    return False


def _tree_has_control_path(target: str) -> bool:
    """True when a path in the tree holds a line break or another control character.

    stderr is one line per file. A control character in a name can split that
    line and forge the 'found 0 packages' proof, so that proof is then unused.
    """
    try:
        abs_target = os.path.abspath(target)
        if _has_control(abs_target):
            return True
        if os.path.isfile(target):
            return False
        blocked = []

        def onerror(err):
            blocked.append(err)

        for root, dirs, files in os.walk(target, onerror=onerror):
            if _has_control(root):
                return True
            for name in list(dirs) + list(files):
                if _has_control(name) or _has_control(os.path.join(root, name)):
                    return True
        if blocked:
            return True
    except OSError:
        return True
    return False


def _norm_source(path: str, target: str) -> str:
    if not path:
        return ""
    if not os.path.isabs(path):
        root = os.path.abspath(target)
        if os.path.isfile(root):
            root = os.path.dirname(root)
        path = os.path.join(root, path)
    return os.path.normpath(os.path.abspath(path))


def _osv_json_sources(data, target: str) -> set:
    found = set()
    if not isinstance(data, dict):
        return found
    for result in data.get("results", []) or []:
        src = ((result or {}).get("source") or {}).get("path") or ""
        norm = _norm_source(src, target)
        if norm:
            found.add(norm)
    return found


def _stderr_lines(text) -> list:
    return core.split_lines(text or "")


def _osv_zero_package_line(path: str) -> str:
    return "Scanned %s file and found 0 packages" % os.path.abspath(path)


def _rel_manifest(path, target):
    try:
        return core.report_path(
            os.path.relpath(path, os.path.abspath(target) if os.path.isdir(target)
                            else os.path.dirname(os.path.abspath(target))))
    except ValueError:
        return core.report_path(os.path.basename(path))


def _named_not_checked(paths, target):
    rels = []
    seen = set()
    for path in paths:
        rel = _rel_manifest(path, target)
        if rel in seen:
            continue
        seen.add(rel)
        rels.append(rel)
    rels.sort()
    shown = rels[:5]
    extra = len(rels) - len(shown)
    text = ", ".join(shown)
    if extra > 0:
        text += " and %d more" % extra
    return "named, not checked: %s (%d)" % (text, len(rels))


def _abspath_key(path):
    return os.path.normpath(os.path.abspath(path))


def _pip_audit_checked(manifests):
    return [m for m in manifests if os.path.basename(m) in PIP_AUDIT_READS]


def _npm_checked(manifests):
    locks = {os.path.dirname(m): m for m in sorted(manifests, reverse=True)
             if os.path.basename(m) in NPM_READS}
    return list(locks.values())


def _not_checked_by_local(found, local_manifests, kind):
    """Manifests the short walk found that pip-audit or npm did not check."""
    if kind == "npm":
        checked = _npm_checked(local_manifests)
    else:
        checked = _pip_audit_checked(local_manifests)
    checked_keys = {_abspath_key(m) for m in checked}
    unread = []
    seen = set()
    for manifest in found:
        key = _abspath_key(manifest)
        if key in checked_keys or key in seen:
            continue
        seen.add(key)
        unread.append(manifest)
    return unread


def _realpath_inside_target(path, target) -> bool:
    """True when the real path of `path` is inside the real target folder."""
    try:
        root = os.path.abspath(target)
        if os.path.isfile(root) or os.path.islink(root):
            root = os.path.dirname(root)
        root = os.path.realpath(root)
        real = os.path.realpath(path)
        return os.path.commonpath([root, real]) == root
    except (OSError, ValueError):
        return False


def _link_counts_as_read(manifest, target, sources, stderr_lines, allow_zero) -> bool:
    """A manifest link is read when its real file is inside the target and was read."""
    if not os.path.islink(manifest):
        return False
    real = os.path.realpath(manifest)
    if not _realpath_inside_target(real, target):
        return False
    if not os.path.isfile(real):
        return False
    real_norm = os.path.normpath(os.path.abspath(real))
    if real_norm in sources:
        return True
    if allow_zero and _osv_zero_package_line(real) in stderr_lines:
        return True
    return False


def _unread_osv_manifests(target, excludes, data, stderr) -> list:
    """Readable manifests PRAETOR found that osv-scanner did not show as read."""
    readable = _apply_excludes(
        _find_by_kind(target, {"read"}, skip=OSV_SKIP_DIRS), target, excludes)
    sources = _osv_json_sources(data, target)
    stderr_lines = set(_stderr_lines(stderr))
    allow_zero = not _tree_has_control_path(target)
    unread = []
    for manifest in readable:
        abs_m = os.path.normpath(os.path.abspath(manifest))
        if abs_m in sources:
            continue
        if allow_zero and _osv_zero_package_line(manifest) in stderr_lines:
            continue
        if _link_counts_as_read(manifest, target, sources, stderr_lines, allow_zero):
            continue
        unread.append(os.path.abspath(manifest))
    return unread


import math as _math

# CVSS v3.x base-metric weights (spec: https://www.first.org/cvss/v3.1/specification-document)
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss3_base(vector: str):
    """Compute a CVSS v3.0/3.1 base score from its vector string. Returns float or None."""
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    except ValueError:
        return None
    try:
        scope_changed = parts.get("S") == "C"
        av = _CVSS_AV[parts["AV"]]
        ac = _CVSS_AC[parts["AC"]]
        ui = _CVSS_UI[parts["UI"]]
        pr_raw = parts["PR"]
        pr = {"N": 0.85,
              "L": 0.68 if scope_changed else 0.62,
              "H": 0.50 if scope_changed else 0.27}[pr_raw]
        c, i, a = _CVSS_CIA[parts["C"]], _CVSS_CIA[parts["I"]], _CVSS_CIA[parts["A"]]
    except KeyError:
        return None
    isc_base = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
    else:
        impact = 6.42 * isc_base
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (1.08 * (impact + exploitability)) if scope_changed else (impact + exploitability)
    base = min(raw, 10.0)
    # CVSS "roundup": smallest one-decimal value >= base
    return _math.ceil(base * 10) / 10.0


def _score_to_severity(s: float) -> Severity:
    if s >= 9.0:
        return Severity.CRITICAL
    if s >= 7.0:
        return Severity.HIGH
    if s >= 4.0:
        return Severity.MEDIUM
    if s > 0.0:
        return Severity.LOW
    return Severity.INFO


def _advisory_has_no_readable_id(v) -> bool:
    """True when the advisory is not an object, or `id` is present and not a string.

    A missing `id` and an empty string stay readable, as before.
    """
    if not isinstance(v, dict):
        return True
    if "id" not in v:
        return False
    vid = v["id"]
    if vid == "":
        return False
    return not isinstance(vid, str)


def _unreadable_id_detail(names) -> str:
    """Detail that names each package whose advisory has no readable ID."""
    shown = ", ".join(str(name) for name in names)
    return "%s: an advisory has no readable ID" % shown


def _is_malware(v) -> bool:
    """True when id or one alias starts with MAL-. A wrong type is not malware."""
    if not isinstance(v, dict):
        return False
    vid = v.get("id")
    if isinstance(vid, str) and vid.startswith("MAL-"):
        return True
    aliases = v.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.startswith("MAL-"):
                return True
    return False


def _malware_names(v) -> list:
    """MAL- ids and aliases of one advisory. Wrong types yield none."""
    names = []
    if not isinstance(v, dict):
        return names
    vid = v.get("id")
    if isinstance(vid, str) and vid.startswith("MAL-"):
        names.append(vid)
    aliases = v.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.startswith("MAL-") and alias not in names:
                names.append(alias)
    return names


def _advisory_text(v) -> str:
    if not isinstance(v, dict):
        return ""
    return (v.get("summary") or v.get("details") or v.get("description") or "")[:200]


def _osv_severity(vuln: dict) -> Severity:
    """Rank an OSV advisory: malware first, else label, else CVSS, else MEDIUM."""
    if _is_malware(vuln):
        return Severity.CRITICAL
    ds = (vuln.get("database_specific", {}) or {})
    label = str(ds.get("severity", "")).upper()
    label_map = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                 "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM,
                 "LOW": Severity.LOW}
    if label in label_map:
        return label_map[label]
    for sev in vuln.get("severity", []) or []:
        score = sev.get("score", "")
        if isinstance(score, str) and score.startswith("CVSS:3"):
            computed = _cvss3_base(score)
            if computed is not None:
                return _score_to_severity(computed)
    # Known advisory with no severity rating (e.g. many PYSEC entries): treat as
    # MEDIUM -- real, but not auto-promoted above rated High/Critical findings.
    # Malware is already CRITICAL above and does not take this path.
    return Severity.MEDIUM


def _extraction_lines(stderr) -> list:
    return [line for line in _stderr_lines(stderr) if line.startswith(_EXTRACT_PREFIX)]


def _has_vulnmatch_failure(stderr) -> bool:
    return any(line.startswith(_VULNMATCH_PREFIX) for line in _stderr_lines(stderr))


_READER_LINE = re.compile(r"Error during extraction: \(extracting as [^()]*\) ?(.*)")


def _reader_errors(stderr) -> list:
    """The text of each extraction error of a manifest reader.

    osv-scanner writes one error on the line itself. Several errors of one
    reader stand on the lines below it, each after a tab.
    """
    lines = _stderr_lines(stderr)
    errors = []
    for i, line in enumerate(lines):
        if not line.startswith(_EXTRACT_PREFIX):
            continue
        if line.startswith(_VULNMATCH_PREFIX) or line.startswith(
                "Error during extraction: " + _TRANSITIVE_MARK):
            continue
        match = _READER_LINE.fullmatch(line)
        if match is None:
            errors.append("")
            continue
        body = match.group(1)
        if body.strip():
            errors.append(body)
            continue
        group = []
        for below in lines[i + 1:]:
            if not below.startswith("\t"):
                break
            group.append(below[1:])
        errors.extend(group or [""])
    return errors


def _extraction_spellings(path: str) -> tuple:
    """Ways osv-scanner writes the path of a file in an extraction error."""
    full = os.path.abspath(path)
    slashed = core.report_path(full)
    drive, rest = os.path.splitdrive(full)
    rooted = core.report_path(rest).lstrip("/")
    return tuple(dict.fromkeys((rooted, slashed, full)))


def _extraction_manifest_hits(stderr, target, excludes=None):
    """Match manifest-reader extraction errors to manifests.

    Returns (unread paths, unmatched). An unmatched error fails the look-up.
    """
    errors = _reader_errors(stderr)
    if not errors:
        return [], False
    manifests = _apply_excludes(
        _find_by_kind(target, {"read", "known"}, skip=OSV_SKIP_DIRS),
        target, excludes)
    by_spelling = {}
    for path in manifests:
        for spelling in _extraction_spellings(path):
            by_spelling[spelling] = os.path.abspath(path)
    unread = []
    unmatched = False
    for error in errors:
        hit = None
        end = error.rfind(": ")
        while end > 0:
            hit = by_spelling.get(error[:end])
            if hit:
                break
            end = error.rfind(": ", 0, end)
        if hit is None:
            unmatched = True
        elif hit not in unread:
            unread.append(hit)
    return unread, unmatched


def _harmless_private_lookup(returncode, data, stderr, target, excludes=None) -> bool:
    """Exit 127 with only private-package lines or matched manifest-reader lines.

    A matched manifest-reader line makes that file unread. A line that names no
    known manifest is a failed look-up.
    """
    if returncode != 127 or data is None:
        return False
    lines = _extraction_lines(stderr)
    if not lines:
        return False
    if _tree_has_control_path(target):
        return False
    if any("vulnmatch/" in line for line in lines):
        return False
    _unread, unmatched = _extraction_manifest_hits(stderr, target, excludes)
    return not unmatched


def _lookup_failed(returncode, data, stderr, target, excludes=None) -> bool:
    if _has_vulnmatch_failure(stderr):
        return True
    if returncode in (0, 1, 128):
        return _extraction_manifest_hits(stderr, target, excludes)[1]
    if _harmless_private_lookup(returncode, data, stderr, target, excludes):
        return False
    return True


def _lookup_detail(stderr) -> str:
    text = ("osv-scanner look-up of known vulnerabilities failed, so the "
            "dependencies were not checked")
    transitive = [line for line in _extraction_lines(stderr) if _TRANSITIVE_MARK in line]
    if transitive:
        text += ("; indirect packages of %d could not be resolved" % len(transitive))
    return text


def _osv_exclude_pattern(pattern: str) -> str:
    """Translate PRAETOR's relative-path regex into OSV's absolute-path regex."""
    body = str(pattern)
    if body.startswith("^"):
        body = body[1:]
    if body.endswith("$"):
        # A file-specific exclusion must retain its end anchor.
        return "r:.*" + body.replace("/", r"[\\/]")
    # PRAETOR's trailing slash means descendants below this directory. OSV must
    # match the directory itself or it will descend before the rule can apply.
    body = body.rstrip("/")
    return "r:.*" + body.replace("/", r"[\\/]") + ".*"


def _run_osv(target: str, excludes=None, tools=None) -> dict:
    tools = tools or core.ToolFinder(target)
    exe = tools.find("osv-scanner")
    if not exe:
        return {"ok": False}
    # Call analysis is ON by default for Go and starts the `go` command on the target
    # (measured with 2.7.1, `go version`). A release that does not know the flag stops
    # with a usage error, which is reported below: retrying without it could start go.
    #
    # A target osv-scanner.toml removes packages; --config with an empty file stops
    # that. A target .gitignore hides manifests; --no-ignore stops that. --all-packages
    # makes the JSON name every source that has a package, including a clean one.
    # The empty settings file lives in a private folder outside the target.
    try:
        with tools.workdir() as config_dir:
            config_path = os.path.join(config_dir, "empty.toml")
            with open(config_path, "w", encoding="utf-8") as fh:
                fh.write("")
            cmd = [exe, "--format", "json", "--recursive", "--no-call-analysis=all",
                   "--no-ignore", "--all-packages",
                   "--config", os.path.abspath(config_path)]
            for pattern in excludes or []:
                # OSV's recursive walk is its scan surface. Filtering findings afterward
                # would leave excluded nested worktrees costly (and possibly blocking) to
                # inspect, so send PRAETOR's regex to OSV before it opens the target.
                cmd.extend(["--experimental-exclude", _osv_exclude_pattern(pattern)])
            for folder in (".git", ".hg", ".svn"):
                cmd.extend(["--experimental-exclude",
                            r"r:[\\/]\%s([\\/]|$)" % folder])
            cmd.append(os.path.abspath(target))
            r = core.run_tool(cmd, timeout=_TIMEOUT, tools=tools)
    except Exception as e:  # noqa
        return {"ok": True, "status": "error", "detail": f"osv-scanner launch error: {e}",
                "findings": [], "unread": []}
    out = (r.stdout or "").strip()
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        data = None
    unread = _unread_osv_manifests(target, excludes, data, r.stderr)
    extra_unread, unmatched = _extraction_manifest_hits(r.stderr, target, excludes)
    for path in extra_unread:
        if path not in unread:
            unread.append(path)
    # 🔴 RESULTS FIRST. stderr names every scanned path, so its text is partly the
    # target's: a directory with the name of this message must not discard a report.
    if data is None and r.returncode == _OSV_USAGE_ERROR:
        for said in _stderr_lines(r.stderr):
            if _OSV_NO_SUCH_FLAG.match(said):
                return {"ok": True, "status": "error",
                        "detail": "osv-scanner is too old, upgrade it: "
                                  + core.tool_message(said, r.returncode)[:160],
                        "findings": [], "unread": []}
    if not out:
        # No output => osv-scanner analysed NOTHING. This must NEVER be reported as
        # a successful scan. An earlier version returned status "ok" here, commented
        # "treat as clean-but-ran", and that was a FALSE CLEAN in the machine-readable
        # contract: `"status": "ok"` with zero findings is read by every consumer --
        # including a CI gate -- as "SCA ran and the target is clean", when in fact
        # nothing was examined. `status` is the ONLY signal telling a consumer whether
        # a zero means anything.
        #
        # `_run_pip_audit` and `_run_npm_audit` already treat this exact condition as
        # not-ok; osv was the sole outlier. The two cases are distinguished because
        # they call for different action from the reader:
        #   exit 128  -> osv's documented "no packages found": nothing to scan here.
        #                UNAVAILABLE -- a property of the TARGET, no action needed.
        #                Only when every readable manifest PRAETOR found was read.
        #   otherwise -> the scanner exited abnormally with no output.
        #                ERROR -- a property of the ENVIRONMENT, needs investigation.
        # The old comment claimed "exit 128" while the code checked no return code at
        # all, so a crashing scanner was laundered into a clean result too.
        if r.returncode == 128 and unmatched:
            return {"ok": True, "status": "error", "detail": _lookup_detail(r.stderr),
                    "findings": [], "unread": unread}
        if r.returncode == 128 and not unread:
            readable = _apply_excludes(
                _find_by_kind(target, {"read"}, skip=OSV_SKIP_DIRS), target, excludes)
            detail = ("osv-scanner found no lockfile packages to analyse (exit 128); nothing was scanned"
                      if readable else _OSV_NO_FILES)
            return {"ok": True, "status": ENGINE_NOT_APPLICABLE,
                    "detail": detail, "findings": [], "unread": []}
        if r.returncode == 128 and unread:
            # Manifests exist and were not shown as read. Same path as a file
            # PRAETOR cannot read: named, not a clean not-applicable.
            return {"ok": True, "status": "ok", "detail": "osv-scanner",
                    "findings": [], "unread": unread}
        return {"ok": True, "status": "error",
                "detail": (f"osv-scanner produced no output (exit {r.returncode}); "
                           "the scan did NOT complete and this is not a clean result"),
                "findings": [], "unread": []}
    if data is None:
        return {"ok": True, "status": "error", "detail": "unparseable osv-scanner JSON",
                "findings": [], "unread": []}

    findings = []
    unread_ids = []
    for result in data.get("results", []):
        src = result.get("source", {}).get("path", "")
        try:
            rel = core.report_path(os.path.relpath(src, os.path.abspath(target)))
        except ValueError:
            rel = src
        for pkg in result.get("packages", []):
            info = pkg.get("package", {})
            name = info.get("name", "?")
            ver = info.get("version", "?")
            vulns = pkg.get("vulnerabilities", []) or []
            if not vulns:
                continue
            findings.append(_group_package(name, ver, vulns, rel))
            if any(_advisory_has_no_readable_id(v) for v in vulns):
                if name not in unread_ids:
                    unread_ids.append(name)
    id_detail = _unreadable_id_detail(unread_ids) if unread_ids else ""
    if _lookup_failed(r.returncode, data, r.stderr, target, excludes):
        detail = _lookup_detail(r.stderr)
        if id_detail:
            detail = detail + "; " + id_detail
        return {"ok": True, "status": "error", "detail": detail,
                "findings": findings, "unread": unread}
    if id_detail:
        return {"ok": True, "status": "error",
                "detail": "osv-scanner; " + id_detail,
                "findings": findings, "unread": unread}
    return {"ok": True, "status": "ok", "detail": "osv-scanner", "findings": findings,
            "unread": unread}


def _group_package(name: str, ver: str, vulns: list, rel: str) -> Finding:
    """One finding per vulnerable package: max severity, advisory count, IDs, upgrade."""
    max_sev = Severity.INFO
    ids, fixed_all, cwes, refs = [], set(), set(), []
    top_summary = ""
    top_sev_val = -1
    malware = False
    mal_names, mal_summary = [], ""
    for v in vulns:
        if not isinstance(v, dict):
            sev = Severity.MEDIUM
            if int(sev) > int(max_sev):
                max_sev = sev
            continue
        vid = v.get("id", "")
        if isinstance(vid, str) and vid:
            ids.append(vid)
        if _is_malware(v):
            malware = True
            for mark in _malware_names(v):
                if mark not in mal_names:
                    mal_names.append(mark)
            if not mal_summary:
                mal_summary = _advisory_text(v)
        sev = _osv_severity(v)
        if int(sev) > int(max_sev):
            max_sev = sev
        if int(sev) > top_sev_val:
            top_sev_val = int(sev)
            top_summary = (v.get("summary") or v.get("details", "") or "")[:200]
        for fv in _osv_fixed_versions(v).split(", "):
            if fv:
                fixed_all.add(fv)
        for c in (v.get("database_specific", {}) or {}).get("cwe_ids", []) or []:
            cwes.add(c)
        for r2 in v.get("references", [])[:2]:
            if isinstance(r2, dict) and r2.get("url"):
                refs.append(r2["url"])
    id_preview = ", ".join(ids[:8]) + (f" (+{len(ids) - 8} more)" if len(ids) > 8 else "")
    if malware:
        top_summary = mal_summary
        if mal_names and not any(mark in id_preview for mark in mal_names):
            id_preview = mal_names[0] + (", " + id_preview if id_preview else "")
    fixed = ", ".join(sorted(fixed_all)[:5])
    desc = (f"{name} {ver} has {len(vulns)} known advisor" + ("y" if len(vulns) == 1 else "ies")
            + f" (highest severity {max_sev.label}). "
            + (f"Most severe: {top_summary}. " if top_summary else "")
            + f"IDs: {id_preview}.")
    title = (f"{name} {ver}: known malicious package" if malware else
             f"{name} {ver}: {len(vulns)} known vulnerabilit" + ("y" if len(vulns) == 1 else "ies"))
    fix = (f"Remove {name}. Do not only upgrade it. Treat each secret on a machine that installed it as leaked."
           if malware else
           (f"Upgrade {name} to {fixed} (or later)." if fixed else f"Update {name}; see the advisories."))
    return Finding(
        engine="sca", rule_id=(ids[0] if ids else f"OSV-{name}"),
        title=title,
        severity=max_sev, confidence=Confidence.HIGH,
        file=rel, line=0, category="VULNERABLE_DEPENDENCY",
        description=desc, snippet=f"{name}@{ver}",
        fix=fix,
        cwe=", ".join(sorted(cwes)[:4]),
        owasp="A06:2021 Vulnerable and Outdated Components",
        references=refs[:4] + ([f"https://osv.dev/vulnerability/{ids[0]}"] if ids else []),
    )


def _osv_fixed_versions(v: dict) -> str:
    fixed = []
    for a in v.get("affected", []) or []:
        for rng in a.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
    return ", ".join(sorted(set(fixed))[:3])


def _pip_audit_severity(v: dict) -> Severity:
    """
    Rank a pip-audit advisory. Malware is CRITICAL. pip-audit's default JSON does
    NOT carry a CVSS vector or a severity label, so an advisory without a rating
    falls back to MEDIUM -- the same unrated default the osv path uses, NOT an
    assumed HIGH. If an enriched output ever carries a label or a CVSS vector,
    honor it. Malware still wins over that label or score.
    """
    if _is_malware(v):
        return Severity.CRITICAL
    label = str(v.get("severity", "") or "").upper()
    label_map = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
                 "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM,
                 "LOW": Severity.LOW}
    if label in label_map:
        return label_map[label]
    for key in ("cvss", "cvss_vector", "vector"):
        vec = v.get(key)
        if isinstance(vec, str) and vec.startswith("CVSS:3"):
            computed = _cvss3_base(vec)
            if computed is not None:
                return _score_to_severity(computed)
    return Severity.MEDIUM


def _run_pip_audit(manifests: list, target: str, tools=None) -> dict:
    tools = tools or core.ToolFinder(target)
    exe = tools.find("pip-audit")
    if not exe:
        return {"ok": False}
    reqs = _pip_audit_checked(manifests)
    if not reqs:
        return {"ok": False}
    findings = []
    detail_parts = []
    errored = False
    for req in reqs:
        base = os.path.basename(req)
        # SAFETY (CRITICAL): --disable-pip forbids pip from resolving/building the
        # target's requirements, so no attacker-controlled setup.py / PEP517
        # backend is ever executed during the audit. It requires fully-pinned
        # requirements (paired with --no-deps); if the file is not auditable this
        # way, pip-audit exits without parseable output and we record an ERROR --
        # we NEVER retry in a resolving mode.
        cmd = [exe, "--format", "json", "--progress-spinner", "off",
               "--no-deps", "--disable-pip", "-r", os.path.abspath(req)]
        try:
            r = core.run_tool(cmd, timeout=_TIMEOUT, tools=tools)
        except Exception as e:  # noqa
            errored = True
            detail_parts.append(f"pip-audit ERROR on {base}: {e}")
            continue
        out = (r.stdout or "").strip()
        if not out:
            # No parseable output => the audit did NOT complete (commonly: the reqs
            # are not fully pinned, so --disable-pip cannot audit them without
            # resolving). This is an ERROR, never a clean '0 findings' result.
            errored = True
            err = (r.stderr or "").strip().splitlines()
            reason = core.tool_message(err[-1], r.returncode) if err else f"exit {r.returncode}, no output"
            detail_parts.append(f"pip-audit ERROR on {base}: {reason}")
            continue
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            errored = True
            detail_parts.append(f"pip-audit ERROR on {base}: unparseable output (exit {r.returncode})")
            continue
        try:
            rel = core.report_path(os.path.relpath(req, os.path.abspath(target)))
        except ValueError:
            rel = req
        deps = data.get("dependencies", data) if isinstance(data, dict) else data
        for dep in deps:
            name = dep.get("name", "?")
            ver = dep.get("version", "?")
            vulns = dep.get("vulns", []) or []
            if not vulns:
                continue
            ids = [v.get("id") for v in vulns
                   if isinstance(v, dict) and isinstance(v.get("id"), str) and v.get("id")]
            fixes = set()
            max_sev = Severity.INFO
            malware = False
            mal_names, mal_summary = [], ""
            for v in vulns:
                if isinstance(v, dict):
                    for fv in v.get("fix_versions", []) or []:
                        fixes.add(fv)
                    sev = _pip_audit_severity(v)
                else:
                    sev = Severity.MEDIUM
                if _is_malware(v):
                    malware = True
                    for mark in _malware_names(v):
                        if mark not in mal_names:
                            mal_names.append(mark)
                    if not mal_summary:
                        mal_summary = _advisory_text(v)
                if int(sev) > int(max_sev):
                    max_sev = sev
            if any(_advisory_has_no_readable_id(v) for v in vulns):
                errored = True
                detail_parts.append(_unreadable_id_detail([name]))
            if int(max_sev) < int(Severity.MEDIUM):
                # Unrated known advisory stays MEDIUM. Malware is already CRITICAL.
                max_sev = Severity.MEDIUM
            fixed = ", ".join(sorted(fixes)[:5])
            id_preview = ", ".join(ids[:8]) + (f" (+{len(ids) - 8} more)" if len(ids) > 8 else "")
            desc = f"{name} {ver} has {len(vulns)} known advisory record(s). IDs: {id_preview}."
            title = f"{name} {ver}: {len(vulns)} known vulnerabilit" + ("y" if len(vulns) == 1 else "ies")
            fix = (f"Upgrade {name} to {fixed} (or later)." if fixed else f"Update {name}; see the advisories.")
            if malware:
                if mal_names and not any(mark in id_preview for mark in mal_names):
                    id_preview = mal_names[0] + (", " + id_preview if id_preview else "")
                desc = (f"{name} {ver} has {len(vulns)} known advisory record(s). "
                        + (f"Most severe: {mal_summary}. " if mal_summary else "")
                        + f"IDs: {id_preview}.")
                title = f"{name} {ver}: known malicious package"
                fix = (f"Remove {name}. Do not only upgrade it. "
                       "Treat each secret on a machine that installed it as leaked.")
            findings.append(Finding(
                engine="sca", rule_id=(ids[0] if ids else "PYSEC"),
                title=title,
                severity=max_sev, confidence=Confidence.HIGH,
                file=rel, line=0, category="VULNERABLE_DEPENDENCY",
                description=desc,
                snippet=f"{name}=={ver}",
                fix=fix,
                owasp="A06:2021 Vulnerable and Outdated Components",
                references=[f"https://osv.dev/vulnerability/{ids[0]}"] if ids else [],
            ))
        detail_parts.append(f"pip-audit ({base}) [--disable-pip: static, no build]")
    status = "error" if errored else "ok"
    detail = "; ".join(detail_parts)
    if errored:
        detail = ("pip-audit could NOT safely audit all requirements "
                  "(unpinned/unresolvable without a build); results INCOMPLETE -- " + detail)
    return {"ok": True, "status": status, "detail": detail, "findings": findings}


def _read_as_data(source: str) -> bytes:
    """The content of one regular file of the target. Raises OSError otherwise.

    The target chooses what lies at this path. A link could make npm read, and send
    the names out of, a file outside the target; a pipe would block the scan.
    """
    if not stat.S_ISREG(os.lstat(source).st_mode):
        raise OSError(f"{os.path.basename(source)} is not a regular file")
    with open(source, "rb") as fh:
        data = fh.read(_MAX_NPM_FILE + 1)
    if len(data) > _MAX_NPM_FILE:
        raise OSError(f"{os.path.basename(source)} is larger than {_MAX_NPM_FILE} bytes")
    return data


def _npm_project(lock: str, folder: str) -> None:
    """Put into `folder` what `npm audit` needs from the project of `lock`."""
    with open(os.path.join(folder, os.path.basename(lock)), "wb") as fh:
        fh.write(_read_as_data(lock))
    source = os.path.join(os.path.dirname(lock), "package.json")
    if not os.path.lexists(source):
        # npm audits a lockfile alone. It takes the nearest directory with a
        # package.json or a node_modules as the project, so this keeps it here.
        os.mkdir(os.path.join(folder, "node_modules"))
        return
    package = json.loads(_read_as_data(source))
    if not isinstance(package, dict):
        raise ValueError("package.json is not a JSON object")
    with open(os.path.join(folder, "package.json"), "w", encoding="utf-8") as fh:
        json.dump({k: package[k] for k in _NPM_FIELDS if k in package}, fh)


def _run_npm_audit(manifests: list, target: str, tools=None) -> dict:
    tools = tools or core.ToolFinder(target)
    exe = tools.find("npm")
    if not exe:
        return {"ok": False}
    # One lockfile per directory. `sorted` puts npm-shrinkwrap.json first and `dict`
    # keeps the last, so the reversed order keeps the one npm itself prefers.
    locks = {os.path.dirname(m): m for m in _npm_checked(manifests)}
    if not locks:
        return {"ok": False}
    findings = []
    detail_parts = []
    errored = False
    for d, lock in sorted(locks.items()):
        # SAFETY: npm runs in a private directory that holds only what `_npm_project`
        # writes. In `d` it reads the target's npm settings file, and that file could make npm run
        # a script of the target. The registry is pinned on the command line too, because
        # the request carries the dependency list: CLI config outranks every npm settings file.
        cmd = [exe, "audit", "--json", "--audit-level", "low",
               "--registry", "https://registry.npmjs.org/"]
        try:
            with tools.workdir() as work:
                _npm_project(lock, work)
                r = core.run_tool(cmd, timeout=_TIMEOUT, tools=tools, cwd=work)
        except Exception as e:  # noqa
            errored = True
            detail_parts.append(f"npm audit ERROR in {d}: {e}")
            continue
        out = (r.stdout or "").strip()
        if not out:
            errored = True
            detail_parts.append(f"npm audit ERROR: no output in {d} (exit {r.returncode})")
            continue
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            errored = True
            detail_parts.append(f"npm audit ERROR: unparseable output in {d}")
            continue
        # npm emits {"error": {...}} on failure -- do not launder that into 0 findings.
        if isinstance(data, dict) and "error" in data and "vulnerabilities" not in data:
            errored = True
            summary = (data.get("error", {}) or {}).get("summary", "npm audit failed")
            detail_parts.append(f"npm audit ERROR in {d}: {core.tool_message(str(summary), r.returncode)[:200]}")
            continue
        try:
            rel = core.report_path(os.path.relpath(lock, os.path.abspath(target)))
        except ValueError:
            rel = os.path.basename(lock)
        # npm v7+ schema: data['vulnerabilities'] is a dict keyed by package.
        for name, v in (data.get("vulnerabilities", {}) or {}).items():
            sev = str(v.get("severity", "moderate"))
            via = v.get("via", [])
            titles = [x.get("title") for x in via if isinstance(x, dict) and x.get("title")]
            urls = [x.get("url") for x in via if isinstance(x, dict) and x.get("url")]
            findings.append(Finding(
                engine="sca", rule_id="npm-audit",
                title=f"{name}: {titles[0] if titles else 'known vulnerability'}",
                severity=Severity.parse(sev), confidence=Confidence.HIGH,
                file=rel, line=0, category="VULNERABLE_DEPENDENCY",
                description=("; ".join(titles)[:400] or f"{name} has a known vulnerability ({sev})."),
                snippet=f"{name} ({sev})",
                fix=(f"Run `npm audit fix --ignore-scripts`" + (" --force" if v.get("fixAvailable") is False else "")
                     + f" to remediate {name}; this may break packages that require native build scripts. Review the lockfile first."),
                owasp="A06:2021 Vulnerable and Outdated Components",
                references=urls[:4],
            ))
        detail_parts.append(f"npm audit ({os.path.relpath(d, target) if os.path.isdir(target) else d})")
    status = "error" if errored else "ok"
    detail = "; ".join(detail_parts)
    if errored:
        detail = "npm audit did not complete for all lockfiles; results INCOMPLETE -- " + detail
    return {"ok": True, "status": status, "detail": detail, "findings": findings}


def run(target: str, backend: str = "auto", excludes=None) -> dict:
    """
    Returns {findings, status, detail, backend}.
    backend: auto | osv | pip-audit | npm
    """
    import re as _re
    unlistable = []
    found = _apply_excludes(
        _find_by_kind(target, {"read", "known"}, skip=OSV_SKIP_DIRS,
                      unlistable=unlistable), target, excludes)
    osv_reads = [m for m in found if manifest_kind(m) == "read"]
    osv_known = [m for m in found if manifest_kind(m) == "known"]
    osv_unchecked = _osv_named_paths(target, excludes, osv_reads, osv_known)
    osv_manifests = osv_reads + osv_unchecked
    local_manifests = _apply_excludes(
        _find_by_kind(target, {"read", "known"}, skip=LOCAL_SKIP_DIRS,
                      unlistable=unlistable), target, excludes)

    def _with_unlistable(res):
        unread = list(res.get("unread") or [])
        for folder in unlistable:
            if folder not in unread:
                unread.append(folder)
        res["unread"] = unread
        return res

    tools = core.ToolFinder(target)
    if (backend == "auto" and not osv_manifests and not unlistable
            and not tools.find("osv-scanner")):
        # A property of the TARGET, not of this box: there are no dependencies to
        # audit, so nothing is left unmeasured. Distinct from "no SCA backend
        # available" below, which IS a blind spot. See core.ENGINE_NOT_APPLICABLE.
        # The walk does not use git ignore rules, so this sentence is true.
        return {"findings": [], "status": ENGINE_NOT_APPLICABLE,
                "detail": "no dependency manifests/lockfiles found", "backend": "none",
                "unread": []}
    if backend in ("pip-audit", "npm") and not osv_manifests and not unlistable:
        # The short skip list is the walk that may say no manifests were found.
        return {"findings": [], "status": ENGINE_NOT_APPLICABLE,
                "detail": "no dependency manifests/lockfiles found", "backend": "none",
                "unread": []}
    counted = {_abspath_key(m) for m in osv_manifests}
    local_manifests = [m for m in local_manifests if _abspath_key(m) in counted]
    if backend in ("pip-audit", "npm") and not local_manifests and not unlistable:
        # Manifests exist, but only in folders this backend skips. Name them.
        # Status stays not-applicable so the exit code does not change.
        return {"findings": [], "status": ENGINE_NOT_APPLICABLE,
                "detail": _named_not_checked(osv_manifests, target),
                "backend": "none", "unread": []}

    tried = []

    def _absent(name, otherwise):
        return "refused, see below" if name in tools.refused else otherwise

    def try_osv():
        res = _run_osv(target, excludes=excludes, tools=tools)
        if res.get("ok"):
            return res
        tried.append("osv-scanner: " + _absent("osv-scanner", "not installed"))
        return None

    def try_pip():
        res = _run_pip_audit(local_manifests, target, tools=tools)
        if res.get("ok"):
            return res
        tried.append("pip-audit: " + _absent("pip-audit", "not installed or no requirements.txt"))
        return None

    def try_npm():
        res = _run_npm_audit(local_manifests, target, tools=tools)
        if res.get("ok"):
            return res
        tried.append("npm audit: " + _absent("npm", "npm missing or no package-lock.json"))
        return None

    order = {
        "auto": [try_osv, try_pip, try_npm],
        "osv": [try_osv],
        "pip-audit": [try_pip],
        "npm": [try_npm],
    }.get(backend, [try_osv, try_pip, try_npm])

    exclude_rxs = [_re.compile(p) for p in (excludes or [])]

    def _filter_findings(findings):
        if not exclude_rxs:
            return findings
        return [f for f in findings if not any(rx.search(f.file or "") for rx in exclude_rxs)]

    for fn in order:
        res = fn()
        if res is not None:
            res["findings"] = _filter_findings(res.get("findings", []))
            res["backend"] = res.get("detail", "").split()[0] if res.get("detail") else backend
            if tried:
                res["detail"] = res.get("detail", "") + " | fallbacks: " + "; ".join(tried)
            detail0 = res.get("detail") or ""
            if detail0.startswith("osv-scanner"):
                used = [] if detail0 == _OSV_NO_FILES else osv_manifests
                unchecked = osv_unchecked
            else:
                used = local_manifests
                kind = "npm" if detail0.startswith("npm") else "pip-audit"
                unchecked = _not_checked_by_local(
                    osv_manifests, local_manifests, kind)
            if used:
                res["detail"] = (res.get("detail", "")
                                 + "; %d manifest(s)" % len(used))
            if unchecked:
                res["detail"] = (res.get("detail", "") + "; "
                                 + _named_not_checked(unchecked, target))
            res["detail"] = tools.disclose(res.get("detail", ""))
            res.setdefault("unread", [])
            return _with_unlistable(res)

    detail = tools.disclose("no SCA backend available (" + "; ".join(tried) + ")")
    if backend != "osv" and osv_manifests:
        # osv-scanner did not run, and pip-audit or npm did not check these.
        detail = detail + "; " + _named_not_checked(osv_manifests, target)
    return _with_unlistable({
        "findings": [], "status": "unavailable",
        "detail": detail,
        "backend": "none", "unread": []})
