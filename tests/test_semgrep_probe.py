"""
The version probe of Semgrep must not use the network, and a failed probe must
name the cause.

`--version` still asks semgrep.dev unless SEMGREP_SEND_METRICS and
SEMGREP_ENABLE_VERSION_CHECK are off. `--no-registry` does not stop that call.
A failed probe used to show the first line of a traceback, not the last.

No test here talks to the network. `core.run_tool` is false, except the one
scan that starts a fake `semgrep` from a folder outside the target.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import subprocess
import sys

import pytest

import core
import engine_sast
import praetor

_DUMP = (
    "config = Valid { rules =\n"
    '  [{ Rule.id = ("r-python", _);\n'
    "  target_selector = (Some [Python]);\n"
    "  target_analyzer = x; paths = None; };\n"
    '   { Rule.id = ("r-javascript", _);\n'
    "  target_selector = (Some [Javascript]);\n"
    "  target_analyzer = x; paths = None; };\n"
    '   { Rule.id = ("r-typescript", _);\n'
    "  target_selector = (Some [Typescript]);\n"
    "  target_analyzer = x; paths = None; }];\n"
    "  invalid_rules = [];\n}\n"
)
_EXTENSIONS = (
    "Language to supported file extension mappings:\n"
    "python->.py\njs->.js\nts->.ts\nbash->.sh\nruby->.rb\nhtml->.html\n"
)
_SETTINGS = (
    "semgrep must write to its settings folder: set HOME, or "
    "SEMGREP_SETTINGS_FILE, SEMGREP_LOG_FILE and SEMGREP_VERSION_CACHE_PATH, "
    "to a place that can be written to"
)
_TRACE = "\n".join(
    ["Traceback (most recent call last):"]
    + [f'  File "semgrep.py", line {n}, in main' for n in range(1, 11)]
    + ["PermissionError: [Errno 13] Permission denied: '/x/.semgrep'"]
)


class _Tools:
    def find(self, _name):
        return "/usr/bin/semgrep"

    def workdir(self):
        import tempfile
        return tempfile.TemporaryDirectory()

    def refuses(self, *_args):
        return False


def _ok(cmd, stdout="1.177.0\n"):
    return subprocess.CompletedProcess(cmd, 0, stdout, "")


def _starts_semgrep(cmd):
    """Whether this argv starts Semgrep, not docker and not a WSL path lookup."""
    parts = [str(part) for part in cmd]
    if "command -v semgrep" in parts:
        return False
    if parts[1:3] == ["version", "--format"]:
        return False
    return any("semgrep" in part for part in parts)


def _check_off(mode, cmd, env):
    """Native is proved by the environment. WSL and docker are proved by argv."""
    parts = [str(part) for part in cmd]
    env = env or {}
    if mode == "native":
        return (env.get("SEMGREP_SEND_METRICS"),
                env.get("SEMGREP_ENABLE_VERSION_CHECK")) == ("off", "0")
    if mode == "wsl":
        try:
            at = parts.index("/usr/bin/env")
        except ValueError:
            return False
        return (parts[at + 1:at + 3] == [
            "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0"]
                and len(parts) > at + 3)
    if mode == "docker":
        image = engine_sast._SEMGREP_DOCKER_IMAGE
        if image not in parts:
            return False
        before = parts[:parts.index(image)]
        flags = [before[index + 1] for index, part in enumerate(before[:-1])
                 if part == "-e"]
        return ("SEMGREP_SEND_METRICS=off" in flags
                and "SEMGREP_ENABLE_VERSION_CHECK=0" in flags)
    return False


def _kind(cmd):
    parts = [str(part) for part in cmd]
    if "--version" in parts:
        return "version"
    if "--dump-engine-path" in parts:
        return "engine-path"
    if "-dump_extensions" in parts:
        return "extension-list"
    if "dump-config" in parts:
        last = parts[-1]
        if (last[:2] in ("p/", "r/", "s/") or "://" in last
                or last in ("auto", "r2c")):
            return "dump-config-pack"
        return "dump-config-local"
    if "--json" in parts:
        return "scan"
    return None


def _opened_python(cmd):
    """The .py files a scan of this argv would open, including docker /src mounts."""
    parts = [str(part) for part in cmd]
    folders = []
    last = parts[-1]
    if os.path.isdir(last):
        folders.append((last, last))
    for index, part in enumerate(parts[:-1]):
        if part != "-v":
            continue
        host, _sep, rest = parts[index + 1].partition(":")
        mount = rest.split(":")[0] if rest else ""
        if os.path.isdir(host):
            folders.append((host, mount or host))
    opened = []
    for host, shown in folders:
        for root, _dirs, names in os.walk(host):
            for name in names:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(root, name)
                opened.append(path if shown == host else os.path.join(
                    shown, os.path.relpath(path, host)))
    return opened


def _answer(cmd):
    if "--version" in cmd:
        return "1.177.0\n"
    if "--dump-engine-path" in cmd:
        return "/trusted/semgrep-core\n"
    if "-dump_extensions" in cmd:
        return _EXTENSIONS
    if "dump-config" in cmd:
        return _DUMP
    if "--json" in cmd:
        return json.dumps({"results": [], "errors": [],
                           "paths": {"scanned": _opened_python(cmd)}})
    return "1.177.0\n"


def test_native_probe_env_turns_off_the_version_check(monkeypatch):
    seen = {}

    def run_tool(cmd, **kwargs):
        seen["cmd"] = list(cmd)
        seen["env"] = kwargs.get("env")
        return _ok(cmd)

    monkeypatch.setattr(core, "run_tool", run_tool)
    ok, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert ok, detail
    assert seen["cmd"][-1] == "--version"
    assert seen["env"]["SEMGREP_SEND_METRICS"] == "off"
    assert seen["env"]["SEMGREP_ENABLE_VERSION_CHECK"] == "0"


def test_wsl_probe_puts_both_names_before_the_program(monkeypatch):
    seen = {}
    prefix = ["/usr/bin/wsl", "-d", "Ubuntu", "/usr/bin/semgrep"]

    def run_tool(cmd, **kwargs):
        seen["cmd"] = list(cmd)
        return _ok(cmd)

    monkeypatch.setattr(core, "run_tool", run_tool)
    ok, detail = engine_sast._probe_semgrep(prefix, tools=_Tools(), mode="wsl")
    assert ok, detail
    assert seen["cmd"] == [
        "/usr/bin/wsl", "-d", "Ubuntu", "/usr/bin/env",
        "SEMGREP_SEND_METRICS=off", "SEMGREP_ENABLE_VERSION_CHECK=0",
        "/usr/bin/semgrep", "--version",
    ]


def test_every_semgrep_start_of_a_sast_scan_turns_the_check_off(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")
    started = []

    monkeypatch.setattr(core.ToolFinder, "find", lambda self, name: (
        "/trusted/semgrep" if name == "semgrep" else None))

    def run_tool(cmd, **kwargs):
        started.append((list(cmd), kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, 0, _answer(cmd), "")

    monkeypatch.setattr(core, "run_tool", run_tool)
    praetor.main([str(target), "--engines", "sast", "--no-registry", "--quiet"])

    semgrep_calls = [(cmd, env) for cmd, env in started if _starts_semgrep(cmd)]
    assert semgrep_calls, "premise: the scan never started semgrep"
    missing = [cmd for cmd, env in semgrep_calls
               if not _check_off("native", cmd, env)]
    assert missing == [], missing


def test_probe_error_uses_the_last_line_of_a_traceback(monkeypatch):
    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 1, "", _TRACE)

    monkeypatch.setattr(core, "run_tool", run_tool)
    ok, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert ok is False
    assert "PermissionError: [Errno 13] Permission denied: '/x/.semgrep'" in detail
    assert _SETTINGS in detail
    assert "Traceback" not in detail


def test_probe_error_ignores_trailing_empty_lines(monkeypatch):
    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 1, "", _TRACE + "\n\n\n")

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert "PermissionError: [Errno 13] Permission denied: '/x/.semgrep'" in detail
    assert "Traceback" not in detail


def test_probe_error_reads_stdout_when_stderr_is_empty(monkeypatch):
    last = "PermissionError: [Errno 13] Permission denied: '/x/.semgrep'"

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 1, "Traceback (most recent call last):\n" + last, "")

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert last in detail
    assert _SETTINGS in detail
    assert "Traceback" not in detail


def test_probe_error_masks_a_fake_key_on_the_last_line(monkeypatch):
    password = "Zq7v" + "X4k9"
    last = "bad line: DB=postgres" + "://app:" + password + "@db/x"

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 1, "", "Traceback (most recent call last):\n" + last)

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert password not in detail, detail
    assert "://app:********@db/x" in detail, detail


def test_probe_error_keeps_the_text_of_tool_message_for_a_long_last_line(monkeypatch):
    last = "x" * 1001

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(cmd, 3, "", "Traceback (most recent call last):\n" + last)

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert core.tool_message(last, 3) in detail, detail
    assert last not in detail


def test_probe_error_keeps_exotic_breaks_on_the_last_line(monkeypatch):
    last = "cause" + "\x1c" + "still" + "\x0b" + "one line"

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(
            cmd, 1, "", "Traceback (most recent call last):\n" + last)

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    kept = core.tool_message(core.split_lines(last)[-1], 1)
    assert kept in detail, detail
    assert "Traceback" not in detail


def test_probe_error_writes_the_home_folder_as_tilde(tmp_path, monkeypatch):
    home = tmp_path / "home-user"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    last = f"PermissionError: [Errno 13] Permission denied: '{home}/.semgrep'"

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(
            cmd, 1, "", "Traceback (most recent call last):\n" + last)

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert str(home) not in detail, detail
    assert "~/.semgrep" in detail, detail


def test_probe_error_writes_the_home_folder_with_the_other_slash_as_tilde(
        tmp_path, monkeypatch):
    home = tmp_path / "home-user"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    other = str(home).replace("/", "\\")
    last = f"PermissionError: [Errno 13] Permission denied: '{other}\\.semgrep'"

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(
            cmd, 1, "", "Traceback (most recent call last):\n" + last)

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert other not in detail, detail
    assert str(home) not in detail, detail
    assert "~" in detail, detail


def test_probe_error_keeps_a_path_that_only_begins_with_the_home_letters(
        tmp_path, monkeypatch):
    home = tmp_path / "ab"
    longer = tmp_path / "abc"
    home.mkdir()
    longer.mkdir()
    monkeypatch.setenv("HOME", str(home))
    last = f"cannot open {longer}/.semgrep"

    def run_tool(cmd, **_kw):
        return subprocess.CompletedProcess(
            cmd, 1, "", "Traceback (most recent call last):\n" + last)

    monkeypatch.setattr(core, "run_tool", run_tool)
    _ok_flag, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], tools=_Tools())
    assert str(longer) in detail, detail
    assert str(home) + "c" in detail, detail


def test_probe_timeout_text_stays(monkeypatch):
    def run_tool(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"])

    monkeypatch.setattr(core, "run_tool", run_tool)
    ok, detail = engine_sast._probe_semgrep(["/usr/bin/semgrep"], timeout=60, tools=_Tools())
    assert ok is False
    assert detail == "did not answer --version within 60s"


@pytest.mark.parametrize("mode,prefix", [
    ("wsl", ["/usr/bin/wsl", "-d", "Ubuntu", "/usr/bin/semgrep"]),
    ("docker", ["/usr/bin/docker"]),
])
def test_wsl_and_docker_commands_of_version_dump_config_and_scan(
        mode, prefix, tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    source = target / "a.py"
    source.write_text("x = 1\n", encoding="utf-8")
    recorded = []

    monkeypatch.setattr(engine_sast, "detect_runtime", lambda *a, **kw: {
        "mode": mode, "prefix": prefix, "available": True,
        "detail": "semgrep 1.177.0", "version": "1.177.0",
    })

    def run_tool(cmd, **kwargs):
        recorded.append((list(cmd), kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, 0, _answer(cmd), "")

    monkeypatch.setattr(core, "run_tool", run_tool)

    if mode == "wsl":
        engine_sast._probe_semgrep(prefix, tools=_Tools(), mode="wsl")

    engine_sast.language_coverage(
        [str(source)], praetor.BUNDLED_SEMGREP, target=str(target),
        use_registry=True)
    engine_sast.run(str(target), praetor.BUNDLED_SEMGREP, use_registry=True)

    starts = [(cmd, env) for cmd, env in recorded if _starts_semgrep(cmd)]
    assert starts, "premise: the run never started semgrep"
    missing = [cmd for cmd, env in starts if not _check_off(mode, cmd, env)]
    assert missing == [], missing
    seen = {_kind(cmd) for cmd, _env in starts}
    needed = {"dump-config-pack", "dump-config-local", "engine-path",
              "extension-list", "scan"}
    if mode == "wsl":
        needed.add("version")
    assert needed <= seen, (needed - seen, seen)


def test_semgrep_settings_and_rm_stand_only_in_the_builder():
    path = pathlib.Path(engine_sast.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    allowed = set()
    texts = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = [target.id for target in node.targets
                     if isinstance(target, ast.Name)]
            if "_SEMGREP_QUIET" in names:
                allowed.update(id(child) for child in ast.walk(node))
        if isinstance(node, ast.FunctionDef) and node.name == "_semgrep_command":
            allowed.update(id(child) for child in ast.walk(node))
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)) and node.body:
            first = node.body[0]
            if (isinstance(first, ast.Expr)
                    and isinstance(getattr(first, "value", None), ast.Constant)
                    and isinstance(first.value.value, str)):
                texts.add(id(first.value))
    stray = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if ("SEMGREP_ENABLE_VERSION_CHECK" not in node.value
                and "--rm" not in node.value):
            continue
        if id(node) in allowed or id(node) in texts:
            continue
        stray.append(node.value)
    assert stray == [], stray


_SKIP_WINDOWS = pytest.mark.skipif(
    os.name == "nt",
    reason="the fake semgrep is a POSIX script; the false run_tool test holds on Windows",
)


def _write_fake_semgrep(folder, log):
    folder.mkdir()
    path = folder / "semgrep"
    path.write_text(
        "#!" + sys.executable + "\n"
        "import json, os, sys\n"
        "log = " + json.dumps(str(log)) + "\n"
        "record = {\n"
        "    'SEMGREP_SEND_METRICS': os.environ.get('SEMGREP_SEND_METRICS'),\n"
        "    'SEMGREP_ENABLE_VERSION_CHECK': os.environ.get('SEMGREP_ENABLE_VERSION_CHECK'),\n"
        "    'argv': sys.argv[1:],\n"
        "}\n"
        "with open(log, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(record) + '\\n')\n"
        "args = sys.argv[1:]\n"
        "if '--version' in args:\n"
        "    sys.stdout.write('1.177.0\\n')\n"
        "elif '--dump-engine-path' in args:\n"
        "    sys.stdout.write(os.path.abspath(sys.argv[0]) + '\\n')\n"
        "elif '-dump_extensions' in args:\n"
        "    sys.stdout.write(" + json.dumps(_EXTENSIONS) + ")\n"
        "elif 'dump-config' in args:\n"
        "    sys.stdout.write(" + json.dumps(_DUMP) + ")\n"
        "elif '--json' in args:\n"
        "    folder = args[-1]\n"
        "    opened = []\n"
        "    if os.path.isdir(folder):\n"
        "        for root, _dirs, names in os.walk(folder):\n"
        "            opened.extend(os.path.join(root, name) for name in names if name.endswith('.py'))\n"
        "    sys.stdout.write(json.dumps({'results': [], 'errors': [], 'paths': {'scanned': opened}}))\n"
        "else:\n"
        "    sys.stdout.write('1.177.0\\n')\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def _starts_in_log(log):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


@_SKIP_WINDOWS
@pytest.mark.parametrize("registry", [False, True])
def test_a_real_scan_starts_the_fake_semgrep_with_both_values(
        tmp_path, monkeypatch, registry):
    target = tmp_path / "target"
    tools = tmp_path / "tools"
    log = tmp_path / "starts.jsonl"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")
    fake = _write_fake_semgrep(tools, log)
    assert not str(fake).startswith(str(target) + os.sep)
    monkeypatch.setenv("PATH", str(tools) + os.pathsep + os.environ.get("PATH", ""))
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "on")
    monkeypatch.setenv("SEMGREP_ENABLE_VERSION_CHECK", "1")
    argv = [str(target), "--engines", "sast", "--quiet"]
    if not registry:
        argv.append("--no-registry")
    # Without --fail-on a measured scan exits 0; findings would not change that,
    # and this fixture reports none. An engine error would exit 3.
    assert praetor.main(argv) == 0
    starts = _starts_in_log(log)
    assert starts, "premise: the fake semgrep never started"
    bad = [row for row in starts if (
        row["SEMGREP_SEND_METRICS"], row["SEMGREP_ENABLE_VERSION_CHECK"]) != ("off", "0")]
    assert bad == [], bad
