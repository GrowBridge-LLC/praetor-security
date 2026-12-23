"""
MCP manifest scanning (A4).

An MCP server is a process the agent starts automatically at load and then trusts
for the whole session -- the same load-time execution risk as an auto-run hook,
with a longer lifetime and a wider tool surface. Nothing covered this surface
before; `grep -c mcpServers scripts/engine_aisec.py` returned 0.

🔴 The first test is the one that matters most. This scanner keys on PARSED JSON
STRUCTURE, never on the string "mcpServers", because documentation about MCP
contains that string constantly. A substring match would flag every doc discussing
the feature -- the self-noise class this repo has demonstrated on its own tree four
separate times, including in the sentence warning about it.
"""

import core
import engine_aisec
from core import ScanFile


def _scan(text, rel="config.json"):
    return engine_aisec._scan_mcp(text, rel)


def _ids(findings):
    return {f.rule_id for f in findings}


# --------------------------------------------------------------------------- #
# the self-noise guard
# --------------------------------------------------------------------------- #

def test_prose_about_mcpServers_is_not_a_finding():
    """Documentation mentioning the key must never be flagged."""
    quoted = (
        "# Configuring MCP\n"
        "Add an `mcpServers` block to your config. Each entry needs a `command`\n"
        'and optional `args`. Example: "mcpServers": { ... }\n'
    )
    assert _scan(quoted, "docs/mcp-guide.md") == [], (
        "SELF-NOISE REGRESSION: prose describing mcpServers was flagged. The scanner "
        "must require parsed JSON structure, not the substring. A Markdown file is "
        "not loaded as a manifest, so a parse failure stays silent."
    )
    unquoted = (
        "# Configuring MCP\n"
        "Add an `mcpServers` block to your config. Each entry needs a `command`\n"
        "and optional `args`. Example: mcpServers: { ... }\n"
    )
    assert _scan(unquoted, "docs/mcp-guide.md") == [], (
        "SELF-NOISE REGRESSION: prose describing mcpServers without the quoted "
        "key was flagged. The scanner must not treat an unquoted mention as a "
        "manifest candidate."
    )


def _assert_unparsed(findings, reason):
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "mcp-manifest-unparsed"
    assert finding.title == "MCP manifest could not be parsed"
    assert finding.severity.name == "INFO"
    assert finding.confidence.name == "HIGH"
    assert finding.category == "COVERAGE"
    assert finding.line == 1
    assert "could not be parsed" in finding.description
    assert reason in finding.description
    assert "NOT scanned for MCP server risks" in finding.description
    assert "strict JSON parser could not read" in finding.fix
    assert "Repair the manifest" not in finding.fix


def test_unparseable_config_is_disclosed_not_silent():
    """Fail safe: what cannot be parsed is disclosed, never reported as clean."""
    _assert_unparsed(_scan('{"mcpServers": { broken json', ".mcp.json"), "invalid JSON")


def test_truncated_json_named_manifest_is_disclosed():
    _assert_unparsed(
        _scan('{"mcpServers": { "broken": true, "oops"', ".mcp.json"),
        "invalid JSON",
    )


def test_empty_named_manifest_is_disclosed():
    """`_scan_mcp` discloses empty text. A real scan never reaches this: see
    `test_real_scan_skips_an_empty_named_manifest`."""
    _assert_unparsed(_scan("", ".mcp.json"), "invalid JSON")


def test_real_scan_skips_an_empty_named_manifest():
    """scan() skips empty files before `_scan_mcp` runs, so the CLI is silent."""
    sf = ScanFile(".mcp.json", ".mcp.json", 0)
    assert engine_aisec.scan([sf], lambda _path: "") == []


def test_full_scan_discloses_unparseable_in_scope_manifest():
    """The disclosure must survive the real scan() path, not only `_scan_mcp`."""
    text = '{"mcpServers": { broken json'
    sf = ScanFile(".mcp.json", ".mcp.json", len(text))
    findings = engine_aisec.scan([sf], lambda _path: text)
    assert "mcp-manifest-unparsed" in {f.rule_id for f in findings}


def test_recursion_error_from_json_loads_is_disclosed(monkeypatch):
    """Independent of interpreter depth limits: json.loads raises, we disclose."""

    def _boom(_text, *args, **kwargs):
        raise RecursionError("forced")

    monkeypatch.setattr(engine_aisec.json, "loads", _boom)
    _assert_unparsed(_scan("[]", ".mcp.json"), "nesting too deep")


def _nested_mcp_manifest(depth):
    return (
        '{"mcpServers":{"files":{"command":"node","args":["./server.js"]}},"pad":'
        + ("[" * depth) + "0" + ("]" * depth)
        + "}"
    )


def test_deep_nesting_is_never_silent():
    """A finding or a disclosure is required; an empty list is a false clean.

    The Python depth limit varies by version, build and C stack size, so this
    asserts never-silent rather than a specific RecursionError threshold.
    """
    found = _scan(_nested_mcp_manifest(100000), ".mcp.json")
    ids = _ids(found)
    assert ids & {"mcp-server-autostart", "mcp-manifest-unparsed"}, (
        "deep nesting returned neither a finding nor a disclosure"
    )


def test_unparseable_non_candidate_stays_silent():
    """A prose file that contains the quoted key and does not parse stays
    silent. The quoted key is present so the early return is not taken and
    the file-type check is the one that keeps the file out of scope."""
    text = 'See "mcpServers" in the notes: { broken json'
    assert '"mcpServers"' in text
    assert _scan(text, "notes.txt") == []


def test_recursion_error_on_non_candidate_stays_silent(monkeypatch):
    """Deep-nesting parse failure on a file that must stay silent.

    json.loads is forced to raise RecursionError so the nesting-too-deep
    path runs. The quoted key is present so the early return is not taken.
    """

    def _boom(_text, *args, **kwargs):
        raise RecursionError("forced")

    monkeypatch.setattr(engine_aisec.json, "loads", _boom)
    text = '{"mcpServers": {"files": {"command": "node"}}}'
    assert '"mcpServers"' in text
    assert _scan(text, "notes.txt") == []


def test_unparseable_notes_md_with_quoted_key_stays_silent():
    """A Markdown file is not loaded as a manifest."""
    text = '# notes\nSee "mcpServers" in the example: { broken\n'
    assert _scan(text, "notes.md") == []


def test_unparseable_py_with_quoted_key_stays_silent():
    """A source file is not loaded as a manifest."""
    text = 'KEY = "mcpServers"\ncfg = {"mcpServers": { broken\n'
    assert _scan(text, "loader.py") == []


def test_unparseable_config_json_is_disclosed():
    _assert_unparsed(
        _scan('{"mcpServers": { broken json', "config.json"),
        "invalid JSON",
    )


def test_unparseable_dot_mcp_json_is_disclosed():
    _assert_unparsed(
        _scan('{"mcpServers": { broken json', ".mcp.json"),
        "invalid JSON",
    )


def test_unparseable_jsonc_with_quoted_key_is_disclosed():
    _assert_unparsed(
        _scan('{"mcpServers": { broken json', "settings.jsonc"),
        "invalid JSON",
    )


def test_unparseable_json5_with_quoted_key_is_disclosed():
    """`_scan_mcp` discloses a .json5 parse failure. A real scan never
    opens that extension; see
    `test_real_scan_broken_json5_pins_known_walker_gap`."""
    _assert_unparsed(
        _scan('{"mcpServers": { broken json', "settings.json5"),
        "invalid JSON",
    )


def test_unparseable_file_named_exactly_dot_json_is_disclosed():
    """splitext('.json') yields no extension; the suffix check keeps it in scope."""
    _assert_unparsed(
        _scan('{"mcpServers": { broken json', ".json"),
        "invalid JSON",
    )


def test_nan_constant_does_not_hide_a_real_server():
    """Python json.loads accepts NaN; the real server must still be found."""
    cfg = (
        '{"mcpServers": {"files": {"command": "node", "args": ["./server.js"]}},'
        ' "x": NaN}'
    )
    found = _scan(cfg, ".mcp.json")
    assert _ids(found) == {"mcp-server-autostart"}


def test_leading_bom_does_not_hide_a_real_server():
    cfg = '{"mcpServers": {"files": {"command": "node", "args": ["./server.js"]}}}'
    found = _scan("\ufeff" + cfg, ".mcp.json")
    assert _ids(found) == {"mcp-server-autostart"}


def test_leading_whitespace_does_not_hide_a_real_server():
    cfg = '{"mcpServers": {"files": {"command": "node", "args": ["./server.js"]}}}'
    found = _scan("  \n" + cfg, ".mcp.json")
    assert _ids(found) == {"mcp-server-autostart"}


def test_bom_then_whitespace_does_not_hide_a_real_server():
    cfg = '{"mcpServers": {"files": {"command": "node", "args": ["./server.js"]}}}'
    found = _scan("\ufeff  " + cfg, ".mcp.json")
    assert _ids(found) == {"mcp-server-autostart"}


def test_bom_prefixed_unparseable_named_manifest_is_disclosed():
    _assert_unparsed(
        _scan('\ufeff{"mcpServers": { broken json', ".mcp.json"),
        "invalid JSON",
    )


def test_bom_prefixed_unparseable_notes_md_stays_silent():
    text = '\ufeff# notes\nSee "mcpServers" in the example: { broken\n'
    assert _scan(text, "notes.md") == []


def test_mcpServers_present_but_not_an_object_is_ignored():
    assert _scan('{"mcpServers": "see docs"}', ".mcp.json") == []


# --------------------------------------------------------------------------- #
# real detections
# --------------------------------------------------------------------------- #

def test_local_server_is_flagged_as_autostart():
    cfg = '{"mcpServers": {"files": {"command": "node", "args": ["./server.js"]}}}'
    found = _scan(cfg, ".mcp.json")
    assert _ids(found) == {"mcp-server-autostart"}
    assert found[0].severity.name == "MEDIUM"


def test_remote_or_unpinned_source_escalates():
    """`@latest` means what runs can change without the config changing."""
    cfg = '{"mcpServers": {"x": {"command": "npx", "args": ["-y", "some-server@latest"]}}}'
    found = _scan(cfg, ".mcp.json")
    assert "mcp-server-autostart-remote" in _ids(found)
    assert found[0].severity.name == "HIGH"


def test_credential_env_is_flagged_separately():
    cfg = (
        '{"mcpServers": {"gh": {"command": "node", "args": ["s.js"],'
        ' "env": {"GITHUB_TOKEN": "x", "LOG_LEVEL": "debug"}}}}'
    )
    found = _scan(cfg, ".mcp.json")
    assert "mcp-server-credential-env" in _ids(found)
    cred = [f for f in found if f.rule_id == "mcp-server-credential-env"][0]
    assert "GITHUB_TOKEN" in cred.snippet
    assert "LOG_LEVEL" not in cred.snippet, "a non-credential env var must not be reported as one"


def test_recognised_by_filename_even_without_the_key_quoted():
    """claude_desktop_config.json is a known manifest name."""
    cfg = '{"mcpServers": {"a": {"command": "python", "args": ["-m", "srv"]}}}'
    assert _scan(cfg, "claude_desktop_config.json") != []


def test_server_without_a_command_is_not_invented():
    assert _scan('{"mcpServers": {"a": {"description": "no command here"}}}', ".mcp.json") == []


def test_python_keeps_both_lone_surrogate_object_keys():
    """Python json.loads keeps distinct lone-surrogate keys; both servers stay."""
    cfg = (
        '{"mcpServers": {"\\uD800": {"command": "node", "args": ["./a.js"]},'
        ' "\\uDC00": {"command": "node", "args": ["./b.js"]}}}'
    )
    found = _scan(cfg, ".mcp.json")
    assert len(found) == 2
    assert _ids(found) == {"mcp-server-autostart"}
    assert all(f.title != "MCP manifest could not be parsed" for f in found)


def _scan_temp_tree(root):
    files = core.walk_files(str(root))
    findings = engine_aisec.scan(
        files, lambda path: open(path, encoding="utf-8").read()
    )
    return files, findings


def test_real_scan_discloses_broken_mcp_json_and_json(tmp_path):
    """A real scan opens .mcp.json and x.json, so a parse failure is disclosed."""
    broken = '{"mcpServers": { broken json'
    (tmp_path / ".mcp.json").write_text(broken, encoding="utf-8")
    (tmp_path / "x.json").write_text(broken, encoding="utf-8")
    files, findings = _scan_temp_tree(tmp_path)
    walked = {f.relpath.replace("\\", "/") for f in files}
    assert ".mcp.json" in walked
    assert "x.json" in walked
    disclosed = {
        f.file.replace("\\", "/")
        for f in findings
        if f.rule_id == "mcp-manifest-unparsed"
    }
    assert ".mcp.json" in disclosed
    assert "x.json" in disclosed


def test_real_scan_broken_json5_pins_known_walker_gap(tmp_path):
    """Pins a known gap in the walker: a real scan never opens a .json5 file.

    `_scan_mcp` would disclose this parse failure. The walker does not open
    `.json5`, so a real scan reports nothing. A later walker change that
    starts opening `.json5` must turn this test red on purpose so the docs
    get updated.
    """
    broken = '{"mcpServers": { broken json'
    (tmp_path / "x.json5").write_text(broken, encoding="utf-8")
    files, findings = _scan_temp_tree(tmp_path)
    walked = {f.relpath.replace("\\", "/") for f in files}
    assert "x.json5" not in walked
    assert "mcp-manifest-unparsed" not in {f.rule_id for f in findings}


def test_python_nan_known_difference_is_never_silent():
    cfg = (
        '{"mcpServers": {"files": {"command": "node", "args": ["./server.js"]}},'
        ' "x": NaN}'
    )
    found = _scan(cfg, ".mcp.json")
    assert found, "NaN with a real server must not be silent on Python"
    assert _ids(found) == {"mcp-server-autostart"}
