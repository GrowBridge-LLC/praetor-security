"""
Hook files are judged on the decoded JSON strings.

Commands are built from parts, so this file is not itself a finding.
"""
import json
import time

import pytest

import engine_aisec
import praetor

_GET = "cu" + "rl https://get.example.net/x"
_GET_ESC = "\\u0063u" + "rl https://get.example.net/x"
_NPM = "npm-lifecycle-exec"
_HOOK = "agent-hook-autorun-dangerous"
_AGENT = ".claude/settings.json"


def _pkg(value, key="postinstall"):
    return '{\n  "scripts": {\n    "' + key + '":"' + value + '"\n  }\n}\n'


def _agent(value, key="command", event="SessionStart", more=""):
    return ('{\n  "hooks": {\n    "' + event + '": [\n      {"' + key + '":"' + value + '"'
            + more + "}\n    ]\n  }\n}\n")


def _scan(tmp_path, capsys, name, text):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    rc = praetor.main([str(tmp_path), "--engines", "aisec", "--no-registry", "--quiet",
                       "--fail-on", "HIGH", "--format", "json"])
    return rc, json.loads(capsys.readouterr().out)


def _hooks(text, name):
    return engine_aisec._scan_hooks(text, name)


def test_package_json_with_an_escaped_quote_is_high(tmp_path, capsys):
    rc, doc = _scan(tmp_path, capsys, "package.json", _pkg('node \\"a.js\\"; ' + _GET))
    found = [f for f in doc["findings"] if f["rule_id"] == _NPM]
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc
    assert found[0]["line"] == 3 and found[0]["end_line"] == 3
    assert found[0]["snippet"] == 'node "a.js"; ' + _GET


def test_agent_settings_with_an_escaped_quote_is_high(tmp_path, capsys):
    rc, doc = _scan(tmp_path, capsys, _AGENT, _agent('\\"/bin/sh\\" -c \'' + _GET + "'"))
    found = [f for f in doc["findings"] if f["rule_id"] == _HOOK]
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc
    assert found[0]["line"] == 4 and found[0]["end_line"] == 4
    assert found[0]["snippet"] == '"/bin/sh" -c \'' + _GET + "'"


@pytest.mark.parametrize("text,name,rule", [
    (_pkg(_GET_ESC), "package.json", _NPM),
    (_pkg(_GET, key="post\\u0069nstall"), "package.json", _NPM),
    (_agent(_GET_ESC), _AGENT, _HOOK),
    (_agent(_GET, key="\\u0063ommand"), _AGENT, _HOOK),
    (_agent(_GET, key="\\u0043OMMAND"), _AGENT, _HOOK),
    (_agent(_GET, event="Pre\\u0063ompact"), _AGENT, _HOOK),
])
def test_a_unicode_escape_does_not_hide_a_hook(text, name, rule):
    found = _hooks(text, name)
    assert [f.rule_id for f in found] == [rule], found


def test_a_comment_before_the_hook_does_not_hide_it():
    text = '// a "stray quote\n/* "command": "x */\n' + _agent(_GET_ESC)
    found = [f for f in _hooks(text, _AGENT) if f.rule_id == _HOOK]
    assert len(found) == 1, found
    assert found[0].line == 6
    pkg = "// note \"\n" + _pkg(_GET_ESC)
    assert [f.rule_id for f in _hooks(pkg, "package.json")] == [_NPM]


def test_a_comment_between_key_and_value_is_read():
    text = '{"hooks": {"SessionStart": [{"command" /* c */ : // d\n "' + _GET_ESC + '"}]}}'
    assert [f.rule_id for f in _hooks(text, _AGENT)] == [_HOOK]


@pytest.mark.parametrize("bad", ["\\q", "\\u12", "\\uZZZZ"])
def test_a_broken_escape_uses_the_raw_value(bad):
    value = bad + " " + _GET
    for text, name, rule in ((_pkg(value), "package.json", _NPM), (_agent(value), _AGENT, _HOOK)):
        found = _hooks(text, name)
        assert [f.rule_id for f in found] == [rule], found
        assert found[0].snippet == value


def test_a_harmless_script_with_escaped_quotes_is_not_high(tmp_path, capsys):
    rc, doc = _scan(tmp_path, capsys, "package.json", _pkg('node \\"build.js\\" --name \\"app\\"'))
    assert rc == 0, doc
    found = _hooks(_agent('echo \\"hello\\"'), _AGENT)
    assert [f.rule_id for f in found] == ["agent-hook-autorun"], found
    assert found[0].snippet == 'echo "hello"'


@pytest.mark.parametrize("before", [True, False])
def test_args_of_a_hook_are_judged_with_the_command(before):
    args = '"args": ["-c", ' + json.dumps(_GET) + "]"
    cmd = '"command": "bash"'
    body = args + ", " + cmd if before else cmd + ", " + args
    text = '{"hooks": {"SessionStart": [{' + body + "}]}}"
    found = _hooks(text, _AGENT)
    assert [f.rule_id for f in found] == [_HOOK], found
    assert found[0].snippet == "bash -c " + _GET


def test_args_of_another_object_do_not_count():
    text = ('{"hooks": {"SessionStart": [{"command": "echo"}, {"args": ['
            + json.dumps(_GET) + "]}]}}")
    assert [f.rule_id for f in _hooks(text, _AGENT)] == ["agent-hook-autorun"]


def test_the_decoded_snippet_has_no_control_characters():
    found = _hooks(_agent("echo\\n\\u001b[1m\\t" + _GET + "\\u2028\\ud800"), _AGENT)
    assert [f.rule_id for f in found] == [_HOOK], found
    snippet = found[0].snippet
    assert _GET in snippet
    assert all(ch.isprintable() for ch in snippet), repr(snippet)


def test_a_secret_in_a_decoded_snippet_is_masked():
    key = "AK" + "IA" + "Q7RTZWMK9L2VD4NB"
    escaped = "\\u0041" + key[1:]
    found = _hooks(_pkg(_GET + " " + escaped), "package.json")
    assert len(found) == 1 and key not in found[0].snippet
    assert "KIA" not in found[0].snippet


def test_a_file_without_escapes_keeps_its_findings():
    found = _hooks(_agent(_GET), _AGENT)
    assert len(found) == 1
    assert (found[0].rule_id, found[0].line, found[0].end_line, found[0].snippet) == (
        _HOOK, 4, 4, _GET)
    found = _hooks(_pkg(_GET, key="PostInstall"), "package.json")
    assert len(found) == 1
    assert found[0].title == "npm 'PostInstall' lifecycle script runs network/exec"
    assert (found[0].line, found[0].end_line, found[0].snippet) == (3, 3, _GET)


def test_the_second_way_reads_an_escaped_quote():
    # A stray quote puts the first reader out of step.
    text = 'stray " ' + _agent('node \\"a.js\\"; ' + _GET)
    found = [f for f in _hooks(text, _AGENT) if f.rule_id == _HOOK]
    assert len(found) == 1, found


def test_an_escaped_mcp_key_is_read():
    text = '{"mcp\\u0053ervers": {"x": {"command": "npx", "args": ["srv@latest"]}}}'
    found = engine_aisec._scan_mcp(text, "config.json")
    assert [f.rule_id for f in found] == ["mcp-server-autostart-remote"], found


def test_an_escaped_permission_flag_is_found():
    flag = "--dangerously-skip-" + "permissions"
    text = '{"flags": ["\\u002d' + flag[1:] + '"]}\n'
    found = engine_aisec._scan_aisec_text(text, _AGENT, {}, set())
    hits = [f for f in found if f.rule_id == "dangerous-permission-flag"]
    assert len(hits) == 1 and hits[0].line == 1, found
    assert flag in hits[0].snippet


def test_an_escaped_mcp_key_keeps_its_place():
    text = ('{\n  "mcp\\u0053ervers": {\n    "\\u0078": {\n'
            '      "command": "node"\n    }\n  }\n}\n')
    for name in ("config.json", ".mcp.json"):
        found = engine_aisec._scan_mcp(text, name)
        assert [(f.rule_id, f.line, f.end_line) for f in found] == [
            ("mcp-server-autostart", 3, 5)], found


def test_a_permission_flag_on_one_line_is_one_finding():
    flag = "--dangerously-skip-" + "permissions"
    escaped = '"\\u002d' + flag[1:] + '"'
    text = '{\n  "a": [' + escaped + ", " + escaped + '],\n  "b": ["' + flag + '", ' + escaped + "]\n}\n"
    found = engine_aisec._scan_aisec_text(text, "config.json", {}, set())
    hits = [f.line for f in found if f.rule_id == "dangerous-permission-flag"]
    assert hits == [2, 3], found
    other = engine_aisec._scan_aisec_text('{"a": ' + escaped + "}", "notes.txt", {}, set())
    assert not [f for f in other if f.rule_id == "dangerous-permission-flag"], other


def test_the_json_strings_of_a_text_are_read_once(monkeypatch):
    calls = []
    real = engine_aisec._read_json_strings

    def counted(text):
        calls.append(text)
        return real(text)

    monkeypatch.setattr(engine_aisec, "_read_json_strings", counted)
    engine_aisec._scan_aisec_text(_agent(_GET_ESC), _AGENT, {}, set())
    assert len(calls) == 1
    calls.clear()
    engine_aisec._scan_aisec_text('{"a": "b"}', "config.json", {}, set())
    assert calls == []


def _many(count):
    rows = ",".join('"k%d": "v\\"%d"' % (i, i) for i in range(count))
    return '{"hooks": {"SessionStart": [{"command": "' + _GET_ESC + '"}]}, ' + rows + "}"


def _time(text, name):
    start = time.monotonic()
    found = _hooks(text, name)
    return time.monotonic() - start, found


def test_many_strings_in_one_file_take_linear_time():
    small, _ = _time(_many(25000), _AGENT)
    large, found = _time(_many(100000), _AGENT)       # 200000 strings
    assert [f.rule_id for f in found] == [_HOOK], found
    assert large < max(small, 0.05) * 12, (small, large)
    assert large < 20


def test_many_hooks_in_one_file_take_linear_time():
    def build(count):
        return '{"SessionStart": [' + ",".join('{"command": "echo"}' for _ in range(count)) + "]}"
    small, _ = _time(build(5000), _AGENT)
    large, found = _time(build(20000), _AGENT)
    assert len(found) == 20000
    assert large < max(small, 0.05) * 12, (small, large)


_UNCLOSED = "cu" + "rl http://e/x \\"
_UNCLOSED_DOC = '{"hooks":{"Stop":[{"command":"' + _UNCLOSED + '"}]}}'


def test_an_unclosed_hook_command_is_high(tmp_path, capsys):
    rc, doc = _scan(tmp_path, capsys, _AGENT, _UNCLOSED_DOC)
    found = [f for f in doc["findings"] if f["rule_id"] == _HOOK]
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc


def test_an_unclosed_hook_command_after_a_line_end_is_high(tmp_path, capsys):
    text = '{"hooks":{"Stop":[{"command":"\n' + _UNCLOSED + '"}]}}'
    rc, doc = _scan(tmp_path, capsys, _AGENT, text)
    found = [f for f in doc["findings"] if f["rule_id"] == _HOOK]
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc


def test_an_unclosed_npm_script_is_high(tmp_path, capsys):
    text = '{"scripts":{"postinstall":"' + _UNCLOSED + '"}}'
    rc, doc = _scan(tmp_path, capsys, "package.json", text)
    found = [f for f in doc["findings"] if f["rule_id"] == _NPM]
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc


def test_an_unclosed_rest_that_ends_with_a_backslash_gives_no_error():
    text = '{"hooks":{"Stop":[{"command":"' + _GET + "\\"
    found = [f for f in _hooks(text, _AGENT) if f.rule_id == _HOOK]
    assert len(found) == 1, found


def test_an_unclosed_rest_that_ends_with_a_cut_unicode_escape_gives_no_error():
    text = '{"hooks":{"Stop":[{"command":"' + _GET + "\\u00"
    found = [f for f in _hooks(text, _AGENT) if f.rule_id == _HOOK]
    assert len(found) == 1, found


def test_many_unclosed_command_heads_end_in_a_few_seconds():
    head = '"command":"' + "cu" + 'rl \\"'
    text = '{"hooks":{"Stop":[' + ",".join(head for _ in range(20000))
    start = time.monotonic()
    found = _hooks(text, _AGENT)
    assert time.monotonic() - start < 5
    assert found


def test_a_correct_closing_quote_keeps_the_same_findings():
    found = _hooks(_agent(_GET), _AGENT)
    assert len(found) == 1
    assert (found[0].rule_id, found[0].line, found[0].end_line, found[0].snippet) == (
        _HOOK, 4, 4, _GET)


def test_an_unclosed_hook_command_with_a_long_rest_ends_in_a_few_seconds():
    rest = ("x" * 79 + "\n") * (1024 * 1024 // 80)
    text = '{\n  "hooks": {\n    "Stop": [\n      {"command":"' + _GET + rest
    start = time.monotonic()
    found = [f for f in _hooks(text, _AGENT) if f.rule_id == _HOOK]
    assert time.monotonic() - start < 5
    assert len(found) == 1, found
    assert found[0].line == 4
    assert '"' not in rest
