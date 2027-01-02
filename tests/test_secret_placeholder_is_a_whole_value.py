"""
A secret is filtered as a placeholder only when its whole value is one.

Secrets are built from parts, so this file is not itself a finding.
"""
import base64
import json
import time

import pytest

import engine_secrets
import praetor

_CONN = "db-connection-string-" + "pass" + "word"
_REAL = "fK9" + "qT2" + "wL7" + "mR4"
_SLACK = "xo" + "xb-"
_OPENAI = "s" + "k-"
_AWS = "AK" + "IA"


def _url(value):
    return "post" + "gres://app:" + value + "@db.internal/main"


def _scan(tmp_path, capsys, text, name="conf.txt", extra=()):
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    (tree / name).write_text(text + "\n", encoding="utf-8")
    rc = praetor.main([str(tree), "--engines", "secrets", "--no-registry", "--quiet",
                       "--fail-on", "HIGH", "--format", "json", *extra])
    return rc, json.loads(capsys.readouterr().out)


def _of(doc, key, rule):
    return [f for f in doc.get(key) or [] if f["rule_id"] == rule]


def _blob(text):
    raw = text
    blob = base64.b64encode(raw.encode()).decode()
    while len(blob.rstrip("=")) < 40:
        raw += " padding"
        blob = base64.b64encode(raw.encode()).decode()
    return blob


_HOLDING = [
    "%21" + _REAL,
    _REAL + "<" + "z8",
    _REAL + ">" + "z8",
    _REAL + "xx" + "xx",
    "dum" + "my" + _REAL,
    "your" + "_" + _REAL,
    "redac" + "ted" + _REAL,
]


@pytest.mark.parametrize("value", _HOLDING)
def test_a_password_that_holds_a_placeholder_word_is_active(tmp_path, capsys, value):
    rc, doc = _scan(tmp_path, capsys, _url(value))
    found = _of(doc, "findings", _CONN)
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc
    assert not _of(doc, "filtered", _CONN), doc


_TOKENS = [
    ("slack-token", _SLACK + _REAL + "xx" + "xx"),
    ("slack-token", _SLACK + "dum" + "my-" + _REAL),
    ("slack-token", _SLACK + "redac" + "ted-" + _REAL),
    ("openai-key", _OPENAI + "your" + "_" + _REAL + "Q8vN3"),
    ("aws-access-key-id", _AWS + "XX" + "XX" + "Q7RTZWMK9L2V"),
    ("aws-access-key-id", _AWS + "DUM" + "MY" + "Q7RTZWMK9L2"),
]


@pytest.mark.parametrize("rule,token", _TOKENS)
def test_a_provider_token_that_holds_a_placeholder_word_is_active(tmp_path, capsys, rule, token):
    rc, doc = _scan(tmp_path, capsys, "v " + token)
    assert rc == 1, doc
    assert _of(doc, "findings", rule), doc
    assert not _of(doc, "filtered", rule), doc


@pytest.mark.parametrize("inner", [_url(v) for v in _HOLDING] + [t for _r, t in _TOKENS])
def test_base64_of_a_value_that_holds_a_placeholder_word_is_found(inner):
    assert engine_secrets._b64_unwrap_hit(_blob(inner))


_REFERENCES = [
    "$DB_PASS", "${DB_PASS}", "$(DB_PASS)", "%DB_PASS%", "%(DB_PASS)s", "%s", "%d",
    "{DB_PASS}", "{{DB_PASS}}", "{0}", "#{DB_PASS}", "<%=DB_PASS%>",
    "${os.environ['X']}", '${env["X"]}', "${getenv('X')}", "{{secrets.X}}",
    "${{secrets.NAME}}",
    "${A}${B}", "$A$B", "%s%d",
]
_WHOLE = _REFERENCES + [
    "<password>", "<DB_PASS>", "<your-pass>",
    "x" * 4, "*" * 4, "." * 4, "0" * 4,
    "your_password", "change-me", "YOURPASSWORD", "changeme", "insert_db_pass_here",
    "placeholder", "redacted", "dummy", "example", "sample", "replace_me",
    "fill_in", "todo", "notreal", "fake", "xxx",
    "$password", "$db_password", "$dbPassword", "$1", "{12}", "${1}",
    "${db.password}", "${db.my-password}", "{user.password}",
    "{{.Values.db.password}}",
    "$(db-password)", "{{db-password}}", "{{0}}",
    "$mysql_password", "$pw", "${module.db.0.password}",
]


_NOT_A_REFERENCE = [
    "$" + "9aB2-cD7.eF4",
    "%" + "9aB-cD" + "%",
    "{" + "9aB-cD" + "}",
    "$" + "aB9xYz",
    "$" + "notaword",
    "${DB-" + _REAL + "}",
    "{12345}",
    "$DB_PASS" + "x",
    "%a.b%",
    "$12",
    "${USER}" + _REAL,
    "$PASSWORD" + _REAL,
    "{NAME}" + "x9",
    "${{secrets.NAME}}" + "x9",
    _REAL + "${USER}",
    _REAL + "$PASSWORD",
    _REAL + "{NAME}",
    _REAL + "${{secrets.NAME}}",
    "${DB:-" + _REAL + "}",
    "$" + "pa" + "\u017f" + "\u017f" + "word",
    "$password" + "x",
    "{db-password}",
    "$" + "Password1",
    "$db_password2",
    "$(" + "1db)",
    "{{" + "0a}}",
    "${0.password}",
    "mysql",
    "dummy_mysql",
    "pw",
]


@pytest.mark.parametrize("value", _NOT_A_REFERENCE)
def test_a_value_that_is_not_a_reference_is_active(tmp_path, capsys, value):
    rc, doc = _scan(tmp_path, capsys, _url(value))
    found = _of(doc, "findings", _CONN)
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["severity"] == "HIGH", doc
    assert not _of(doc, "filtered", _CONN), doc


def test_base64_of_a_value_that_is_not_a_reference_is_found():
    assert engine_secrets._b64_unwrap_hit(_blob(_url("$" + "9aB2-cD7.eF4")))


@pytest.mark.parametrize("value", _WHOLE)
def test_a_whole_placeholder_is_a_filtered_row(tmp_path, capsys, value):
    rc, doc = _scan(tmp_path, capsys, _url(value))
    rows = _of(doc, "filtered", _CONN)
    assert rc == 0, doc
    assert not _of(doc, "findings", _CONN), doc
    assert len(rows) == 1, doc
    assert rows[0]["filtered"] is True
    assert rows[0]["filter_reason"].startswith("the whole value is a placeholder")
    assert rows[0]["snippet"].endswith("*" * 8)


@pytest.mark.parametrize("value", ["{{ NAME }}", "<%= NAME %>", "${{ NAME }}",
                                   "${{ secrets.NAME }}", "<your password>",
                                   "your password here", "Insert Key",
                                   "{{ db-password }}"])
def test_a_placeholder_with_spaces_is_known(value):
    assert engine_secrets.is_dummy(value)


def test_a_workflow_line_with_spaces_in_a_connection_string(tmp_path, capsys):
    line = "post" + "gres://app:${{ secrets.NAME }}@db.internal/main"
    rc, doc = _scan(tmp_path, capsys, line)
    assert rc == 0, doc
    assert not _of(doc, "findings", _CONN), doc


_TOKEN_PLACEHOLDERS = [
    ("aws-access-key-id", _AWS + "X" * 16),
    ("slack-token", _SLACK + "x" * 12),
    ("slack-token", _SLACK + "0" * 12),
    ("slack-token", _SLACK + "your-token-here"),
    ("openai-key", _OPENAI + "your_secret_api_key_here"),
    ("anthropic-key", _OPENAI + "ant-" + "x" * 30),
    ("anthropic-key", _OPENAI + "ant-" + "your-secret-api-key-here"),
]


@pytest.mark.parametrize("rule,token", _TOKEN_PLACEHOLDERS)
def test_a_provider_placeholder_is_a_filtered_row(tmp_path, capsys, rule, token):
    rc, doc = _scan(tmp_path, capsys, "v " + token)
    assert rc == 0, doc
    assert not doc["findings"], doc
    rows = _of(doc, "filtered", rule)
    assert len(rows) == 1, doc
    assert rows[0]["filter_reason"].startswith("the whole value is a placeholder")


@pytest.mark.parametrize("inner", [_url("${DB_PASS}"), _url("<password>"), _url("x" * 6),
                                   _url("your_password"), _AWS + "X" * 16,
                                   _OPENAI + "ant-" + "x" * 30])
def test_base64_of_a_whole_placeholder_gives_no_finding(inner):
    assert engine_secrets._b64_unwrap_hit(_blob(inner)) == ""


@pytest.mark.parametrize("value", [
    "${X:-realvalue}", "${X:=realvalue}", "${getenv('X','abc')}",
    "password", "my_password", "<pass1>", "<" + "a" * 41 + ">",
    "${X}tail", "pre${X}", "_your_password", "your_password_", "abab",
])
def test_a_value_that_is_not_a_whole_placeholder_is_active(tmp_path, capsys, value):
    rc, doc = _scan(tmp_path, capsys, _url(value))
    assert rc == 1, doc
    assert _of(doc, "findings", _CONN), doc


def test_an_empty_value_gives_no_finding():
    assert engine_secrets.is_dummy("")
    assert not engine_secrets._scan_secrets_text(_url(""), "conf.txt")


@pytest.mark.parametrize("first", [True, False])
def test_a_placeholder_beside_a_real_password_keeps_the_real_one(tmp_path, capsys, first):
    pair = [_url("${DB_PASS}"), _url(_REAL)]
    line = " ".join(pair if first else pair[::-1])
    rc, doc = _scan(tmp_path, capsys, line)
    assert rc == 1, doc
    assert len(_of(doc, "findings", _CONN)) == 1, doc
    assert len(_of(doc, "filtered", _CONN)) == 1, doc


def test_a_placeholder_does_not_hide_an_entropy_finding():
    tok = "Qr7TzWmK9Le2Vd4N" + "b8XcJf5Hp3Rt6Yw2"
    found = engine_secrets._scan_secrets_text(_url("${DB_PASS}") + ' "' + tok + '"', "conf.txt")
    assert any(f.rule_id == "high-entropy-string" and not f.filtered for f in found), found


def test_new_since_keeps_a_real_password_beside_a_placeholder(tmp_path, capsys):
    base = tmp_path / "base"
    base.mkdir()
    (base / "conf.txt").write_text(_url("${DB_PASS}") + "\n", encoding="utf-8")
    rc, doc = _scan(tmp_path, capsys, _url("${DB_PASS}") + " " + _url(_REAL),
                    extra=("--new-since", str(base)))
    found = _of(doc, "findings", _CONN)
    assert rc == 1, doc
    assert len(found) == 1 and found[0]["baseline_state"] == "new", doc


def test_the_placeholder_check_is_linear():
    start = time.monotonic()
    for value in ("a" * 200000 + "!", "${A}" * 50000 + "!", "pass" * 50000 + "9",
                  "$" + "A" * 200000 + "!", "{{" + " " * 200000,
                  "$" + "pass" * 50000 + "9", "$" + "a" * 200000,
                  "$pass" * 40000 + "!", "$" + "a_" * 100000,
                  "$(" + "a-" * 50000, "{{" + "a-" * 50000,
                  "${module." + "0." * 50000 + "password"):
        assert not engine_secrets.is_dummy(value)
    assert time.monotonic() - start < 5


def test_a_new_placeholder_form_is_a_filtered_row(tmp_path, capsys):
    rc, doc = _scan(tmp_path, capsys, _url("$(db-password)"))
    rows = _of(doc, "filtered", _CONN)
    assert rc == 0, doc
    assert not _of(doc, "findings", _CONN), doc
    assert len(rows) == 1, doc
