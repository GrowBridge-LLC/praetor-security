"""
The small points of release 2.0.1.

Fixtures are built from parts so this file is not itself a finding.
Each test names the guard it protects.
"""
import base64
import json
import sys
import time

import engine_secrets
import praetor
from core import ScanFile


_ALPHABET = "Qr7TzWmK9Le2Vd4N" + "b8XcJf5Hp3Rt6Yw2" + "Sg8BnKd4MzPv7Jh"
_AWS = "AKIA" + "Q7RTZWMK9L2VD4NB"
_SG = "SG." + (_ALPHABET * 2)[:22] + "." + (_ALPHABET * 2)[:43]
_AWS_LINE = "AKIA" + "M4N8P2Q6" + "R1T5V9W3"
_SG_LINE = ("SG." + "Ab3Cd5Ef7Gh9" + "Ij1Kl3Mn5O" + "."
            + "Pq2Rs4Tu6Vw8" + "Xy1Za3Bc5De7" + "Fg9Hi2Jk4Lm6" + "No8Pq1R")
_ANT = "sk-" + "ant-" + "api03-" + "Qr7TzWmK9Le2Vd4Nb8XcJf5Hp3Rt6Yw"
_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
_END = "-----END " + "RSA PRIVATE KEY-----"
_BEGIN_PK = "-----BEGIN " + "PRIVATE KEY-----"
_END_PK = "-----END " + "PRIVATE KEY-----"


def _pem(tag):
    body = "MIIEvQIBADANBg" + "kqhkiG9w0BAQEFAA" + tag
    return _BEGIN + "\n" + body + "\n" + _END + "\n"


def _sa(tag):
    body = "MIIEpAIBAAKCAQEA" + "7b3c9d1e2f304152" + tag
    return ('{"private_key": "' + _BEGIN_PK + "\\n" + body + "\\n" + _END_PK
            + '\\n"}\n')


def _scan_file(tmp_path, name, body):
    target = tmp_path / name
    target.write_text(body, encoding="utf-8")
    sf = ScanFile(abspath=str(target), relpath=name, size=target.stat().st_size)
    return engine_secrets.scan([sf], lambda path: open(path, encoding="utf-8").read())


def _secrets(findings):
    return [f for f in findings if f.category == "SECRET"]


def _freeze_clock(monkeypatch):
    monkeypatch.setattr(praetor.report, "now_iso", lambda: "2026-01-01T00:00:00Z")
    monkeypatch.setattr(praetor.time, "monotonic", lambda: 1.0)


def _cli(tmp_path, capsys, extra):
    rc = praetor.main([str(tmp_path), "--engines", "secrets", "--no-registry",
                       "--quiet", *extra])
    said = capsys.readouterr()
    return rc, said.out, said.err


def test_no_redact_keeps_text_json_and_sarif_stdout(tmp_path, capsys, monkeypatch):
    """Guard: --no-redact still runs, stdout stays the same report, secrets stay masked."""
    (tmp_path / "a.py").write_text('KEY = "' + _AWS + '"\n', encoding="utf-8")
    _freeze_clock(monkeypatch)
    for form in ("text", "json", "sarif"):
        rc0, out0, err0 = _cli(tmp_path, capsys, ["--format", form])
        rc1, out1, err1 = _cli(tmp_path, capsys, ["--format", form, "--no-redact"])
        assert rc0 == rc1
        assert out0 == out1
        assert err0 == err1
        assert _AWS not in out0 and _AWS not in out1
        assert _AWS not in err0 and _AWS not in err1
        if form == "text":
            assert "PRAETOR" in out1
        else:
            parsed = json.loads(out1)
            assert isinstance(parsed, dict)


def test_no_redact_with_stderr_none_matches_without_the_option(tmp_path, capsys, monkeypatch):
    """Guard: --no-redact --quiet still runs when sys.stderr is None."""
    (tmp_path / "a.py").write_text('KEY = "' + _AWS + '"\n', encoding="utf-8")
    _freeze_clock(monkeypatch)
    argv = [str(tmp_path), "--engines", "secrets", "--no-registry", "--quiet"]
    monkeypatch.setattr(sys, "stderr", None)
    rc0 = praetor.main(argv)
    out0 = capsys.readouterr().out
    rc1 = praetor.main([*argv, "--no-redact"])
    out1 = capsys.readouterr().out
    assert rc0 == rc1
    assert out0 == out1


def test_no_redact_help_says_has_no_effect(capsys):
    """Guard: --help says --no-redact has no effect."""
    try:
        praetor.main(["--help"])
    except SystemExit as exited:
        assert exited.code == 0
    else:
        raise AssertionError("--help did not exit")
    said = capsys.readouterr()
    text = said.out + said.err
    assert "Has no effect" in text
    assert "Discouraged" not in text


def test_two_secrets_on_a_5000_character_line_name_their_columns(tmp_path):
    """Guard: each secret on a line of more than 1000 characters names its own column."""
    head = "left="
    mid = " mid="
    line = head + _AWS + mid + _SG + " "
    line = line + ("x" * (5000 - len(line)))
    assert len(line) == 5000
    findings = _secrets(_scan_file(tmp_path, "long.txt", line + "\n"))
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"aws-access-key-id", "sendgrid-key"}, sorted(by_rule)
    col_aws = len(head) + 1
    col_sg = len(head) + len(_AWS) + len(mid) + 1
    aws, sendgrid = by_rule["aws-access-key-id"], by_rule["sendgrid-key"]
    assert aws.description.endswith(f" Column {col_aws} of the line.")
    assert sendgrid.description.endswith(f" Column {col_sg} of the line.")
    blob = " ".join(f.description + f.snippet + f.title for f in findings)
    assert _AWS not in blob and _SG not in blob
    raw = _scan_file(tmp_path, "long.txt", line + "\n")
    coverage = [f for f in raw if f.category == "COVERAGE"]
    assert coverage
    assert all(" Column " not in (f.description or "") for f in coverage)


def test_a_line_of_1000_characters_has_no_column(tmp_path):
    """Guard: a line of 1000 characters keeps the description it had."""
    line = "k=" + _AWS + " "
    line = line + ("x" * (1000 - len(line)))
    assert len(line) == 1000
    findings = _secrets(_scan_file(tmp_path, "short.txt", line + "\n"))
    assert findings
    assert all(" Column " not in (f.description or "") for f in findings)
    assert all(not (f.description or "").endswith(" of the line.") for f in findings)


def test_two_and_three_private_key_blocks_have_their_own_fingerprints(tmp_path):
    """Guard: later private-key blocks of one file get their own fingerprint; the first keeps its own."""
    one_dir = tmp_path / "one"
    one_dir.mkdir()
    one = _secrets(_scan_file(one_dir, "keys.pem", _pem("A1")))
    assert len(one) == 1
    first_fp = one[0].fingerprint

    two_dir = tmp_path / "two"
    two_dir.mkdir()
    two = _secrets(_scan_file(two_dir, "keys.pem", _pem("A1") + _pem("B2")))
    pem2 = [f for f in two if f.rule_id == "private-key-pem"]
    assert len(pem2) == 2
    assert pem2[0].fingerprint == first_fp
    assert pem2[0].fingerprint != pem2[1].fingerprint

    three_dir = tmp_path / "three"
    three_dir.mkdir()
    three = _secrets(_scan_file(three_dir, "keys.pem", _pem("A1") + _pem("B2") + _pem("C3")))
    pem3 = [f for f in three if f.rule_id == "private-key-pem"]
    assert len(pem3) == 3
    assert pem3[0].fingerprint == first_fp
    assert len({f.fingerprint for f in pem3}) == 3

    sa_one_dir = tmp_path / "sa1"
    sa_one_dir.mkdir()
    sa_one = [f for f in _scan_file(sa_one_dir, "sa.json", _sa("A1"))
              if f.rule_id == "gcp-service-account-key"]
    assert len(sa_one) == 1
    sa_two_dir = tmp_path / "sa2"
    sa_two_dir.mkdir()
    sa_two = [f for f in _scan_file(sa_two_dir, "sa.json", _sa("A1") + _sa("B2"))
              if f.rule_id == "gcp-service-account-key"]
    assert len(sa_two) == 2
    assert sa_two[0].fingerprint == sa_one[0].fingerprint
    assert sa_two[0].fingerprint != sa_two[1].fingerprint
    sa_three_dir = tmp_path / "sa3"
    sa_three_dir.mkdir()
    sa_three = [f for f in _scan_file(sa_three_dir, "sa.json",
                                     _sa("A1") + _sa("B2") + _sa("C3"))
                if f.rule_id == "gcp-service-account-key"]
    assert len(sa_three) == 3
    assert sa_three[0].fingerprint == sa_one[0].fingerprint
    assert len({f.fingerprint for f in sa_three}) == 3


def test_two_rules_on_one_value_keep_their_own_fingerprints(tmp_path):
    """Guard: openai-key and anthropic-key on one value keep distinct fingerprints across scans."""
    body = 'KEY = "' + _ANT + '"\n'
    first = _secrets(_scan_file(tmp_path, "k.py", body))
    second = _secrets(_scan_file(tmp_path, "k.py", body))
    rules = {f.rule_id for f in first}
    assert {"openai-key", "anthropic-key"} <= rules, sorted(rules)
    fp1 = {f.rule_id: f.fingerprint for f in first if f.rule_id in ("openai-key", "anthropic-key")}
    fp2 = {f.rule_id: f.fingerprint for f in second if f.rule_id in ("openai-key", "anthropic-key")}
    assert fp1["openai-key"] != fp1["anthropic-key"]
    assert fp1 == fp2
    assert _ANT not in "".join(f.snippet + f.description for f in first)


def test_a_secret_on_a_line_over_4000_keeps_its_fingerprint(tmp_path):
    """Guard: a secret on a line of more than 4000 characters keeps its fingerprint across scans and after a line is added above."""
    line = "k=" + _AWS + " " + ("x" * 4001)
    # the space after the key keeps the trailing word boundary of the AWS rule
    assert len(line) > 4000
    first = [f for f in _secrets(_scan_file(tmp_path, "wide.txt", line + "\n"))
             if f.rule_id == "aws-access-key-id"]
    second = [f for f in _secrets(_scan_file(tmp_path, "wide.txt", line + "\n"))
              if f.rule_id == "aws-access-key-id"]
    moved = [f for f in _secrets(_scan_file(tmp_path, "wide.txt", "pad\n" + line + "\n"))
             if f.rule_id == "aws-access-key-id"]
    assert first and second and moved
    assert first[0].fingerprint == second[0].fingerprint
    assert first[0].fingerprint == moved[0].fingerprint
    assert first[0].line != moved[0].line


def test_many_private_key_headers_on_one_line_reuse_the_line(tmp_path, monkeypatch):
    """Guard: 30000 private-key headers on one line find that line once, and name columns in under a second."""
    n = 30000
    body = _BEGIN * n
    assert "\n" not in body
    calls = []
    real = engine_secrets._line_at

    def counted(text, offset):
        calls.append(offset)
        found = real(text, offset)
        assert all(isinstance(part, int) for part in found), found
        return found

    monkeypatch.setattr(engine_secrets, "_line_at", counted)
    findings = [f for f in _secrets(_scan_file(tmp_path, "many.pem", body))
                if f.rule_id == "private-key-pem"]
    assert len(calls) == 1, calls
    assert len(findings) == n
    width = len(_BEGIN)
    assert findings[0].description.endswith(" Column 1 of the line.")
    assert findings[-1].description.endswith(f" Column {(n - 1) * width + 1} of the line.")
    assert all(f.line == 1 for f in findings)

    probe = findings[0]
    start = time.monotonic()
    line_start = -1
    line_stop = -1
    line_len = 0
    seen = 0
    for match in engine_secrets.PEM.finditer(body):
        pos = match.start()
        if pos >= line_stop:
            line_start, line_stop, line_len = engine_secrets._line_at(body, pos)
        probe.description = (
            "A PEM-encoded private key block is embedded in this file. "
            "Private keys must never live in a repository.")
        engine_secrets._name_column(probe, line_len, pos - line_start)
        seen += 1
    elapsed = time.monotonic() - start
    assert seen == n
    assert elapsed < 1, f"the new work took {elapsed:.2f}s"
    assert probe.description.endswith(f" Column {(n - 1) * width + 1} of the line.")


def test_aws_then_sendgrid_on_one_line_count_places_per_rule(tmp_path):
    """Guard: the place of a secret on its line is counted for each rule separately."""
    head = "left="
    both = head + _AWS_LINE + " " + _SG_LINE + " "
    only_sg = head + _SG_LINE + " "
    both_findings = _secrets(_scan_file(tmp_path, "pair.txt", both + "\n"))
    only_findings = _secrets(_scan_file(tmp_path, "pair.txt", only_sg + "\n"))
    both_by_rule = {f.rule_id: f for f in both_findings}
    only_by_rule = {f.rule_id: f for f in only_findings}
    assert set(both_by_rule) == {"aws-access-key-id", "sendgrid-key"}, sorted(both_by_rule)
    assert set(only_by_rule) == {"sendgrid-key"}, sorted(only_by_rule)
    aws, sendgrid = both_by_rule["aws-access-key-id"], both_by_rule["sendgrid-key"]
    alone = only_by_rule["sendgrid-key"]
    assert aws.snippet == sendgrid.snippet == alone.snippet
    assert sendgrid.fingerprint == alone.fingerprint
    blob = " ".join(f.description + f.snippet + f.title
                    for f in both_findings + only_findings)
    assert _AWS_LINE not in blob and _SG_LINE not in blob


def test_private_keys_and_service_account_keys_keep_their_line_numbers(tmp_path):
    """Guard: each PEM and service-account finding names the line of its header."""
    pem_body = (
        "intro one\n"
        "intro two\n"
        + _pem("A1")
        + "between a\n"
        + _pem("B2")
        + "between b\n"
        + _pem("C3")
        + _BEGIN + " " + _BEGIN + "\n"
    )
    pem = [f for f in _secrets(_scan_file(tmp_path, "keys.pem", pem_body))
           if f.rule_id == "private-key-pem"]
    # intro 1-2, first block 3-5, gap 6, second 7-9, gap 10, third 11-13, two headers 14
    assert [f.line for f in pem] == [3, 7, 11, 14, 14]

    sa_body = (
        "note\n"
        "pad\n"
        + _sa("A1")
        + "mid\n"
        + _sa("B2")
        + "mid\n"
        + _sa("C3")
    )
    sa = [f for f in _scan_file(tmp_path, "sa.json", sa_body)
          if f.rule_id == "gcp-service-account-key"]
    assert [f.line for f in sa] == [3, 5, 7]


def test_two_service_account_keys_on_a_long_line_name_their_columns(tmp_path):
    """Guard: each service-account key on a line of more than 1000 characters names its own column."""
    one = '{"private_key": "' + _BEGIN_PK + '"}'
    gap = " " * 40
    line = one + gap + one
    line = line + ("q" * (1200 - len(line)))
    assert len(line) > 1000
    findings = [f for f in _scan_file(tmp_path, "two-sa.json", line + "\n")
                if f.rule_id == "gcp-service-account-key"]
    assert len(findings) == 2
    col1 = line.index('"private_key"') + 1
    col2 = line.index('"private_key"', len(one)) + 1
    assert findings[0].description.endswith(f" Column {col1} of the line.")
    assert findings[1].description.endswith(f" Column {col2} of the line.")
    assert col1 != col2


def test_assignment_base64_and_connection_string_name_their_columns(tmp_path):
    """Guard: keyword assignment, base64 and connection-string findings name the column of the value."""
    assign_val = "Qr7TzWmK" + "9Le2Vd4N" + "b8XcJf5H"
    assign_line = ("pass" + "word") + ' = "' + assign_val + '" '
    assign_line = assign_line + ("." * (1500 - len(assign_line)))
    assert 1001 <= len(assign_line) <= 4000

    plain = "sk-" + "ant-" + "api03-" + "Qr7TzWmK9Le2" + "Vd4Nb8XcJf5H" + "p3Rt6Yw2Sg"
    blob = base64.b64encode(plain.encode("ascii")).decode("ascii")
    assert len(blob) >= 40
    b64_line = "data: " + blob + " "
    b64_line = b64_line + ("." * (1500 - len(b64_line)))
    assert 1001 <= len(b64_line) <= 4000

    conn_pw = "Zq7vX4kL" + "m9Np2Rw8"
    conn_line = ("post" + "gres://app:" + conn_pw + "@db." + "internal/x ")
    conn_line = conn_line + ("." * (1500 - len(conn_line)))
    assert 1001 <= len(conn_line) <= 4000

    body = assign_line + "\n" + b64_line + "\n" + conn_line + "\n"
    findings = _secrets(_scan_file(tmp_path, "wide-rules.txt", body))
    by_rule = {}
    for finding in findings:
        by_rule.setdefault(finding.rule_id, []).append(finding)

    assigned = [f for f in by_rule.get("hardcoded-secret-assignment", []) if f.line == 1]
    wrapped = [f for f in by_rule.get("base64-wrapped-secret", []) if f.line == 2]
    conn = [f for f in by_rule.get("db-connection-string-password", []) if f.line == 3]
    assert assigned and wrapped and conn, sorted(by_rule)
    assert assigned[0].description.endswith(
        f" Column {assign_line.index(assign_val) + 1} of the line.")
    assert wrapped[0].description.endswith(
        f" Column {b64_line.index(blob) + 1} of the line.")
    assert conn[0].description.endswith(
        f" Column {conn_line.index(conn_pw) + 1} of the line.")
    shown = " ".join(f.description + f.snippet + f.title for f in findings)
    assert assign_val not in shown and blob not in shown and conn_pw not in shown


def _scan_kept_cr(tmp_path, name, body):
    target = tmp_path / name
    target.write_bytes(body.encode("utf-8"))
    sf = ScanFile(abspath=str(target), relpath=name, size=target.stat().st_size)
    return engine_secrets.scan(
        [sf], lambda path: open(path, encoding="utf-8", newline="").read())


def test_a_crlf_private_key_line_of_1000_has_no_column(tmp_path):
    """Guard: `_line_at` does not count the `\\r` of a CRLF private-key line."""
    def pem_findings(width):
        line = _BEGIN + ("x" * (width - len(_BEGIN)))
        assert len(line) == width
        raw = _scan_kept_cr(tmp_path, f"crlf-{width}.pem", line + "\r\n")
        return [f for f in _secrets(raw) if f.rule_id == "private-key-pem"]

    short = pem_findings(1000)
    assert short
    assert all(" Column " not in (f.description or "") for f in short)
    assert all(not (f.description or "").endswith(" of the line.") for f in short)

    long = pem_findings(1001)
    assert long
    assert long[0].description.endswith(" Column 1 of the line.")


def test_high_entropy_string_on_a_1500_character_line_names_its_column(tmp_path):
    """Guard: a high-entropy-string finding on a line of 1500 characters names the column of the value."""
    tok = "q8Zr2Lw5" + "Xk1Vb7Nc" + "4Mt9Yp3H" + "s6Dg0JfUeA"
    line = 'item = "' + tok + '" '
    line = line + ("." * (1500 - len(line)))
    assert len(line) == 1500
    findings = [f for f in _secrets(_scan_file(tmp_path, "entropy.txt", line + "\n"))
                if f.rule_id == "high-entropy-string"]
    assert findings
    assert findings[0].description.endswith(
        f" Column {line.index(tok) + 1} of the line.")
    shown = findings[0].description + findings[0].snippet + findings[0].title
    assert tok not in shown


def test_unquoted_assignment_on_a_1500_character_line_names_its_column(tmp_path):
    """Guard: an unquoted secret_bare assignment on a 1500-character line names the column of the value."""
    name = "pass" + "word"
    val = "Qr7TzWmK" + "9Le2Vd4N" + "b8XcJf5H"
    line = name + "=" + val + " "
    line = line + ("." * (1500 - len(line)))
    assert len(line) == 1500
    findings = [f for f in _secrets(_scan_file(tmp_path, "bare.env", line + "\n"))
                if f.rule_id == "hardcoded-secret-assignment"]
    assert findings
    assert findings[0].description.endswith(
        f" Column {line.index(val) + 1} of the line.")
    shown = findings[0].description + findings[0].snippet + findings[0].title
    assert val not in shown


def test_many_service_account_headers_on_one_line_reuse_the_line(tmp_path, monkeypatch):
    """Guard: 30000 service-account headers on one line find that line once."""
    n = 30000
    unit = '"private_key": "' + "-----BEGIN"
    body = unit * n
    assert "\n" not in body
    calls = []
    real = engine_secrets._line_at

    def counted(text, offset):
        calls.append(offset)
        found = real(text, offset)
        assert all(isinstance(part, int) for part in found), found
        return found

    monkeypatch.setattr(engine_secrets, "_line_at", counted)
    findings = [f for f in _secrets(_scan_file(tmp_path, "many-sa.json", body))
                if f.rule_id == "gcp-service-account-key"]
    assert len(calls) == 1, calls
    assert len(findings) == n
    width = len(unit)
    assert findings[0].description.endswith(" Column 1 of the line.")
    assert findings[-1].description.endswith(f" Column {(n - 1) * width + 1} of the line.")
    assert all(f.line == 1 for f in findings)


def test_a_replaced_private_key_keeps_its_fingerprint(tmp_path):
    """Guard: a private-key fingerprint holds nothing of the line or of the key body."""
    body_a = "MIIEvQIB" + "ADANBgkq" + "hkiG9w0B" + "AQEFAASC" + "A1Q7RT"
    body_b = "MIIEvQIB" + "ADANBgkq" + "hkiG9w0B" + "AQEFAASC" + "B2WMK9"

    def block(tag_body):
        return _BEGIN + "\n" + tag_body + "\n" + _END + "\n"

    first = [f for f in _secrets(_scan_file(tmp_path, "keys.pem", block(body_a)))
             if f.rule_id == "private-key-pem"]
    replaced = [f for f in _secrets(_scan_file(tmp_path, "keys.pem", block(body_b)))
                if f.rule_id == "private-key-pem"]
    prefixed = [f for f in _secrets(_scan_file(tmp_path, "keys.pem", "note " + block(body_a)))
                if f.rule_id == "private-key-pem"]
    assert first and replaced and prefixed
    assert first[0].fingerprint == replaced[0].fingerprint
    assert first[0].fingerprint == prefixed[0].fingerprint
