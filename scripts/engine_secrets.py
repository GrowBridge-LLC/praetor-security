"""
PRAETOR secret-detection engine (pure standard library).

Two complementary strategies:
  1. High-signal PROVIDER patterns -- anchored regexes for AWS, GCP, GitHub,
     Slack, Stripe, OpenAI, Anthropic, Google, Twilio, SendGrid, npm, JWTs,
     PEM private keys, and connection strings with embedded passwords
     (e.g. DATABASE_URL=postgres://user:<password>@host/db). These are HIGH confidence.
  2. Generic keyword-assignment + Shannon-entropy detection for high-entropy
     strings that no provider pattern covers (MEDIUM/LOW confidence, aggressively
     filtered against placeholders and known false-positive shapes). Coverage
     outside the provider list rests on entropy; entropy can be diluted by
     embedding a credential in a configuration envelope.

It also unwraps base64 blobs and re-checks the decoded content, catching
base64-wrapped keys that naive denylists miss.

Provider-recognised credentials are redacted centrally at the Finding boundary;
formats without a provider rule may still require a future detector.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re

from core import (Finding, Severity, Confidence, split_lines,
                  credential_spans, file_identity, mask_runs, mask_spans,
                  redact_finding_snippet, reading_without_nuls,
                  drop_second_reading, _PASSWORD_REST)

OWASP_SECRET = "A07:2021 Identification and Authentication Failures"
CWE_SECRET = "CWE-798"  # Use of Hard-coded Credentials
REF_SECRET = [
    "https://cwe.mitre.org/data/definitions/798.html",
    "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
]

# --------------------------------------------------------------------------- #
# Provider patterns.  group 'secret' (or group 1) captures the sensitive token.
# --------------------------------------------------------------------------- #
# Each: (rule_id, title, regex, severity, confidence, fix)
_P = Confidence
_S = Severity

PROVIDERS = [
    ("aws-access-key-id", "AWS Access Key ID",
     re.compile(r"\b(?P<secret>(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{16})\b"),
     _S.HIGH, _P.HIGH,
     "Revoke the key in IAM, rotate it, and load credentials from the environment or an instance role instead of source."),

    ("aws-secret-access-key", "AWS Secret Access Key",
     re.compile(r"(?i)aws[_\-. ]?(?:secret|sk)[_\-. ]?(?:access)?[_\-. ]?key[\"'\s:=]{1,6}[\"']?(?P<secret>[A-Za-z0-9/+]{40})[\"']?"),
     _S.CRITICAL, _P.HIGH,
     "Rotate the AWS secret key immediately; never commit it -- use IAM roles or a secrets manager."),

    # 🔴 THE DOMAIN REQUIREMENT MOVED OUT OF THIS PATTERN, INTO
    # `_PROVIDER_LINE_PRECONDITION`, AND THAT IS NOW A CORRECTNESS DEPENDENCY,
    # not only a speed one. It used to lead with a lookahead scanning forward
    # for the storage domain from EVERY start position, followed by a
    # backtracking `[^\r\n]*`. Quadratic in line length.
    #
    # An audit measured a 2.9 MB minified bundle at 37 s once the long-line
    # windowing repair started running this rule at all. Adding a window budget
    # did NOT fix it: a hostile line containing the domain still cost 60 s,
    # because the cost is per-window work, not window count.
    #
    # ⚠️ SLIGHTLY WIDER THAN BEFORE, in the safe direction. The domain used to
    # have to appear at or after the match start; it now has to appear anywhere
    # in the same window. A scanner erring toward more matches is the correct
    # direction, and the precondition still keeps this from firing on every
    # `AccountKey=` in the world.
    ("azure-storage-account-key", "Azure Storage Account Key",
     re.compile(r"(?i)AccountKey\s*=\s*(?P<secret>[A-Za-z0-9+/]{40,}={0,2})"),
     _S.HIGH, _P.HIGH,
     "Rotate the Azure storage account key; store it in a secret manager and use managed identity where possible."),

    ("gcp-api-key", "Google API Key",
     re.compile(r"\b(?P<secret>AIza[0-9A-Za-z_\-]{35})\b"),
     _S.HIGH, _P.HIGH,
     "Restrict and rotate the key in the Google Cloud console; scope it to specific APIs/referrers."),

    ("gcp-oauth-client-secret", "Google OAuth Client Secret",
     re.compile(r"\b(?P<secret>GOCSPX-[A-Za-z0-9_\-]{20,})\b"),
     _S.HIGH, _P.HIGH,
     "Rotate the OAuth client secret in Google Cloud; store it server-side only."),

    ("google-oauth-refresh-token", "Google OAuth Refresh Token",
     re.compile(r"\b(?P<secret>1//0[A-Za-z0-9_\-]{30,})\b"),
     _S.CRITICAL, _P.HIGH,
     "Revoke the refresh token (it grants long-lived access); rotate the associated OAuth client."),

    ("github-token", "GitHub Personal Access / OAuth Token",
     re.compile(r"\b(?P<secret>gh[posru]_[A-Za-z0-9]{36})\b"),
     _S.CRITICAL, _P.HIGH,
     "Revoke the token in GitHub Developer settings and rotate; use fine-grained, short-lived tokens."),

    ("github-fine-grained-pat", "GitHub Fine-Grained PAT",
     re.compile(r"\b(?P<secret>github_pat_[0-9a-zA-Z_]{82})\b"),
     _S.CRITICAL, _P.HIGH,
     "Revoke the fine-grained PAT in GitHub settings and rotate."),

    ("slack-token", "Slack Token",
     re.compile(r"\b(?P<secret>xox[baprs]-[A-Za-z0-9-]{10,})\b"),
     _S.HIGH, _P.HIGH,
     "Revoke the Slack token in the app's OAuth settings and rotate."),

    ("slack-webhook", "Slack Incoming Webhook URL",
     re.compile(r"(?P<secret>https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"),
     _S.MEDIUM, _P.HIGH,
     "Regenerate the webhook; anyone with the URL can post to the channel."),

    ("stripe-secret-key", "Stripe Secret Key",
     re.compile(r"\b(?P<secret>(?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"),
     _S.CRITICAL, _P.HIGH,
     "Roll the Stripe secret key in the dashboard immediately; it can move money."),

    ("openai-key", "OpenAI API Key",
     re.compile(r"\b(?P<secret>sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b"),
     _S.HIGH, _P.HIGH,
     "Revoke the key in the OpenAI dashboard and rotate; set a spend limit."),

    ("anthropic-key", "Anthropic API Key",
     re.compile(r"\b(?P<secret>sk-ant-[A-Za-z0-9_\-]{24,})\b"),
     _S.HIGH, _P.HIGH,
     "Revoke the key in the Anthropic console and rotate."),

    ("twilio-account-sid-authtoken", "Twilio Auth Token",
     re.compile(r"(?i)twilio[_\-. ]?(?:auth[_\-. ]?token)[\"'\s:=]{1,6}[\"']?(?P<secret>[0-9a-fA-F]{32})[\"']?"),
     _S.HIGH, _P.HIGH,
     "Rotate the Twilio auth token in the console."),

    ("sendgrid-key", "SendGrid API Key",
     re.compile(r"\b(?P<secret>SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"),
     _S.HIGH, _P.HIGH,
     "Delete and recreate the SendGrid API key."),

    ("npm-token", "npm Access Token",
     re.compile(r"\b(?P<secret>npm_[A-Za-z0-9]{36})\b"),
     _S.HIGH, _P.HIGH,
     "Revoke the npm token with `npm token revoke` and rotate."),

    ("jwt", "JSON Web Token",
     re.compile(r"\b(?P<secret>eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
     _S.MEDIUM, _P.MEDIUM,
     "If this JWT carries secrets or is a long-lived credential, rotate the signing key and invalidate it."),
]

# --------------------------------------------------------------------------- #
# Rule specificity -- DERIVED, never hand-listed
# --------------------------------------------------------------------------- #
# Two provider patterns can legitimately match the same token: an Anthropic key
# `sk-ant-...` satisfies `anthropic-key` AND the broader `openai-key` (`sk-` plus
# 20+ token characters). Both findings land on the same line with the same
# redacted snippet, so they collapse to one in interpret.dedup(). Something has
# to decide which survives, and "whichever the list happened to define first" is
# not a decision -- it is how every Anthropic key came to be reported as an
# OpenAI key, with a fix telling the operator to revoke it in the wrong vendor's
# dashboard.
#
# Specificity = the length of the pattern's leading LITERAL prefix. `sk-ant-` (7)
# beats `sk-` (3). It is computed from the regex itself, so a new provider rule
# gets a correct value with nobody remembering to add one -- the failure mode of
# every hand-maintained list in this repo so far.
#
# ⚠️ What this deliberately does NOT do: it does not rank patterns that share no
# literal prefix (an alternation like the AWS one scores 0). That is correct --
# specificity only ever breaks a tie between rules matching the SAME token, and
# it is a tie-break, never a filter. Nothing is dropped on the strength of it.
_PREFIX_STOP = set("[](){}|*+?.^$\\")


def _literal_prefix_len(pattern: str) -> int:
    """Length of the leading literal run of a provider regex, after its wrapper."""
    p = pattern
    for lead in ("(?i)", "\\b", "(?P<secret>", "("):
        while p.startswith(lead):
            p = p[len(lead):]
    n = 0
    for ch in p:
        if ch in _PREFIX_STOP:
            break
        n += 1
    return n


# rule_id -> specificity, derived once at import.
PROVIDER_SPECIFICITY = {
    rule_id: _literal_prefix_len(rx.pattern) for rule_id, _t, rx, _s, _c, _f in PROVIDERS
}


# Connection strings with an embedded password. group 'secret' == the password.
_CONNSTR_PASSWORD = (
    r"(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|"
    r"rediss|ftp|sftp|ldaps?|clickhouse|cockroachdb|mssql|jdbc:[a-z]+)://"
    r"(?P<user>[^:@/\s]*):(?P<secret>[^@/\s]+)"
)
CONNSTR = re.compile(_CONNSTR_PASSWORD + r"@[^\s/\"']+", re.IGNORECASE)
#: For the mask only. The host is not consumed, because in a list without paths it holds
#: the scheme of the next string.
CONNSTR_MASK = re.compile(_CONNSTR_PASSWORD + r"(?=@[^\s/\"'])", re.IGNORECASE)
#: Also for the mask only: the body of a plain private key on one line, with its line breaks
#: written as `\n`. Only key characters: other text after the header must stay in a snippet.
KEY_BODY_MASK = re.compile(r"PRIVATE KEY-----(?P<secret>(?:\\+[nr]|[A-Za-z0-9+/=]){12,})")

# PEM private-key blocks (multi-line).
PEM = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
)

# GCP / service-account JSON private key field.
SA_KEY = re.compile(r"\"private_key\"\s*:\s*\"-----BEGIN")

# Generic keyword assignment: name = "value".
GENERIC = re.compile(
    r"(?i)(?P<name>[A-Za-z0-9_\-.]*(?:password|passwd|pwd|secret|token|api[_\-]?key|"
    r"access[_\-]?key|client[_\-]?secret|auth[_\-]?token|private[_\-]?key|credential|"
    r"session[_\-]?key|encryption[_\-]?key)[A-Za-z0-9_\-.]*)"
    r"[\"']?\s*[:=]\s*"
    r"(?:[\"'](?P<secret>[^\"'\n]{6,})[\"']"
    r"|(?P<secret_bare>[A-Za-z0-9+=_\-]{16,})(?![\w./(]))"
)
# 🔴 THE OLD FORM COULD NOT MATCH A JSON KEY AT ALL, and nobody had noticed.
# It required the name to be followed IMMEDIATELY by `\s*[:=]`, and JSON puts a
# closing quote in between -- so every `{"password": "..."}` in every scanned
# tree was invisible to the generic pass. An audit found it while diagnosing
# something else. It also required the VALUE to be quoted, so an unquoted YAML
# or `.env` value was invisible too.
#
# 🔴 THE FIRST REPAIR OF THE SECOND HALF WAS A FALSE-POSITIVE FLOOD, and the
# self-scan caught it immediately: 32 active findings became 68. Making the
# value's quotes simply optional matched ordinary CODE --
#
#     secrets_n = int(...)          let token = capture.select(...)
#     secret = match.group("secret")   _SECRETS_CORPUS = os.path.join(...)
#
# -- twenty-five of them in this repository alone, nine in one file. The quotes
# were not incidental; they were what kept this pattern out of source code.
#
# ⇒ TWO EXPLICIT BRANCHES instead of one loose one. A QUOTED value keeps the old
# permissive class. An UNQUOTED value must look like a credential and nothing
# else: at least 16 characters of credential alphabet, no dots or parentheses,
# and `(?![\w.(])` refuses a value that continues into an identifier or a call.
# `python_core()` and `match.group(1)` cannot satisfy it; a 24-character token
# in a `.env` or a YAML file can.
#
# ⚠️ Two group names, so the caller must read BOTH -- see `_generic_value`.

# Long base64 blob candidate (for the unwrap check).
#: 🔴 NO WORD BOUNDARIES, AND EACH ONE WAS A SEPARATE BUG.
#:
#: The TRAILING `\b` never captured the `=` padding: `=` is not a word
#: character, so the regex backtracked `={0,2}` to zero to satisfy the boundary.
#: The unwrap then rejected the mis-sized blob, which discarded every base64
#: credential whose plaintext length is not a multiple of three.
#:
#: The LEADING `\b` was worse and survived the first repair. `+` and `/` are not
#: word characters either, so a blob whose first base64 character is one of them
#: had it dropped from the capture -- and everything after decodes BYTE-
#: MISALIGNED into noise. One prepended byte in 0xF8-0xFF produces such a blob.
#: The same boundary also refused to start a match mid-identifier, so
#: `secret_data_<blob>` shifted too.
#:
#: ⚠️ RE-ALIGNING AFTERWARDS CANNOT FIX IT, which is why the capture is what
#: changed. Base64 realigns only in steps of four characters, so recovering the
#: alignment costs the first three plaintext bytes -- and every provider rule
#: this feeds is anchored on a literal PREFIX (`sk-ant-`, `AKIA`, `ghp_`). The
#: repair would throw away exactly the bytes the detector needs.
#:
#: Without the boundaries this matches maximal runs of base64 characters, which
#: is what a blob is. It admits more candidates; none becomes a finding unless
#: it decodes to something a provider rule recognises.
B64BLOB = re.compile(r"(?P<blob>[A-Za-z0-9+/]{40,}={0,2})")

# --------------------------------------------------------------------------- #
# False-positive controls
# --------------------------------------------------------------------------- #

PLACEHOLDER_TOKENS = (
    "xxx", "yyy", "zzz", "example", "sample", "changeme", "change_me", "placeholder",
    "your_", "your-", "yourkey", "yourtoken", "dummy", "redacted", "insert", "todo",
    "fixme", "notreal", "fake", "test_", "testkey", "abcabc", "foobar", "lorem",
    "<", ">", "{{", "}}", "${", "%(", "os.environ", "process.env", "getenv",
    "env[", "secrets.", "vault:", "*****", "......", "0000000", "1234567",
    "aaaaaa", "deadbeef", "n/a", "none", "null", "true", "false",
)

# variable names whose *value* being flagged is usually a false positive
FP_NAME_HINTS = ("public", "example", "sample", "test", "mock", "fixture", "dummy")


# Canonical documentation example tokens: real scanners flag these but they are
# published, non-live values. PRAETOR reports them but marks them filtered.
# (Assembled from parts so this source file itself carries no full token.)
KNOWN_EXAMPLES = {
    "AKIA" + "IOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY",
}

# Known placeholders for the provider rules and the connection-string rule.
# Only a WHOLE value counts. A real password can hold `<`, `%` or a word such
# as "dummy", so a part of a value never makes it a placeholder.
# NAME starts with a letter or `_`. PATH may hold `-` only after the first dot.
# A part after the first dot may be one to three digits. The first part never.
_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_PATH_PART = r"(?:[A-Za-z_][A-Za-z0-9_\-]*|[0-9]{1,3})"
_PATH = _NAME + r"(?:\." + _PATH_PART + r")*"
#: Inside `$(...)` and `{{...}}` the first name may hold `-`.
_NAME_DASH = r"[A-Za-z_][A-Za-z0-9_\-]*"
_PATH_DASH = _NAME_DASH + r"(?:\." + _PATH_PART + r")*"
#: The quoted name of a lookup. It may hold `.` and `-`.
_QUOTED_NAME = r"(?:'[A-Za-z_][A-Za-z0-9_.\-]*'|\"[A-Za-z_][A-Za-z0-9_.\-]*\")"
#: PATH, then an optional lookup of one name. A second argument is a default, so it does not match.
_PATH_LOOKUP = (_PATH + r"(?:\[" + _QUOTED_NAME + r"\]|\(" + _QUOTED_NAME + r"\))?")
_PATH_DASH_LOOKUP = (_PATH_DASH + r"(?:\[" + _QUOTED_NAME + r"\]|\(" + _QUOTED_NAME + r"\))?")
_DIGITS12 = r"[0-9]{1,2}"
_REF_STARTS = "$%{<#"

#: Words that make a `$` name a placeholder. The extra names count only there.
_PLACEHOLDER_WORDS = frozenset((
    "your", "my", "the", "a", "password", "passwd", "pass", "pwd", "secret", "token",
    "key", "api", "access", "user", "username", "db", "database", "here", "change",
    "changeme", "me", "this", "placeholder", "redacted", "dummy", "example", "sample",
    "insert", "replace", "fill", "in", "todo", "notreal", "fake", "xxx",
    "mysql", "postgres", "redis", "mongo", "pw",
))
#: Words of a whole-value placeholder. The extra `$` names stay out, so they
#: do not filter more values than before.
_WORD_VALUE_WORDS = _PLACEHOLDER_WORDS - frozenset((
    "mysql", "postgres", "redis", "mongo", "pw",
))
#: At least one of these must stand in a placeholder of words.
_PLACEHOLDER_MARKS = frozenset((
    "your", "changeme", "change", "placeholder", "redacted", "dummy", "example",
    "sample", "insert", "replace", "fill", "todo", "notreal", "fake", "xxx",
))
#: Alternation of `_PLACEHOLDER_WORDS`, longest first.
_WORD = "(?:" + "|".join(sorted(_PLACEHOLDER_WORDS, key=len, reverse=True)) + ")"

#: One reference. Each form starts with its own characters, so one pass reads them all.
_REFERENCE = re.compile(
    r"\$\{\{ *" + _PATH + r" *\}\}"
    r"|\$\{(?:" + _PATH_LOOKUP + r"|" + _DIGITS12 + r")\}"
    r"|\$\(" + _PATH_DASH_LOOKUP + r"\)"
    r"|\$(?:[A-Z_][A-Z0-9_]*|(?i:" + _WORD + r"(?:_?" + _WORD + r"){0,5})|[0-9])"
    r"(?![A-Za-z0-9_])(?:\[" + _QUOTED_NAME + r"\]|\(" + _QUOTED_NAME + r"\))?"
    r"|%\(" + _PATH_LOOKUP + r"\)s"
    r"|%" + _NAME + r"%"
    r"|%[sd]"
    r"|\{\{ *(?:\.?" + _PATH_DASH_LOOKUP + r"|" + _DIGITS12 + r") *\}\}"
    r"|\{(?:" + _PATH_LOOKUP + r"|" + _DIGITS12 + r")\}"
    r"|#\{" + _PATH_LOOKUP + r"\}"
    r"|<%= *" + _PATH_LOOKUP + r" *%>",
    re.ASCII,
)
_ANGLE_WORDS = re.compile(r"<[A-Za-z _\-]{1,40}>")
_LETTER = re.compile(r"[A-Za-z]")

_WORDS_BY_START: dict = {}
for _word in sorted(_WORD_VALUE_WORDS):
    _WORDS_BY_START.setdefault(_word[0], []).append(_word)
_WORD_TEXT = re.compile(r"[A-Za-z_\- ]+")
_TOKEN_WORD_TEXT = re.compile(r"[A-Za-z_\-]+")
_TOKEN_REPEAT = frozenset("xX*0")

#: The fixed start of each provider token. The rest of the token is judged.
#: openai-key also knows the longer start of anthropic-key, which matches the same token.
_PROVIDER_START = {
    "aws-access-key-id": re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])"),
    "gcp-api-key": re.compile(r"AIza"),
    "gcp-oauth-client-secret": re.compile(r"GOCSPX-"),
    "google-oauth-refresh-token": re.compile(r"1//0"),
    "github-token": re.compile(r"gh[posru]_"),
    "github-fine-grained-pat": re.compile(r"github_pat_"),
    "slack-token": re.compile(r"xox[baprs]-"),
    "slack-webhook": re.compile(r"https://hooks\.slack\.com/services/T"),
    "stripe-secret-key": re.compile(r"(?:sk|rk)_live_"),
    "openai-key": re.compile(r"sk-(?:proj-|ant-)?"),
    "anthropic-key": re.compile(r"sk-ant-"),
    "sendgrid-key": re.compile(r"SG\."),
    "npm-token": re.compile(r"npm_"),
    "jwt": re.compile(r"eyJ"),
}
#: Tokens of several parts: the separators between the parts, each with its fixed start.
_PROVIDER_PARTS = {
    "slack-webhook": ("/B", "/"),
    "sendgrid-key": (".",),
    "jwt": (".eyJ", "."),
}

_PLACEHOLDER_REASON = "the whole value is a placeholder"


def _is_references(value: str) -> bool:
    """True when `value` is one or more references and nothing else."""
    if value[0] not in _REF_STARTS:
        return False
    n = len(value)
    reach = bytearray(n + 1)
    reach[0] = 1
    last = 0
    for at in range(n):
        if at > last:
            return False
        if not reach[at]:
            continue
        m = _REFERENCE.match(value, at)
        if m is None:
            continue
        reach[m.end()] = 1
        last = max(last, m.end())
        # `%s%A%` is `%s` and then `%A%`.
        if value[at] == "%" and value[at + 1] in "sd":
            reach[at + 2] = 1
    return bool(reach[n])


def _is_words(value: str) -> bool:
    """True when `value` is only placeholder words, joined by nothing, `_`, `-` or a space."""
    if not _WORD_TEXT.fullmatch(value):
        return False
    low = value.lower()
    n = len(low)
    # 1: reached without a mark, 2: reached with a mark. Each place is read one time.
    state = bytearray(n + 1)
    state[0] = 1
    for at in range(n):
        here = state[at]
        if not here:
            continue
        for word in _WORDS_BY_START.get(low[at], ()):
            if not low.startswith(word, at):
                continue
            end = at + len(word)
            nxt = 2 if here == 2 or word in _PLACEHOLDER_MARKS else 1
            if nxt > state[end]:
                state[end] = nxt
            if end + 1 < n and low[end] in "_- " and nxt > state[end + 1]:
                state[end + 1] = nxt
    return state[n] == 2


def _is_token_body(body: str) -> bool:
    """The part of a provider token after its fixed start."""
    if len(body) > 1 and body[0] in _TOKEN_REPEAT and body.count(body[0]) == len(body):
        return True
    if not _TOKEN_WORD_TEXT.fullmatch(body):
        return False
    words = re.split(r"[_\-]", body.lower())
    return (all(w in _WORD_VALUE_WORDS for w in words)
            and any(w in _PLACEHOLDER_MARKS for w in words))


def _is_provider_placeholder(value: str, rule_id: str) -> bool:
    start = _PROVIDER_START.get(rule_id)
    m = start.match(value) if start is not None else None
    if m is None:
        return False
    rest = value[m.end():]
    for sep in _PROVIDER_PARTS.get(rule_id, ()):
        part, found, rest = rest.partition(sep)
        if not found or not _is_token_body(part):
            return False
    return _is_token_body(rest)


def placeholder_reason(value: str, rule_id: str = "") -> str:
    """Why the whole `value` is a known placeholder, or "" when it is not."""
    if not value:
        return ""
    if _is_references(value):
        kind = "reference to a variable"
    elif _ANGLE_WORDS.fullmatch(value) and _LETTER.search(value):
        kind = "words in angle brackets"
    elif len(value) > 1 and value.count(value[0]) == len(value):
        kind = "one character repeated"
    elif _is_words(value):
        kind = "placeholder words"
    elif rule_id and _is_provider_placeholder(value, rule_id):
        kind = "token start and a placeholder"
    else:
        return ""
    return f"{_PLACEHOLDER_REASON} ({kind})"


def is_dummy(value: str, rule_id: str = "") -> bool:
    """True for an empty value or a whole value that is a known placeholder."""
    if not value:
        return True
    return bool(placeholder_reason(value, rule_id))


def _password_reason(text: str, m) -> str:
    """The placeholder reason of a connection-string password.

    A password can hold an `@`. Then the captured part is not the whole value.
    """
    reason = placeholder_reason(m.group("secret"))
    if reason:
        end = m.end("secret")
        if _PASSWORD_REST.match(text, end).end() > end:
            return ""
    return reason


def looks_like_placeholder(value: str) -> bool:
    """Broad placeholder check for generic keyword / entropy matches."""
    if not value:
        return True
    low = value.lower()
    for t in PLACEHOLDER_TOKENS:
        if t in low:
            return True
    # all same char, or trivial repetition
    if len(set(value)) <= 3:
        return True
    # obvious env interpolation
    if value.strip().startswith(("$", "%", "{", "<")):
        return True
    return False


#: The start of the description of a finding that the false-positive filter may take.
LOW_ENTROPY_TEXT = "A secret-like value of low entropy"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# shapes that are high-entropy but almost never secrets
GIT_SHA = re.compile(r"^[0-9a-f]{40}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_COLOR = re.compile(r"^#?[0-9a-fA-F]{6}$")
INTEGRITY_HASH = re.compile(r"^(sha256|sha384|sha512|sha1)-")


def is_known_fp_shape(value: str) -> bool:
    v = value.strip()
    return bool(GIT_SHA.match(v) or UUID.match(v) or HEX_COLOR.match(v) or INTEGRITY_HASH.match(v))


#: Shapes worth naming that NO provider rule matches on its own: a PEM block
#: and a GCP service-account JSON envelope are recognised by their structure,
#: not by a token pattern. Everything a provider rule can find is found by
#: running the provider rules, below -- these are the remainder, not a list to
#: grow whenever a new vendor appears.
#: Longest base64 span this will decode. A blob is one regex match on one line,
#: and a line can be megabytes, so the four alignment attempts below need a
#: ceiling. Every real wrapped credential is far under this; a multi-megabyte
#: base64 blob is an embedded asset, not a key.
_B64_MAX_BLOB = 64 * 1024

_B64_STRUCTURAL_MARKERS = {
    "-----BEGIN": "PEM private key",
    "\"type\": \"service_account\"": "GCP service-account JSON",
}


def _b64_unwrap_hit(blob: str) -> str:
    """Return a short reason if a base64 blob decodes to something secret-shaped.

    🔴 THIS FUNCTION USED TO BE A HAND-WRITTEN LIST OF SIX MARKER STRINGS, and
    a breaker audit proved what that cost. It recognised `AKIA`, `xoxb-`,
    `postgres://`, `mongodb`, a PEM header and a GCP envelope -- so every OTHER
    provider PRAETOR can detect in plaintext was invisible once base64-wrapped.
    The audit demonstrated it live with a base64-encoded Anthropic-shaped key:
    zero findings, exit 0, and the capability profile went on to report
    `holds_credentials: none` on a tree that held one.

    ⇒ The repair is not a longer list. It is to ASK THE REAL DETECTOR. The
    decoded text now goes back through the same PROVIDERS table and connection-
    string rule the plaintext path uses, so a provider added tomorrow is covered
    here on the same commit, with nobody remembering to add it -- the failure
    mode of every hand-maintained list in this repository so far.

    ⚠️ ONE LEVEL ONLY. Decoding the result again would follow attacker-chosen
    nesting to an attacker-chosen depth. Double-wrapped content is a stated,
    accepted gap, not an oversight -- the same bound `engine_aisec` places on
    its own decode pass, for the same reason.
    """
    # 🔴 THIS USED TO REJECT ANY BLOB WHOSE LENGTH WAS NOT A MULTIPLE OF FOUR,
    # and that discarded most real blobs before the unwrap ever ran. `B64BLOB`
    # ends with `\b`, and `=` is not a word character, so the trailing `=`
    # padding is never captured -- the regex backtracks `={0,2}` to zero to
    # satisfy the boundary. Every credential whose plaintext length is not a
    # multiple of three therefore arrived here mis-sized and was dropped.
    #
    # Found by a test written for a DIFFERENT fix: the marker-list repair below
    # looked correct and was still returning nothing, because this check ran
    # first. Restore the padding instead of rejecting the input.
    # 🔴 THE TRAILING `\b` WAS FIXED AND THE LEADING ONE WAS LEFT, so this was
    # still wrong for a whole class of payloads. `B64BLOB` opens with `\b` too,
    # and `+` and `/` are not word characters -- so a blob whose first base64
    # character is one of them has that character dropped from the capture, and
    # everything after it decodes BYTE-MISALIGNED into noise. One prepended byte
    # in the range 0xF8-0xFF is enough to produce a leading `+` or `/`. The same
    # shift happens when the blob is glued to an identifier
    # (`secret_data_<blob>`), where the greedy match starts at the identifier.
    #
    # ⇒ Try every alignment. The capture may have lost 0-3 leading characters,
    # so decode the blob four ways and take the first that yields something
    # secret-shaped. Four decodes of one bounded span is not a cost worth
    # trading recall for.
    if len(blob) > _B64_MAX_BLOB:
        return ""
    # Restore padding the regex may not have captured rather than rejecting the
    # input for its length. See B64BLOB's own comment for why the boundaries
    # that caused this are gone.
    padded = blob + "=" * (-len(blob) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True).decode("utf-8", "replace")
    except Exception:
        return ""

    for marker, reason in _B64_STRUCTURAL_MARKERS.items():
        if marker in decoded:
            return reason

    # Ask the detector, do not re-describe it.
    for rule_id, title, rx, _sev, _conf, _fix in PROVIDERS:
        for m in rx.finditer(decoded):
            if not is_dummy(m.group("secret"), rule_id):
                return title
    for m in CONNSTR.finditer(decoded):
        if not _password_reason(decoded, m):
            return "database connection string"
    return ""


# --------------------------------------------------------------------------- #
# Path-context confidence hints
# --------------------------------------------------------------------------- #

#: Above this length a line stops getting the unanchored passes (generic
#: keyword assignment, standalone entropy, base64 unwrap). The anchored
#: provider rules still read the whole line -- see the comment at the scan loop.
_LINE_CAP = 4000

#: A cheap substring that MUST be present before an expensive provider regex is
#: run at all.
#:
#: 🔴 THIS EXISTS BECAUSE THE WINDOWING REPAIR WAS A 250x SLOWDOWN. An audit
#: measured one 2.9 MB minified bundle: 0.147 s before, 37 s after. Profiling
#: one 4000-character window put 43 ms of its ~45 ms in
#: `azure-storage-account-key`, whose leading lookahead for the storage domain
#: scans forward from EVERY start position -- quadratic per window,
#: and the repair now runs it once per window instead of never.
#:
#: The secrets walk prunes only `.git`/`.hg`/`.svn`, so it enters `dist/`,
#: `build/` and `node_modules/`, which is exactly where minified bundles live,
#: and nothing in this engine has a time budget.
#:
#: 🔴 THIS IS NOW LOAD-BEARING FOR CORRECTNESS, NOT ONLY FOR SPEED. The azure
#: pattern no longer carries the domain requirement itself -- see the comment on
#: that rule. Delete an entry here and the rule fires on every `AccountKey=` in
#: the tree; delete the check and the same thing happens. It is applied on EVERY
#: line, not only long ones, for exactly that reason.
_PROVIDER_LINE_PRECONDITION = {
    "azure-storage-account-key": "core.windows.net",
}

#: How much of a line is shown before its first secret. A match can sit three megabytes in.
_SNIPPET_CONTEXT = 160

#: A secrets finding on a line longer than this names the column of its secret.
_COLUMN_LINE = 1000


#: A captured value containing any of these is a CODE FRAGMENT, not a credential.
#:
#: 🔴 THE SELF-SCAN FOUND THIS, TWICE OVER. Allowing the name's closing quote
#: (the fix that made JSON keys matchable) also let a Python dict literal match:
#:
#:     "aws-secret-access-key": 'aws_secret_access_key = "' + "Qr7Tz" + ...
#:
#: captured the value `aws_secret_access_key = `.
#:
#: 🔴 THE SET WAS FIVE CHARACTERS AND THREE OF THEM COST RECALL FOR NOTHING.
#: `/`, backslash and `=` were added on the reasoning that a credential holds no
#: path separator. That is false: base64 uses `/` and `=`, and a Windows account
#: name carries a backslash. Measured, all three real shapes were dropped --
#:
#:     a db_password holding base64 that contains a slash      -> missed
#:     a client_secret holding base64 with `=` padding          -> missed
#:     a password holding a Windows DOMAIN + backslash + account -> missed
#:
#: (Described rather than quoted. Written out, those three lines are themselves
#: findings in PRAETOR's own self-scan -- this file documenting its own rule is
#: exactly the "writing about a detector adds noise to that detector" case
#: CLAUDE.md names. The literal shapes live in
#: tests/test_decoding_and_generic_gaps.py, assembled from parts.)
#:
#: -- while suppressing ZERO false positives. Space alone catches both cases that
#: motivated the set, and the `ripsecrets: generated/vendored` one is caught even
#: with this tuple EMPTY: the bare branch's own `(?![\w./(])` lookahead already
#: excluded it. The justification previously written here for `/` was wrong about
#: which mechanism was doing the work.
#:
#: What remains is what a credential genuinely never contains: whitespace.
#:
#: ⚠️ In practice this only narrows the QUOTED branch -- `secret_bare`'s alphabet
#: cannot contain whitespace at all. Applied to both anyway, so a future widening
#: of either branch inherits the check rather than needing to remember it.
_GENERIC_CODE_FRAGMENT_CHARS = (" ", "	")


def _generic_value(m) -> str:
    """The matched value, from whichever GENERIC branch fired.

    ⚠️ BOTH GROUPS MUST BE READ. Python forbids two groups with one name, so the
    quoted and unquoted branches carry different names, and a caller that reads
    only `secret` silently drops every unquoted match. This exists so that is
    one function rather than one thing to remember at each call site.
    """
    value = m.group("secret") or m.group("secret_bare") or ""
    if any(ch in value for ch in _GENERIC_CODE_FRAGMENT_CHARS):
        return ""
    return value


def _line_snippet(line: str, starts: list, values: list) -> str:
    """The line up to its first secret, then eight stars. Nothing after that shows.

    A pattern finds where a password starts. It cannot know where one ends: at a quote, a
    `!` or an `@` it can go on. So the end is not looked for.
    """
    first = min(starts)
    lo = max(0, first - _SNIPPET_CONTEXT)
    for value in set(values):       # it can stand once more, without its label, before that
        at = line.find(value, max(0, lo - len(value) + 1), first + len(value) - 1)
        if at >= 0:
            first = min(first, at)
    head = ""
    if first > lo:
        # On a long line not each rule ran, so each long run in front of the secret is masked.
        head = mask_runs(line, lo, first) if len(line) > _LINE_CAP else line[lo:first]
        # A cut can free a key that was glued to other letters.
        head = redact_finding_snippet(head).lstrip().rstrip("*")
    return ("..." if lo else "") + head + "*" * 8


def _path_is_lockfile(relpath: str) -> bool:
    low = relpath.lower()
    return low.endswith((".lock", "-lock.json", "lock.json", ".sum")) or "lock" in low.split("/")[-1]


def _path_is_test_or_example(relpath: str) -> bool:
    low = relpath.lower()
    return any(seg in low for seg in ("/test", "test/", "/tests", "tests/", "fixture", "example", "sample", "mock", "__mocks__", "spec/"))


def _set_line_keys(findings: list, values: list) -> None:
    """Equal secrets of one line get one key, and different ones get different keys.

    The key is in the report. So it holds the place of the secret among those of the line,
    and no hash of it: with a hash, a reader of the report can test guesses of a password.
    They all show the same text, so the fingerprint holds the place among the same rule too:
    a second password on a known line is new for a tool that compares two reports.
    """
    places: dict = {}
    of_rule: dict = {}
    pairs = list(zip(findings, values))
    # Placeholders take the last places, so they do not move the key of a real secret.
    pairs.sort(key=lambda pair: pair[0].filter_reason.startswith(_PLACEHOLDER_REASON))
    for finding, value in pairs:
        place = places.setdefault(value, len(places))
        same_rule = of_rule.setdefault(finding.rule_id, {})
        finding.compute_fingerprint(same_rule.setdefault(value, len(same_rule)))
        basis = f"{file_identity(finding.file)}|{finding.line}|secret|{place}"
        finding.dedup_key = hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]


def _add_line_secret(findings: list, values: list, finding: Finding, raw_secret: str,
                     starts: list = None, start: int = 0) -> None:
    """Keep the raw value beside its finding until the whole line is done."""
    finding.end_line = finding.line
    findings.append(finding)
    values.append(raw_secret)
    if starts is not None:
        starts.append(start)


def _name_column(finding: Finding, line_len: int, start: int) -> None:
    """On a line of more than 1000 characters, name the column of this secret.

    interpret.py reads the START of a description, so the column is added only
    at the end. Coverage findings do not use this. `line_len` is the length of
    the line; a trailing `\\r` is not counted, as in split_lines.
    """
    if finding.category == "COVERAGE" or line_len <= _COLUMN_LINE:
        return
    finding.description = (finding.description or "") + f" Column {start + 1} of the line."


def _line_at(text: str, offset: int) -> tuple:
    """Start, stop and length of the line that holds `offset`.

    `stop` is the index of the newline, or the end of the text. Length does not
    count a trailing `\\r`, as in split_lines. The line itself is not copied.
    """
    line_start = text.rfind("\n", 0, offset) + 1
    line_stop = text.find("\n", offset)
    if line_stop < 0:
        line_stop = len(text)
    line_end = line_stop
    if line_end > line_start and text[line_end - 1] == "\r":
        line_end -= 1
    return line_start, line_stop, line_end - line_start


def _find_literal(text: str, needle: str, start: int) -> int:
    """Index of `needle` at or after `start`, or -1."""
    return text.find(needle, start)


def _forward_mark(text: str, needle: str, after: int,
                  last_at: int, last_line: int, counted_to: int,
                  line_no: int, none: bool):
    """Line of the next `needle` after `after`, or 0.

    Search only when the last mark found lies before the end of this match.
    A miss is remembered so later matches do not scan the rest of the file
    again. Line numbers count onward from the last mark, as the BEGIN loops do.
    """
    if none:
        return 0, last_at, last_line, counted_to, line_no, True
    if last_at >= after:
        return last_line, last_at, last_line, counted_to, line_no, False
    found = _find_literal(text, needle, after)
    if found < 0:
        return 0, last_at, last_line, counted_to, line_no, True
    line_no += text.count("\n", counted_to, found)
    return line_no, found, line_no, found, line_no, False


# --------------------------------------------------------------------------- #
# Engine entry
# --------------------------------------------------------------------------- #

def _number_second_reading(first: list, second: list) -> None:
    """Continue the fingerprint numbers of the first reading in the second."""
    for rule_id in ("private-key-pem", "gcp-service-account-key"):
        nth = sum(1 for f in first if f.rule_id == rule_id)
        for finding in second:
            if finding.rule_id == rule_id:
                finding.compute_fingerprint(nth)
                nth += 1
    taken: dict = {}
    for finding in first:
        if finding.fingerprint:
            taken.setdefault((finding.rule_id, finding.line), set()).add(finding.fingerprint)
    moved: dict = {}
    for finding in second:
        key = (finding.rule_id, finding.line)
        used = taken.get(key)
        if not used or not finding.fingerprint:
            continue
        old = (key, finding.fingerprint)
        if old in moved:
            finding.fingerprint = moved[old]
            continue
        if finding.fingerprint not in used:
            used.add(finding.fingerprint)
            continue
        nth = len(used)
        finding.compute_fingerprint(nth)
        while finding.fingerprint in used:
            nth += 1
            finding.compute_fingerprint(nth)
        used.add(finding.fingerprint)
        moved[old] = finding.fingerprint


def _scan_secrets_text(text, rel) -> list:
    findings: list = []
    lines = split_lines(text)

    # ---- multi-line: PEM private keys ----
    pem_nth = 0
    pem_line_start = -1
    pem_line_stop = -1
    pem_line_len = 0
    pem_line_no = 1
    pem_counted_to = 0
    pem_end_at = -1
    pem_end_line = 0
    pem_end_counted_to = 0
    pem_end_line_no = 1
    pem_end_none = False
    pem_end_mark = "-----" + "END"
    for m in PEM.finditer(text):
        pos = m.start()
        if pos >= pem_line_stop:
            pem_line_start, pem_line_stop, pem_line_len = _line_at(text, pos)
            pem_line_no += text.count("\n", pem_counted_to, pos)
            pem_counted_to = pos
        line_no = pem_line_no
        end_no, pem_end_at, pem_end_line, pem_end_counted_to, pem_end_line_no, pem_end_none = (
            _forward_mark(text, pem_end_mark, m.end(), pem_end_at, pem_end_line,
                          pem_end_counted_to, pem_end_line_no, pem_end_none)
        )
        finding = Finding(
            engine="secrets", rule_id="private-key-pem",
            title="Private key (PEM block) committed to source",
            severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            file=rel, line=line_no, end_line=end_no, category="SECRET",
            description="A PEM-encoded private key block is embedded in this file. Private keys must never live in a repository.",
            snippet="-----BEGIN ... PRIVATE KEY----- (redacted)",
            fix="Remove the key, rotate it, and load it from a secret store or key-management service.",
            cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
        )
        # The first block keeps the fingerprint interpret.py would compute.
        # Each later block of this rule in this file gets its own nth.
        finding.compute_fingerprint(pem_nth)
        pem_nth += 1
        _name_column(finding, pem_line_len, pos - pem_line_start)
        findings.append(finding)

    sa_nth = 0
    sa_line_start = -1
    sa_line_stop = -1
    sa_line_len = 0
    sa_line_no = 1
    sa_counted_to = 0
    sa_end_at = -1
    sa_end_line = 0
    sa_end_counted_to = 0
    sa_end_line_no = 1
    sa_end_none = False
    for m in SA_KEY.finditer(text):
        pos = m.start()
        if pos >= sa_line_stop:
            sa_line_start, sa_line_stop, sa_line_len = _line_at(text, pos)
            sa_line_no += text.count("\n", sa_counted_to, pos)
            sa_counted_to = pos
        line_no = sa_line_no
        end_no, sa_end_at, sa_end_line, sa_end_counted_to, sa_end_line_no, sa_end_none = (
            _forward_mark(text, '"', m.end(), sa_end_at, sa_end_line,
                          sa_end_counted_to, sa_end_line_no, sa_end_none)
        )
        finding = Finding(
            engine="secrets", rule_id="gcp-service-account-key",
            title="GCP service-account private key in JSON",
            severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            file=rel, line=line_no, end_line=end_no, category="SECRET",
            description="A Google Cloud service-account JSON key with an embedded private_key was found.",
            snippet='"private_key": "-----BEGIN ... (redacted)',
            fix="Delete and rotate the service-account key; use workload identity / ADC instead of key files.",
            cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
        )
        finding.compute_fingerprint(sa_nth)
        sa_nth += 1
        _name_column(finding, sa_line_len, pos - sa_line_start)
        findings.append(finding)

    # ---- per-line scanning ----
    skipped = 0
    for i, line in enumerate(lines, start=1):
        line_findings: list = []
        line_secrets: list = []
        line_starts: list = []
        line_ats: list = []

        # 🔴 A LONG LINE USED TO SKIP EVERY CHECK, AND THAT WAS AN EVASION.
        # A breaker audit padded one line past the cap and PRAETOR exited 0
        # on a tree holding a live-shaped AWS key -- the only trace was an
        # INFO coverage note, which gates nothing.
        #
        # The cap itself is not the mistake: minified assets really are
        # megabytes of high-entropy text, and running the ENTROPY and
        # GENERIC passes over them floods the report with noise, which is a
        # different way to hide a real finding.
        #
        # ⇒ The two passes are separated instead of the line being dropped.
        # The ANCHORED, high-signal rules (provider patterns and connection
        # strings) read the WHOLE line, so padding cannot hide a credential
        # they can recognise. The noisy, unanchored passes stay capped, and
        # the coverage note below says exactly which of the two ran.
        #
        # 🔴 THE FIRST REPAIR SCANNED OVERLAPPING WINDOWS AND WAS WRONG TWICE.
        # It cost 39.8 s on one 2.9 MB minified bundle, which was a quadratic
        # provider pattern being run once per window rather than never -- now
        # fixed at the pattern (see `_PROVIDER_LINE_PRECONDITION`). And a
        # fixed 512-character overlap cannot hold `CONNSTR`, whose password
        # group is unbounded: an audit positioned a 532-character match to
        # straddle every boundary and it escaped, while the coverage note
        # still claimed the anchored rules had run.
        #
        # With the quadratic pattern gone, a whole-line pass measures the
        # SAME as the windowed one (0.79 s on that bundle) and has no
        # boundary to straddle. The windows existed only to bound a cost that
        # no longer exists.
        long_line = len(line) > _LINE_CAP
        if long_line:
            skipped += 1

        for seg in (line,):
            seg_low = seg.lower()
            # provider patterns
            for rule_id, title, rx, sev, conf, fix in PROVIDERS:
                # See _PROVIDER_LINE_PRECONDITION. This is not an
                # optimisation: the azure pattern no longer carries its own
                # domain requirement, so this check IS that requirement.
                # Applied on every line, short or long, for that reason.
                need = _PROVIDER_LINE_PRECONDITION.get(rule_id)
                if need is not None and need not in seg_low:
                    continue
                for m in rx.finditer(seg):
                    secret = m.group("secret")
                    if not secret:
                        continue
                    c = conf
                    if _path_is_test_or_example(rel):
                        c = Confidence.MEDIUM if conf == Confidence.HIGH else Confidence.LOW
                    f = Finding(
                        engine="secrets", rule_id=rule_id, title=title,
                        severity=sev, confidence=c, file=rel, line=i, category="SECRET",
                        specificity=PROVIDER_SPECIFICITY.get(rule_id, 0),
                        description=f"Hard-coded credential detected: {title}.",
                        snippet="",
                        fix=fix, cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
                    )
                    if secret in KNOWN_EXAMPLES:
                        f.filtered = True
                        f.filter_reason = "well-known published documentation example token (not a live credential)"
                    else:
                        why = placeholder_reason(secret, rule_id)
                        if why:
                            f.filtered = True
                            f.filter_reason = why
                    _add_line_secret(line_findings, line_secrets, f, secret,
                                     line_ats, m.start("secret"))
                    line_starts.append(m.start("secret"))
            # connection strings w/ embedded password
            for m in CONNSTR.finditer(seg):
                pw = m.group("secret")
                if not pw:
                    continue
                f = Finding(
                    engine="secrets", rule_id="db-connection-string-password",
                    title="Database connection string with embedded password",
                    severity=Severity.HIGH, confidence=Confidence.HIGH,
                    file=rel, line=i, category="SECRET",
                    description=f"A {m.group('scheme')} connection string embeds a password in plaintext.",
                    snippet="",
                    fix="Move the credential to an environment variable / secret manager and reference it; rotate the exposed password.",
                    cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
                )
                why = _password_reason(seg, m)
                if why:
                    f.filtered = True
                    f.filter_reason = why
                _add_line_secret(line_findings, line_secrets, f, pw, line_ats, m.start("secret"))
                line_starts.append(m.start("secret"))

        def finish():
            """All findings of a line show the same text."""
            spans = credential_spans(line, () if long_line else line_secrets)
            snippet = _line_snippet(line, line_starts + [s for s, _ in spans[:1]], line_secrets)
            for finding in line_findings:
                finding.snippet = snippet
            _set_line_keys(line_findings, line_secrets)
            for finding, at in zip(line_findings, line_ats):
                _name_column(finding, len(line), at)
            findings.extend(line_findings)

        if long_line:
            # The unanchored passes below stay capped. Emit what the
            # anchored passes found and move on.
            if line_findings:
                finish()
            continue

        # generic keyword assignment (+ entropy gate)
        named = None        # the line's credential spans: once, not for each match
        for m in GENERIC.finditer(line):
            name = m.group("name")
            value = _generic_value(m)
            if looks_like_placeholder(value) or is_known_fp_shape(value):
                continue
            if any(h in name.lower() for h in FP_NAME_HINTS):
                continue
            ent = shannon_entropy(value)
            # require either meaningful entropy or a clearly secret-y name+length
            if ent < 3.0 and len(value) < 16:
                continue
            conf = Confidence.MEDIUM if ent >= 3.5 else Confidence.LOW
            # The "name" can be the end of another credential on this line.
            if named is None:
                named = credential_spans(line)
            name = mask_spans(line, named, *m.span("name"))
            _add_line_secret(line_findings, line_secrets, Finding(
                engine="secrets", rule_id="hardcoded-secret-assignment",
                title=f"Possible hard-coded secret assigned to `{name}`",
                severity=Severity.MEDIUM, confidence=conf,
                file=rel, line=i, category="SECRET",
                # No number: it is measured from the value. interpret.py reads the first words.
                description=(LOW_ENTROPY_TEXT if ent < 2.95 else "A secret-like value")
                            + f" is assigned to `{name}`.",
                snippet="",
                fix="If this is a real credential, rotate it and load it from configuration/secret storage.",
                cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
            ), value, line_ats,
               m.start("secret") if m.group("secret") is not None else m.start("secret_bare"))

        # base64-wrapped secret unwrap
        for m in B64BLOB.finditer(line):
            blob = m.group("blob")
            reason = _b64_unwrap_hit(blob)
            if reason:
                _add_line_secret(line_findings, line_secrets, Finding(
                    engine="secrets", rule_id="base64-wrapped-secret",
                    title=f"Base64-wrapped secret ({reason})",
                    severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                    file=rel, line=i, category="SECRET",
                    description=f"A base64 blob decodes to a {reason}; encoding does not protect it.",
                    snippet="",
                    fix="Remove and rotate the underlying credential; base64 is encoding, not encryption.",
                    cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
                ), blob, line_ats, m.start("blob"))

        # standalone high-entropy token in a lockfile-free context (LOW confidence)
        if not _path_is_lockfile(rel):
            # A filtered placeholder on the line hides nothing.
            caught = any(not f.filter_reason.startswith(_PLACEHOLDER_REASON)
                         for f in line_findings)
            for m in re.finditer(r"[\"'`]([A-Za-z0-9+/=_\-]{24,})[\"'`]", line):
                tok = m.group(1)
                if looks_like_placeholder(tok) or is_known_fp_shape(tok):
                    continue
                ent = shannon_entropy(tok)
                if ent >= 4.3 and len(tok) >= 32:
                    # avoid double-reporting something a provider already caught on this line
                    if caught:
                        continue
                    caught = True
                    _add_line_secret(line_findings, line_secrets, Finding(
                        engine="secrets", rule_id="high-entropy-string",
                        title="High-entropy string (possible secret)",
                        severity=Severity.LOW, confidence=Confidence.LOW,
                        file=rel, line=i, category="SECRET",
                        description="A long string of high entropy may be a secret.",
                        snippet="",
                        fix="Confirm whether this is a credential; if so, rotate and externalize it.",
                        cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
                    ), tok, line_ats, m.start(1))
        if line_findings:
            finish()
    if skipped:
        findings.append(Finding(
            engine="secrets", rule_id="secrets-long-line-skip",
            title="Secret-scanning coverage limited by long line",
            severity=Severity.INFO, confidence=Confidence.HIGH,
            file=rel, line=1, category="COVERAGE",
            description=(
                f"{skipped} line(s) exceeded the {_LINE_CAP}-character cap. The anchored "
                "provider and connection-string rules DID read the whole of them. "
                "The unanchored passes -- generic keyword assignment, standalone "
                "entropy, and base64 unwrapping -- did not, because they produce noise on "
                "minified assets rather than signal."

            ),
            snippet=f"long_lines={skipped}; cap={_LINE_CAP}; anchored_rules=ran; unanchored_rules=skipped",
            fix="Split oversized lines before scanning to restore full secret-detection coverage.",
            cwe=CWE_SECRET, owasp=OWASP_SECRET, references=REF_SECRET,
        ))
    return findings


def scan(scan_files, read_text) -> list:
    findings: list = []
    for sf in scan_files:
        text = read_text(sf.abspath)
        if not text:
            continue
        first = _scan_secrets_text(text, sf.relpath)
        extra = reading_without_nuls(text)
        if extra != text:
            second = drop_second_reading(first, _scan_secrets_text(extra, sf.relpath))
            _number_second_reading(first, second)
            first.extend(second)
        findings.extend(first)
    return findings
