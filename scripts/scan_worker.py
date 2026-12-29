#!/usr/bin/env python3
"""Scan one file for the secrets or aisec engine. Started only by PRAETOR.

The parent starts this file with isolated mode and a trusted folder. The first
statements put that folder on the import path. Nothing of the scan target is
imported.
"""
import sys

if len(sys.argv) != 2:
    sys.exit(1)
_FOLDER = sys.argv[1]
sys.path.append(_FOLDER)
for _entry in list(sys.path):
    if _entry in ("", "."):
        sys.path.remove(_entry)

import hashlib  # noqa: E402
import json     # noqa: E402
import os       # noqa: E402
from dataclasses import fields  # noqa: E402

import core            # noqa: E402
import engine_aisec    # noqa: E402
import engine_secrets  # noqa: E402


def _from_folder(mod):
    path = getattr(mod, "__file__", None)
    if not path:
        return False
    return os.path.dirname(os.path.realpath(path)) == os.path.realpath(_FOLDER)


if not all(_from_folder(mod) for mod in (core, engine_secrets, engine_aisec)):
    sys.exit(1)

_ENGINES = {
    "secrets": engine_secrets,
    "aisec": engine_aisec,
}

_OK_KEYS = ("n", "engine", "abs", "rel", "max_bytes")


def _digest(text):
    if not text:
        return ""
    if isinstance(text, core.FileText):
        return core.file_text_digest(text)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _finding_out(finding):
    out = {}
    for field in fields(finding):
        value = getattr(finding, field.name)
        if field.name in ("severity", "confidence"):
            value = value.name
        elif isinstance(value, list):
            value = list(value)
        out[field.name] = value
    return out


def _answer(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def _handle(job):
    n = job["n"]
    engine_name = job["engine"]
    path = job["abs"]
    rel = job["rel"]
    max_bytes = job["max_bytes"]
    try:
        text = core.read_text(path, max_bytes)
    except Exception as exc:  # noqa -- the parent records the same read error
        return {"n": n, "ok": False, "read_error": [type(exc).__name__, str(exc)]}
    try:
        def reader(_path):
            return text

        findings = []
        if text:
            engine = _ENGINES[engine_name]
            findings = engine.scan(
                [core.ScanFile(path, rel, 0)], reader)
        return {
            "n": n,
            "ok": True,
            "digest": _digest(text),
            "findings": [_finding_out(f) for f in findings],
        }
    except Exception as exc:  # noqa -- the parent fails the engine with this text
        return {"n": n, "ok": False, "engine_error": str(exc)}


def main():
    for line in sys.stdin:
        if not line.strip():
            continue
        job = json.loads(line)
        if (not isinstance(job, dict)
                or tuple(job) != _OK_KEYS
                or type(job["n"]) is not int
                or job["engine"] not in _ENGINES
                or type(job["abs"]) is not str
                or type(job["rel"]) is not str
                or type(job["max_bytes"]) is not int):
            sys.exit(1)
        _answer(_handle(job))


if __name__ == "__main__":
    main()
