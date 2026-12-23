"""
THE ERROR TEXT OF A TOOL CAN QUOTE THE TARGET, AND IT GOES INTO THE REPORT.

One helper decides what shows. On a line of more than 1000 characters a password is not
recognised, so nothing of such a line shows.
"""
import json
import subprocess

import pytest

import core
import engine_sast
import engine_sca

_PW = "Zq7vX4k9"
_SAID = "bad line: DB=postgres" + "://app:" + _PW + "@db/x"


class _Tools:
    def find(self, _name):
        return "/usr/bin/tool"

    def workdir(self):
        import tempfile
        return tempfile.TemporaryDirectory()

    def refuses(self, _path):
        return False


def _pip_audit(folder, tools):
    (folder / "requirements.txt").write_text("a==1\n", encoding="utf-8")
    return engine_sca._run_pip_audit([str(folder / "requirements.txt")], str(folder), tools)["detail"]


def _npm(folder, tools):
    (folder / "package-lock.json").write_text('{"name": "a", "lockfileVersion": 3, "packages": {}}',
                                              encoding="utf-8")
    return engine_sca._run_npm_audit([str(folder / "package-lock.json")], str(folder), tools)["detail"]


@pytest.mark.parametrize("ask, before", [
    (lambda folder, tools: engine_sast._probe_semgrep(["semgrep"], tools=tools)[1], ""),
    (lambda folder, tools: engine_sast._docker_daemon_ready("docker", tools=tools)[1], ""),
    (_pip_audit, ""),
    (_npm, ""),
    (lambda folder, tools: engine_sca._run_osv(str(folder), tools=tools)["detail"],
     "flag provided but not defined: -no-call-analysis "),
], ids=["semgrep", "docker", "pip-audit", "npm", "osv-scanner"])
@pytest.mark.parametrize("long", [False, True])
def test_a_password_in_the_error_text_does_not_show(tmp_path, monkeypatch, ask, before, long):
    text = before + _SAID + " y" * 500 * long

    def run_tool(cmd, **_kw):
        npm = "audit" in cmd and any("npm" in str(part) or part == "--package-lock-only" for part in cmd)
        out = json.dumps({"error": {"summary": text}}) if npm else ""
        return subprocess.CompletedProcess(cmd, 127 if before else 3, out, text)

    monkeypatch.setattr(core, "run_tool", run_tool)
    detail = ask(tmp_path, _Tools())
    assert _PW not in detail, detail
    assert ("too long to show safely" if long else "://app:********@db/x") in detail, detail
