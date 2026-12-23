#!/usr/bin/env python3
"""
END-TO-END CHECK AGAINST A REAL SEMGREP. Run by CI; not collected by pytest.

🔴 WHY THIS FILE EXISTS.

`scripts/engine_sast.py` pins `--x-ignore-semgrepignore-files`, which is what
stops a `.semgrepignore` committed to a scanned repository from switching the
entire SAST engine off. Measured on real semgrep 1.172.0, on a tree with one
`os.system` concat finding:

    control                            -> [ran] 1 finding,  exit 1
    + .semgrepignore containing "*"    -> [ran] 0 findings, exit 0

That flag is `--x-` prefixed: **explicitly experimental, and not a stable
contract.** An independent audit found that nothing anywhere ran a real semgrep
against it — every SAST test in `tests/` monkeypatches `core.run_tool`, and the
main CI workflow deliberately installs no tools. So the engine's central scope
guarantee was pinned to an unstable flag with **zero automated detection**, and
the first sign of a rename would have been users' scans changing behaviour.

⚠️ **This is deliberately NOT a pytest module.** `tests/precommit.sh` fails on any
skipped test, on the rule that a skipped test is indistinguishable from a passing
one — so a `pytest.importorskip`-style guard here would either break the local
gate on every machine without semgrep, or teach the gate to tolerate skips. A
standalone script that CI runs explicitly avoids both.

Exit 0 = the guarantee holds against the installed semgrep. Non-zero = it does
not, with the reason on stdout.
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PRAETOR = os.path.join(HERE, "..", "scripts", "praetor.py")
RULES = os.path.join(HERE, "..", "rules", "semgrep-praetor.yaml")

# Assembled from fragments so this file does not itself trip the engine it
# exercises -- the repo rule is "fix the fixture, not the rules".
_VULN = (
    "import os" + chr(10)
    + "def handler(evt):" + chr(10)
    + "    " + "os." + "system(" + '"ls " + evt["p"]' + ")" + chr(10)
)
_VULN_NOSEM = _VULN.replace(")" + chr(10), ")  # nosemgrep" + chr(10))

failures = []


def run_praetor(target, *extra, registry=False):
    cmd = [sys.executable, PRAETOR, target, "--engines", "sast",
           *([] if registry else ["--no-registry"]), "--format", "json", "--quiet", *extra]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return p


def check(name, ok, detail=""):
    print(("  PASS  " if ok else "  FAIL  ") + name + (("  -- " + detail) if detail else ""))
    if not ok:
        failures.append(name)


def main():
    print("== live semgrep check ==")
    ver = subprocess.run(["semgrep", "--version"], capture_output=True, text=True,
                         encoding="utf-8", errors="replace")
    print("  semgrep: " + (ver.stdout or ver.stderr or "?").strip())

    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "src")
        os.makedirs(src)
        with open(os.path.join(src, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(_VULN)
        out = os.path.join(td, "out")

        # 1. ARMING. Without this, every assertion below is vacuous: "0 findings"
        #    would prove nothing if the rule never matched in the first place.
        p = run_praetor(src, "--out", out)
        with open(os.path.join(out, "praetor-report.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        n = len(data.get("findings", []))
        check("control finds the planted vulnerability", n >= 1,
              "got %d findings, rc=%d" % (n, p.returncode))
        if n < 1:
            print("  (arming failed -- refusing to report the rest as meaningful)")
            # 🔴 PRINT THE MARKER BEFORE RETURNING. The CI step greps for
            # "LIVE CHECK FAILURES" as a second belt, precisely because this box
            # loses exit codes. Returning here without printing it made BOTH
            # halves of that gate silent on the ARMING path -- the worst case,
            # since a failed arming means the planted vulnerability was not found
            # and every check below is meaningless. Found by an independent
            # reviewer; the fifth recorded instance in this repo of a check that
            # reports where it was believed to gate.
            print("== LIVE CHECK FAILURES: " + ", ".join(failures) + " ==")
            return 1

        # 2. THE GUARANTEE. A file the scanned tree controls must not silence it.
        with open(os.path.join(src, ".semgrepignore"), "w", encoding="utf-8") as fh:
            fh.write("*" + chr(10))
        out2 = os.path.join(td, "out2")
        p2 = run_praetor(src, "--out", out2)
        with open(os.path.join(out2, "praetor-report.json"), encoding="utf-8") as fh:
            data2 = json.load(fh)
        n2 = len(data2.get("findings", []))
        check("a .semgrepignore in the target does not silence SAST", n2 >= 1,
              "got %d findings, rc=%d" % (n2, p2.returncode))

        # 3. DEFAULT. A real finding carrying an inline nosemgrep marker must
        # stay ACTIVE unless the operator asked to honour markers. This is
        # deliberately armed by the preceding control; an empty result here
        # is otherwise vacuous.
        with open(os.path.join(src, "app.py"), "w", encoding="utf-8") as fh:
            fh.write(_VULN_NOSEM)
        out_default = os.path.join(td, "out_default")
        p_default = run_praetor(src, "--out", out_default)
        with open(os.path.join(out_default, "praetor-report.json"), encoding="utf-8") as fh:
            data_default = json.load(fh)
        active_default = data_default.get("findings", [])
        check("default mode keeps a nosemgrep finding active",
              len(active_default) >= 1,
              "findings=%d filtered=%d rc=%d" %
              (len(active_default), len(data_default.get("filtered", [])),
               p_default.returncode))

        # 4. HONOURED. The same marked finding must move to the filtered
        # bucket with its reason, never vanish from both active and filtered
        # output.
        out3 = os.path.join(td, "out3")
        p3 = run_praetor(src, "--out", out3, "--honor-inline-ignores")
        with open(os.path.join(out3, "praetor-report.json"), encoding="utf-8") as fh:
            data3 = json.load(fh)
        filtered3 = data3.get("filtered", [])
        reasons3 = [item.get("filter_reason") for item in filtered3 if isinstance(item, dict)]
        check("a nosemgrep finding is filtered with a reason", 
              len(data3.get("findings", [])) == 0 and len(filtered3) >= 1
              and any(reason for reason in reasons3),
              "findings=%d filtered=%d rc=%d" %
              (len(data3.get("findings", [])), len(filtered3), p3.returncode))

        # 5. THE FLAGS WERE ACCEPTED, not silently fallen back on. engine_sast
        #    retries once without the flag when semgrep rejects it, and records
        #    that in `detail`. A green result via the fallback still means this
        #    semgrep no longer supports the flag, which is the thing to catch.
        #    ⚠️ THIS CHECK WAS VACUOUS WHEN FIRST WRITTEN. It read `engine_meta`
        #    at the top level; the key is `meta.engines`. So it got "" and
        #    `"rejected" not in ""` passed -- green while the flag was rejected,
        #    caught only because a mutation that should have reddened it did not.
        #    An absent key must therefore FAIL, never pass: "I could not find the
        #    thing I was checking" is not evidence that the thing is fine.
        engines = (data2.get("meta") or {}).get("engines")
        sast_meta = (engines or {}).get("sast") if isinstance(engines, dict) else None
        if not isinstance(sast_meta, dict) or "detail" not in sast_meta:
            check("this semgrep accepts the scope flag (no fallback)", False,
                  "could not read meta.engines.sast.detail -- report shape changed; "
                  "refusing to treat an unreadable field as a pass")
            check("this semgrep accepts --disable-nosem (no fallback)", False,
                  "could not read meta.engines.sast.detail -- report shape changed; "
                  "refusing to treat an unreadable field as a pass")
        else:
            detail = sast_meta.get("detail") or ""
            check("this semgrep accepts the scope flag (no fallback)",
                  "rejected --x-ignore-semgrepignore-files" not in detail,
                  ("detail said: ..." + detail[-110:]) if "rejected" in detail else "")
            check("this semgrep accepts --disable-nosem (no fallback)",
                  "rejected --disable-nosem" not in detail,
                  ("detail said: ..." + detail[-110:]) if "rejected" in detail else "")

        # 6. WITH THE REGISTRY PACKS, as an operator runs it. Every other run here and in
        #    pytest is offline, so nobody saw that the packs ended SAST as `error`. The
        #    rule is a bundled one: this must not depend on what the packs hold today.
        packs = os.path.join(td, "packs")
        os.makedirs(packs)
        with open(os.path.join(packs, "app.py"), "w", encoding="utf-8") as fh:
            fh.write("ev" + "al(input())" + chr(10))
        p6 = run_praetor(packs, "--fail-on", "HIGH", registry=True)
        try:
            data6 = json.loads(p6.stdout)
            sast6 = data6["meta"]["engines"]["sast"]
            rules6 = [finding["rule_id"] for finding in data6["findings"]]
        except (ValueError, KeyError, TypeError) as exc:
            sast6, rules6 = {"status": "no report: %r" % exc}, []
        check("the default run with the registry packs works",
              p6.returncode == 1 and sast6["status"] == "ok"
              and "praetor-py-eval-exec" in rules6,
              "rc=%d findings=%s sast=%s" % (p6.returncode, rules6, sast6))

    print("== %s ==" % ("ALL LIVE CHECKS PASSED" if not failures
                        else "LIVE CHECK FAILURES: " + ", ".join(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
