# PRAETOR 2.0.0 — what changes for you

2.0.0 joins two lines of work. One is the 1.2.0 release. The other is the main line, which
1.2.0 did not contain. There is now one main line and one version number for the Python
package, the GitHub Action and the Rust crates. The Rust port is not finished, and the
command does not use it. The license remains AGPL-3.0-or-later.

`CHANGELOG.md` has every change with its reason. This page has the short form.

## What breaks

| Change | What you do |
|---|---|
| A comment such as `nosec` or `nosemgrep` no longer filters a finding. | Read the findings that come back. On a tree that you own, you can pass `--honor-inline-ignores`. |
| Python 3.10 is the oldest version that is supported. | Upgrade Python. This is new for users of 1.1.1 and older. |
| More scans end with exit 3. | Read the detail of the engine. It names what was not scanned. |
| A tool inside the scanned tree is refused, such as one in `./.venv`. | Install semgrep, pip-audit and osv-scanner outside the target. |
| `--semgrep-timeout` covers all SAST processes, not only the scan. | Raise a short value. One small file needed about 9 seconds on the test machine, with the bundled rules only. The number depends on the machine and its load. |
| Fingerprints can change, because snippets are masked in another way. | Make a stored baseline again. An old finding can show as new. |
| The report has `schema_version` 5.2. | Nothing, if your reader ignores keys that it does not know. |

Exit 3 has these new causes. Semgrep ended with exit 2 or more. Semgrep did not answer
the query for its engine path or its list of file types. A script was too large, could
not be read, was not opened or could not be parsed. A Python zipapp can be such a
script. The time budget ended. Semgrep rejected `--disable-nosem` and you did not pass
`--honor-inline-ignores`.

## What 1.2.0 could not do

In 1.2.0, SAST ends as `error` and runs no rule when the default registry packs are on.
You see it as `SAST rule source unresolved: registry config p/owasp-top-ten`. Only
`--no-registry` works there. 2.0.0 runs the packs and the bundled rules. If the rules of a
pack or of a `--semgrep-config` cannot be read, the scan still runs with them. The detail
names that source after `unresolved:`, and it does not count as coverage.

## What is fixed for security

- The scanned tree could supply code that the scan runs, as a tool or through a tool.
- A part of a credential could print in a report. A masked password showed its first and last
  four characters and its length. A masked password now shows nothing.
- The `dedup_key` in the JSON report was made with the value of the secret, so a reader could
  test guesses of a weak password.
- If a report with a finding of a password left your hands, change that password.
- A comment, a long line, a quoted word or a variable name in the scanned tree could hide a
  finding.
- A `#!` line could remove a finding or hide a script from SAST.
- One hostile Python file, or one file name, could stop the whole report.
- An MCP manifest that cannot be parsed was reported as clean.

These fixes can make a gate fail that passed before. The finding was there before.

## What is not covered

- Python reads PYTHONPATH before PRAETOR can check it. Unset it, or start PRAETOR with
  `python -I scripts/praetor.py`.
- A report can still hold a secret, so treat it as private. A finding of another engine than
  `secrets` can print a password that the secrets engine masks. A value that PRAETOR does not
  report prints, and so does a file name. `LIMITS.md` names the cases.
- A script whose suffix hides its language is scanned as a copy with another name. A rule
  with a path filter does not see the real path. The report names this as a gap, or says that
  the filters of a source were not checked. It does not count the rule as coverage. The
  gap alone does not fail a gate.
- Shell has no bundled rules. With `--no-registry` the report says `NO COVERAGE (shell)`.
- A match on a very long line can be missed when it is itself longer than 1024 characters.
- The SCA tools send the names and versions of your packages to their advisory services.
- The tool lookup on Windows, and the runs in WSL, were tested with stand-ins only. The runs
  in Docker were tested on Linux.
- `NO FINDING` does not mean safe.

`references/LIMITS.md` has the full list.
