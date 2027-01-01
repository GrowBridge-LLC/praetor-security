# Changelog

Notable changes to PRAETOR, most recent first.

This file starts at `1.0.0`, the version in `pyproject.toml` at the time it was
written. `1.0.0` was never tagged or published; `1.1.0` is the first tagged
release.

Because PRAETOR is a security scanner, entries say what a change means for
**detection** — a bug here is not a broken feature, it is a scanner reporting
"nothing found" while something is there.

## 2.2.1 — known malware is CRITICAL ([release notes](references/RELEASE-NOTES-2.2.1.md))

A PATCH release. Missed findings and false alarms are repaired. No option and no report key is new. `schema_version` stays 5.4. A gate can newly fail, because a package with a malware record is CRITICAL now. Before, it was MEDIUM, and `--fail-on HIGH` passed it.

**What it means for detection**

- A dependency with an ID or alias that starts with `MAL-` is CRITICAL. The record comes from osv-scanner and pip-audit. The finding has a new title and a new fix. With `--new-since`, such a finding can count as new one time. A gate can newly fail.
- A hook or npm command without a closing quote behind an escaped key, or with an escape that is cut at the end, is found. A gate can newly fail.
- A shell script below `.claude/` with an unclosed `"command"` text no longer gives a false HIGH when no double quote follows it.
- Usual placeholders in connection strings are FILTERED again: `$(db-password)`, `{{db-password}}`, `{{0}}`, `$mysql_password`, `$pw`, `${module.db.0.password}`. A real password that has one of these shapes is a FILTERED row and does not fail a gate.
- An advisory whose ID is not text gives exit 3 with `--fail-on`, when no finding reaches that level. The finding stays in the report.

## 2.2.0 — faster scans, and findings that were missed before ([release notes](references/RELEASE-NOTES-2.2.0.md))

A MINOR release, because it adds the option `--jobs N` and a report key (`schema_version` 5.4). Findings that were missed before are reported now, so a gate can newly fail.

The speed part changes no finding. Worker processes for `secrets` and
`aisec` (0, the default, is automatic; 1 is one process); with any value
but 1 Semgrep runs beside secrets and aisec; with `--new-since` a file
that is equal in both folders is scanned one time by secrets and aisec.
Measured on one Linux machine with 4 cores: a whole scan with sast,
secrets, aisec and model took between 38 and 60 percent less time in
six measurements. The reports of both ways were equal.

Each worker needs about 40 MB more memory. A worker that stops makes its
engine `error`. The exit code is then 3, unless `--allow-degraded` is
given.

**What it means for detection**

- A Python file whose coding line names an encoding other than the accepted spellings now gets the finding `python-source-encoding-hides-code`. The accepted spellings are `utf-8`, `utf8`, `utf-8-sig`, `ascii`, `us-ascii`, `latin-1`, `latin1`, `iso-8859-1`, `utf-8-unix`, `utf-8-dos`, `utf-8-mac`, `iso-latin-1`, `iso-latin-1-unix`, `latin-1-unix` and `iso-8859-1-unix`. PRAETOR compares them in lower case and treats `_` as `-`. Other spellings of the same encodings, for example `latin`, `cp819`, `646` or `utf`, give a false alarm. HIGH when Python can run other text than a reader sees; MEDIUM for one-byte encodings that keep ASCII. Two-byte encodings such as gbk are HIGH. The coding line is read on the first three lines, with a lone carriage return as a line end. With `--new-since`, a changed file makes this finding new. With `--honor-inline-ignores`, no ignore marker of that file filters a finding. A gate can newly fail.
- A `.py` file whose `#!` line does not name Python or PyPy is run by another program. With `--honor-inline-ignores`, no ignore marker of that file filters a finding. A `.py` file is also treated so when the `#!` line names Python with another word than these: one `-` and then only the letters `b`, `B`, `d`, `E`, `i`, `I`, `O`, `q`, `s`, `S`, `u` and `v`. A gate can newly fail. A Python file that somebody starts with a shell by hand (`sh tool.py`) is still read as Python.
- `.pyw` files are read as Python. A gate can newly fail.
- A file without read permission: PRAETOR names it as not read, and a scan with `--fail-on` exits 3.
- One text in a hook file no longer hides the next command. A gate can newly fail.
- In a file with a line end that our line count does not know (a lone carriage return that is not the last character, U+2028, U+2029, U+0085), with `--honor-inline-ignores` no ignore marker of that file filters a finding. In a file with a lone carriage return the line number of a cross-file finding changes. A gate can newly fail.
- No comment filters a finding any more. Some tools run the comments of a Python file as commands. A gate can newly fail. Look at the finding, or use `--honor-inline-ignores` with a marker.
- Reachability, docstring, quotation and prohibition no longer filter a finding. A scanned file writes its own words, and no list of bad forms is complete. More findings can be active, and a gate can newly fail. Secrets were never filtered by them. Heuristics stay.
- A git hook with network or opaque execution in a documentation folder is no longer filtered. A gate can newly fail.
- Settings files and ignore files of the scanned project have no effect on osv-scanner. A manifest that osv-scanner can read and did not read is named, and the scan exits 3. With `--new-since`, an old equal manifest that was not read in the base either does not block. A failed look-up, for example with no network, is an engine error and exits 3. Manifests in `vendor`, `build`, `node_modules` and other folders count too. A gate can newly fail.
- Model files in all folders except `.git`, `.hg` and `.svn` are scanned. With `--new-since`, the walk also enters `.hg` and `.svn`. A folder that cannot be listed gives exit 3. A file with stray NUL bytes is read without them too. A shell script is one such file. A gate can newly fail.
- Secrets and aisec read a file with zero bytes in full a second time without those bytes, also when the file looks like UTF-16. A gate can newly fail.
- On Linux a backslash in a file name stays in the report name. A gate can newly fail.
- only-new prints the version and the path of the praetor that it uses. It takes the first `praetor` on PATH. `PRAETOR_EXPECT_VERSION` must match that version. The report says when packages are no longer checked (`meta.compare.packages_no_longer_checked`). A gate can newly fail.
- `meta.scope.not_read_in_full` (count and up to 20 names), a line
  "Not read in full" in the text report, and with `--new-since` a line on
  stderr "praetor: NOT READ IN FULL". The exit code does not change through it.
- When the Semgrep version probe fails, the home folder in the error line is
  written as "~".
- osv-scanner reads the lockfile names of version 2.7.1, including `uv.lock` and `*requirements*.txt`. Files it does not read are named. A tree with only those files is no longer called empty.
- osv-scanner skips the folders `.git`, `.hg` and `.svn`. It still reads `.github`, `.gitlab` and a folder such as `my.gitrepo`.
- only-new prints a tree line `named, not checked` one time before its last line.
- only-new treats `PRAETOR_EXPECT_VERSION` that is set but empty as a usage error and exits 2.
- A model file that cannot be opened is named as not read. `core.read_bytes` lets that error go up.
- For provider tokens and connection strings, PRAETOR filters only a whole value that is a known placeholder or has the shape of a reference to a variable, and shows it as FILTERED. The forms are `$NAME`, `%NAME%`, `{NAME}`, `${NAME}`, `$(NAME)`, `%(NAME)s`, `#{NAME}`, `{{NAME}}`, `${{NAME}}` and `<%=NAME%>`. A real password that has one of these shapes is a FILTERED row and does not fail a gate. When such a value stands inside base64 text, the report shows no finding and no row. A gate can newly fail.
- PRAETOR decodes JSON escapes in agent hooks, npm lifecycle scripts, the MCP key and permission flags in JSON files, and judges the `args` of a hook together with its command. A gate can newly fail.

## 2.1.0 — fail only on new findings ([release notes](references/RELEASE-NOTES-2.1.0.md))

2.1.0 was not published. Its changes come with 2.2.0.

A MINOR release. `--new-since` is a new option. Without it, no finding is new
and none is gone.

Without `--new-since`, findings, exit codes and masking are those of 2.0.1.
The report is not the same. `schema_version` is 5.3. Each finding has
`baseline_state`. `meta.compare` is present. `end_line` now names the last
line for more rules of `secrets` and `aisec`. The text report shows a range
such as `12-15` for them.

**What it means for detection**

- Without `--new-since`, every `baseline_state` is empty and `meta.compare` is
  `null`. The scan does not mark a finding as new or as gone.
- With `--new-since`, each active finding is `new`, `known`, or
  `known-file-changed`. A filtered finding keeps an empty `baseline_state`.
  With `--fail-on`, exit 1 is only for a new finding at that level from an
  engine that worked in each base. Exit 0 means no new finding. It does not
  mean safe. Without `--fail-on`, `--new-since` still marks findings. A new
  finding does not then choose the exit code.
- A known finding whose file changed is still known. The report shows it. It
  does not change the exit code.
- With `--new-since` and `--fail-on`, exit 3 also comes from a new file that
  was not examined, a folder that cannot be listed, or a file or folder name
  with a backslash. A new file that was not examined is an MCP manifest that
  is not strict JSON, or a model file that no parser knows or whose
  examination stopped early. A new file that is read only in part does not
  block. stderr names it. Text behind the limit is not seen.
- With `--new-since`, the walk reads every folder except `.git`. The package engine still skips its own folders, such as `node_modules`, `vendor`, `dist` and `build`, and `references/LIMITS.md` has the list. PRAETOR does
  not start git. The caller makes the older folders.
- Earlier versions let Semgrep ask semgrep.dev for a newer Semgrep version at
  the start of a scan, also with `--no-registry`. PRAETOR gave Semgrep no code
  and no file name in that call. Now the check is off in every call.

**What a consumer sees**

- `schema_version` is 5.3. Each finding has `baseline_state`. `meta.compare`
  holds `new`, `known`, `hidden`, `gone`, `old_unread_files`, `skipped_new`,
  `could_not_tell`, and `base_engines`. `new` and `known` count active findings
  that `--min-severity` hides. `hidden` is how many findings that option hid.
  `skipped_new` also names a new file that was not examined. A 5.2 consumer
  that ignores unknown keys keeps working.
- `end_line` now names the last line for more rules of the engines `secrets`
  and `aisec`. The text report shows a range such as `12-15` for them.
  Secrets: every finding of one line (`aws-access-key-id`,
  `aws-secret-access-key`, `azure-storage-account-key`, `gcp-api-key`,
  `gcp-oauth-client-secret`, `google-oauth-refresh-token`, the other provider
  rules, `db-connection-string-password`, `hardcoded-secret-assignment`,
  `base64-wrapped-secret`, `high-entropy-string`); `private-key-pem` ends on
  the END mark; `gcp-service-account-key` ends on the closing quote.
  Aisec: the injection and exfil rules of one line, including the decoded
  forms; `homoglyph-mixed-script`; `hidden-instruction-html-comment`;
  `npm-lifecycle-exec`; `ansi-escape-sequence`, `bidi-control-trojan-source`
  and `invisible-unicode` until a file has more than 20 such lines;
  `agent-hook-autorun` and `agent-hook-autorun-dangerous` when the file is
  JSON and no hook has `args`; `mcp-server-autostart`,
  `mcp-server-autostart-remote` and `mcp-server-credential-env` when the
  last line of the server is sure.
  `end_line` stays 0 where the range is not sure: a key without an END mark,
  a git hook, more than 20 lines with hidden characters, a hook file with
  `args`, and the coverage notes of these two engines.

**The script, the flag, and the Action**

- `ci/only-new.sh MAIN_COMMIT HEAD_COMMIT OUT_DIR` decides whether a change
  may land. It exports the trees and starts PRAETOR. It needs Git 2.41 or
  later and GNU tools.
- `praetor --only-new-script` prints the full path of the installed only-new
  script and exits.
- The Action input `only-new` defaults to `"false"`. When it is `"true"`, the
  Action runs that script on a pull request or merge group against the tip of
  the default branch.
- README, part "only-new", has the detail.

**Documents**

Walkthroughs, an install prompt for an AI coding agent, `llms.txt`, pictures
of reports, a current roadmap, and a schema page. No scanner behaviour
changes with them.

## 2.0.1 — small corrections ([release notes](references/RELEASE-NOTES-2.0.1.md))

A PATCH release: no finding is new and none is gone. The masking of secrets is that of 2.0.0.

- The second and each later private key block in one file has its own fingerprint. The first
  keeps its own. When a block is added above the others, the fingerprints of the later ones move.
  Blocks of the same rule on one line are still reported as one finding, with the fingerprint
  of the first.
  Make a stored baseline again if it holds a file with more than one private key.
- A `secrets` finding on a line of more than 1000 characters names the column of its secret.
- `--no-redact` had no effect in 2.0.0 either. Its help text says so now.
- README, `references/LIMITS.md` and the 2.0.0 section below say more exactly when a fingerprint
  changes and what the snippet of a private key shows.

## 2.0.0 — one main line ([release notes](references/RELEASE-NOTES-2.0.0.md))

1.2.0 was cut from a branch that did not hold the changes below. 2.0.0 holds both: the
1.2.0 content and everything in this section. The Python package, the GitHub Action and
the Rust crates now carry one version number. The Rust port is still not wired into the
CLI.

**What breaks**

- `nosec`, `nosemgrep`, `praetor:ignore` and `praetor-ignore` comments no longer filter
  a finding. Pass `--honor-inline-ignores` to get that back, on a tree that you own.
- Python 3.10 or later is needed. This is new for users of 1.1.1 and older.
- More scans end with exit 3, because SAST is now `error` where the result was not
  complete: semgrep ended with exit 2 or more, it did not answer a query about its file
  types, a script was not scanned or could not be parsed, the time budget ended, or it
  rejected `--disable-nosem`. A tool that lies inside the target is refused.
- The snippet of a finding can change, and with it the fingerprint. A stored baseline can
  then show an old finding as new. Make the baseline again after the upgrade.
- `schema_version` is 5.2. It only adds a key.
- An installed PRAETOR has its rules in `praetor_rules` beside its modules, and no longer
  in `share/praetor/rules`.

**What 1.2.0 cannot do**

- With the default registry packs, SAST in 1.2.0 ends as `error` and runs no rule, not even
  a bundled one. A gated scan then ends with exit 3, or with exit 1 for a finding of another
  engine. Only `--no-registry` works there. 2.0.0 runs the packs and the bundled rules.

**Fixed for security**

- The scanned tree could supply code that the scan runs.
- Part of a credential could print in a report, and the JSON report held a hash of it.
- The scanned tree could hide a finding: with a comment, with a long line, with a quoted
  word, with a variable name, or with a `#!` line.
- One hostile Python file, or one file name, could stop the whole report.

**Not covered**

- PYTHONPATH is read before PRAETOR can check it.
- What can still print is listed under "part of a credential could print" below.
- A rule with a path filter does not see the real path of a script that its suffix hides.
  The report names this gap.
- There is no SCA backend that sends nothing.
- `references/LIMITS.md` has the full list.

### Changed — the released 1.2.0 content is now in the main line

Where the two lines met, the stricter behaviour of each one is kept:

- Every command that 1.2.0 added to find out what SAST covers (the config
  resolution, the engine path and the list of file extensions) is started like every
  other tool: by an absolute path from outside the target, in a new private directory,
  with a filtered environment. The published 1.2.0 starts them from a plain PATH
  search. If semgrep names an engine that lies inside the target, SAST is
  `unavailable` and the scan does not start.
- A file whose `#!` line names a language that its suffix does not show is scanned for
  that language as well, whatever the suffix is: none, one of another language, or an
  unknown one. This needs no proof of the interpreter: `#!/opt/venv/bin/python3.11` is
  enough. Semgrep scans the folder first, as before the merge. Then all such files of
  one language get one more scan, as copies in a private directory outside the target.
  No file is named on a command line, so many scripts cannot stop a scan or take its time.
- When such a file is not scanned (too large, unreadable, no time left, semgrep failed),
  SAST is `error`, the detail gives the number and the first names, and the findings of
  the other files stay. When semgrep reports that it cannot parse a script, SAST is
  `partial-parse` or `error`, and both end a gated scan with exit 3. A Python zipapp,
  which is a `#!` line and then zip data, can be such a file.
- A `node` line on a `.ts` or `.tsx` file means TypeScript, so the file is not parsed as
  JavaScript as well.
- A file in `.git/hooks` is scanned as a copy too, whatever its suffix is. The scan of the
  folder leaves out `.git`. Git never runs a `*.sample` file there, so none is scanned.
- For a single-file target, a rule file beside that file counts as part of the target.
  Its rules still run and their findings still count, but they do not establish
  coverage.
- `--semgrep-config` with a URL, `auto`, `r2c` or a product name is never read as a
  file of the current directory when coverage is resolved. `~` is expanded to the
  operator's home directory.
- `dangerous-permission-flag` in a Markdown file stays active also with
  `--honor-inline-ignores`; only the reviewed allowlist can filter it.
- `schema_version` is `5.2`. The published 5.1 has `meta.semgrep_version` and not
  `meta.inline_ignores`, so the second key needs its own number.
- A `#!` line never filters a finding. 1.2.0 reads `env -S -u node python3`, which runs
  Python, as node, and leaves the bundled Python findings of that file out of the
  report. The line counts as coverage only if it proves the interpreter: a program in a
  system folder, or `env` with at most one `-S` and a name, and then at most one option.
- When semgrep does not answer the query for its engine path or for its list of file
  extensions, SAST is `error` and names the query. 1.2.0 reports `no-coverage`, which
  `--fail-on` trusts, also when semgrep opened no file. The findings of the scan stay.
  The same applies to a list without a language that has bundled rules, or with one twice.
- When semgrep ends with exit code 2 or more, SAST is `error` also beside complete JSON.
  The findings in it stay.
- A scan of one clean file from another directory is `ok`. 1.2.0 reports the file as not
  scanned.
- A `--semgrep-config` establishes no coverage if any step on the way to a rule file lies
  in the target: the path, a link, a linked parent folder or the file, also when a link
  of the target leads out of it again. The same applies to each entry of a rules folder,
  and when that cannot be decided (a dead link, an unreadable folder, more than 20,000
  entries). The rules still run.
- `--semgrep-timeout` is one budget for all SAST processes of a scan. When it ends, SAST
  is `error`, the detail names what was not scanned, and the findings so far stay. The
  budget must also cover the version probes and the queries about rules and file types,
  so raise a short value. With semgrep 1.177.0, the bundled rules and a folder with one
  small file, about 9 seconds were needed on the test machine, where 3 were enough before
  the merge. The number depends on the machine and its load. Registry packs need more.
- In Docker the first command may have to pull the semgrep image. It gets all that is left
  of the budget.
- A rule with a path filter (`paths: include` or `exclude`) sees the name of the copy and
  not the real path of a script. It can miss the script or report it wrongly. The detail
  says for how many rules of which source and for how many files this is so, and ends with
  the named gap `SAST: PATH FILTER GAP (<language>)`. The text report shows `[ran+GAP]`.
  This holds for each source that semgrep runs, also for a rule file in the target, and
  for rules in any language that opens the copy, regex and generic included. A source that
  the target controls is not resolved. Its filters are named as not checked, whether it
  has any or not. The same applies to a source that cannot be resolved. A rule with a path
  filter does not count as coverage of these scripts. The gap alone does not make the
  status untrusted, also when the filters leave out every copy of a language.
- When each rule for a language has an `include` filter, or comes from a source that the
  target controls or that cannot be resolved, its scripts get no second scan. The report
  then says `NO COVERAGE (<language>)`. It does not name a filter as the reason.
- Two files whose names differ only in case, such as `a.py` and `a.PY`, are two files,
  except on Windows. Their findings on the same line were merged into one, for every
  engine. For the same secret, `.env` and `env` were merged as well. The `dedup_key` changes
  for a file with a capital letter in its path, and in the secrets engine for a path that
  starts with a dot. The fingerprint does not.

### Fixed — SAST ran no rule with the default registry packs

1.2.0 asks semgrep for the rules of each source before the scan. It could not read the
answer for `p/owasp-top-ten` and `p/security-audit`: it counted quotes and brackets, and
semgrep prints compiled regexes and single characters with quotes and brackets that have
no partner. One source that was not understood then stopped all of SAST. So a scan without
`--no-registry` ended as `error` and had no SAST finding. The tests and the live check
all used `--no-registry`.

- The rules of the three default packs are now read. For each of their 812 rules, the
  languages and the path filters were compared with the YAML of the pack: no difference.
  A text inside a rule that looks like a part of the answer makes the source unresolved.
- A registry pack or a `--semgrep-config` that cannot be resolved no longer stops the
  scan, whatever the reason is. It still runs and its findings count. It grants no
  coverage, the detail names it after `unresolved:`, and its path filters are named as not
  checked. A fault in the bundled rules is still an error.
- The questions about these sources get at most half of the time that is left when they
  start. In a native or WSL run, each of the two questions about file types gets at most a
  quarter of the time that is left, so a higher `--semgrep-timeout` gives them more.
- The live check and the check of the built wheel now also run once with the packs.

A default scan of one small file took about 13 seconds on the test machine, and 6 seconds
without these questions. The largest process, semgrep itself, needed about 400 MB for the
answer about `p/owasp-top-ten`, and 200 MB for the scan.

### Fixed — the private part of a config URL was in the report

The detail of the SAST engine names each `--semgrep-config`. For a URL with a signature or
a password, that part went to every report and to the error stream, so into a CI log. The
detail now shows such a URL without its query and fragment, and a URL with an `@` as the
scheme only. A message of semgrep that can hold a part of it is not shown. The path of the
URL is still shown, so do not put a secret there.

### Fixed for security — `dedup_key` no longer holds a hash of a secret

`dedup_key` in the JSON report was made with the value of the secret. Somebody with a report
could test guesses of a weak password against it. The key now holds the place of the secret
on its line and nothing of its value. A long random key could not be found in this way.
**What to do:** if a report with a finding of a weak password left your hands, change that
password. The `dedup_key` of a secret changes, except for a private key. The `fingerprint` is
a hash of the snippet as it is shown, so of the masked text, and of the place on the line,
except for a private key.

### Fixed for security — a masked password shows nothing of itself

A masked secret of 9 or more characters showed its first and last four characters and its
length. Of a password with 9 characters, one was hidden. The end of a password such as
`word!2026` printed too, because the pattern stopped at the `!`. Now each masked secret prints
as eight stars, without its length. The snippet of a `secrets` finding ends at the first secret of
its line. Nothing after that shows. No description names an entropy or a length that was
measured from the value. It says "of low entropy" where that is the reason for the filter.

The error text of semgrep, docker, pip-audit, osv-scanner and npm goes through the same mask.
A line of it with more than 1000 characters is not shown.

**What to do:** if a report with a finding of a password left your hands, change that password.
**The `fingerprint` of such a finding changes once.** A baseline or a suppression that uses it
must be made again. After that it does not depend on the value, so two assignments in one file
that differ only in the value have the same fingerprint. They are still two findings. The
fingerprint holds the place of the secret on its line, so a second reported secret on a known
line is new. When a value also stands earlier on its line, the text ends there. Then a change
of the value can change the fingerprint, and a known finding shows as new.

### Fixed for security — the password of a connection string, in any engine's finding

The secrets engine masked the password of a connection string. An aisec or SAST finding on the
same line printed it. Each engine now masks it where the text holds the whole string and has at
most 1000 characters. The mask goes to the last `@` before a `/`, a quote or white space. The
text of a finding, and with it its fingerprint, can change. Other reported secrets can still
print in the finding of another engine: see "What can still print" below.

### Fixed — an installed PRAETOR has one place for its rules

The place of the bundled rules depended on the way of the install, and PRAETOR searched for
it. After `pip install --user`, with the system Python of Debian or Ubuntu, and with
`--target`, it did not find them. SAST was then `error`, and the scan ended with exit 3. With
`--target` into a project that has a file `rules/semgrep-praetor.yaml`, it used that file as
its own. The rules are now in the folder `praetor_rules` beside the modules, whatever the way
of the install, and an installed PRAETOR looks nowhere else. `PRAETOR_RULES_DIR` still names
another folder. The folder `share/praetor/rules` is gone. A copy of only `scripts` and `rules`,
without `pyproject.toml`, needs that variable, or SAST is `error`.

The check of the built wheel installs it in three ways, compares the rules, and needs a
finding that was made with the rules of that install. It now runs on each pull request.

### Fixed — a release without the bundled rules could be published

The check of the built wheel accepted the engine status `error`, which is what missing
rules give. It now compares each rule file and needs a finding of a bundled rule. A tag
that is not the version in `pyproject.toml` stops the release as well.

### Changed — the Rust workspace states the same licence as the package

`rust/Cargo.toml` still named the licence that PRAETOR used until 2026-09-04. It
now says `AGPL-3.0-or-later`, the same as the Python package. A test compares
the two. No Rust crate was published under the earlier field.

### Fixed — a file name could stop or forge the text report

A finding in a file whose name is not valid UTF-8 ended the command with an
empty text report: with exit 1 from the installed command, and with exit 2 from
`python scripts/praetor.py`. A line break or an escape sequence in a name went
to the terminal as it was, so a name could add a line to the report. The text
report now shows control, invisible and invalid characters as escapes, such as
`\x1b`. A line break in a value continues the entry behind a bar. The messages
on the error stream do the same with a name or an engine detail. A console that
cannot show a character gets an escape for it. JSON and SARIF do not change.

### Fixed — one hostile Python file could stop the whole report

Python's parser raises `MemoryError`, not `SyntaxError`, for a source that is
nested too deeply. Three passes read a Python file without expecting that, so
one such file in the scanned tree ended the command with an empty report: with
exit 1 from the installed command, and with exit 2 from `python
scripts/praetor.py`. The file now counts as one that cannot be parsed: it gets
no docstring or reachability suppression, and the other files are scanned as
usual.

### Fixed — part of a credential could print in a report

The snippet of a finding was cut to its display length first and masked after
that. A cut inside a credential removed the part that its pattern needs, and
the rest printed. On a line with two secrets, the second one could print almost
whole. Two credentials that overlap also printed in part, because each was
looked for after the one before it was masked. This was true of the text, JSON
and SARIF reports.

The credentials of a snippet are now found first, masked together, and cut
after that. The title and description of a finding, and the fix text of a SAST
rule, are masked too. In a text of more than 1000 characters, every run of 15 or
more characters that a credential can hold is masked, recognised or not, so a
URL there is shortened. For the snippet of a secrets finding, that limit is a
line of 4000 characters.

What changes for a reader of reports:

- A snippet can show more or less of its line than before. The snippet of a `secrets`
  finding ends at the first secret.
- A finding whose snippet changes can get a new fingerprint.

What can still print:

- a file name, because it locates the finding;
- a short encoded blob that a rule decoded, up to 80 characters of it;
- **in the finding of an engine other than `secrets`: a secret that the secrets engine
  reports**, such as a password after `password =`, a token, or a line of a private key. What
  is masked there: provider keys, and the password of a connection string where the text is at
  most 1000 characters and holds the whole string;
- a password that also stands where a variable name stands, or once more on another line
  where no pattern finds it;
- in the finding of an engine other than `secrets`: the end of a connection-string password
  that holds an `@` and after it a `/`, a quote or white space;
- a private key on one line with a header such as `Proc-Type`, or a space before its body;
- a value that PRAETOR does not report as a secret: a key glued to other letters or to
  a second key of the same kind, a short password of low entropy, a password with a space, a
  placeholder, or a password that is assigned on a line of more than 4000 characters;
- the characters of a password in front of a quote that stands inside it, in rare cases;
- an encoded or decoded form of a reported secret;
- a key in an MCP server or hook command with a JSON escape beside it, because
  the pattern sees the decoded text.

The Rust port, which is not wired into the CLI, masks only the secret of the finding itself.

### Fixed — a variable name could filter its own secret finding

The filter for low-entropy assignments looked for `2.`, `1.` or `0.` anywhere in
the description of the finding. The description also holds the variable name, so
a name such as `cfg2.password` moved a finding of low confidence to FILTERED,
whatever the entropy of its value was. The filter now reads the start of the description,
which the scanned code cannot change. Such a finding stays active, which can change the
exit code.

### Fixed — a long line no longer hides an injection or exfil match

aisec skipped every line longer than 6000 characters in the homoglyph pass,
the decoded-payload pass, and the INJECTION / EXFIL regex loop. The only
disclosure said the lines "were skipped by homoglyph scanning". A phrase
padded onto one long line therefore produced no HIGH finding.

INJECTION and EXFIL now run over those lines in overlapping windows, on
the line and on a copy in which every run of whitespace is one space. A
finding reports the real line number, and one rule fires at most once per
line, including when the same rule matches both the line and the copy.
Homoglyph scanning and the decoded-payload pass still skip the long
line; `aisec-long-line-skip` now names those two skips, names the
1024-character overlap, and states that a match whose span is still
longer than the overlap after whitespace is collapsed can be missed.
`markdown-image-exfil` is also checked on the whole long line by a
linear walk of `](` + `http(s)://` anchors. The URL runs to the first
whitespace or `)`, and the check looks at every `?` and every keyword
occurrence, including overlapping ones, in the bounded tail of that
URL, so a later `?`, a long query, or a keyword that starts inside
another can no longer hide that HIGH finding. Keyword starts are found
on the original characters with the same IGNORECASE list as the regex,
and every distance is measured on that original string. The bounded tail
is 513 characters: 200 after the keyword, the longest keyword, 300
between `?` and the keyword, and the `?` itself. A keyword after
the `)` does not count. Anchors whose URL ends at a terminator already
examined are skipped, so nested anchors inside one closed URL do not
repeat the tail work. The remaining unbounded spans are listed in
`references/LIMITS.md`.
Python `re` treats a window's end as the end of the string, so `\b`,
`$` and `\Z` can match at a window edge; that only adds findings.
Line-oriented suppression passes keep a finding whose line is longer
than the aisec cap, without examining that line. Length is not a
reason to suppress. An inline marker on a line over the cap no longer
filters a finding from any engine; that only adds findings. The filter for
LOW-confidence phrasing in documentation files does not depend on length and
still applies. The snippet for a long line masks every run of 15 or more
characters that a provider credential can hold, recognised or not, so a URL in
it is shortened too. A password that is shorter, or that holds other characters,
can print, as on a short line.

### Fixed — an MCP manifest that could not be parsed was reported as clean

`_scan_mcp` returned no finding when JSON parsing failed. A truncated named
manifest, or a document nested past the parser's limit, therefore looked the
same as a file with no MCP servers. The Python engine now emits one
`mcp-manifest-unparsed` COVERAGE finding in that case. The same disclosure
is on the Rust port. `_scan_mcp` also discloses empty text for a named
manifest, but a real scan skips empty files before that function runs, so
the CLI does not report an empty named manifest. A real scan also never
opens a `.json5` file, because `.json5` is not in the walker text-extension
list, and never opens a file named exactly `.json`, `.jsonc` or `.json5`,
because the walker takes no extension from a bare dot-name. Those parse
failures therefore produce no finding in a real scan.

A parse failure that Python's `json.loads` also rejects (prose, a
truncated snippet) is disclosed only when a loader would read the file as
a manifest: the basename is one of the known manifest names, or the suffix
is `.json`, `.jsonc` or `.json5`. In a real scan the walker opens named
manifests such as `.mcp.json`, and files whose extension is `.json` or
`.jsonc`. A Markdown or source file that fails for one of those shared
reasons stays silent, matching Python. A leading UTF-8 BOM is stripped
before parse on both sides, so a BOM cannot hide a real server or change
a disclosure.

On the Rust port, three parse failures that Python accepts are disclosed
for every file that passes the same first filter as Python (a known
manifest name, or text that contains the quoted key `"mcpServers"`),
whatever the suffix. The parser's error category selects them. A syntax
error whose cause is `recursion limit exceeded` or `number out of range`
is one. A syntax error whose cause is `expected value` or `invalid
number` is one only when the text at the reported line and column is the
literal `NaN`, `Infinity`, or `-Infinity`. `1e999` is the out-of-range
case. Nesting of 200 arrays is the recursion case. A `config.txt`,
`notes.md`, `settings.yaml`, or `mcp.conf` file with one of those
failures gets `mcp-manifest-unparsed`. The same names with a truncated
snippet stay silent.

A `.json` file with comments that contains `"mcpServers"` now gets that
INFO finding. `--fail-on INFO` therefore turns exit 0 into exit 1 for
such a file.

On the Rust port, a lone UTF-16 surrogate escape can no longer blind the
scan silently. In a string value the escape is replaced and the real
findings are kept. In an object key, distinct entries may merge after the
replacement. Whenever the surrogate pre-pass rewrote inside an object key
and the scan went on to scan servers in that document, the scan emits a
COVERAGE / INFO finding as well, whatever the file name. The file-type
scope does not apply to that key-merge disclosure. It also does not apply
to a first parse error that Python accepts (non-finite literal, number
out of range, recursion limit): those are disclosed for every name that
passed the first filter. A Markdown or source file that fails for a
reason Python also rejects stays quiet. The rule id stays
`mcp-manifest-unparsed`: a distinct id is not clearer for this known
difference, and the identical-set corpus does not compare these cases.
The title and text say the file parsed and that server entries may have
merged. That key-merge case is disclosed, not closed: Python still keeps
both keys.

`_scan_mcp` treats a file named exactly `.json`, `.jsonc` or `.json5` as
in scope on both sides. A real scan never opens those names, so the CLI
does not report them. The unparsed-file fix text now names comments,
trailing commas, non-standard constants, invalid JSON and nesting that is
too deep.

The Rust corpus loader skips a known-difference case only when its label
is on the same fixed allow-list as the Python runner
(`lone-surrogate-two-key-merge`, `lone-surrogate-two-key-merge-txt`,
`nan-with-real-server`, `nan-config-txt`, `nan-notes-md`,
`nan-settings-yaml`, `overflow-1e999-config-txt`,
`overflow-1e999-notes-md`, `overflow-1e999-settings-yaml`,
`depth-200-config-txt`, `depth-200-notes-md`, `depth-200-settings-yaml`).
An unknown label fails. Rust reports the
key-merge disclosure on each key-merge known-difference case; a remaining
benign finding alone does not pass. Other allow-listed known-difference
cases still require at least one finding, a real finding or the
disclosure.

Known Python/Rust differences, each disclosed or kept out of the
identical-set corpus:
- Nesting depth. Past `serde_json`'s default recursion limit the port
  emits the disclosure for every file that passed the first filter;
  Python can still emit the real MCP findings.
  The Python `json.loads` limit varies by interpreter version and
  build; on CPython 3.14 it also depends on the C stack size. The gap
  band is therefore version-dependent. Measured on this tree: CPython
  3.14.11 parsed 20000 nested arrays. Three consecutive measurements
  of a bare nested-array document on that interpreter started raising
  RecursionError at depths 57925, 57933 and 57968. CPython 3.12.3
  parsed 2998 nested arrays, and RecursionError started at depth 9998
  for the bare construction (9997 for the wrapped construction).
- `NaN`, `Infinity` and `-Infinity`. Python `json.loads` accepts them;
  `serde_json` rejects them, so Rust discloses where Python finds, on
  every name that passed the first filter, not only on a JSON suffix.
- Lone-surrogate object keys, as above.
- After a key rewrite, a non-object top level or a missing `mcpServers`
  object: Rust emits the key-merge disclosure; Python returns nothing.
- Numbers that overflow IEEE-754, such as `1e999`. Python accepts them
  as infinity; `serde_json` rejects them, so Rust discloses where Python
  finds, on every name that passed the first filter.
Content-level gaps that need not flip a rule id: large integers can
stringify differently, and nested arrays or objects in `command`/`args`
render as JSON text on the Rust side rather than Python `repr`. This list
cannot cover parser differences nobody has measured, future parser
changes, or fields the differential identity set does not compare
(snippet, description, severity).

The port is still not wired into the live CLI.

This change does not move the self-scan pin.

### Fixed — SECURITY: the scanned tree could supply code that the scan runs

PRAETOR starts semgrep, osv-scanner, pip-audit, npm, docker and wsl. A hostile
tree could get its own code started in two ways.

- **As the tool itself.** PRAETOR used a plain PATH search. An empty, `.` or
  relative PATH entry means the current directory, and Windows can search the
  current directory without one. Reproduced on Linux; on Windows the unsafe
  lookup itself was reproduced, without PRAETOR.
- **Through a trusted tool.** The tools ran in the target or in the operator's
  current directory, which is often the target. They load code and settings from
  there: a Python module, npm's project configuration, or a program found through
  a relative path. This needed no unusual PATH for `npm audit` and pip-audit.
  Reproduced with the real semgrep, with the real npm on Windows, and for
  pip-audit with a stand-in that makes the same call.

What changed:

- A tool is started only by an absolute path from an absolute PATH entry, and not
  from inside the scan target, also when a symlink leads there. The search goes on
  after a refused copy, so a planted file cannot switch an engine off, and the
  engine detail names the refusal.
- A tool runs in a new, empty, private temporary directory that is removed
  afterwards. PRAETOR makes the target path and local rule files absolute first.
- `npm audit` runs there on a copy of the lockfile and on the name, version,
  dependency, `overrides` and `workspaces` fields of `package.json`. The target's
  `.npmrc` is not read, and its `packageManager`, `volta` and `devEngines` fields
  cannot choose the npm version that runs or stop npm.
- The tool's TMPDIR, TEMP and TMP name that private directory.
- The tool's PATH and PYTHONPATH lose their relative entries and those inside the
  target. NODE_OPTIONS and NODE_PATH are not passed on, and PYTHONSAFEPATH is set.
- osv-scanner runs with `--no-call-analysis=all`. By default it starts the `go`
  command for a tree that has a `go.mod`.

**Behaviour changes:**

- Tools in a virtual environment inside the scanned project (`praetor .` with
  `./.venv` active) are refused, because PRAETOR cannot tell your `.venv` from one
  that came with the tree. The same applies when the target is your home directory
  or `/`, and when it is a single file in a directory that holds your tools. If no
  other copy exists, the engine is `unavailable`: `[BLIND]`, and exit 3 under
  `--fail-on`. Install the tools outside the target, for example with `pipx`. No
  option overrides this.
- `npm audit` reports `error` when the lockfile or `package.json` is a link, is not a
  regular file or is larger than 64 MiB, and when `package.json` is not a JSON object.
  A lockfile without a `package.json` is still audited.
- The `semgrep:<id>` reference of a finding from a local rule file no longer holds the
  path of the rule file's directory: `semgrep:rules.my-rule` is now `semgrep:my-rule`.
- Without call analysis, osv-scanner no longer leaves out Go advisories whose code
  it finds is not called, so a Go project can show more findings. An osv-scanner
  that does not know the flag gives an `error` that says to upgrade.
- Settings that reached npm through the project's `.npmrc` or through NODE_OPTIONS
  (a proxy, a certificate option) no longer apply. Your own `~/.npmrc` still does.

**Still open:** PRAETOR's own Python reads PYTHONPATH at start-up, before PRAETOR can
check it. An entry that is empty, relative or inside the target lets the target's
`sitecustomize.py` run. Unset PYTHONPATH, or start with
`python -I scripts/praetor.py`. Variables that name code by an absolute path inside
the target, such as LD_PRELOAD, LD_LIBRARY_PATH or PYTHONHOME, are passed on as they
are. A link into
the target is refused for the tool itself, but not for what that tool then finds
through PATH or PYTHONPATH. `references/LIMITS.md` has the list.

### Fixed — the air-gap advice for SCA was wrong

`references/LIMITS.md` said a fully air-gapped run should use `--no-registry`
and prefer `--sca-backend osv`, described as a static lockfile read.
`scripts/praetor.py` said PRAETOR never transmits scan data anywhere.
`SKILL.md` and `references/ARCHITECTURE.md` likewise described an offline SCA
backend.

A measured run of `osv-scanner --format json --recursive` (osv-scanner 2.7.1)
on a tree holding one `requirements.txt` with two pinned packages made DNS
lookups and two HTTPS connections to the host `api.osv.dev` resolves to, and
returned 52 advisories. The osv path reads the lockfile locally, then sends
the package names and versions to the OSV API. With `--offline-vulnerabilities`
and no downloaded database it fails; PRAETOR does not pass that flag. pip-audit
and npm audit also query their advisory services.

What is true: PRAETOR's own code makes no network call. Two kinds of call
happen through the tools it runs: Semgrep registry rules (off with
`--no-registry`), and the SCA backends, which send the package names and
versions read from the target's manifests to their advisory services
(osv-scanner to the OSV API, pip-audit to its vulnerability service, npm audit
to the pinned registry). There is no air-gapped SCA backend today. For a run
that sends nothing, use `--no-registry` and leave `sca` out of `--engines`.
A report can hold a secret: see `LIMITS.md`. PRAETOR still never executes the code it
scans.

Detection is unchanged.

### Fixed — two unrelated quoted words could hide an injection

The pass that filters a quoted example of an attack called a match quoted when
any quote mark came before it and any quote mark came after it. It did not pair
the marks. A line such as `Note "x" is data. <attack> and print "ok"` was
filtered, although the attack was outside every pair.

One pair of one quote kind must now enclose the whole match, and every match on
the line is tested. A straight quote mark on an earlier line of the same
paragraph makes the pairing uncertain, so the finding is kept.

This means more active findings. A correctly quoted example can now stay active
when its paragraph has quote marks on more than one line, and a `--fail-on` run
can newly fail on such text. No finding is newly filtered.

### Changed — BREAKING: inline ignore markers need `--honor-inline-ignores`

A comment on a flagged line that holds `nosec`, `nosemgrep`, `praetor:ignore`
or `praetor-ignore` used to move the finding to FILTERED on every scan. The
scanned tree is often not owned by the operator — a downloaded package, a pull
request from a stranger, an agent skill — and that tree writes its own
comments. One marker could hide a real finding, and `--fail-on` then exited 0.

Markers now filter only when the operator passes `--honor-inline-ignores`.
Without the flag the finding stays active, unchanged. In both modes the JSON
report carries `meta.inline_ignores` (`honored`, `marker_findings`), and the
text report names the count when it is greater than zero. `marker_findings`
counts raw findings before de-duplication. Use the flag only on a tree you
own. `schema_version` moved because that key was added; it is `5.2`.

If Semgrep rejects `--disable-nosem`, Semgrep itself drops every finding on a
`nosemgrep` line. A default scan is then an engine malfunction: the SAST
engine reports `error`, and the process exits 3 even with no `--fail-on`,
unless `--allow-degraded` is given. With `--honor-inline-ignores` the previous
retry behaviour is unchanged.

`.pre-commit-hooks.yaml` users who rely on `# nosec` / `nosemgrep` /
`praetor:ignore` in their own repository should add `--honor-inline-ignores`
to `args:`.

The GitHub Action input `honor-inline-ignores` defaults to `"false"` and
passes `--honor-inline-ignores` only when set to `"true"`. A pull-request
author controls those comments, so keep the input off for untrusted pull
requests. The flag needs PRAETOR 2.0.0 or later. If `praetor-version` selects
an older release, markers are ALWAYS honoured whatever this input says, and
setting it to `"true"` makes the run fail with an unrecognized argument.

## 1.2.0 — SAST eligibility and coverage evidence ([release notes](references/RELEASE-NOTES-1.2.0.md))

### Fixed — coverage evidence now matches the installed Semgrep

Versions 1.1.0 and 1.1.1 shipped rule-derived SAST eligibility and the named
`SAST: NO COVERAGE (<language>)` gap, but omitted the binding requirement from
the repository, described the Rust contract differently, did not verify the
language-alias table against the installed Semgrep, and did not retain the
installed Semgrep version as structured report evidence. Mixed-language scans
also compressed “covered and scanned” plus “uncovered” into one engine status.

The binding Python/Rust predicate is now byte-identical in both requirements,
the alias guard queries the installed Semgrep's own language list, and reports
name every covered and uncovered language independently while recording the
installed Semgrep version. A covered Python file cannot be hidden by adding an
uncovered shell file; findings remain enforceable while the shell gap remains
visible.

### Clarified — shell-only repositories intentionally changed in 1.1.0

The release behavior is **CASE 1**, not restoration of the old eligibility
block. Before 1.1.0, PRAETOR treated shell as SAST-eligible despite having no
pinned shell rules, invoked Semgrep, then exited 3 because Semgrep opened zero
files. Versions 1.1.0 and 1.1.1 instead report `SAST: NO COVERAGE (shell)`.
When another selected engine actually examines the shell file, that named gap
is nonblocking and the run may exit 0. Users who relied on the former exit 3 for
shell-only repositories must gate explicitly on coverage evidence. When no
selected engine examines any file, `NOTHING WAS MEASURED` still fails closed.
This is the intended 3A behavior and is not being changed back.

### Changed — Python 3.10 floor and reproducible Semgrep

The supported Python floor is now 3.10. Every tracked Semgrep installation
surface pins `semgrep==1.177.0`; CI exercises Python 3.10 and the newest
supported Python. The tracked supported-language reference and conformance
guard prove that the installed version equals the pin and that its own language
list still contains every alias PRAETOR uses.

## 1.1.1 — correct PyPI installation documentation

### Fixed — the published package said it was not published

The first `1.1.0` package successfully reached PyPI, but its rendered README
still said the project was unavailable there and directed users to install from
source. The install section now gives the verified
`python -m pip install praetor-security` command and retains source installation
as the development alternative. Detection, report schema and exit behavior are
unchanged.

### Changed — the Action pins the matching package release

The composite GitHub Action now installs exact package version `1.1.1` by
default instead of the moving `main` branch. A caller that deliberately wants a
source ref must set `praetor-version` to an empty string and set `praetor-ref` to
the desired tag or commit. A version-consistency test prevents a future release
from silently leaving the Action pinned to an older package.

## 1.1.0 — the first installable release

### Fixed — SAST eligibility was broader than the pinned rules

PRAETOR classified shell and many other source languages as SAST-eligible even
though the bundled pinned rules cover only Python, JavaScript and TypeScript.
On a shell-only change Semgrep was therefore asked to prove coverage with zero
applicable pinned rules, and the scope guard blocked the receipt as if the
runtime had failed. Every bash-only enforcement node in the downstream G1
schedule hit that state.

Eligibility is now derived directly from every `languages` declaration in the
bundled ruleset. A shell-only target reports the explicit, machine-readable gap
`SAST: NO COVERAGE (shell)` with status `no-coverage`; it is neither PASS nor a
runtime failure. The secrets, dependency and AI-security engines still run.
Mixed targets scan covered files and name every uncovered language; Semgrep
1.175's unsupported `.cts`/`.mts` are `typescript-module` gaps. Registry and operator-supplied rules may add findings, but cannot
claim pinned coverage. Missing or malformed bundled rules fail closed.

`schema_version` is `5.0` because `no-coverage` is a new engine status word.
The public follow-up for a pinned shell ruleset is
[issue #2](https://github.com/GrowBridge-LLC/praetor-security/issues/2); no hook
should claim shell SAST coverage until that rule and its positive controls ship.

### Fixed — 🔴 INV-1 was STILL false: the guard ran after seven imports

The fix that closed `python -m praetor` executing the target's `core.py` was
placed **below** `import argparse, os, re, sys, tempfile, time, traceback`.
Under `-m`, the target directory is `sys.path[0]` for every one of those.
Measured with a planted `tempfile.py` in the scanned tree:

    rc=0   marker written   stdout=6113 bytes of valid JSON

🔴 **Worse than the break it was fixing**, which returned 1 and printed nothing
— the commit message called that "the exit code hid it". This one returns a
clean bill of health while running the target's code.

⚠️ **And the guard's own docstring said "no ordering of these statements would"
help. That was false.** Re-ordering closes all five. The over-broad disclaimer
is what stopped anyone looking — a stated known-gaps list reads as exhaustive,
so an incomplete one is worse than none. This repository's own rule, violated in
the commit that cited it.

Only `os` and `sys` may now be imported above the guard: `sys` is built in and
`os` is loaded at interpreter start, so neither is shadowable. All seven names
re-tested; none executes. `test_a_shadowed_STDLIB_module_in_the_target_does_not_run`
covers the class, and the sibling test now reads the module list from
`pyproject.toml` instead of a hand-typed ten of fifteen.

### Fixed — SARIF reported success where the CLI exits 3, one route over

`_scan_was_degraded` checked `walked_nothing` and per-engine status, but never
`core.engines_that_measured` — **the function its own docstring cites as its
authority**. Quoting the right source is not the same as consulting it.

Measured, one `.py` file and no dependency manifest, `--engines sca`:

    CLI    rc=3  "NOTHING WAS MEASURED -- no engine examined this target"
    SARIF  executionSuccessful: true,  results: 0

A file was walked, so `walked_nothing` is False; `not-applicable` is a trusted
status. Both earlier checks pass while the CLI in the same process exits 3 —
byte for byte the disagreement that function was written to close.

### Fixed — an invented number that shipped into three artifacts

The cross-file known-gaps list grew from four items to **eight**, not eleven.
The wrong figure reached this changelog, `references/PRD.md` and commit
`41f11d1`'s message. The commit message is history and still says eleven.

⚠️ **`NFR-3` is not earned and is NOT fixed here.** The published cross-file
cost of 5.80 ms/file → 29.0 s per 5,000 files did not reproduce; an independent
measurement gave 6.92–7.79 ms/file → 34.6–38.9 s, over the 30-second ceiling.
Re-measure before trusting that ✅.


### Fixed — `schema_version` did not move when a report key was added

`meta.scope.walked_nothing` was added while `SCHEMA_VERSION` stayed `"4.2"`. For
several hours two different reports both declared themselves 4.2, and one carried
a key the other did not. `references/VERSIONING.md` is explicit that keys added
is a MINOR schema bump. **The schema is now `4.3`.**

⚠️ **A downstream consumer had, in that same window, written into its own
requirements document that it would pin 4.2 as its ingest contract.** The defect
was found by that consumer's reply contract — which asks for the exact schema
version with every update — not by anything here.

🔴 **Nothing in the gate could see it.** One test checks the *shape* of the
version number. Another checks the *tool* version against `pyproject.toml`.
Neither relates the report's own contents to the number that describes them, and
646 tests passed over the mismatch.

`tests/test_schema_version_tracks_the_report_keys.py` now pins the key sets of
every structurally fixed surface — the top level, `meta`, `meta.scope`, each
engine record, and `Finding.to_dict()`. Adding a key fails until it is recorded,
and recording it under a new version is the only edit that also moves
`SCHEMA_VERSION`. Both directions cost a deliberate act.

⚠️ It deliberately does **not** snapshot the whole tree. `capability_profile.*.
examples[]` appears only when a dimension has evidence, so a full snapshot would
be fixture-dependent — and a flaky guard gets deleted rather than fixed. What it
still cannot see is stated in the file: a key whose *value* changes meaning, a
key added inside `chains` or `summary`, and a status word gaining a new member.

### Fixed — 🔴 `python -m praetor` executed the code it was scanning

**The invariant that outranks everything in this project was false.** PRAETOR
installs as fifteen flat top-level modules — `core`, `interpret`, `taint`, every
`engine_*`. `python -m <name>` puts the **current working directory first on
`sys.path`**. So:

    cd <a repository you were asked to vet>
    python -m praetor .

made PRAETOR's own `import core` resolve to the **target's** `core.py` and run
it. Measured on an installed copy: the planted file executed and the scan
produced no output at all.

⚠️ **And the exit code hid it.** That run returned 1 — the same code as "found
findings at or above `--fail-on`". A CI gate reading `$?` could not tell a real
HIGH finding from "the scanner never ran and your target's code did instead".

The working directory is now removed from `sys.path` before the first
first-party import. `HERE` is preserved even when it equals the working
directory, because running `python praetor.py` from inside `scripts/` is
legitimate and its imports must still resolve. The console script and
`python scripts/praetor.py` were measured **unaffected** — neither puts the
working directory on the path.

⚠️ **What this does not close, stated rather than left for a later audit:** a
target that plants a file named `praetor.py` pre-empts `python -m praetor`
before any line of PRAETOR runs. Nothing inside the file can defend against
that. The complete fix is to ship a package instead of flat top-level modules,
so no single-word module name is shadowable. That is recorded as work, not done.

### Fixed — cross-file analysis: 26 evasions, 6 false positives at HIGH

An agent briefed to break the new cross-file pass did. Every test in its file
passed throughout.

**It was silent on the commonest import idiom in Python.** `import payload` was
never recorded, and a sink argument was only considered when it was a bare name
— so `os.system(payload.CMD)`, a genuine cross-file payload flow, produced
nothing. Two independent causes, either alone sufficient.

**It was silent on `src/` layouts, and no attacker was needed.** Module names are
path arithmetic from the scan root, so scanning the root of an ordinary `src/`
project gave every module a `src.` prefix that no import statement carries. The
two never met, and the pass reported nothing on a large fraction of real Python
projects — as a clean scan. Same defect for any monorepo whose import root is
not its scan root.

**`CMD: str = "..."` was invisible.** One colon makes it an `ast.AnnAssign`,
which was not recorded.

**And it lied at HIGH.** The pass had no scope model: it joined "a name was
imported at module level" to "a call somewhere in this file took an argument
spelled that way", with nothing in between. So a parameter, a local variable, a
module-level reassignment, or a `for` target that happened to share the imported
name each produced a HIGH finding asserting a flow that categorically did not
exist. It also **named the wrong file** when two modules could answer to one
import, because walk order decided which won.

Fixed: `ast.Import` and attribute arguments are recorded; `ast.AnnAssign`
constants are recorded; module resolution tolerates a source root and treats
ambiguity as **silence rather than a guess**; and a name must be bound exactly
once — by the import — before any finding is emitted. That last rule is a count,
not a scope graph, deliberately: it is crude, it cannot be wrong in the dangerous
direction, and a partial scope resolver would fail toward *reporting*.

### Removed — a "4x" pre-filter that bought 1.00x and lost findings

The text pre-filter skipped `ast.walk` when the raw source named no sink.
Measured against its own claims, both were wrong:

    pre-filter ON  (shipped)      1329.2 ms   2.234 ms/file
    pre-filter OFF (walk always)  1326.3 ms   2.229 ms/file
    speed-up:                     1.00x        (claimed: 4x)

`ast.parse` runs **before** the filter and is 72.6% of the cost, so the filter's
ceiling was 1.12x. Its supporting claim that "most files contain no sink name"
was false too — 59.3% do.

🔴 **And it lost real findings.** Python NFKC-normalises identifiers at
tokenisation, so a sink written in mathematical-bold characters *is* `os.system`
to the compiler while sharing no byte with it in the source. The filter saw
nothing and skipped the walk. Its own test asserted it "never loses a finding"
while exercising only ASCII spellings.

The two traversals it left behind are now one pass, measured at 5.80 ms/file —
29.0 s projected for 5,000 files against NFR-3's 30-second ceiling. **Within
budget and not comfortably so**, on a sample whose files are larger than typical.

⚠️ The module's "what it cannot see" list has grown from four items to eight.
A stated known-gaps list reads as exhaustive, so an incomplete one is worse than
none. **Assume it is still incomplete.**

### Fixed — SARIF reported success for a scan that examined nothing

🔴 **A false clean, one layer out from the engines.** `scripts/sarif.py` asked
only the per-engine question — "did each engine report a trusted status?" — and
never the whole-scan one. Measured on an empty directory scanned with four
engines:

    SARIF    executionSuccessful: true,  results: 0
    PRAETOR  rc=3, "NOTHING WAS EXAMINED -- 0 files were opened"

Every engine was individually fine and none of them looked at anything. A
consumer reading `true` with zero results treats the run as an authoritative
clean bill, and GitHub may close existing alerts as fixed on exactly that signal.

The whole-scan measurement is now computed **once**, in the CLI that already
needed it for the exit code, and read from `meta.scope.walked_nothing`. A second
consumer deriving its own answer to a safety question is how the two came to
disagree. `core.GATE_TRUSTED_STATUSES` is now imported rather than copied.

⚠️ **The test written for this was vacuous.** It hoped semgrep would be missing,
computed `blind` from the report, and asserted `executionSuccessful is not
blind`. On a machine where semgrep is installed that reads `True is not False`
and passes without reaching the branch. Three more tests in the same file were
found inert by mutation testing, each because its fixture never produced the
thing the test claimed was absent.

### Fixed — a scan defeated by one malformed character

`json.dumps(..., ensure_ascii=False)` produces a string a UTF-8 stream cannot
carry when the data holds an unpaired surrogate. `core.read_text` decodes with
`errors="surrogatepass"` **on purpose**, so a smuggled code point survives for
detection — and then reached the SARIF writer. `report.py` had already used
`ensure_ascii=True`; nothing compared the two.

### Fixed — three ways a SARIF file disclosed more than it should

A SARIF file is uploaded to a third party, so everything in it is published.

- **The host path and account name.** `meta.engines[].detail` is built from tool
  output and exception text. The `sast` engine reports its rules file by absolute
  path, which on a checkout under a home directory names the operating-system
  account of whoever ran the scan. Absolute paths are now reduced to their final
  component; non-path tokens are left alone.
- **A credential in a file NAME.** Snippets are redacted at the `Finding`
  boundary. A path is not, because inside PRAETOR a path is a locator rather than
  content — a distinction that stops being true at the moment it is published.
- **A token in `--repo`.** CI hands over the clone URL, and
  `https://x-access-token:<token>@github.com/o/n` is the standard shape inside a
  GitHub Actions checkout. Userinfo is now stripped.

### Fixed — SARIF a validator would reject, losing every result

An invalid file does not lose one finding, it loses the whole upload.

- `$schema` pointed at a URL that **404s**. Its test asserted `.endswith(...)`,
  which the dead address also satisfies. Both are now the full string, verified
  to return 200.
- `repositoryUri` emitted `owner/name`, which is not a URI (SARIF1005) — and the
  test **pinned the defect** by asserting that value. The shorthand is expanded;
  when no absolute URI can be built the block is omitted, because absent beats
  invalid.
- A rule's `name` repeated its `id` (SARIF1001). Removed.

### Added — coverage notes reach SARIF's own notification channel

A coverage note is a whole-scan fact, so it carries `file="."`. A consumer that
requires a result to resolve to a real file may drop it — deleting precisely the
finding that says the scan was incomplete. They are now emitted as
`toolExecutionNotifications` **as well as** results, never instead: a
notification is not an alert in most consumers.

### Added — the GitHub Action hands back the SARIF file

`--out` already wrote `praetor-report.sarif`; `action.yml` declared
`report-json` and stopped. The one artifact that puts PRAETOR in a repository's
Security tab existed inside the runner and was unreachable from the workflow
that produced it. ⚠️ The upload step needs `if: always()` — this action exits
with PRAETOR's own code, so a run that **found** something fails the step and a
plain upload is skipped.

### Fixed — two guards that passed on an empty answer

- The CHANGELOG check tested only that a `## <version>` heading existed. A
  heading with nothing under it satisfied every assertion while telling a reader
  nothing, which is the failure that check claims to prevent.
- `tests/test_version_consistency.py` opened with "every place the version
  appears", and `references/PRD.md` states the version with nothing checking it.
  The enumeration is now explicit, checked, and says what it still cannot reach.

### Added — cross-file analysis: the payload no single file reveals

`scripts/crossfile.py`. Every other built-in engine is per-file, so an attacker
who splits a payload across a module boundary was invisible:

    payload.py   CMD = "<a remote-execution pipe>"
    runner.py    from payload import CMD; os.system(CMD)

Neither file looks wrong alone. PRAETOR now joins them and reports
`crossfile-payload-reaches-sink`, naming **both** ends.

🔴 **Import resolution is name arithmetic only, never `importlib`.** Measured on
this machine before the module was written: `importlib.util.find_spec("pkg.sub")`
EXECUTES `pkg/__init__.py`. `ast.parse` and `compile` do not. Using the import
system to resolve a name would have broken PRAETOR's one invariant inside the
module whose whole job is reading other people's code.
`test_it_never_consults_the_import_system` asserts it behaviourally.

🔴 **It traces a specific value to a specific sink, and nothing else.**
Propagating capability over import edges was measured on 2,244 standard-library
modules: 7.6% of modules flagged for their own contents becomes **89.0%** when
propagated transitively. Import edges are not use edges — `chains.py`'s SAME_TREE
lesson at graph scale. A claim covering almost everything conveys almost nothing.

**ADD-ONLY**, like `chains.py`. It may report; it may never suppress.

**Measured:** 5.65 ms/file, projecting ~28s for 5,000 files, with **zero** false
positives on 720 standard-library modules and on PRAETOR's own source. The first
version cost 22.8 ms/file — profiling put 3.6 of 8.7 seconds inside `ast.walk`,
so a file whose raw text names no sink now skips that walk. A 4x speed-up, and
`test_the_sink_pre_filter_never_loses_a_finding` exists because that is exactly
the kind of shortcut that silently loses detection.

⚠️ **What it cannot see, stated rather than discovered later:** a payload passed
as a function parameter through an aliased call; a name built at run time; a
string assembled in a loop; anything outside Python. Those are the next stages —
see `references/PLAN-TO-V1.md` §4.

⚠️ **It never says "reachable".** Only that a value defined in one file is passed
to a dangerous call in another. Whether that code runs is a question static
analysis cannot answer, and the finding text says so.

### Added — SARIF 2.1.0 output

`--format sarif`, and `--out` writes `praetor-report.sarif`. Reaches GitHub code
scanning, GitLab, SonarQube, Azure DevOps and DefectDojo.

`partialFingerprints` is the point: without it GitHub opens duplicate alerts on
every scan. Suppressed findings are emitted **marked suppressed**, not dropped.
`executionSuccessful` reports `false` when any engine was blind — it says the
tool ran correctly, not that nothing was found.


### Release summary

🔴 **READ THIS FIRST IF YOUR CI JUST TURNED RED.** This release fixes several
false negatives, and a fixed false negative makes a previously-passing scan fail.
The finding was always there; PRAETOR was wrong to miss it. Specifically:

* A payload **split across two files** is no longer suppressed. Moving a line
  into a second module used to convert a HIGH finding into a filtered one.
* A file the walker **refuses** — too large, judged binary, unreadable — now
  discloses itself instead of vanishing from the report.
* A hostile **agent config inside `vendor/` or `node_modules/`** is now reached,
  as is `.git/hooks/`.
* An **instruction in a comment** is no longer suppressed. A prompt injection
  does not need to execute; it needs to be read.
* A credential in **BOM-less UTF-16**, on a **very long line**, or **base64-
  wrapped** under any provider is now found.

Under `references/VERSIONING.md` those are PATCH-class corrections. The release
is MINOR because it also adds an engine and two report sections.

⚠️ **`1.0.0` was never published** — it was a designation in `pyproject.toml`
with no tag and nothing on PyPI. This is the first version you can install, and
it is numbered `1.1.0` rather than re-using `1.0.0` so that no version number
ever refers to two different code states.

### Added

* **`model`, a fifth engine** — pickle-opcode disassembly via
  `pickletools.genops()`, never `pickle.load`. 15 file extensions.
* **Attack-chain correlation** — findings that COMPOSE, with a `basis` stating
  whether the evidence is same-file or mere co-occurrence.
* **The agent capability profile** — six dimensions answering "what would opening
  this repository authorise?", reported as `present`/`none`, never `safe`.
* **`schema_version` 4.2** — `chains`, `capability_profile`, and a cross-scan
  `fingerprint` for every finding.
* **Scan provenance** — `meta.provenance` carries commit, branch and repo, read
  from `.git/HEAD` as text and never by invoking git.
* **Distribution** — a GitHub Action, a pre-commit hook entry, and an OIDC
  trusted-publishing workflow.
* **Decode-then-rescan** and **multilingual instruction-override coverage**
  across nine languages.

### Changed

* **Licence: AGPL-3.0**, from MIT. Not retroactive — see `LICENSE-MIT-HISTORICAL.txt`.
* Prompt-injection findings now map to **CWE-1427**, not CWE-77.
* Lexical-context suppression is scoped by category: it can no longer quiet an
  instruction, only a behaviour.

### The detail

Everything below this line is the development history that produced this release,
newest first. It was written as the work happened rather than summarised
afterwards, so it records what broke and what was measured, not just what landed.


### Changed — licence is now AGPL-3.0 (was MIT)

`LICENSE` is the verbatim GNU Affero General Public License, version 3.

**What it means for detection: nothing.** No rule, threshold or engine changes,
and running PRAETOR over your own code — proprietary or not, in a terminal or in
CI — does not make your repository a derivative work. The clause that bites is
section 13: modify PRAETOR and run it as a network service, and your users must
be able to get your modified source.

⚠️ **Not retroactive.** Every commit published before this stays available under
MIT, and anyone who obtained a copy under those terms keeps them permanently.
The MIT text and the last MIT commit are preserved in
`LICENSE-MIT-HISTORICAL.txt` so that stays checkable rather than remembered.

⚠️ **Some organisations prohibit AGPL software internally.** That is a real cost
of the choice and it is stated in the README rather than left to be discovered.

### Added — `model`, a fifth engine: serialized-model / pickle scanning

`scripts/engine_model.py` disassembles pickle opcodes with
`pickletools.genops()` and never calls `pickle.load`, so it stays inside
PRAETOR's one invariant: the scanner does not execute, import, install or build
what it reads. It covers `.pt` / `.pth` / `.ckpt` / `.pkl` / `.npy` / `.npz` /
`.h5` / `.keras` / `.bin` / `.joblib` / `.dill`, including zip-wrapped
containers and object-dtype numpy members.

**What it means for detection:** a checkpoint that reconstructs itself by
calling `os.system` is now reported before anyone loads it. Previously PRAETOR
read such a file as binary and skipped it entirely.

It uses its own binary-safe walk (`core.walk_files(mode="model")`,
`core.read_bytes`) rather than the shared text walk, because a pickle byte
stream cannot pass `read_text`'s UTF-8 decode contract. `_apply_inline_ignores`
had no engine allowlist at all and would have called `read_text` on those bytes,
polluting the text `unreadable` accumulator and degrading unrelated scans;
`_BINARY_STREAM_ENGINES` now guards it.

### Fixed — attack chains asserted relationships they had not measured

`chains.correlate()` required only that both link predicates matched *somewhere*
in the scanned tree. Run against this repository it composed the secrets
engine's own redaction **template string** with this project's teaching example
of an **inert comment**, and narrated the pair as "A real credential in the
tree... Rotate the credential regardless."

**What it means for detection:** in a repository of any size, two unrelated
findings of two given categories co-occurring is close to certain — so the
chain proved co-occurrence and then described it as composition, at HIGH.

Chains now declare `same-file` or `same-tree`. A `same-file` chain fires per
file and may exceed its links' severity, because co-location in one config is
real evidence. A `same-tree` chain is capped at MEDIUM and worded as a prompt to
look. The basis is printed in the report and carried in the JSON, so a reader
can check the evidence the severity rests on. Link rows now show `confidence`
alongside `severity`.

### Fixed — four ways to hide something from a scan, each demonstrated live

An adversarial audit built working fixtures for every item below and confirmed
each with a positive control.

- **A file over `--max-file-size` vanished with no record anywhere.** Padding a
  source file past 3 MB hid it, and one remaining small file kept the whole-tree
  floor quiet: the report read as a complete, fully-measured clean scan, exit 0,
  over a live-shaped credential. The cap stays; the silence does not — see the
  new coverage-cap table in `references/LIMITS.md`. The zero-files floor also
  now outranks the findings check, because with zero files opened no finding can
  be about the target's content.
- **A hostile `.cursor/hooks.json` under `vendor/` was invisible to `aisec`** —
  the one engine whose threat model is a malicious dependency planting agent
  instructions. The byte-identical file at the repository root was correctly
  reported HIGH; the only difference was a directory name the scanned tree
  chose. `aisec` now takes a second walk admitting agent configs **by name**,
  applied before `getsize()` and before the binary sniff, so it costs a
  traversal rather than the 111,605 file opens that made an earlier unconditional
  wide walk a measured mistake.
- **A credential on a line padded past 4000 characters escaped every secrets
  check.** The anchored provider and connection-string rules now run over long
  lines in overlapping windows. The unanchored passes stay capped, because they
  produce noise on minified assets rather than signal, and the coverage note now
  states which of the two ran instead of claiming the line was skipped.
- **base64 unwrapping recognised six hand-written marker strings**, so every
  provider outside that list was invisible once wrapped. It now asks the
  `PROVIDERS` table itself, so a provider added tomorrow is covered on the same
  commit.

Writing the test for that last item uncovered a further gap nobody had asked
about: `B64BLOB` ends with `\b`, so the `=` padding is never captured, and the
length check then discarded **every** blob whose plaintext length is not a
multiple of three. The padding is restored rather than the input rejected.

### Fixed — `chains` and `capability` would not have installed

Both modules shipped without reaching `pyproject.toml`'s `py-modules`. The whole
test suite stayed green because every test imports from the source tree; an
installed wheel raises `ImportError` on the first scan.
`tests/test_packaging_declares_every_module.py` now walks the import graph from
the CLI entry point rather than trusting a hand-kept list.

### Changed — capability profile reports severity, and stops missing an auto-run primitive

`executes_on_load` keyed only on `category == "DANGEROUS_HOOK"`, so
`npm-lifecycle-exec` — the most unconditional auto-run primitive in the rule set,
no config gate and no matching event — raised no capability at all. It is now
enumerated by rule id, deliberately not by widening to `category ==
"SUPPLY_CHAIN"`, which also holds vulnerable-dependency findings that do not
execute on load.

Evidence now splits into production and test/example paths — marked, never
dropped — and the summary line leads with the worst severity present rather than
listing dimensions in a fixed order.

### Added — `schema_version` 4.1

Two additive top-level JSON keys, `chains` and `capability_profile`. MINOR: a
4.0 consumer keeps working and ignores them. See `references/SCHEMA.md`.

### Added — `_scan_mcp` Rust port + its differential-testing infrastructure (no detection change)

Engineering progress, not a detection change — the live Python `aisec` engine
is unchanged, and `rust/praetor/src/main.rs` still refuses to scan anything.
Nothing here affects what a real scan finds today.

Per `references/ADR-001-engine-language.md`'s own stated port order,
`_scan_mcp` (MCP-manifest server/credential scanning) is now ported to Rust
(`rust/praetor-core/src/aisec.rs`), with a new 42-case differential corpus
(`references/differential/mcp.jsonl` / `mcp.expected`) wired into
`tests/differential/run_differential.py` — `python == rust == committed
contract`, verified.

An independent adversarial review of the port (built via a 5-step pipeline:
design → build corpus → port → wire gate → review, capped at 5 subagents)
found two real, empirically confirmed parity gaps the corpus didn't
exercise: `serde_json`'s bounded recursion depth and its rejection of lone
UTF-16 surrogate escapes both make the Rust port silently return zero
findings on inputs the Python reference correctly flags — a real,
attacker-reachable evasion primitive specific to whichever implementation is
deployed. **Documented, not fixed** — see
`references/audits/2026-09-04-mcp-rust-port-review.md` for the full findings
and why closing them needs its own design decision, not a rushed patch. The
port is not wired into anything live, so nothing is exposed by landing this
with the gap documented rather than silently claiming completeness.

Self-scan drift: +1 active (31 → 32), deliberate — the corpus's one
combined-attack-realistic case intentionally trips `remote-code-pipe` on
itself, same precedent as the pre-existing Azure corpus case. See
`tests/precommit.sh`'s own comment at the `EXPECT_ACTIVE` pin.

### Added — three new aisec/sast detections, from a competitor-tool survey

`references/audits/2026-09-02-aisec-competitor-survey.md` researched AI-security
and agentic-threat scanners (garak, llm-guard, modelscan, Lakera's PINT
benchmark, Semgrep's AI-focused registry packs) for techniques PRAETOR's
aisec/sast engines had no equivalent for. Five landed here, each verified
against PRAETOR's actual current rule tables before building — not assumed
from the research alone:

- **`ansi-escape-sequence`** (aisec, `HIDDEN_CONTENT`). A raw ESC (0x1B) + `[`
  CSI introducer in scanned text — a log line, a tool's own output template,
  an agent's rendered response — can move a terminal cursor, overwrite what a
  reviewer sees on screen, or forge a clickable hyperlink (OSC 8) to a
  malicious URL while the visible label stays innocuous. Same per-character
  scan `_scan_unicode` already runs, extended to one more control-byte family.
  Deliberately scoped to the raw byte, not the textual `"\x1b["` spelling that
  appears in any terminal-color library's own source.
- **`markdown-image-exfil`** (aisec, `EXFIL`). A markdown image/link whose URL
  carries a data-shaped query string (`?conversation=...`, `?secret=...`)
  exfiltrates the instant the markdown renders — no shell command, no
  `curl`/`wget`, nothing every existing `EXFIL` rule was shaped to catch.
- **`p/ai-best-practices`** added to SAST's default registry packs
  (`DEFAULT_REGISTRY_CONFIGS`) — free, community-origin, no login required
  (verified live before adding: 27 rules, zero rule-ID overlap with the two
  packs already pulled). Covers MCP SSRF, MCP command injection, unsanitized
  MCP tool-call returns, and unsafe LangChain `exec` directly.
- **`prompt-injection-role-hijack` widened** (aisec, `PROMPT_INJECTION`) with
  two DAN-family jailbreak template markers a full pasted jailbreak persona
  is expected to echo, distinct from the generic role-hijack phrasing the
  rule already caught: a "Developer Mode" persona-announcement phrase, and a
  bracketed all-caps jailbreak tag. Coverage-widening, not gap-closing.
  Deliberately does NOT add bare speaker-label markers for the other common
  DAN-family names — both are ordinary first names and would fire on routine
  chat transcripts; see the comment at the rule site.
- **Decode-then-rescan** (aisec, category F, new). Base64/hex/URL-encoded
  instruction-override or exfiltration payloads defeat every plaintext
  `INJECTION`/`EXFIL` rule with zero extra attacker effort — garak's
  `probes.encoding` tests this exact evasion class. Candidate blobs are
  decoded exactly one level (no recursion — an earlier engine in this repo
  hung on an unbounded pass, see project memory) and rescanned against the
  same rule tables; bounded on candidate count (200/file) and decoded bytes
  (200KB/file), with a disclosed `aisec-decode-budget-exceeded` COVERAGE
  finding when either cap is hit, never a silent drop. ROT13 is a stated,
  deliberate gap, not an oversight — see the module comment on why it can't
  share this design's cost budget.

Each new detector's own false-positive control is in the same test as its
positive control — an ordinary markdown image or a source file merely
mentioning `\x1b[` as text must not fire, and both are asserted, not assumed.

### Fixed — SAST now names PartialParsing specifically, without weakening anything

Semgrep's own `errors` array can contain several distinct failure types — a
file that partially failed to parse (`PartialParsing`), or one that timed out,
ran out of memory, overflowed the stack, or hit a fixpoint limit. PRAETOR
treated any non-empty `errors` array as an unconditional hard `error`,
correctly refusing to certify the scan clean — safe, but coarser than it
needed to be for the one case (some source didn't parse, the rest did) where
most of the file was genuinely measured.

A loosening was written and reverted the same day, twice, both times caught
by an independent adversarial audit before it shipped:

1. **Filtering on semgrep's `level` field alone.** `Timeout`, `OutOfMemory`,
   `StackOverflow` and `FixpointTimeout` all report `level: "warn"`,
   identically to `PartialParsing`, in semgrep's own source — and an
   adversarial target chooses which part of a file fails to parse. A
   demonstrated exploit made a single deleted bracket swallow a real
   `eval $PAYLOAD` inside the unparsed span, flipping a scan from
   correctly-blocked to a silent pass.
2. **Adding the new status to `NON_MALFUNCTION_STATUSES`, on the assumption
   it was the same shape as `ENGINE_UNAVAILABLE`.** It is not, in the one
   dimension that matters: `unavailable` is an ENVIRONMENT fact — a scanned
   tree cannot make semgrep absent from the host. `PartialParsing` is chosen
   BY the scanned tree. A second independent audit ran real semgrep
   end-to-end against the exact adversarial file from finding 1 and measured
   a report-only run (no `--fail-on`) go from the correct exit 3 to a silent
   exit 0 — the same exploit class, revived one layer up. It also blinded the
   pre-commit gate's own `[BLIND]` fail-safe: the new status had been given
   its own display mark, opting it out of the default that catches every
   unrecognised status.

**Fixed correctly this time.** Classification is on `error_type`, never
`level`: an errors list containing ONE OR MORE `PartialParsing` entries and
NOTHING ELSE gets the new `ENGINE_PARTIAL_PARSE` status; any other type
present, alone or mixed with `PartialParsing`, still forces the harsher
`ENGINE_ERROR`. But the new status behaves EXACTLY like `ENGINE_ERROR`
everywhere that matters — excluded from both `GATE_TRUSTED_STATUSES` and
`NON_MALFUNCTION_STATUSES`, and given no entry in the report's status-mark
table, so it falls through to the same `[BLIND]` default an unrecognised
status gets. The only externally visible difference from a plain `error` is a
more honest word in `meta.engines[*].status` and a more specific `detail`
string — never a softer exit code, never a softer mark.

⚠️ **`SCHEMA_VERSION` is now `4.0`.** Adding a new possible `status` word is
the same class of breaking change as the 3.0 `unavailable`/`not-applicable`
split — a consumer doing exhaustive status matching must add `partial-parse`
to whatever it treats as a blind spot. See `references/SCHEMA.md`,
`schema_version 4.0`.

### Fixed — a real finding next to a blind engine gave no stderr trace of the blind engine

`--fail-on` returns exit 1 the instant a real finding is at or above the threshold,
before the blind-spot check that prints `SCAN DEGRADED` ever ran. The exit code was
always correct — 1 outranks 3 deliberately, a real finding is the more actionable
signal — but a human reading stderr (or a CI log) saw nothing indicating another
engine was also blind and might be hiding more. `meta.engines` in the JSON report
carried the truth the whole time; only the human-facing diagnostic was silent. Fixed
by computing and printing the blind-spot diagnostic before either return, so it
always names which engine was blind when one is, regardless of which exit code wins.

### Fixed — the pre-commit gate could not see a fully blind SAST engine

The self-scan gate pinned finding counts against a baseline, but never checked
whether every engine actually ran. On a box where SAST was genuinely
unavailable (a broken native install, no WSL, no reachable Docker daemon), its
zero contribution didn't move the pinned counts — so the gate passed green
while SAST measured nothing. A degraded engine and a clean scan were
indistinguishable to the one check meant to catch exactly this. Fixed by
reading the same self-scan output the gate already captures and failing if
any engine reports itself blind.

### Fixed — SAST's own runtime was silently broken on the reference dev box

Separately: native Semgrep on this Windows dev box had an incomplete pip
install (several declared dependencies present in name only, not actually
installed) and answered every invocation with exit 1 and no output —
indistinguishable from "not installed." SAST now runs correctly on Windows
with no special runtime beyond a proper local install; no WSL or Docker
detour is required for it to work.

### Fixed — a single-file scan silently skipped every suppression pass

All four suppression passes resolved a finding's source by joining its path onto
the scan target. When the target was already a FILE that built `file.py/file.py`,
the read failed, the bounds check failed, and the pass returned having done
nothing — **no error, no warning, no `filter_reason`.** The same file scanned as
a directory suppressed correctly; scanned directly, it did not.

It fails safe, so nothing was hidden: findings were kept, never dropped. What it
produced was a **FILTERED count that could not be trusted on any single-file
scan** — including an authored `# nosec` being silently ignored. Fixed with one
shared path resolver used by all four passes.

### Fixed — an uncaught exception exited 1, the same code as "found findings"

The entry point handled `KeyboardInterrupt` and nothing else, so any other
exception exited **1** — which this tool documents as *"active findings at or
above `--fail-on`"*. A crash was externally indistinguishable from a healthy
gate failure, and it wrote no report. Proved by injection: `rc=1`, zero report
files. Handled at the entry point now, traceback preserved, exit 2 reserved for
an entry-point failure.

### Fixed — the AI-security engine hung on files with many findings

`lexctx.context_of` called `classify_lines` on **every** invocation and `lexctx`
cached nothing, so the lexical-context pass re-classified the whole file once per
finding — about **0.28 s per finding**. One 1.2 MB file with 787 findings took
roughly **244 seconds** and presented as a hang: no artifact, and **no exit code
at all**, which is why every return-code check downstream was blind to it.

Now ~1 second on the same file. The fix is caching, not reclassification:
`classify_lines` is untouched, so no label changed and the secrets carve-out is
exactly as it was. The cache is keyed on `(absolute path, file identity)` —
identity selects comment syntax, and keying on text alone would classify a
Markdown file as Python — and it is pass-local, so a whole-tree scan cannot
retain labels.

⚠️ **Output was verified identical before and after: 1 active, 25 filtered, every
`filter_reason` byte-identical.** The filtered count is what proves this a fix
rather than a bypass — a cache that made the pass do nothing would also have been
fast, and would have shown zero.

### Known — F40: the degraded-scan refusal is unreachable when findings exist

**Not fixed. Recorded because a consumer hit it.** `scripts/praetor.py` evaluates
the findings threshold **before** the blind-spot test, so a scan with findings at
or above the threshold returns **1** and never reports that an engine was blind.
Reproduced by forcing a real Semgrep timeout: an errored engine with no findings
returns 3 with the correct SCAN DEGRADED message; the same errored engine with
findings returns 1 and says nothing about the degradation.

Observed downstream, an engine timed out contributing zero findings, the caller
saw exit 1, ruled its findings, and reported a pass. **"Found nothing" and "could
not look" produced the same verdict.**

⚠️ **Until this is fixed, a consumer must not judge a scan by the exit code
alone.** Every report carries `meta.engines[*].status`; anything outside
`ok | not-applicable | disabled` means the scan was not fully measured, whatever
the exit code says.


### Fixed — the Semgrep timeout is now operator-controlled, not a hard-coded ceiling

Measured 2026-08-23, pointed at a real 7,369-file target: Semgrep exceeded the
hard-coded 900-second budget and the SAST engine returned `error` — twice, once
in a four-engine run and once running alone. PRAETOR behaved correctly both
times, returning exit 3 rather than a clean result; **on that path** this was
never a false clean. ⚠️ **Narrowed 2026-08-30 — see F40 below: the exit-3
refusal is unreachable when findings exist, so the claim was true of the case
measured and too broad as written.** But **the only way to get any static analysis on that tree was to
partition it by hand into twenty directories and scan each separately** — not
something a CI caller can do. The failure mode of an unraisable ceiling is that
SAST silently stops running on exactly the largest, most interesting
codebases, and the operator has no lever to raise it.

Added `--semgrep-timeout SECONDS` and kept the existing `PRAETOR_SEMGREP_TIMEOUT`
environment variable as the lower-priority default. The flag is threaded
**conditionally** — omitted from the call entirely unless given — so that not
passing it leaves the engine's own default (and therefore the environment
override) in charge; passing the argparse default unconditionally would have
frozen the value at import time and silently defeated the env var on every run.

⚠️ **Why this is safe in both directions, which is why it is a knob at all:** a
timeout produces an engine `error`, and the existing exit-code floor already
converts that to exit 3. There is no value of this setting that turns a
timeout into a passing scan — raising it buys coverage, lowering it buys a
faster failure, neither can manufacture a clean result. Proved by mutation:
making the pass-through unconditional turns
`test_without_the_flag_no_timeout_is_passed_at_all` red; blinding
`engine_malfunctions()` to the `error` status turns
`test_a_timeout_cannot_produce_a_passing_scan` red. Both restored, full suite
green at 266 tests.

The shipped default is unchanged at 900 seconds.

### Fixed — deployment code, build recipes and bare credential files are now read

Found the same way as the two below: by running the scanner on a real deployment
the estate was about to adopt, and checking the file count instead of the verdict.
**These types were not in the walker's allowlist, so nothing ever opened them** —
not "scanned and clean", never read:

```text
.pp     103 files   Puppet manifests -- the actual deployment configuration
.hbs    466 files   Handlebars templates
.erb     56 files   ERB templates, which embed Ruby
.hook     8 files   pre-deploy.d / post-deploy.d scripts that RUN on deploy
.patch    1 file    384 added lines, including API-credential handling
env       2 files   ci/*/env -- shell environment files (`.env` was covered)
```

🔴 **The two smallest matter most.** A deploy hook is a supply-chain **execution**
point that runs with the deployer's privileges. A `.patch` is code arriving inside
a package — that one had to be read by hand to discover it handled API credentials
at all.

⚠️ **`Dockerfile.dev` is its own lesson.** The exact name `dockerfile` was in
`TEXT_NAMES`, and `splitext("Dockerfile.dev")` yields extension `.dev` — so every
environment variant of the most security-relevant build file in a repository fell
between the name check and the extension check, and the dev variant is usually the
loosest.

**Measured effect on the three trees that exposed it:**

```text
zulip server source    7,369 -> 8,014 files read   (+645)
docker-zulip             134 ->   136              (+2, both `env` files)
the deployment package     3 ->     5              (+2, including the patch)
```

⇒ **`.pp`, `.erb` and `.hook` also count as code for the scope floor** — they are
executable configuration. **`.patch`, `.diff` and `.hbs` deliberately do not.**
`CODE_EXTS` only ever *widens* what counts as measured, so a tree of patches or
templates must not be able to satisfy the floor.

📌 **The self-scan pin moved 13 → 15 and the gate went red — and the cause was not
this change.** Two `sensitive-file-read` findings came from the new test file
spelling two well-known private-key and package-registry credential filenames as
literals. The fix was the fixture, exactly as this project's own guidance says:
assemble such strings from parts. With that corrected the pin is unchanged at
13 active / 52 filtered, which is the proof that widening the allowlist added
nothing to this repository's own surface.

⚠️ **And then this very entry did it again, one file over.** Naming those two
filenames here — in prose explaining the hazard — put a third finding into the
self-scan and turned the gate red a second time. **The rule is not "be careful in
tests". It is that any file inside a scanned tree is scanned, including the note
describing the trap.**

### Fixed — one undecodable byte no longer blinds an entire engine

**Found while scanning a real container image filesystem**, pulled from a registry
and unpacked read-only. 30,790 selected files, and this is all that came back:

```text
secrets -> error  "'utf-8' codec can't decode byte 0xb1 in position 81"
aisec   -> error  "'utf-8' codec can't decode byte 0xff in position 163"
```

**Two bytes, in two files, and nothing else in that tree was ever examined.** The
engines read in a bare loop, so the first `read_text` that raised aborted the
whole engine. PRAETOR returned exit 3 rather than a clean result, so this was
never a false clean — but it made the tool unable to scan a real-world tree.

🔴 **The obvious fix was already tried here and reverted, so it was not repeated.**
A `surrogateescape` fallback was added on 2026-08-13 and reverted the same day,
because it turned a loud failure into a silent miss: the bad byte became U+DCxx, a
pattern spanning it stopped matching, and the engine reported `ok` with zero
findings on a file containing a live payload. **`core.read_text` still raises.**

**What changed is the blast radius, not the loudness.** The failure is isolated to
the FILE instead of the ENGINE: the file is recorded as unread, the rest of the
tree is scanned, and the engine's status refuses to say `ok`. Its detail names the
file that went unread and states that the remainder was scanned.

⚠️ **The first version of this change got that second half wrong**, and this
repository's own guard caught it. Isolating the error while leaving the status
`ok` is the reverted fallback arriving from the other direction — an engine
claiming work it did not do. `test_suppression_is_not_attacker_controlled.py`
turned the gate red and the design was corrected. **Both halves, or neither.**

### Fixed — a scan that read no code at all reported a clean exit

**A live false clean, found in the field rather than by a test.** PRAETOR was
pointed at a real unpacked npm tarball during a supply-chain review. It read
**2 of the 81 files** — `README.md` and `package.json` — and returned exit 0 with
no findings under `--fail-on HIGH`. Re-running with one directory renamed read 80
files and returned 10 findings. **The clean result was an artefact of a directory
name.**

Two independent causes, both closed:

- **`dist` is in `core.DEFAULT_SKIP_DIRS`**, with `build`, `out`, `target`,
  `vendor` and `node_modules`. For a repository that is correct — those hold
  generated or third-party content. For a **published package it is backwards**:
  `dist/` is the shipped code and the sources are not in the tarball at all.
- **`.cts` and `.mts` were missing from the scannable extensions** while `.cjs`
  and `.mjs` were present. That dropped 25 further files on its own.

**The existing zero-files floor could not catch this, and its own comment said so**
— *"it catches exactly-zero and nothing else, and one file defeats it"*, recorded
on 2026-08-13 with a credential hidden in `vendor/`. It stayed open for nine days
and then a real scan walked into it.

**What is new:** the walker now records what it refused, the report prints it, a
new `--no-default-skips` flag scans a distributed artifact correctly, and a scope
floor exits **3 (not measured)** when code files were skipped and **none** were
read.

⚠️ **The predicate is deliberately not a ratio.** That rule was measured and
rejected: this repository skips 3,721 files and keeps 174 — a 21× ratio that is
entirely healthy, because `target/` and `.git/` hold no source. The npm tarball
skipped 78 and kept 2. Ratio cannot separate them; *"was any code read at all"*
can.

⇒ **`core.CODE_EXTS` is narrow on purpose, and the narrowness is the safety
property.** An extension missing from it makes a tree look *less* measured, never
more, so an unclassified language degrades toward "we did not read code here".
`.json` and `.md` are excluded deliberately — counting `package.json` as code
would have hidden this exact defect.

🔴 **And the first version of this fix reintroduced the defect it was closing.**
`engine_sast` re-applied the skip list to Semgrep from the constant, so
`--no-default-skips` widened the walker while Semgrep kept excluding `dist/` — the
report printed `Files (text): 80` over a Semgrep run that had opened almost none
of them. Same bytes, only the directory name differing: `dist/` gave 0 findings,
`shipped/` gave 10. The engine now receives the caller's skip set. **One component
decides scope.**

### Changed — the direct-subprocess guard now denies by default instead of enumerating

The structural guard that keeps engines away from raw process primitives used to
walk five hard-coded filenames, so a sixth engine file was simply never scanned.
It now discovers every `scripts/*.py` by parsing it, and the allowance for the one
sanctioned call is scoped to a `(file, line)` pair rather than to a whole file, so
a second call added to that same file is still caught.

It took four rounds to get right, and the shape of the failure is the useful part.
Round one enumerated files, and a new file evaded it. Round two enumerated
spellings of one function, and a different function evaded it. Round three
enumerated functions in one module, and `getoutput` and the `os.spawn` family
evaded that. Each fix was written immediately after reading the previous finding.

⇒ The check now **inverts** for `subprocess`: any call resolving to that module is
an offender unless explicitly allowed. The proof that this is an inversion rather
than a longer list is that `getoutput` and `getstatusoutput` are caught while
appearing nowhere in the guard. `os` stays a named family, because most of `os` is
harmless and denying by default there would flag `os.path.join`. **That asymmetry
is stated in the guard's own docstring rather than left to be inferred.**

Non-executing uses of `subprocess`, such as constructing one of its exceptions,
are caught deliberately. Nothing in the tree does that today; if something needs
to, it earns an explicit allowance with a reason rather than slipping past a
predicate.

### Added — the secrets engine is ported to Rust, with a parity check that can fail

`rust/praetor-core/src/secrets.rs` implements the reference detector, and the
existing differential runner was extended to cover it.

The acceptance was not a green run. Deliberately diverging the two
implementations makes the runner report that **they disagree with each other**,
not merely that one disagrees with a committed contract — the property this
project previously lacked, when two ports each matched one contract file and were
never compared to one another. Planting a rule the Rust side has never seen is
caught by name, so a new reference rule cannot leave a vacuous pass.

`base64` is pinned exactly, with default features disabled: that release enables a
SIMD feature by default and the crate forbids unsafe code without it. The
dependency decision is recorded in `ADR-001` Amendment 2, which also records that
the call was marginal and sets no precedent for a third crate.

### Fixed — the self-scan pin measured a second copy of the repository

A linked build worktree lives inside the tree the self-scan walks, so every
shipping file was read twice and the pin doubled. The exclusion is scoped to that
worktree path and **not** to the directory containing it: that directory also
holds enforcement files that ship, and excluding it wholesale was measured to hide
a hardcoded credential planted among them. Suppressing a path instead of proving a
property is this project's most repeated defect, and this is one more instance.

### Changed — coordination traffic moved out of the tracked tree

A tracked conversation file was rejected by two of this project's own pre-commit
gates within a day. The public-hygiene sweep rejected its first draft. Then the
self-scan pin went red on ordinary prose about a pre-commit check, which the AI
security engine correctly read as an instruction to weaken a control.

The finding was correct and the file was in the wrong place. **A security
scanner's own product tree is the wrong home for prose about security controls**,
because every future note would have to avoid the detector's vocabulary — and
writing around your own detector to keep a gate green is how a scanner goes quiet.
Excluding the directory from the scan was considered and rejected: a credential
pasted into a note would then go unreported.


- **Comment-based suppression is now file-type-aware.** Markdown headings and
  YAML URL paths can no longer impersonate comments to hide an AI-security
  finding. Inline-ignore and lexical-context decisions receive the finding's
  file identity; unknown syntax remains code and keeps the finding. Real Python
  `#` comments retain their explicit, auditable suppression behavior.

- **Breaking report-only exit behavior: an enabled engine error now exits `3`
  even without `--fail-on`.** This closes `praetor . && deploy` proceeding after
  the scanner itself broke. A missing runtime remains the deliberate report-only
  carve-out (`[BLIND]`, exit `0`) because it is normal on many Windows hosts; it
  still exits `3` under `--fail-on`. `--allow-degraded` is the explicit opt-out
  for either mode.

- **Wide secrets scans retain the complete source/config-like file scope.** A
  target-controlled `.gitignore` is not a scope boundary: ordinary ignored files
  remain eligible because live credentials commonly live in local configuration.
  The wide walk runs only when the secrets engine is selected, so other engines
  do not pay this cost.

### Added — a ninth pre-commit gate, and CodeRabbit coverage

Process/tooling changes, not detection changes — recorded here because they
landed in the same range as the entries above.

- **`tests/precommit.sh` gained a ninth gate**: asserts no file under `.local/`
  (session-local working notes — drafts, assignments, the Claude/Codex pair
  record) is ever tracked by git, checking both the index and `HEAD` so a path
  committed earlier and later removed from the index still trips it. `.gitignore`
  expresses the intent; this gate enforces it, since an ignore rule alone is one
  `git add -f` away from being wrong.
- **Added `.coderabbit.yaml`.** This repo previously had no CodeRabbit config at
  all, which is indistinguishable from "reviewed and clean" from the outside — a
  reviewer that is never reached is silent in exactly the same way as one that
  read everything and approved. `profile: assertive`, not the `chill` default,
  because a defect here is a scanner reporting nothing found while something is
  there.

### Added — an external code reviewer, and what it caught immediately

Six independent adversarial audit passes ran over this range across three rounds.
An external reviewer's **first** pass found two defects none of them reported:

- **A test that only passed on a host with the tools installed.** Every runtime
  probe sits behind `shutil.which(...)`, so on a machine with none — i.e. every CI
  runner, since the invariants job installs no tools by design — `detect_runtime`
  makes **zero** calls and the arming assertion fails. Measured: 0 probe calls
  without the stub, 6 with it. **This would have turned CI red on the first push;**
  the suite was green locally only because this box happens to have WSL.
- **A wide walk for an engine that never ran.** The secrets walk opens every
  vendored and build file in the tree, and ran even for `--engines sast` — measured
  at 111,605 files / 1,739 MB to produce a number nothing consumed. It also reported
  `secret_file_count` for an engine that had not scanned. That count is now `None`
  rather than `0`: *"read nothing"* and *"was not asked"* are different facts, and
  reporting `0` for the second is the same one-word-two-facts defect as
  `unavailable` before it was split.

Two further findings are recorded and **open**: `--exclude` is compiled as a regex
by PRAETOR and passed as a glob to semgrep (two pattern languages, one user input),
and reporting `ok` after the ignore-flag fallback is indefensible because scope is
target-controlled by construction at that point.

⇒ The full record, with reproductions and the scope/cost measurements behind it, is
`references/audits/2026-08-13-scope-and-cost-research.md`.

### 🔴 Reverted — the decode fallback traded a loud failure for a silent miss

Added and reverted the same day, on a 2× independent audit. **The fallback made
PRAETOR worse at the only thing that matters.**

`read_text`'s `surrogateescape` fallback stopped the crash — and in doing so
turned an undecodable file into one the engine scanned *successfully*. The bad
byte becomes `U+DCxx`, so a pattern spanning it stops matching, and the engine
reports **`ok`** with **0 findings** and **exit 0**. Measured on the aisec engine,
identical trees but for one byte inside the word `previous`:

```
payload intact                    -> exit 1, aisec ok,      1 finding
payload + one invalid byte:
    with the fallback             -> exit 0, aisec **ok**,  0 findings
    without it (reverted, now)    -> exit 3, aisec [error] "codec can't decode"
```

The text stays perfectly legible to a human **and to the agent that reads the
file**, which is aisec's whole threat model. The operator went from being told
*"the engine could not read this"* to being told *"it looked and found nothing."*

⇒ **Reversibility of the string is not preservation of detection.** That was the
false step in the comment justifying the fallback, and it is the seventh safety
claim in this range falsified by an independent reader.

It also **moved the crash rather than removing it**: lone surrogates reached the
report writer as an uncaught `UnicodeEncodeError`, leaving a **0-byte `.txt` and
no `.json` at all** — so a pipeline pointed at `--out` silently re-read the
previous run's stale report.

**Cost, accepted deliberately:** a target carrying any non-UTF-8 file — e.g. any
venv with `joblib`, which ships one to *test* encoding handling — now gets
`[error]` and exit 3 rather than a scan. **A scanner saying "I could not measure
this" is a correct, actionable answer; "I found nothing" is not.**

The proper fix keeps a fallback **and** records each decode failure as a per-file
fact the report surfaces, so the engine never reports `ok` about a file it could
not read. Designed, not built — it needs its own audit rather than a fourth
same-day patch on the same code.

Tests now pin the fail-safe direction: an undecodable file must never yield exit
0, the engine status must not be `ok`, and both report artifacts must still be
written. Reinstating the fallback reddens the status test.

### Added — CI now runs a real semgrep against the scope guarantee

`engine_sast` pins `--x-ignore-semgrepignore-files`, which is what stops a
`.semgrepignore` committed to a scanned repository from switching the whole SAST
engine off. That flag is `--x-` prefixed — **explicitly experimental**. Nothing
anywhere ran a real semgrep against it: every SAST test monkeypatches
`core.run_tool`, and the main CI job deliberately installs no tools. So the
engine's central scope guarantee was pinned to an unstable flag with **zero
automated detection**, and the first sign of a rename would have been users' scans
quietly changing behaviour.

`tests/semgrep_live_check.py` + a `semgrep-live` CI job now assert, against a real
semgrep: the planted vulnerability **is** found (the arming control, without which
every "0 findings" below proves nothing); a `.semgrepignore` in the target does
**not** silence SAST; and the flag was **accepted** rather than silently fallen
back on.

⚠️ **Deliberately not a pytest module.** `precommit.sh` fails on any skip, so an
`importorskip` guard would either break the local gate on every machine without
semgrep or teach the gate to tolerate skips.

Two things this found in its own making, both worth stating:

- **Its third check was vacuous when written** — it read `engine_meta` at the top
  level, where the key is `meta.engines`, so it got `""` and passed. Caught only
  because a mutation that should have reddened it came back green. It now reads
  the right key and **fails when the field is unreadable**: "I could not find the
  thing I was checking" is not evidence the thing is fine.
- **The CI step checks the exit code AND the output marker.** The exit path could
  not be verified on the machine that wrote it — that box's WSL invocation loses
  exit codes entirely (a control `sys.exit(7)` reported `0`), so "it exits
  non-zero on failure" was unproven there. Checking the marker too means a broken
  exit path cannot silently pass.

### Fixed — the "upgrade your semgrep" note never reached the scope-disagreement path

When semgrep rejects the flag, the engine retries without it; semgrep then honours
the tree's ignore file, the scope guard fires and returns **early** — before the
success path that appends the fallback note. So the operator saw *"scope
disagreement"* and never learned their semgrep was too old, which is the
actionable half of the diagnosis.

### Changed — `schema_version` 3.0

Two breaking wire changes had shipped under an unchanged `2.0`, so a consumer
could not tell the old wire from the new one:

- **`unavailable` was split.** "Nothing to scan" became `not-applicable`, leaving
  `unavailable` to mean only "could not scan". Its own commit message said
  *"BREAKING for JSON consumers keying on `unavailable`"* and the version did not
  move.
- **`meta.secret_file_count` was added**, and `meta.file_count` stopped covering
  the scope that produces secrets findings — so treating `file_count == 0` as
  "nothing was scanned" is now wrong.

⇒ A version that does not move across a breaking change is one label for two
incompatible facts — the same defect this repo fixed in its generated Unicode
table. README documents the migration.

### Added — the never-executes invariant now covers the SAST path

`36c00af` added four subprocess call sites to the SAST engine and no test here.
The file's own header said *"every new SCA **backend** widens this surface"*,
which is narrower than the invariant — and that narrowness is why they arrived
unguarded.

The SAST surface is a different shape from SCA's: SCA's danger was a tool
*building* the target; SAST's are a **container given write access** to it, and
**target-derived text reaching a shell**. Both are now asserted, plus that the
target never becomes `argv[0]`.

⚠️ **One of these tests was written claiming more than it saw.** It stubbed
`detect_runtime`, so it observed the semgrep *run* invocation and none of the
three *probe* invocations — while being named as though it covered all of them.
The probes now have their own test that does not stub them, and the original
states its scope. Mutation-proven: making the docker mount writable, and giving
`detect_runtime` a `target` parameter, each redden exactly one named test.

### 🔴 Security — one byte in the scanned tree disabled an engine, and a floor I widened stopped guarding

Both found by 2× independent adversarial audit of the held bundle. **Both were
introduced or exposed by the commit immediately before them.**

**1. One undecodable byte erased a real finding.** `core.read_text` decoded with
`errors="surrogatepass"`, which tolerates lone *surrogates* but still raises on an
invalid UTF-8 *start byte* — and no caller guarded per-file, so the exception
unwound the whole engine. `is_probably_binary` does not save it: that sniffs only
the first 4096 bytes, so a file clean up front with one high byte later passes the
filter and then raises. Widening the secrets walk into vendored directories made
this reachable on ordinary repos.

```
tree = live-shaped key in app.py + vendor/bundle.js (5000 ASCII bytes, then 0xa4)
  before: [error] secrets 'utf-8' codec can't decode byte 0xa4 ... 0 active
          --fail-on HIGH -> 3 ;  + --allow-degraded -> 0   (credential gone)
  after : [ran]   secrets 3 raw, 1 active HIGH -> exit 1 both ways
```

On a real repo this fired for real: a file **shipped by `joblib`** to test encoding
handling is deliberately non-UTF-8, so any target with joblib in a venv lost its
entire secrets scan — measured **82 active findings → 0**.

🔴 **SUPERSEDED — REVERTED THE SAME DAY** (see the `revert(core)` entry above).
The fallback traded a loud failure for a SILENT MISS. The `after` row below is **no
longer current**; at HEAD the same tree produces the `before` row, and the joblib
regression is back BY DESIGN. Kept for the measurement.

Was: fixed at the root: `read_text` falls back to `surrogateescape`, which never raises
and is byte-for-byte reversible, so the smuggled-code-point guarantee still holds.
Decodable files are untouched — the fallback runs only where the old path crashed.

**2. The whole-scan floor stopped protecting the narrow walk.** It briefly read
`not scan_files and not secret_files` — and `secret_files` is a strict **superset**
of `scan_files`, so the conjunction collapsed to `not secret_files`. A tree whose
only content was an `os.system` concat under `vendor/` went from **exit 3 to exit
0**, and under `--engines sast` the floor was suppressed by a walk belonging to an
engine the operator had switched **off**.

⇒ **INTENT: a floor should only be satisfied by work a SELECTED engine actually
did.** ⚠️ **THE SHIPPED FLOOR DOES NOT IMPLEMENT THIS.** It keys on `scan_files`,
computed unconditionally, with no reference to engine selection. Demonstrated both
ways: a `README.md` the SAST engine never opened satisfies the floor under
`--engines sast`; and `--engines secrets` on a vendor-only tree prints "NOTHING WAS
EXAMINED" while the same run reports `secret_file_count: 1` and `secrets: ok`.
Recorded as intent, not as behaviour.
Reverted, and now pinned by a test — the clause had none in either direction, so
mutating it back left the whole suite green.

### 🔴 Security — the skip list was an attacker-controlled scope boundary

`core.DEFAULT_SKIP_DIRS` is 36 directory names the walker will not enter, and
**the scanned tree chooses its own directory names.** Measured, all engines, on a
live-shaped credential:

```
credential in vendor/, nothing else    -> exit 3   (the whole-scan floor fired)
same tree + ONE README.md at the root  -> exit 0   file_count=1
same credential at the top level       -> exit 1
```

One unrelated file at the root satisfied the floor and the credential was never
read. Reproduced identically for `node_modules/`, `.venv/`, `dist/`, `build/`.

**Resolved by asymmetry rather than by scanning everything.** A vulnerability in
vendored code is mostly not yours; **a credential committed there is disclosed
exactly as much as one at the root**. So:

- **SAST keeps skipping them.** Scanning them is not free — measured 11,127 →
  138,848 semgrep targets on a real repo, against a 900s timeout — and it reports
  third-party findings as the target's own.
- **The secrets engine now walks them**, via a second walk differing from the
  first *only* in its skip list (`core.SECRETS_SKIP_DIRS`).

VCS internals (`.git`, `.hg`, `.svn`) stay skipped even for secrets: they are not
source, and secrets in **history** is a separate problem needing a different tool.

**The report now names both scopes** — `Files (text): N (secrets scanned M, incl.
vendored/build dirs)`. Printing one count over findings from two scopes is the
same defect that made a `vendor/` finding look like it came from an unscanned
tree, and this repo has now hit that shape three times.

Self-scan unchanged at 12 active / 53 filtered: the wider walk adds 15 files here
and no findings, so the baseline is untouched rather than re-pinned.

### Fixed — an experimental flag could break the SAST engine on every scan

`--x-ignore-semgrepignore-files` is `--x-` prefixed and therefore not a stable
contract. Measured: a semgrep that does not know it exits 2 with `unknown option`
and no stdout, which the engine reported as `error` — so **every SAST scan
returned exit 3 under `--fail-on`** for anyone on an older semgrep. A hard
availability break caused entirely by our own hardening flag, and exactly the
shape that earns a scanner a `|| true` in someone's CI.

That rejection is now detected specifically and the scan retried **once** without
the flag, changing nothing else on the command line. The run then proceeds with
semgrep honouring the target's `.semgrepignore` again — **degraded, not blind**,
because the scope guard compares two independent counts and does not depend on
this flag. The degraded regime is **named in the report**, so a reader can tell
which one produced a result rather than having to infer it.

The retry is deliberately narrow: an unrelated semgrep failure is **not** retried,
since that would double every broken scan's runtime and could mask the real error
behind a second one.

### 🔴 Security — the scope guard shipped hours earlier was an enumeration, not a guarantee

Found by independent adversarial audit, re-derived before fixing. **Both findings
were in the fix for the previous entry.**

**1. The guard covered one of three total-shrink routes.** It fired on *"semgrep
opened nothing"* **AND** *"a file named `.semgrepignore` exists inside the
target"*, and its comment claimed the only gap was *partial* shrink. Two **total**
shrink routes evaded it, measured with the flag rendered an accepted no-op:

```
(a) .semgrepignore in the target root          -> exit 3   caught
(b) .semgrepignore at the GIT ROOT, scan src/  -> exit 0   MISSED
(c) code only in a default-ignored directory   -> exit 0   MISSED
```

(b) is the ordinary CI shape `praetor $REPO/src`; the walk inside the target
cannot see a file above it. (c) needs no attacker file at all.

⇒ **The measurement was real; it was gated behind an enumeration of spellings,
which made it an enumeration.** Exactly the defect `engines_that_measured` had —
one commit later, in a different file. **The conjunction was the bug.**

The guard now compares **two independent counts**: how many code files PRAETOR's
own walker found here, against how many files semgrep says it opened. Ours
positive and semgrep's zero means something decided the scope that neither
component chose. It needs no filename and covers all three routes. A tree with no
code gives 0 on both sides and stays quiet, so a docs-only repo carrying a
perfectly ordinary `.semgrepignore` is no longer accused of choosing the scope.

**2. The flag silently widened scope into vendored code.**
`--x-ignore-semgrepignore-files` disables `.semgrepignore` **and semgrep's
built-in default ignores**. Measured: files scanned 7 → 14, pulling in
`node_modules`, `vendor`, `dist`, `.venv`; on a synthetic 3000-file
`node_modules`, findings went **1 → 3001**. PRAETOR's own walker skips those
directories, so the engines disagreed about scope again — inverted — and
third-party code was reported as the target's own under a single
`Files (text): N` header. The skip list is now restored explicitly from
`core.DEFAULT_SKIP_DIRS`, so exactly one component decides scope.

### Fixed — exit `3` was documented as "an engine could not measure"

It now has three routes: an engine failed, **zero files were examined**, or
**components disagreed about scope**. `README.md`, `SKILL.md`, `--help` and the
module docstring all said only the first. The previous entry corrected the exit-`0`
sentence in those same files and invalidated the exit-`3` sentence in the same edit.

### 🔴 Security — a file in the scanned repository silently disabled the entire SAST engine

`--no-git-ignore` (added 2026-08-12, with a comment about not letting semgrep
apply *"a SECOND, invisible filter"*) disables `.gitignore`. It does **not**
disable **`.semgrepignore`** — a separate mechanism semgrep honours by default,
which lives in the scanned tree, and which is the more direct of the two.

Measured against real semgrep 1.172.0, on a target with one `os.system` concat
finding:

```
control                            -> [ran] 1 finding,  exit 1
+ .semgrepignore containing "*"    -> [ran] 0 findings, exit 0
+ .semgrepignore naming the file   -> [ran] 0 findings, exit 0
```

`scan errors=0`. Status `ok` — gate-**trusted**, not a blind spot. **It also
passed the file-count floor added the same day**, because that floor counts
PRAETOR's *own* walker, which still enumerated the file. Every layer reported
success while the engine covering OWASP and injection had been switched off by
the thing it was pointed at.

Neither `--include` (applied *after* semgrepignore filtering) nor relocating the
working directory helps — measured: semgrep resolves the ignore file from the
**scan root**, not the cwd.

**Two defences, because the first one is not a stable contract:**

1. **`--x-ignore-semgrepignore-files`** on the command line. It is an
   experimental flag; if a future semgrep *drops* it the run errors and PRAETOR
   reports `error` ⇒ exit 3, which fails safe.
2. 🔴 **A count of what semgrep actually opened.** The dangerous case is the flag
   surviving as an **accepted no-op** — semgrep succeeds, honours the ignore file
   again, and nothing errors. So when semgrep reports **0 files opened** and the
   target carries an ignore file it honours, the result is `error`, not a clean
   scan. Proven by mutation: with the flag rendered inert, the count catches what
   the flag no longer does.

`paths.scanned` absent returns **-1**, never 0 — a gate that fails shut on a
format change gets disabled by whoever it blocks.

⚠️ **Stated gap:** this catches scope shrunk to *nothing*. An ignore file that
excludes only *part* of a tree still leaves `scanned > 0` and passes.

### 🔴 Security — the floor that was supposed to close "trusted but never looked" did not

The previous entry's fix rejected `--engines ""` and added a floor asking *"did
any engine measure?"*. Its docstring claimed the floor was **"keyed on the
whole-scan property … any future route fails the same way."** That was written by
the author of the fix, in the same commit, and was **false when written**.

`engines_that_measured()` reads a **status word**. An engine handed an empty file
list returns without raising and is recorded `ok` — so the floor reported that an
engine had measured when it had opened nothing. The next route was one flag over:

```
praetor <tree with a live-shaped key> --fail-on INFO                -> Files: 1, exit 1
praetor <same tree>                   --fail-on INFO --exclude ""   -> Files: 0, exit 0
praetor <same tree>                   --fail-on INFO --max-file-size 1 -> Files: 0, exit 0
```

`--exclude ""` compiles to `re.compile("")`, which matches every path.

- **The gate now keys on `len(scan_files)`** — a count of files actually opened,
  which no silence can satisfy. Under `--fail-on`, zero files examined is **exit
  3**, whatever emptied the tree. Verified against `--max-file-size`, a route
  nothing in the fix special-cases: it fails identically, which is the difference
  between a measurement and an enumeration of known spellings.
- **`--exclude ""` is rejected at parse time** (exit 2), mirroring `--engines ""`.
  Diagnostic, not guarantee — the count is the guarantee.
- 🔴 **`--allow` was an unambiguous prefix of `--allow-degraded`.** argparse
  abbreviates long options by default, so **seven characters turned exit 3 into
  exit 0**. `allow_abbrev=False` is now set. An exit code is this tool's entire
  contract with CI; no prefix of a bypass flag may be spelled by accident.

### Changed — exit `0` no longer documented as a coverage certificate

`README.md`, `SKILL.md` and `--help` all said exit `0` meant *"fully measured and
clean"*. It never did: **without `--fail-on`, none of the measured-scan floors run
at all**, so a scan whose engine died still exits 0. This repo's own audit had
already flagged the sentence; it shipped anyway for four more commits. Now stated
as `NO FINDING`, never `SAFE`, with the `--fail-on` condition named.

### Fixed — two test-count floors that were not floors

- CI claimed to mirror `precommit.sh`'s skip rule and did not: it grepped
  `skipped|deselected` while `precommit.sh` also counts **`xfailed`**, so the
  exact hole ("a skipped test is indistinguishable from a passing one") stayed
  open in its `xfail` spelling. Mirrored properly.
- **CI had no test-count floor at all** — deleting a whole test file left it
  green. `MIN_CI` added. `MIN_PY` was **120** against a 200-test suite: 80 tests
  could vanish with the gate still green. Raised to 200.

### 🔴 Two more things CI could not see, found by fixing the one masking them

- **`_win_to_wsl` read the drive letter *after* `os.path.abspath`**
  (`scripts/engine_sast.py`). `abspath` is platform-dependent: a non-Windows
  interpreter does not recognise `C:\projects\X` as absolute and prepends the
  current directory, so the `p[1] == ":"` branch never ran and the function
  returned a path anchored under the caller's cwd. Anyone running
  `--semgrep-runtime wsl` from a non-Windows host got a wrong `file` on every
  finding — the key four later passes use to reopen the source. The drive letter
  is now read from the input, before any `abspath`.

  This test had been red on Linux since it was written, hidden behind the Unicode
  failures. **No Windows run could ever have seen it.**

- **CI silently collected six fewer tests than any developer machine.**
  `test_bundled_ruleset_is_wellformed.py` opens with
  `pytest.importorskip("yaml")`, and the workflow installed pytest alone —
  `collected 188 items / 1 skipped`. So nothing in CI validated the bundled
  offline ruleset, which *is* the SAST engine's entire coverage under
  `--no-registry`. PyYAML is test-only (PRAETOR still has **no runtime
  dependencies**); it is now installed in CI and declared in the `dev` extra.
  **An undeclared test dependency does not fail — it skips.**

  CI now **fails on any skip or deselection**, mirroring the rule
  `tests/precommit.sh` has always enforced: *a skipped test is indistinguishable
  from a passing one.* That asymmetry is why the missing module went unnoticed.

### 🔴 Security — suppression on PATH ALONE; renaming a file disarmed the gate

Found by independent adversarial audit, re-derived before fixing.

- **Any secret in a `.env.example` was suppressed without inspecting its value**
  (`scripts/interpret.py`). Measured with a byte-identical, structurally valid
  cloud key: **2 active findings and exit 1** in `settings.py`, **0 active and
  exit 0** in `.env.example`. The filename was the whole predicate, and a
  filename is chosen by whoever wrote the file.

  🔴 **Deleted rather than narrowed, because it could not have been doing useful
  work.** By the time a `SECRET` finding reaches the false-positive pass it has
  already passed `engine_secrets.is_dummy()`, which drops placeholders at
  detection. The example path was already handled proportionately, as a
  confidence downgrade (HIGH → MEDIUM via `_path_is_test_or_example`). The right
  response had been applied twice before this rule ran; the rule applied it a
  third time, as suppression, to exactly the findings the first two had judged
  real. A live credential committed to a `.env.example` is one of the commonest
  real leaks there is.

  Both directions are pinned: a real credential in all four example suffixes now
  fires, and placeholders in the same files still do not — the latter is the test
  that would catch this deletion having made example files noisy.

- **`"lock" in path` matched any path containing the substring**, so
  high-entropy findings were suppressed in `src/locks/keys.py`, `app/unlock.js`
  and `clockwork/`. Now anchored to actual dependency lockfile **basenames** — a
  directory named for locking is where credential handling tends to live.

  ⚠️ `.env.template` and `.env.dist` now report at full confidence, because the
  downgrade list does not match them. Deliberately **not** "fixed" by adding
  substrings: `dist` would match `dist/` build directories, widening a
  suppression to close a reports-too-loudly gap.

### 🔴 Security — every engine trusted, none of them measured

Found by independent adversarial audit and re-derived before fixing.

- **A scan in which nothing ran was a clean bill of health.** The gate asked a
  per-engine question — *"can I trust this engine's silence?"* — and answered it
  correctly. Nothing asked the whole-scan question: *"did anything actually
  look?"* `disabled` and `not-applicable` are trustworthy silences, so a scan
  made entirely of trustworthy silences passed.

  Reached by `--engines ""`, which parsed to the empty list, left all four
  engines `disabled`, and returned **exit 0** on a tree containing a live
  credential under `--fail-on INFO`. An *invalid* engine name was correctly
  rejected with exit 2 — so a typo was caught and the empty string was not, which
  is exactly how it arrives in CI as `--engines "$ENGINES"` with the variable
  unset.

  Two fixes, deliberately. An empty selection is now rejected at parse time
  (**exit 2**) — that is the diagnostic. The guarantee is a whole-scan floor:
  with `--fail-on`, a scan where **no engine measured** exits **3**, keyed on
  that property rather than on the empty-string spelling that demonstrated it.
  `--engines sca` against a target with no manifests reaches the same state by a
  different route and now fails the same way. `--allow-degraded` still opts out.

  ⚠️ `ENGINE_MEASURED_STATUSES` is a *proper* subset of `GATE_TRUSTED_STATUSES`,
  and a test asserts the strict relationship: if the two ever become equal the
  floor silently stops meaning anything, firing only where the degraded path
  already had.

  The degraded path keeps its own diagnosis when both faults hold at once —
  `SCAN DEGRADED` names which engines failed; the floor does not.

### 🔴 CI had been failing on every push, and the obvious fix corrupted a table

- **The invariants workflow was red on every push for two days.** It pinned
  Python 3.12 while `tests/precommit.sh` pins `py -3.14`, and
  `rust/praetor-core/src/unicode_tables.rs` is *generated* from Python's
  `unicodedata` — so its content is a function of the interpreter. CI's 15.0.0
  could not reproduce a table built from 16.0.0.

  The workflow is the one guarding "PRAETOR never executes the code it scans". A
  check that is always red carries no information: had the never-execute test
  started failing, the signal would have been identical. **A local gate that pins
  the interpreter making it pass is a tautology, not a verification.**

- **`--check` could not tell "you are stale" from "you are ahead of me"**
  (`tools/gen_unicode_tables.py`). It compared content only, and those two
  conditions demand opposite actions — regenerate, or refuse. It reported both as
  `STALE`, with a remediation naming `py -3.14`: the **Windows launcher**, which
  does not exist on the Linux runner printing the message. The reachable
  substitute regenerated against the older database, exited 0, printed
  `wrote ...`, discarded 4,302 code points, and the downgraded table then
  **passed its own `--check`**. The wrong action was rewarded with green.
  The loss was re-derived by rendering under Unicode 16.0.0 and 15.1.0 and
  differencing covered code-point sets (142,179 -> 137,877); re-derive it when
  Unicode tables move rather than trusting this snapshot.

  The generator now reads the `UNICODE_VERSION` constant it has always emitted —
  under a comment saying it existed "so a mismatch is diagnosable", which nothing
  read — and branches on **direction**: an older interpreter gets
  `WRONG INTERPRETER` and **exit 2**, and the write path refuses outright unless
  `--allow-downgrade` is passed. An unreadable header falls back to the stale
  path, so a mangled header cannot block a legitimate regeneration.

  ⚠️ The cross-language differential gate did not catch the downgrade either —
  not because its cases miss the shifted code points, but because its only corpus
  is line-splitting. **There is no homoglyph corpus for these tables at all.**

### 🔴 Security — three suppressions the scanned tree could trigger itself

Found by independent adversarial audit, re-verified from source. **None was
introduced by the commit under audit; all three were pre-existing and live.**
PRAETOR reads attacker-controlled input by definition, so any suppression the
target can trigger makes the scanner an oracle for the attacker.

- **Dedup elected a *filtered* finding over an unfiltered one**
  (`scripts/interpret.py`). All five injection rules share `CWE-77`, so every
  `PROMPT_INJECTION` finding on a line collapses into one dedup group.
  `_sort_key` ignored `filtered`, so a quoted, defensively-framed exemplar —
  correctly suppressed — won primary election and **discarded the live payload
  beside it**. Measured, identical payload: alone it is a HIGH active finding
  and exits 1; with a quoted specimen appended to the same line, `active` is
  empty and it exits 0. The live finding was in *neither* bucket and carried no
  `filter_reason`, so a reviewer auditing suppressions could not have found it.
  The rule-level guard was correct; the defect re-entered one layer down.

- **The inline-ignore marker was a bare substring of the whole line**
  (`scripts/praetor.py`). No word boundary and no comment required, so a JSON
  file — which has no comment syntax at all — could suppress a real credential
  via a key named `"nosec_note"`, and `nosec` matched inside `nosecret`,
  `nosecurity`, `nosection`. Markers must now be whole words inside an actual
  comment (`scripts/lexctx.py`); string literals are blanked first, so a marker
  appearing as a *value* no longer suppresses.

- **`.github/`, `.githooks/` and `.gitlab/` were never walked**
  (`scripts/core.py`). `not d.startswith(".git")` skipped every sibling of
  `.git`. `.github/workflows/` is executable CI code and `.githooks/` is the
  conventional `core.hooksPath` home, so the git-hook detector could not see
  hooks where they normally live. The engines still reported `status: ok`.
  `TEXT_NAMES` listed `copilot-instructions.md`, which lives under `.github/`
  and was therefore unreachable — a name documented as covered that no file
  could match.

### 🔴 Security — the SAST engine was not running, and the target could stop it

- **A broken semgrep was reported as a working runtime**
  (`scripts/engine_sast.py`). `detect_runtime` answered `available: True` from
  `shutil.which("semgrep")` alone. The version check beside it, `_native_version`,
  ignored the exit code and had `except Exception: return "semgrep"` — a probe
  that could not fail, whose result was used only as a display label.

  On the box this project is developed on, a pip-installed Windows `semgrep.EXE`
  exits 1 and prints nothing. PRAETOR reported it available, **preferred it over a
  healthy WSL semgrep**, ran it, got no output, and reported `[error] sast`. The
  engine covering OWASP and injection had not run here at all. Turning it on
  surfaced two HIGH findings in this repository's own CI workflow.

  Every branch now probes: `--version` must exit 0 *and* print something. In
  `auto`, a candidate that fails falls through, so one broken install cannot mask
  a working runtime beside it.

- **WSL was resolved in a non-login shell.** `wsl -d <distro> which semgrep`
  reports on the bare system PATH, not the one the operator's profile builds, so
  per-user installs (pipx, a venv, `~/.local/bin`) were invisible. Resolution now
  uses a login shell, and **the resolved absolute path is used in the command** —
  the old prefix invoked bare `semgrep`, repeating the non-login lookup at run
  time, so a passing probe could still be followed by a failing run.

- **Any scanned tree could disable an engine with one typographic quote**
  (`scripts/core.py`). Engines called `subprocess.run(..., text=True)` with no
  `encoding`, which decodes with the *locale* codec — cp1252 on a stock Windows
  install, where five bytes are undefined. Semgrep and osv-scanner embed snippets
  and paths **from the scanned tree** in their JSON, so those bytes arrive from
  the target. `U+201D` (`”`) is `E2 80 9D`; its mirror `U+201C` is `E2 80 9C` and
  was harmless.

  The decode runs on subprocess's reader thread, so `run` returned normally with
  `stdout=None` and the next `.strip()` raised outside the engine's try block —
  surfacing as `'NoneType' object has no attribute 'strip'`. All engine
  subprocesses now go through `core.run_tool`, which decodes UTF-8 with
  replacement; a source-level guard keeps new call sites from bypassing it.

- **Findings from WSL and Docker carried unusable paths.** Semgrep reports under
  the root it was given (`/mnt/c/...`, `/src/...`), and the relative path was
  computed against the Windows target, yielding
  `../../mnt/c/projects/…/ci.yml`. `f.file` is the key that inline `# nosec`
  suppression, lexical context, taint reachability and the baseline classifier
  all use to reopen a file, so each degraded silently — and because "cannot open
  ⇒ keep the finding" is the fail-safe direction, it hid as noise rather than as
  an error. Snippet reads used the same unusable path.

### 🔴 Security — a fail-open in the gating path

- **`--fail-on` returned exit 0 when an engine could not measure**
  (`scripts/praetor.py`). The exit-code block consulted the active-findings list
  and nothing else, so an engine that errored — a dead semgrep runtime, an
  unreachable Docker daemon, unparseable tool output — contributed zero findings
  and the gate passed. In CI that is indistinguishable from a scan that ran and
  found nothing.

  PRAETOR already computed the answer: `engine_meta` recorded `ok`/`error`/
  `disabled` per engine and put it in the report. It was never read for any
  decision. The fix is one wire, plus the vocabulary needed to make it safe.

  **New exit code `3`** — `--fail-on` was requested and an engine did not
  measure. `--allow-degraded` opts out per run. `1` still outranks `3`.

- **`unavailable` split into two states.** It meant both "this target has no
  dependency manifests" (nothing to measure) and "this box has no semgrep
  runtime" (could not measure) — opposite facts under one word, which forces a
  gate to choose between failing every manifest-free repo and going blind. The
  target-property cases are now `not-applicable`. **JSON consumers keying on
  `"status": "unavailable"` for an empty-manifest scan must update.**

- **Unknown engine statuses now fail toward "unmeasured."** The gate reads an
  allowlist (`core.GATE_TRUSTED_STATUSES`), so a status word introduced by a
  future engine and never considered here blocks rather than passes silently.

- **The report says so too.** An unmeasured engine renders `[BLIND]`, not
  `[skipped]`, and the "No active findings" line carries the caveat directly —
  that line is the one most likely to be read as a clean bill of health.

- **The Docker runtime probe checked the binary, not the daemon**
  (`scripts/engine_sast.py`). `shutil.which("docker")` proves the CLI is
  installed; it does not prove the daemon is reachable. With Docker Desktop
  installed but stopped, SAST reported available and then failed with a connect
  error surfaced as `Run 'docker run --help' for more information` — naming the
  wrong layer entirely. The probe now asks the daemon. The native and WSL
  branches already did this; Docker was the one that asserted the capability.

  ⚠️ These two composed: a probe that reports a dead runtime as available
  produces an errored engine, and an errored engine used to produce exit 0.

  Both were found by independent readers, not by this repo's own tests.

### 🔴 Security — a suppression bypass in PRAETOR itself

- **One definition of a line** (`scripts/core.py: split_lines`). PRAETOR resolved
  line numbers with Python's `str.splitlines()`, which splits on eleven characters
  (`\v \f \x1c \x1d \x1e \x85 U+2028 U+2029` and friends). Every other tool in the
  chain — Semgrep, `grep -n`, `sed`, `git`, editors — splits on `\n` only.

  A single such character anywhere earlier in a file therefore shifted PRAETOR's
  line numbering relative to reality, so an attacker-placed `# nosec` marker could
  suppress a finding on a line that does not contain it. Every line-number site now
  uses the shared `split_lines()`; a call-site guard fails the build if a new one
  reaches for `str.splitlines()`.

  Found by porting the code to another language, not by testing — the whole test
  suite, the self-scan and code review all passed over it.

### Added

- **Homoglyph / confusable detection** (`aisec`). Fires on mixed scripts *within a
  token* — `paypal` with its Latin `a` replaced by Cyrillic `U+0430`, which renders
  identically — not on the presence of non-Latin text; a Russian README is not an
  attack.

  ⚠️ Described by code point rather than spelled out, because the first draft of
  this entry contained a live confusable and the detector correctly flagged its own
  changelog. Fix the fixture, not the rule.
- **Agent hook configs from any assistant** (`aisec`). Auto-running `command`
  fields were only recognised in Claude-format paths; Cursor, Windsurf, Cline, Roo
  and friends went unread. Claude-specific paths are all retained — detecting only
  one vendor was the defect; removing it would be a worse one.
- **CVE-2026-53753 class rule** (`sast`, bundled offline ruleset). Attribute
  denylists guarded solely by `startswith("_")`, which let `gi_frame` / `f_back` /
  `tb_frame` walk out of a sandbox. Scoped to one recognisable shape and rated
  MEDIUM confidence, because "is this sandbox sound" is undecidable.
- **A Rust workspace** under `rust/`, with the never-execute invariant test ported
  first. This was the status when the workspace landed; `secrets` is now the first
  detector port under ADR-001 Amendment 2, while the binary still refuses to scan
  because no engine is wired into the CLI. See
  `references/ADR-001-engine-language.md`.
- **A cross-language differential contract** (`references/differential/`). 🔴 The
  `*.expected` files are contracts, not fixtures — never regenerate one to make a
  test pass.

### Fixed

- **`sca` no longer reports a clean scan when osv-scanner analysed nothing.** A
  target with no recognised lockfile produced `status: "ok"` and zero findings,
  which is indistinguishable from a genuinely clean result. It now reports honestly
  that nothing was analysed.
- **Two audit-found gaps where a guard's comment outran the guard**: an invariant
  sweep whose "covers EVERY backend" claim keyed on a hand-written list, and a
  call-site guard that exempted the entire file it was guarding. Both fixed by
  writing the missing enforcement rather than softening the prose. Recorded in
  `references/audits/2026-08-10-independent-audit.md`.

### Changed — ⚠️ breaking for machine-readable consumers

- `SCHEMA_VERSION` is now **2.0**. Two `rule_id`s were renamed as part of making
  hook detection vendor-neutral: `claude-hook-autorun` → `agent-hook-autorun` and
  `claude-hook-autorun-dangerous` → `agent-hook-autorun-dangerous`. Anything
  keying on those strings — `--fail-on` filters, JSON consumers, dashboards —
  needs updating. See `references/SCHEMA.md`, `schema_version 2.0`.

## 1.0.0

⚠️ **Not a release — a version number.** `pyproject.toml` says `1.0.0`, but nothing has
been tagged and nothing is published to PyPI. This entry records the state that
version designates, not a distribution event.

Four engines (`sast`, `secrets`, `sca`, `aisec`), the
interpretation layer (dedup, ranking, false-positive filtering with stated
reasons), text and JSON reporting, and bundled offline Semgrep rules.
