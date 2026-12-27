# PRAETOR - Limits and Residual Risk

PRAETOR is a high-signal aid, **not** a proof of security. A security tool that
oversells itself is worse than none, because it manufactures false confidence.
This document states plainly what PRAETOR cannot do. Read it before acting on a
"clean" result.

## The one rule

**A clean scan means "nothing matched these rules," never "this code is safe."**
Absence of a finding is not evidence of absence of a vulnerability. Treat every
finding as a lead to verify, and every clean result as an incomplete negative.

## Structural limits (true of the whole tool)

- **Static analysis only.** PRAETOR never runs the target. It cannot find
  runtime-only bugs, logic errors, broken business-authorization, race
  conditions, or anything that only manifests during execution.
- **No inter-file dataflow / taint tracking** in the built-in engines. They work
  line- and file-locally. Semgrep adds intra-file dataflow for its rules, but
  whole-program taint analysis is out of scope.
- **Allowlisted text/source files only.** The walker opens files whose extension or
  extensionless name is in PRAETOR's `TEXT_EXTS`/`TEXT_NAMES` allowlists. Compiled
  binaries, images, archives, and ordinary text-like formats outside those lists
  (for example `.csv`, `.log`, `.jsonl`, `.ndjson`, `.har`, or `.out`) are skipped.
  The exclusion list is not exhaustive and may change as formats are measured;
  a clean result is not evidence that an unlisted format was read. A secret or
  payload inside a binary blob will not be seen (except the specific base64-unwrap
  case).
- **Files above the size cap** (default 3 MB) are skipped; large minified bundles
  or data files may hide issues.
- **External tools inside the target are not used.** Semgrep, osv-scanner,
  pip-audit, npm, Docker and WSL are started only from an absolute PATH entry
  outside the scan target, so a tool in the scanned project's own virtual
  environment is refused, and that engine is `unavailable` unless another copy exists.
  For a single-file target, the directory of that file counts as the target.
- **A rule file inside the target does not count as coverage.** A `--semgrep-config`
  path in the target runs, and its findings count, but the coverage line ignores it.
  The same applies if any link or folder on the way to a rule file lies in the target,
  also when it leads out again. A hard link or a mount of a target file is not recognised.
- **A report can hold a secret. Treat it as private.** The snippet of a finding is a line of
  the target. PRAETOR masks a secret where a pattern finds it in that line. This is not
  complete. A finding of another engine than `secrets` can print a secret that the secrets
  engine reports, for example a password after `password =`. The same secret can print once
  more on another line. A secret that PRAETOR does not report prints, and so does a file name.
  CHANGELOG lists the known cases under "What can still print".
- **What a mask shows.** A masked secret prints as eight stars, without its length. The snippet
  of a `secrets` finding ends at the first secret of the line. A private key block shows only
  a short form of its header and `(redacted)`. The confidence of a finding,
  and the words "low entropy" or "high entropy", tell a little about the value.
- **A fingerprint does not tell that a secret has another value.** Another value in the same
  place has the same fingerprint. So has a new line in the same file with the same text before
  its secret: group by fingerprint and count. Of the private keys in one file, the fingerprint
  tells only the number: a key that is replaced by another key keeps it.
- **A fingerprint is a hash of the snippet as it is shown.** Where a snippet holds a password
  in clear, somebody can test guesses against the fingerprint too.
- **The path of a config URL prints.** The report shows a `--semgrep-config` URL without its
  password, query and fragment, but with its path. Other users of the machine can see the
  whole URL in the process list while semgrep runs.
- **Install PRAETOR in an environment of its own** (pipx, or a venv). Its modules have short
  top-level names such as `core` and `report`. Another package with the same module name in
  the same environment can overwrite one of them, or be overwritten.
- **Do not install PRAETOR into the folder that you scan.** The folder of its modules is
  trusted, rules included. With `pip install --target`, files that are already there stay.
- **The operator's own settings are trusted.** The tools run in an empty temporary
  directory, with PATH and PYTHONPATH entries that lead into the target removed.
  These are NOT checked: other variables that name code by an absolute path in the
  target (LD_PRELOAD, LD_LIBRARY_PATH, PYTHONHOME), a program or module that a tool
  finds by itself through a link into the target, and the user-level configuration
  of each tool. On Windows the tool lookup was tested by simulation only.
- **PYTHONPATH also applies to PRAETOR itself.** Python reads it at start-up, before
  PRAETOR can check it. With an entry that is empty, relative or inside the target,
  the target's `sitecustomize.py` runs. `PYTHONPATH=/opt/x:` has an empty entry.
  Unset PYTHONPATH, or start with `python -I scripts/praetor.py`, which ignores it.

## Only new findings

`--new-since` fails a gate only on a finding that the older folder does not
already hold. These limits still apply.

- **New and known.** A renamed or moved file is new. A changed line is new. A
  line is also changed when only its line end or the spaces at its end change,
  for example a change from LF to CRLF. A higher severity is new. Moved lines
  stay known. A higher confidence alone stays known.
- **A backslash in a name.** A file or folder with a backslash in its name
  gives exit 3 with `--fail-on`, also when it is old. Rename it.
- **A file that was not examined.** A manifest of MCP servers that is not
  strict JSON, and a model file that no parser knows or whose examination
  stopped early: new or changed, exit 3.
- **A file that is read only in part does not block.** More than 200 encoded
  texts in one file (normal in a lock file), a line over 6000 characters
  (over 4000 for some secret rules), more files than the cross-file step
  reads (20000), an HDF5 file. Text behind such a limit is not seen. stderr
  names the file.
- **A folder that cannot be listed** gives exit 3.
- **Some findings use the whole file.** Then each edit in that file makes the
  old finding new. This is so for a git hook, for a constant used from another
  file, for a settings file in which a hook has `args`, and for a file with a
  NUL byte. It is also so when the last line of the finding is not sure, so
  `end_line` is 0. A manifest with two servers on one line is not in this list:
  those findings are identified by that one line. A change to that line makes
  them new. A change on another line does not.
- **Worse data that reaches an unchanged line is not new.** A changed variable
  above an old `curl` line is one example. The report shows such findings in
  "KNOWN, BUT THIS FILE CHANGED". They do not change the exit code.
- **A newly published weakness is known when the package did not change.**
  One run scans the target and each base, one after the other, with the same
  advisory databases. A weakness published today for a package that did not
  change is found in both, so it is known and does not block. A scan at
  regular times without `--new-since` finds it. An advisory that appears or
  changes between the two scans of one run can make a finding new.
- **`--new-since` reads all folders except `.git`.** The package engine keeps
  its own list of skipped folders for manifests: `.git`, `node_modules`,
  `venv`, `.venv`, `__pycache__`, `dist`, `build`, and `vendor`.
- **A file that no engine could read.** Old, unchanged and with the same kind
  of error, it does not block, and the report names it. The compare uses the
  file bytes and the kind of the error. New or changed: exit 3. An engine
  reason without a file: exit 3.
- **A file that cannot be opened.** No permission: exit 3 also when the file
  is old, because the content cannot be compared.
- **The time is that of all scans together.** A large tree can need
  `PRAETOR_SEMGREP_TIMEOUT`. Each scan has its own Semgrep budget. A large
  lockfile can need `--max-file-size`.
- **"Gone" does not mean fixed.** A finding that is merged into the base is
  known from then on.
- **A known line that moves to a worse place in the same file is known.**
- **A new use of an old file that PRAETOR cannot read is not seen.**
- **A code file over 3 MB is not read by the code engine.** Old and unchanged,
  it does not block. New or changed, it does.
- **A minified bundle can give a partial parse.** Old and unchanged, it does
  not block. A rebuild that changes the file gives exit 3.
- **Files of a type that PRAETOR does not know, submodules and links are not
  read,** in the same way as without the option. A file without a suffix, or
  with a name that PRAETOR does not know, such as `kubeconfig` or `config.bak`,
  is not opened, so a secret in it is not seen.
- **The caller chooses the base.** A wrong base gives a wrong answer. Rules
  from the registry and advisories are asked for each scan and can change
  between them.
- **SARIF has no field for new or known in this version.**
- **Used as a gate before a push, the script trusts that a stored object has
  the content that its name says.** A server refuses a push with such a false
  object, unless it already holds the true one. The check on the server is the
  one that decides.
- **Joined findings.** PRAETOR joins findings of one place that mean the same.
  When a lower one of them is new, the joined finding counts as new with its
  highest severity: exit 1 for a change next to an old HIGH finding is possible.
- **No readable file left.** A change that leaves no file that PRAETOR can
  read gives exit 3.

## Per-engine limits

### secrets
- **Denylists are never exhaustive.** New, rotated, or vendor-specific token
  formats not in the provider list will be missed unless entropy catches them.
- **Entropy trades recall for precision.** The generic/entropy detector is tuned
  to avoid drowning you in false positives, so it will miss low-entropy or
  cleverly-formatted secrets. Conversely, some high-entropy non-secrets (novel
  hash/ID formats) may still surface as LOW-confidence findings.
- It flags a secret's **presence in text**; it does not verify the credential is
  live, nor that it has not already been rotated.

### sast (Semgrep)
- **Coverage equals the active ruleset.** The bundled rules plus the default
  registry packs are good but finite. A vulnerability class with no matching rule
  is invisible.
- Registry packs require **network access** in every run. Without it semgrep ends the scan
  after its retries, no rule runs, and SAST is `error`. Offline mode (`--no-registry`)
  runs only the bundled baseline - fewer rules.
- **A registry pack or `--semgrep-config` that cannot be resolved grants no coverage.**
  PRAETOR reads the languages and path filters of each source from a dump that semgrep
  makes. It does not use a dump that leaves a doubt, for example when the text of a rule
  looks like a field of the dump. The source still runs, and its findings count. The
  detail names it after `unresolved:`. All these sources together get at most half of the
  time that is left, so that a slow registry does not take the time of the scan.
- **The coverage of a remote source is that of the moment before the scan.** Semgrep loads
  a registry pack or a config URL once for that question and again for the scan. When the
  source changes in between, the scan uses other rules than the detail counts. Use a local
  copy of the rules when this matters.
- Some registry rules are Semgrep-Pro-gated; unauthenticated runs may have reduced
  depth for those specific rules.
- **A script is scanned for the languages that its first line names, and for its suffix.**
  A shell script that starts Python on its own text (`exec python3 "$0"`) is shell only,
  and an interpreter that PRAETOR does not know (`deno`, `uv`) names no language. A
  symbolic link in the target is not followed, so a script outside it is not scanned.
  A file in `.git/hooks` is scanned, but no `*.sample` file there is: git never runs one.
- **A script that semgrep reports as not parsed blocks a gate.** The status is
  `partial-parse` or `error`, and `--fail-on` gives exit 3. A Python zipapp (a `#!` line
  and then zip data) can be such a file.
- **A second scan reads a copy with another name.** A rule with a path filter (`paths:
  include` or `exclude`) does not see the real path of a script that its suffix hides. It
  can miss that script, or report it although the filter leaves it out. PRAETOR does not
  apply the filter itself. The detail names the source, the number of such rules and the
  number of files, and ends with `SAST: PATH FILTER GAP (<language>)`. It also names a
  source that the target controls, or that cannot be resolved, as not checked, whether it
  has a filter or not. The text
  report shows `[ran+GAP]`. A rule with a path filter is no coverage of these scripts, but
  the gap alone does not block `--fail-on`, also when the filters leave out every copy of
  a language. When each rule for a language has an `include` filter, or comes from a
  source that the target controls or that cannot be resolved, its scripts get no second
  scan, and the report says `NO COVERAGE (<language>)` without a word about the filter.
  With semgrep 1.177.0 in December 2026, 58 of the 812 rules in the three default packs
  had a path filter.

### sca
- Sees only **declared dependencies in supported lockfiles/manifests**, checked
  against known-advisory databases (OSV / GHSA / PyPI). It cannot see vendored,
  dynamically-loaded, or system dependencies, and it cannot find **zero-days** (by
  definition unlisted).
- Advisory data changes daily; a "clean" result is only as current as the
  database at scan time. Re-scan regularly.
- Severity for advisories lacking both a label and a CVSS vector defaults to
  MEDIUM - a reasonable placeholder, not a judgment of true impact. (pip-audit's
  default output carries no severity, so its findings default to MEDIUM.)

#### SCA dependency-tool boundary (what the backends do to the target)
- The SCA engine is the only one that invokes an **external tool** as a
  subprocess. Those tools are **static** with respect to the target's code:
  osv-scanner reads lockfiles; **pip-audit runs with `--disable-pip`**, which
  forbids pip from resolving or **building** the requirements -- so no
  attacker-controlled `setup.py`/PEP517 backend is executed. `--no-deps` alone
  does NOT provide this; `--disable-pip` is what makes the scan safe against a
  hostile `requirements.txt`.
- `--disable-pip` requires **fully-pinned** requirements. If a `requirements.txt`
  is unpinned/unresolvable, PRAETOR reports SCA `status: error` (results
  incomplete) and **never** falls back to a resolving mode. Prefer **osv-scanner**
  (a pure static lockfile read) as the safest SCA backend for untrusted code.
  That preference is about never executing the target. osv-scanner still sends
  the package names and versions it read to the OSV API.
- **npm audit** reads the lockfile with the registry pinned on the command line,
  and it works on a copy of the lockfile and the dependency fields of `package.json`,
  in a private directory outside the target. The target's **`.npmrc`** is not read; your own `~/.npmrc` is.
  When either file is a link or cannot be read as data, SCA reports `status: error`.
- **osv-scanner runs without call analysis**, which would start the `go` command on
  the target. It therefore also reports Go advisories whose code is never called.
- These tools send the package names and versions read from the target's
  manifests to their advisory services. There is no air-gapped SCA backend today.

### aisec
- **Pattern-based.** A determined adversary can rephrase a prompt-injection or
  exfiltration payload to evade the regexes. This engine raises the **cost** of an
  attack and catches the common and lazy cases; it does not close the class.
- It flags **structure and phrasing**, not intent. A legitimate file that
  discusses these techniques (security docs, this very tool) can match - hence the
  false-positive filter and the FILTERED bucket. Review, do not blindly trust the
  suppression.
- New smuggling channels (novel invisible code points, steganographic encodings)
  beyond the covered set will be missed.
- **Encoded payloads are decoded ONE level and rescanned.** A payload wrapped
  twice - base64 of base64 - is not found. This is a bound, not an oversight:
  following attacker-chosen nesting to an attacker-chosen depth is how a scanner
  is made to spend an unbounded amount of time on one file. ROT13 and other
  substitution ciphers are not attempted at all.
- **Agent configs inside skipped directories are reached BY NAME.** A hostile
  `.cursor/hooks.json` under `vendor/` or `node_modules/` is found, because
  `engine_aisec.is_agent_config_path` names the shapes this engine recognises and
  a second walk admits them. ⚠️ That is an ENUMERATION - agent hook configs, MCP
  manifests, git hooks. A vendor spelling absent from those lists is still
  invisible inside a skipped directory. The **prose** rules deliberately do not
  run over vendored trees at all.
- **Named gap — long-line window overlap.** INJECTION and EXFIL run over a line
  longer than 6000 characters in overlapping windows, on the line and on a
  whitespace-collapsed copy of that line. The overlap is 1024 characters. The
  collapsed copy closes every span that was long only because of whitespace:
  `\s+` or `\s*` between tokens; the leading `^\s*` on
  `prompt-injection-system-role`; and `sudo\s+\S` on `privilege-escalation`
  (`\S` itself is one character). `markdown-image-exfil` is no longer a window
  gap: on a line longer than 6000 characters a dedicated linear check walks
  `](` + `http(s)://` anchors. The URL runs from after `https?://` to the
  first whitespace or `)`. The regex needs that terminator to be `)`. The
  check then looks at every keyword occurrence, including overlapping ones,
  and every `?` in the last 513 characters of that URL (200 after the
  keyword, the longest keyword, 300 between `?` and the keyword, and
  the `?` itself), with the same IGNORECASE
  keyword list as the regex, measured on the original characters, and
  applies the same query-string bounds as the regex. Anchors that share a
  terminator already examined are skipped. A keyword after the `)` does
  not count. The check may report more than the regex: it does not require
  `[` before `]`. Independent of window size. A
  match whose span still exceeds the overlap after whitespace is collapsed
  can sit across a window boundary and be missed. Those remaining unbounded
  spans, inspected rule by rule in the INJECTION and EXFIL tables, are:
  `remote-code-pipe` `python[0-9.]*`; and `sensitive-file-read`
  `id_[a-z0-9]+`. Every other INJECTION / EXFIL match is bounded by the
  regex once whitespace runs are one character, or is covered by the
  markdown-image-exfil whole-line check. This list cannot cover homoglyph
  scanning or the decoded-payload pass, which still skip the long line; it
  cannot cover a rule added later without re-reading those tables; and it
  cannot cover filler that is not whitespace. Homoglyph scanning and the
  decoded-payload pass still skip the long line; the coverage finding names
  that. Python `re` treats a window's end as the end of the string, so `\b`,
  `$` and `\Z` can match in the middle of a word at a window edge. That only
  adds findings. Line-oriented suppression passes in `scripts/praetor.py`
  keep a finding whose line is longer than the aisec 6000-character cap,
  without examining that line. Unproven means keep. Length is not a reason
  to suppress. The filter for LOW-confidence phrasing in documentation stays.

## Attack chains (the `chains` report section)

- **A chain is a hypothesis, never a demonstrated exploit.** It says these
  findings could compose into this path; go verify. It does not assert the path
  is reachable, that the injected text will be read, or that the hook will fire.
- **Read the `basis` line, because it is the evidence the severity rests on.**
  `same-file` means both links come from one file, which is real evidence of
  composition. `same-tree` means only that both appear somewhere in the scan -
  weak evidence, and those chains are capped at MEDIUM for exactly that reason.
- 🔴 **Tree-wide co-occurrence is close to certain in any large repository.** An
  earlier version required only that, and produced a confident, entirely false
  HIGH chain on this repository's own tree. If a `same-tree` chain looks
  compelling, that feeling is the thing to distrust.
- ⚠️ **Every chain today has exactly TWO links.** The correlator walks a chain's
  link list generically, so an N-link chain needs only a table entry - but none
  exists. A three-way composition is reported as its separate two-link parts,
  never as one finding.
- **Chains are computed over ACTIVE findings only** and can only ADD a section.
  Nothing here suppresses, downgrades or re-buckets a finding. A filtered finding
  cannot form a link.

## Agent capability profile (the `capability_profile` report section)

- **A capability reads PRESENT or `none`, never SAFE.** `none` means no rule
  matched it - the same claim PRAETOR makes everywhere else. A profile with every
  dimension at `none` is not a clean bill of health.
- **The profile inherits every limit of the findings it reads.** It is computed
  from active findings, so an engine that missed something reports a capability as
  absent that is present. A breaker audit demonstrated exactly that: a secrets
  miss propagated straight into `holds_credentials: none` on a tree holding a
  credential.
- **Evidence is split into production and test/example paths, and neither is
  dropped.** A capability evidenced only by fixtures is still reported, marked.
  Suppressing it would be suppression on PATH ALONE, which this project forbids.
- ⚠️ **`executes_on_load` covers `DANGEROUS_HOOK` plus a hand-kept list of rule
  ids** (today: `npm-lifecycle-exec`). A future rule describing install-time or
  load-time execution must be added by hand. Nothing enforces that.

## Coverage caps, and what each one discloses

Every cap below reports itself. That is deliberate: a cap the operator can see is
a decision, and a cap nobody records is a blind spot. A breaker audit found the
one that did not report and turned it into a clean scan over a live-shaped
credential.

| Cap | What it drops | How it discloses |
|---|---|---|
| `--max-file-size` (3 MB) | the whole file, every engine | `file-too-large-skipped` finding + `meta.scope.oversize_files` |
| 4000-char line | the UNANCHORED secrets passes only; provider and connection-string rules read the whole line | `secrets-long-line-skip` finding, naming which passes ran |
| 6000-char line | homoglyph scanning and the decoded-payload pass; INJECTION and EXFIL still run in overlapping windows on the line and on a whitespace-collapsed copy. `markdown-image-exfil` is also checked on the whole long line. A match whose span exceeds the overlap even after collapse is a named gap (see aisec above). Line-oriented suppression keeps a finding on such a line without examining it | `aisec-long-line-skip` finding, naming which passes skipped and which ran in windows |
| decode depth 1 | anything wrapped more than once | stated here; no per-file finding |
| `--exclude`, skip dirs | matching paths | `meta.scope.skipped_dirs`, `excluded_by_pattern` |

⚠️ These disclosures are reported at INFO in the COVERAGE category. They do NOT
gate. A repository with a large asset has done nothing wrong, and a cap that
failed builds would be switched off - which is worse than one that reports.
Gating on reduced coverage is the operator's decision; `--allow-degraded` and
`--fail-on INFO` exist for it.

## False positives and false negatives

- **False positives** are surfaced in a separate FILTERED bucket with a reason,
  or shown as LOW confidence - not deleted. You are expected to judge them.
- **False negatives** are the dangerous ones and are invisible by nature. Do not
  infer their absence from a clean report. Combine PRAETOR with code review,
  runtime testing, and defense in depth.

## Operational notes

- Running against **untrusted code is safe**: no engine builds, runs, imports, or
  evaluates the target's code (the SCA `pip-audit` path uses `--disable-pip`
  specifically so a hostile `requirements.txt` cannot trigger a build -- see the
  SCA boundary above). PRAETOR's own code makes no network call. Two kinds of
  call happen through the tools it runs: Semgrep registry rules (off with
  `--no-registry`), and the SCA backends, which send the package names and
  versions read from the target's manifests to their advisory services
  (osv-scanner to the OSV API, pip-audit to its vulnerability service, npm audit
  to the pinned registry). There is no air-gapped SCA backend today. For a run
  that sends nothing, use `--no-registry` and leave `sca` out of `--engines`. What
  the operator's own environment can still bring in is listed under "The operator's
  own settings are trusted" above.
- PRAETOR does not replace a human security review, a penetration test, or a
  threat model. It is a fast, repeatable first pass that catches a large fraction
  of common mistakes and frees a reviewer to focus on the rest.

## A second implementation exists, and that is itself a risk

A Rust workspace lives under `rust/`. `secrets` is the first detector port in
`praetor-core`, but no Rust engine is wired into the CLI; Python remains the only
implementation users can run. The second implementation therefore already exists
as code even though it is not yet a user-selectable scanner.

**The failure mode is two implementations that quietly disagree.** A detector
ported with a subtly different notion of what a "line" is, or of which characters
are letters, produces a finding in one implementation and silence in the other,
while both test suites stay green — because each is consistent with itself. That is
not hypothetical: a line-definition mismatch between Python's `str.splitlines()`
and the `\n` convention every other tool uses was a real, exploitable suppression
bypass in this scanner, and it was found **by porting** — the whole test suite, the
self-scan and code review all passed over it.

The controls, such as they are:

- `references/differential/` holds a shared corpus and a committed expectation both
  implementations must reproduce. 🔴 The `*.expected` files are contracts; a
  regenerated expectation agrees with whatever produced it and catches nothing.
- Acceptance is defined as identical `(engine, rule_id, file, line)` sets, not as
  "both suites pass."
- ⚠️ **Known gap, stated rather than left to be discovered:** that comparison keys
  on location, so it **cannot detect description drift** between the two
  implementations, and the corpus is finite — two implementations can still share a
  bug on an input shape it does not contain. Differential testing bounds divergence;
  it does not eliminate it.
