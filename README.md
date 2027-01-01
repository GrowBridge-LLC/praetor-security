# PRAETOR

**Multi-engine static security analysis for code, repos, and AI agent skills.**

PRAETOR fuses five complementary security engines into a single prioritized,
deduplicated, false-positive-filtered report - human-readable and JSON. It is
built as a [Claude Code](https://docs.claude.com/en/docs/claude-code) skill but
the scanner (`scripts/praetor.py`) is a standalone Python CLI that runs anywhere.

It is **static**: it reads files and never executes, imports, installs, builds,
or evaluates the code it scans. PRAETOR's own code makes no network call. Two
kinds of call happen through the tools it runs: Semgrep registry rules (off with
`--no-registry`), and the SCA backends, which send the package names and versions
read from the target's manifests to their advisory services (osv-scanner to the
OSV API, pip-audit to its vulnerability service, npm audit to the pinned
registry). There is no air-gapped SCA backend today. For a run that sends
nothing, use `--no-registry`, name no `--semgrep-config` except the absolute path of a
file or folder that exists, and leave `sca` out of `--engines`. With the docker
runtime, the first run also downloads the Semgrep image; get it before with
`docker pull semgrep/semgrep:1.177.0`. The SCA
`pip-audit` path runs with `--disable-pip` so even a hostile `requirements.txt`
is never built -- see [`references/LIMITS.md`](references/LIMITS.md).

![PRAETOR text report: engine status and the first findings](https://raw.githubusercontent.com/GrowBridge-LLC/praetor-security/main/docs/images/report.svg)

## Start here

| Need | Where |
|------|-------|
| First scan | [Walkthroughs](https://github.com/GrowBridge-LLC/praetor-security/blob/main/docs/WALKTHROUGHS.md#a-first-scan) |
| Vet a skill or plugin before you install it | [Walkthroughs](https://github.com/GrowBridge-LLC/praetor-security/blob/main/docs/WALKTHROUGHS.md#b-vet-a-skill-plugin-or-mcp-server) |
| Fail only on new findings | [Walkthroughs](https://github.com/GrowBridge-LLC/praetor-security/blob/main/docs/WALKTHROUGHS.md#c-fail-only-on-new-findings) |
| GitHub Action | [Walkthroughs](https://github.com/GrowBridge-LLC/praetor-security/blob/main/docs/WALKTHROUGHS.md#d-a-check-for-each-pull-request) |
| Commit hook | [Walkthroughs](https://github.com/GrowBridge-LLC/praetor-security/blob/main/docs/WALKTHROUGHS.md#f-commit-hook) |
| Install with an AI coding agent | [Install with an agent](https://github.com/GrowBridge-LLC/praetor-security/blob/main/docs/INSTALL-WITH-AN-AGENT.md) |
| Roadmap | [Roadmap](https://github.com/GrowBridge-LLC/praetor-security/blob/main/references/ROADMAP.md) |
| What it cannot find | [Limits](https://github.com/GrowBridge-LLC/praetor-security/blob/main/references/LIMITS.md) |

---

## Why PRAETOR

Most scanners do one thing. PRAETOR combines five lenses and, crucially, adds an
**interpretation layer** that turns N raw tool outputs into one coherent,
ranked answer - the part that usually separates a useful security review from a
wall of noise.

It also covers an attack surface almost no classic scanner does: the
**AI-security / agent-supply-chain** threats that a self-improving agent or an
LLM-in-the-loop pipeline actually faces - prompt injection hidden in docs,
invisible-Unicode instruction smuggling, data-exfiltration patterns, and
dangerous auto-run hooks.

## The five engines

| Engine | Finds | Backend | Requires |
|--------|-------|---------|----------|
| **sast** | Bundled pinned coverage for Python, JavaScript and TypeScript `.ts`/`.tsx`; enabled registry packs and trusted `--semgrep-config` rules add coverage for their languages, and the report names the source | [Semgrep](https://semgrep.dev) (OSS) + bundled offline rules | `semgrep` (native / WSL / Docker) |
| **secrets** | Hardcoded API keys & tokens (AWS, GCP, GitHub, Slack, Stripe, OpenAI, Anthropic, Google, Twilio, SendGrid, npm, JWT), PEM private keys, DB connection-string passwords, base64-wrapped secrets, high-entropy strings | built-in (stdlib) | nothing |
| **sca** | Known-vulnerable dependencies with CVE/GHSA IDs, severity, and upgrade path | [osv-scanner](https://github.com/google/osv-scanner) -> [pip-audit](https://github.com/pypa/pip-audit) -> `npm audit` | one of those (optional) |
| **aisec** | Prompt-injection payloads, invisible-Unicode / [Trojan Source](https://trojansource.codes/) smuggling, data exfiltration, dangerous auto-run hooks (Claude Code, Cursor, Windsurf, Cline / git / npm lifecycle), safety-bypass instructions | built-in (stdlib) | nothing |
| **model** | Dangerous globals (`os.system`, `subprocess.*`, `builtins.eval`, pickle gadget-chain components, ...) referenced inside `.pt`/`.pth`/`.ckpt`/`.pkl`/`.pickle`/`.npy`/`.npz`/`.h5`/`.hdf5`/`.keras`/`.bin`/`.joblib`/`.dill`/`.model` files, via pickle-**opcode disassembly** (`pickletools.genops()` -- never `pickle.load`); a bounded heuristic for Keras `Lambda`-layer RCE in HDF5; `.safetensors` recognized as safe-by-design | built-in (stdlib) | nothing |

The `secrets`, `aisec`, and `model` engines are pure Python standard library and
always run. If a SAST or SCA backend is missing, that engine reports
`unavailable` / `[BLIND]`; an explicit `--fail-on` gate refuses that scan.

## Install

Install the current release from PyPI:

```bash
pipx install praetor-security     # or, in a new venv: python -m pip install praetor-security
praetor --version
```

Give PRAETOR an environment of its own. PRAETOR's modules have short names such as
`core` and `report`, and another package with the same names can overwrite them.

The distribution name is `praetor-security`; the `praetor` name on PyPI belongs
to an unrelated project. To install the development version from source instead:

```bash
git clone https://github.com/GrowBridge-LLC/praetor-security
cd praetor-security
pip install .          # provides the `praetor` command
praetor --version
```

Or without installing anything at all — see below.

PRAETOR has **no runtime dependencies** — deliberately. A tool that vets other
people's dependencies should not arrive with a large dependency tree of its own.
The secrets and AI-security engines are pure standard library and work
immediately; the SAST and SCA engines shell out to external binaries *only if you
install them*, and report themselves `unavailable` rather than silently returning
zero findings if you do not.

You can also run it straight from a clone with no install at all:

```bash
python scripts/praetor.py <target>
```

### Optional engines

Only **Python 3.10+** is strictly required. Install the optional engines for full
coverage:

```bash
# SAST engine (Semgrep). Runs natively on macOS and Linux. Prefer an isolated
# environment (pipx / venv) to avoid disturbing other packages:
#
# ⚠️ WINDOWS: a native `pip install semgrep` installs a launcher that exits 1
# with no output -- semgrep-core is not built for native Windows. Use WSL or
# Docker (see below). PRAETOR reports this honestly as [error] or [BLIND]
# rather than as a clean scan, but the sast engine WILL be unavailable until
# you provide one of those runtimes.
pipx install 'semgrep==1.177.0'

# SCA engine (osv-scanner - preferred, language-agnostic):
winget install Google.OSVScanner        # Windows
brew install osv-scanner                # macOS
#   or download a release binary: https://github.com/google/osv-scanner/releases
# Fallbacks (auto-detected): pip-audit (Python) or npm audit (Node), no install
#   needed if you already have pip-audit or npm.
```

If Semgrep will not run natively on your platform, PRAETOR can invoke it via WSL
or Docker with `--semgrep-runtime wsl|docker`.

## Usage

After an install the command is `praetor`. A clone without install uses
`python scripts/praetor.py`.

```bash
# Full scan, human-readable report
praetor /path/to/target

# JSON for CI or another tool, written to a directory
praetor /path/to/target --format json --out ./praetor-out

# Vet an untrusted skill/plugin with just the built-in engines (no external tools)
praetor /path/to/skill --engines aisec,secrets

# Sends nothing: bundled Semgrep rules only, and sca left out of --engines
# (on native Windows: --semgrep-runtime wsl)
praetor /path/to/target --no-registry --semgrep-runtime native --engines sast,secrets,aisec,model
# Works from a clone and from a pip install alike; set PRAETOR_RULES_DIR to
# point at a different ruleset location.

# CI gate: non-zero exit if anything HIGH or worse is found
praetor /path/to/target --fail-on HIGH --format json
```

### Options

| Option | Meaning |
|--------|---------|
| `--engines` | Comma list of `sast,secrets,sca,aisec,model` (default: all) |
| `--format` | `text`, `json`, `both`, or `sarif` (default: text) |
| `--out DIR` | Write `praetor-report.txt` / `.json` / `.sarif` to DIR |
| `--min-severity` | Hide active findings below this level |
| `--fail-on` | Exit 1 if any active finding is at/above this level; exit 3 if the scan was not measured |
| `--allow-degraded` | Accept a degraded scan's blind spot instead of exit 3, with or without `--fail-on` |
| `--sca-backend` | `auto` (default), `osv`, `pip-audit`, `npm` |
| `--semgrep-runtime` | `auto` (default), `native`, `wsl`, `docker` |
| `--no-registry` | Bundled Semgrep rules only; no rule packs are fetched. With the docker runtime, the first run still downloads the image |
| `--semgrep-config` | Extra Semgrep `--config` (repeatable). An existing local path stays local. Each other value goes to Semgrep as it is, and Semgrep can fetch it from the network, even with `--no-registry`: `p/...`, `r/...`, `s/...`, `r2c`, `auto`, a URL, a path that does not exist. |
| `--exclude REGEX` | Exclude matching relative paths (repeatable) |
| `--new-since DIR` | Folder of the older state (repeatable). Marks each finding new or known. With `--fail-on`, fail only on a new finding |
| `--only-new-script` | Print the full path of the installed `only-new` script and exit |
| `--max-file-size` | Skip files larger than N bytes (default 3 MB) |
| `--jobs N` | Worker processes for `secrets` and `aisec`. `0` (default) is automatic: one process when that engine's files together are under 2 MB, otherwise `min(4, usable cores)`. `1` is one process. `N` above 1 uses `N` workers. A negative value or a value over 64 is a usage error. With any value but 1, Semgrep runs beside secrets and aisec. When the target is the source folder of PRAETOR, aisec uses one process, whatever `--jobs` says. |
| `--honor-inline-ignores` | Honour the scanned tree's own `nosec` / `nosemgrep` / `praetor:ignore` comments. Off by default; use only on a tree you own. If Semgrep rejects `--disable-nosem`, a default scan is an engine malfunction: SAST reports `error` and the process exits 3 even with no `--fail-on`, unless `--allow-degraded`, which exits 0 |

`praetor --help` lists the other options.

Exit codes: `0` no active findings at or above `--fail-on` — **`NO FINDING`, never `SAFE`**, `1` findings
at/above `--fail-on`, `2` usage/internal error, `3` the scan **was not measured enough to pass**. An enabled engine error or unrecognised status exits `3` even without `--fail-on`: report-only automation must not proceed after the scanner itself broke. An unavailable runtime is the deliberate report-only carve-out (it remains `[BLIND]` and exits `0` by default), but it still exits `3` under `--fail-on`. Zero files examined and PRAETOR/Semgrep scope disagreement also exit `3` under `--fail-on`. In every case the stderr names which and what to change.

🔴 **`3` exists because "no findings" and "nothing ran" are not the same result.**
An engine that dies produces zero findings for a reason that has nothing to do
with the target being clean, and until that reached the exit code a broken
semgrep runtime looked exactly like a passing scan. Pass `--allow-degraded` to
gate on findings alone when you knowingly accept the blind spot. `1` outranks
`3`, and both are non-zero, so a gate testing `if rc != 0` fails safe either way.

### Fail only on new findings

![PRAETOR text report: new and known findings after --new-since](https://raw.githubusercontent.com/GrowBridge-LLC/praetor-security/main/docs/images/new-since.svg)

`--new-since` compares the folder you scan with one or more folders of an older
state. The caller makes those folders. PRAETOR does not start git.

```bash
praetor HEAD --new-since BASE --fail-on HIGH
```

A finding is known when one base still holds the same finding at the same
severity or higher. The match uses the engine, the rule, the file path, and the
bytes of the finding. It does not use the line number. A finding that only moved
down in the same file stays known. A finding that no base holds is new. With
more than one `--new-since`, a finding is new only when every base lacks it.

With `--fail-on`, the exit code is the first matching row:

| Exit | Meaning |
|------|---------|
| `3` | Nothing was examined. No file was opened. |
| `1` | A new finding at or above `--fail-on` comes from an engine that worked in each base. An engine that could not read a named file in a base still worked in that base. This wins over all rows below. |
| `3` | The compare could not tell. The reasons are listed below. |
| `0` | No new finding at or above `--fail-on`, and nothing above applies. |

The second exit 3 has one or more of these reasons:

- An engine did not measure the target, for a reason other than an old unchanged file.
- A new or changed file was skipped or could not be read.
- The only new findings at or above `--fail-on` come from an engine that did not work in a base. An engine that could not read a named file in a base still worked there.
- All code of the target is in skipped folders.
- No engine measured the target.
- A file or folder has a backslash in its name.
- A new file was not examined, or a folder could not be listed.

A file that is read only in part does not give exit 3. Text behind such a
limit is not seen, so a change can hide a finding there. stderr names the
file under READ ONLY IN PART. The limits are in references/LIMITS.md.

Exit 0 means: no new finding. It never means: safe. Known findings can still be
in the report.

Wrong use exits 2 before any scan. That includes `--exclude`,
`--allow-degraded`, and `--honor-inline-ignores` with this option. It also
includes a target or a base that is missing, is a link, is not a folder, is an
empty name, or is the same folder as the other or lies inside it.

Without `--fail-on`, `--new-since` still marks findings. A new finding does not
then choose the exit code.

An export of a commit needs care. The `.gitattributes` of the change can leave
out a file (`export-ignore`) or change a file (`working-tree-encoding`). Export
with an empty attribute source. Git 2.41 or later is needed:

```bash
git read-tree "$SHA" && git --attr-source="$(git hash-object -t tree /dev/null)" checkout-index -a --prefix="$TMP/head/"
```

Set `GIT_INDEX_FILE` to a file outside the project. Submodules are empty folders
in such an export.

For a required check, the folder that is scanned must be the state that lands.
Two changes that are each checked against the same old main can both be green
and together be a problem.

### only-new

`ci/only-new.sh MAIN_COMMIT HEAD_COMMIT OUT_DIR` decides whether a change may
land. It needs Git 2.41 or later and GNU tools. Both commits are full hashes.
The caller must get the commit of main from the server, not from a name in the
local project that somebody can move. A gate starts the script of the installed
PRAETOR, never the copy in the project. The Action input `only-new` (default
`"false"`) runs this script on a pull request or merge group against the tip of
the default branch. `praetor --only-new-script` prints the path of the installed
script.

The script exports the trees, then starts PRAETOR. It takes the first `praetor`
on PATH. It prints the version and the path of that program. When
`PRAETOR_EXPECT_VERSION` is set, the version must match, or the script exits 2.
A value that is set but empty is a usage error and exits 2. A name that is not set stays allowed.
PRAETOR itself never starts git. A finding that is already on the default
branch is known. A secret that one commit adds and a later commit removes still
fails. Exit 0 means no new finding. It never means safe.

A required check uses this workflow. `pull_request_target` takes the workflow
file from the default branch, so the change cannot edit its own check. The
change is never checked out. Nothing of the change is run. Branches must be
up to date before a merge. A skipped job counts as passed, so the job has no
`if:`. The script exits 1 when it finds a new finding. It exits 2 when it
cannot decide. It exits 3 when a scan was not measured. A real secret must be
replaced at its provider. A new branch with one clean commit is the way out.
Submodules and links are named. They are not read.

```yaml
name: only-new
on:
  pull_request_target:
    types: [opened, synchronize, reopened, edited]
  merge_group:
permissions:
  contents: read
jobs:
  only-new:
    runs-on: ubuntu-latest
    steps:
      - uses: GrowBridge-LLC/praetor-security@0000000000000000000000000000000000000000
        with:
          only-new: "true"
```

Replace the placeholder hash with the full commit of the Action you pin.

## Output

Every finding includes: severity x confidence, engine, location, category,
CWE/OWASP mapping, a concrete fix, and a reference. Findings are sorted
most-dangerous-first. Likely false positives are moved to a separate **FILTERED**
section with a stated reason (never dropped silently). Detected secrets are
**redacted** where a pattern finds them, but not in every case. A finding shows a line of your
code, and that line can hold a password: see `references/LIMITS.md`. Treat a report as private.

The JSON report is a stable schema (`schema_version`) suitable for a CI job, an
apply-gate, or another agent to consume.

### The engine-status contract — read this before trusting exit 0

`report["meta"]["engines"]` is an object keyed by engine name (`sast`, `secrets`, `sca`, `aisec`, `model`).
Each value has a `status` field, one of: `ok`, `not-applicable`, `no-coverage`,
`disabled`, `unavailable`, `error`, `partial-parse`. `no-coverage` means PRAETOR
identified a language for which this release has no pinned SAST rules. It is a
named gap, never PASS and never silent; its detail is one or more deterministic
phrases such as `SAST: NO COVERAGE (shell)`. `unavailable`, `error`, and
`partial-parse` are blind spots — the engine did not produce a trustworthy
answer for that scan. **A consumer matching on this list by name must treat any
unrecognised word as a blind spot, never as a pass.**

🔴 **Without `--fail-on`, a blind engine still exits `0`.** This is the deliberate report-only
carve-out described above, and it means **a consumer that checks only the process exit code cannot
tell "clean" from "half the engines never ran."** Both look identical from the outside: exit `0`,
some findings or none. If your integration reads the report and decides anything based on it, check
`meta["engines"][name]["status"]` for every engine you care about — do not infer engine health from
the exit code or the finding count alone. (`--fail-on` closes this specific gap for you automatically,
by turning any blind spot into exit `3` — but only if you pass it.)

The current JSON `schema_version` is 5.4. The history of each version is in
[`references/SCHEMA.md`](references/SCHEMA.md).

## Verifying it works

The repo ships a deliberately-vulnerable sample and a clean baseline:

```bash
python references/test-corpus/_generate_corpus.py     # materialize fixtures
python scripts/praetor.py references/test-corpus/vulnerable   # expect many findings
python scripts/praetor.py references/test-corpus/clean        # expect ~none (from code engines)
```

All "secrets" in the corpus are fake, generated from harmless parts - see
`references/test-corpus/README.md`.

### On false positives, and what gets suppressed

Scanning code that legitimately *contains* security patterns — a scanner's own
rules, security documentation, example payloads — will match on those strings.
By default no comment, docstring, quotation or marker of a scanned file filters
a finding. PRAETOR still moves aside a reviewed heuristic, a known example
token, a reviewed flag allow list for its own source folder, and an ignore
marker when the user asks:

| Pass | Suppresses when… |
|---|---|
| **inline ignore** | `--honor-inline-ignores` is set **and** the flagged line carries `praetor:ignore` / `nosec` / `nosemgrep`. Off by default: the scanned tree writes its own comments. If Semgrep rejects `--disable-nosem`, a default scan is an engine malfunction and exits 3 even with no `--fail-on`, unless `--allow-degraded`, which exits 0 |
| **heuristics** | integrity hashes in real lockfiles/minified/generated assets, low-confidence AI-security phrasing of MEDIUM or less in documentation, low-confidence low-entropy secret-named assignments |
| **reviewed flag allowlist** | a `dangerous-permission-flag` finding on a reviewed exact line, when the scan target is the source folder of PRAETOR |

Apart from the reviewed heuristics and known example tokens, by default the
words of the scanned files do not filter a finding. A comment, a docstring, a
quotation, a prohibition or a string that seems unused stays active. Look at
the finding, or use `--honor-inline-ignores` with a marker.
The heuristic for LOW confidence in documentation uses the path together with
the rule and the confidence. A rename can move such a finding of MEDIUM or less
to FILTERED.
Comment syntax for an ignore marker is still selected from the flagged file's
type, never inferred from a line alone: a Markdown heading
and `//` within a YAML URL are content, not an authorization to suppress.
Unknown file types fail safe to code and keep the finding.

Nothing is deleted. Suppressed findings move to the **FILTERED** bucket carrying
the reason, so you can audit every suppression rather than trust it.

**Two properties worth knowing before you rely on this:**

🔴 **Secrets are never suppressed by context.** A shell command in a comment
is reported, because PRAETOR does not know which tool reads the file. A
*credential* in a comment is still leaked, because a secret is disclosed by
being written down, not by being executed.

⚠️ **Scope of that promise, stated exactly.** Context never hides a secret.
Example/template path-only secret suppression was removed; real credentials in
those files remain enforceable. Two heuristics can move a secret finding to FILTERED: a low-entropy value with a secret-like name, and a high-entropy string in a lock file or a minified or generated file.
With `--honor-inline-ignores`, an ignore marker can do it too.
The finding remains visible with a reason. So the accurate claim is *"context
never suppresses a secret"*, not *"nothing ever does"* —
**read the FILTERED bucket, do not assume it is all noise.**

🟢 **Suppression fails safe.** Unproven means KEEP. By default no comment
filters a finding. Unparseable source, an unfamiliar construct, a non-Python
file: the finding stays. A classifier that failed toward suppression would be
a scanner that goes quiet under exactly the conditions an attacker creates.

PRAETOR also **does not self-exempt**: there is no rule excusing files "because
they look like detection rules", and none excusing `tests/` — such a rule would
also excuse a real credential committed in a test file, which is a common real
leak. What remains after suppression is a short list a human can actually read.

## Honest limits

PRAETOR is a high-signal aid, **not** a guarantee of security. It is static
(no runtime/logic/authorization flaws), its coverage equals its rules and
advisory databases (never exhaustive), and its pattern-based AI-security engine
raises the cost of an attack rather than closing it. Treat every finding as a
lead to verify and every clean result as "nothing matched these rules." Full
detail in [`references/LIMITS.md`](references/LIMITS.md).

## Architecture

See [`references/ARCHITECTURE.md`](references/ARCHITECTURE.md) for how each engine
and the interpretation layer (dedup, ranking, FP filtering) work, and the design
decisions behind them.

### There is a second implementation, in progress

Python is the reference implementation and is what you get from a clone or
`pip install .`. A Rust workspace also lives under [`rust/`](rust/). The
`secrets` detector has a `scan()` entry point in `praetor-core` and is held to
the Python implementation by the differential runner; shared text handling,
SCA argv construction, and generated Unicode tables also exist there. No Rust
engine is wired into the CLI yet, so the binary refuses to scan rather than
pretend to.

If you are contributing, two things bind you before you touch either tree:

- Acceptance is **differential** — both implementations must produce identical
  `(engine, rule_id, file, line)` sets over one shared corpus.
- 🔴 `references/differential/*.expected` is a **contract, not a fixture.** Never
  regenerate it to make a test pass; a regenerated expectation agrees with whatever
  produced it, which is exactly the failure it exists to catch.

Rationale, conditions and the counter-argument that lost:
[`references/ADR-001-engine-language.md`](references/ADR-001-engine-language.md).

## License

**GNU Affero General Public License, version 3** - see [`LICENSE`](LICENSE).

PRAETOR was MIT-licensed until 2026-09-04. What that means for you:

- **Using PRAETOR to scan your code changes nothing.** Running a scanner over
  your repository, in a terminal or in CI, does not make your repository a
  derivative work. Scan whatever you like, including proprietary code.
- **Modifying PRAETOR and running it as a network service** does trigger the
  AGPL's section 13: your users must be able to get your modified source.
- **A licence change is not retroactive.** Every commit published before the
  change stays available under MIT, and anyone who obtained a copy under those
  terms keeps them permanently. The MIT text and the last MIT commit are
  recorded in [`LICENSE-MIT-HISTORICAL.txt`](LICENSE-MIT-HISTORICAL.txt) so that
  is checkable rather than remembered.
- ⚠️ **Some organisations prohibit AGPL software internally.** That is a real
  cost of this choice, stated here rather than discovered later.

**The frontier capabilities are in the open-source core, not held back.**
Attack-chain correlation, the agent capability profile and serialized-model
scanning all ship here, under this licence, with no cap and nothing phoning
home. They are the reason to choose PRAETOR, and they cannot be that if you
cannot see them work.
