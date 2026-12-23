# ADR-001 — PRAETOR's engine is ported to Rust

**Status:** ACCEPTED, 2026-08-10; amended 2026-08-22 and 2026-09-02; incremental port in progress. The `secrets` detector is ported in `praetor-core`; no Rust engine is wired into the CLI.
**Supersedes:** nothing. **Superseded by:** nothing. Amendments 1, 2, and 3 are all binding as of 2026-09-02.

## Decision

PRAETOR's engine is ported from Python to Rust, incrementally, under four binding
conditions (below). The Python implementation stays shipped and stays the
reference until the Rust one reproduces its output exactly.

### Binding SAST eligibility contract for the port

The Rust port does not yet have a SAST module. When SAST is ported, replaced or
otherwise wired into that CLI, it must preserve the Python reference contract:

- a language is eligible only when a ruleset pinned by that release declares it;
- eligibility is derived from those pinned rules, never a second language list;
- a detected language without pinned rules reports
  `SAST: NO COVERAGE (<language>)`, never `ok`, PASS or silence;
- optional registry or operator-supplied rules may add findings but cannot
  establish pinned coverage; and
- missing, unreadable or malformed pinned rules fail closed.

The differential corpus must include shell-only, Python-only and mixed
Python/shell targets before any Rust SAST path can replace the Python release
path. A pinned shell ruleset remains tracked separately in
https://github.com/GrowBridge-LLC/praetor-security/issues/2.

## Context

A project-wide ruling made Rust the default language. "Default" flips the burden
of proof: the question is no longer *"why Rust here?"* but **"why NOT Rust
here?"**, and the answer must be **named**, not assumed.

That ruling explicitly did **not** mandate rewriting working code — rewriting
working code is a recognised failure mode, and a port is a build: it gets a row,
an owner, an acceptance test, and a reason. This document is that reason.

## 🔴 The counter-argument, which lost — recorded because it is what makes this reversible

**This section is not a dissent to be tidied away.** *Every durable rule carries
the failure that bought it* is a **retirement precondition**: a decision with no
recorded counter-argument becomes immortal, because no future session can
re-test what it was never told the decision was weighed against.

The case for an exception was:

1. **The port buys nothing on the dependency story that motivated the default.**
   PRAETOR's value is orchestration: `sast` shells out to Semgrep (Python), `sca`
   to `pip-audit` (Python) and `osv-scanner` (Go). **A Rust PRAETOR still shells
   out to a Python Semgrep.** The subprocess boundary — and therefore the
   dependency burden on the user — is unchanged by the host language.
2. **The measured failures Rust was reasoned about did not include the ones
   actually occurring.** The dominant defect classes were enumeration errors and
   correction-propagation failures. Rust addresses neither.
3. **Cost:** ~2,900 working lines, a green suite, a committed regression
   baseline, and a packaged distribution — plus a long window in
   which PRAETOR exists as **two implementations**, which is the
   "two copies with no propagation path" defect in the one repository where a
   divergence means *a scanner that reports differently depending on which binary
   you ran*.

**This was put to the decision-maker and the ruling was Rust regardless.** The
objection did not prevail; it is preserved so that a future session with new
evidence can reopen the question honestly rather than rediscover it.

📌 **Condition 3 below is the direct answer to objection 3** — see the note there.

## The four conditions — binding, not advisory

| # | Condition | Why |
|---|---|---|
| 1 | **SUPERSEDED by Amendment 2 Part B: `secrets` ports first; `aisec` is deferred pending a separate JSON-parser decision.** | Original accepted order was `aisec` first because it was believed to be pure pattern matching with zero external dependencies. Amendment 2 records why that premise was false and preserves the original rationale as history. |
| 2 | 🔴 **The never-execute invariant test ports FIRST — before the backend it guards** | `tests/test_invariant_never_executes_target.py` asserts PRAETOR's foundational property behaviourally. **No Rust backend merges before its invariant test does.** A Rust `sca` backend whose argv omits `--disable-pip` reintroduces arbitrary code execution from an attacker-controlled tree; *every new backend widens that surface*, and a Rust backend is a new backend. |
| 3 | **Acceptance is DIFFERENTIAL, not "the tests pass"** | Both implementations run the same corpus and must emit **identical `(engine, rule_id, file, line)` sets.** ⚠️ **This is what dissolves objection 3:** a differential harness *is* a propagation path, so two implementations under continuous reconciliation are a pair, not a fork. ⇒ **The two-implementation window is acceptable ONLY while that harness is green and blocking. If it is ever skipped, the fork becomes real that day.** |
| 4 | **`references/SELF-SCAN-BASELINE.json` is the regression floor for both** | 🔴 Never regenerate it to reflect an improvement; it is the committed "before". |

### ⚠️ The corpus condition — subtle, and easy to satisfy vacuously

The differential corpus **must include the cases the Python engine currently
MISSES** — at minimum `.cursor/hooks.json`-shaped agent hook configs and
extensionless instruction dotfiles.

**Otherwise "identical output" is satisfied by two engines that are identically
blind, and the port certifies the existing hole into a second language.** A
differential harness compares implementations against each other, never against
the truth; its corpus is the only place truth enters.

## Consequences

- Python remains the reference implementation until parity, and remains the only
  implementation a user can run. Installation from source must keep working
  throughout.
  📌 The Python reference implementation is published on PyPI as
  `praetor-security`; version 1.1.0 was clean-install verified. Source installation
  from the repository remains supported for development.
- The JSON contract (`schema_version`) is the interface both implementations
  satisfy; it is what the differential harness compares.
- **Toolchain (verified 2026-08-10):** `rustc` / `cargo` 1.97.1, host
  `x86_64-pc-windows-msvc`, with MSVC Build Tools already installed. **Windows is
  therefore the native build target from day one**, which matters more than it
  looks: PRAETOR is public and cross-platform, and a port developed only under
  WSL would risk an engine that does not build for Windows users — precisely the
  platform where PRAETOR's Semgrep dependency already fails.

  ⚠️ **`cargo` is NOT on Git Bash's `PATH` on this machine** even though it is
  installed and on the Windows `PATH`. An earlier check concluded "no toolchain"
  from a bare `cargo --version` in Git Bash and was wrong. Prepend
  `$HOME/.cargo/bin` (or verify with `where.exe cargo`) before concluding a
  Windows tool is absent.

## Amendment 1 (2026-08-10): `praetor-core` takes the `regex` crate

**Superseding the "zero dependencies" property of `praetor-core`, with the bar it
must clear stated first**, because a dependency budget nobody wrote down is a
budget that only ever loosens.

> **The bar:** a dependency is justified only when writing it ourselves would be
> *worse for security*, not merely slower to build. Convenience is not a reason.

**Why this one clears it.** The remaining engines are regex-driven — `aisec`
carries 22 compiled patterns and `secrets` 25 — and Rust's standard library has
no regex. The alternatives were:

| Option | Verdict |
|---|---|
| Hand-write a matcher | **Worse for security.** A bespoke regex engine inside a scanner is new, unaudited parsing code running against attacker-controlled input. This is exactly the case the bar exists to catch. |
| Restructure 47 patterns into non-regex matching | Changes matching behaviour, so it breaks differential parity **by construction** — the one property that makes the port checkable. |
| Take `regex` | Adopted. |

**Measured cost, not asserted (2026-08-10):**

- **5 crates total**: `regex`, `regex-automata`, `regex-syntax`, `aho-corasick`,
  `memchr`. All from the same maintainer lineage as `ripgrep`, and among the most
  widely deployed Rust code in existence.
- 🔴 **No `build.rs` anywhere in the tree** — nothing executes at build time. For
  a tool whose central invariant is *never execute the code it scans*, a
  dependency that runs arbitrary build scripts would be a contradiction, so this
  was checked rather than assumed.
- No C/system libraries, no network, no transitive tree beyond those five.
- Workspace builds clean and the existing tests stay green with it present.

**Compatibility, checked before committing to it:** Rust's `regex` is a
finite-automata engine and does **not** support backreferences or lookaround.
All 47 Python patterns were swept for `(?=`, `(?!`, `(?<=`, `(?<!` and `\1`-`\9`:
**none use any of them.** Every pattern is therefore truly regular and expressible
without rewriting its semantics.

⚠️ **A benefit worth naming, and a claim deliberately NOT made.** Rust's engine
guarantees linear-time matching; Python's `re` backtracks and can blow up on
hostile input, which matters because PRAETOR runs these patterns over
attacker-controlled files. **This has not been tested against PRAETOR's actual
patterns, so no live ReDoS is claimed here** — it is a property of the engine,
recorded as a reason the port may end up *safer* than the reference, and left as
an open question against the Python side.

📌 The dependency is **not yet in `Cargo.toml`**. It was added to measure the
above, then reverted, so it lands in the same change as the code that uses it
rather than sitting unused in the manifest.

## What this decision does NOT authorise

It authorises the **port**. Nothing else. In particular it says nothing about any
other project's language choice, and it is not a licence to rewrite working code
elsewhere to match a preference.

## Amendment 2 (2026-08-22): `praetor-core` takes `base64`, and `secrets` ports before `aisec`

**One decision with two parts, recorded together on purpose.** Ruling them separately is how the
premise below went stale in the first place.

### Part A — the `base64` crate is authorised

`scripts/engine_secrets.py` calls `base64.b64decode(blob, validate=True)` and inspects the decoded
bytes for markers. Rust's standard library has no base64 decoder.

Applying Amendment 1's bar — *a dependency is justified only when writing it ourselves would be
worse for security, not merely slower to build*:

| Option | Verdict |
|---|---|
| Hand-write a decoder | **Genuinely borderline, and this record says so rather than pretending otherwise.** Base64 is a fixed alphabet with no recursion and no state machine, so it is far less dangerous to write than a regex or JSON parser, and in Rust its failure mode is mis-decoding rather than memory corruption. It is still bespoke parsing of attacker-controlled input. |
| Take `base64` | **Adopted, by the operator's own decision 2026-08-22.** |

⚠️ **The bar did not decide this one on its own, and the honest record of a marginal call is more
useful than a manufactured justification.** Amendment 1's regex case was clear-cut; this one was not,
and it was escalated rather than absorbed. **A future crate does not inherit this outcome — it gets
its own decision, exactly as Amendment 1 requires.**

### Part B — the port order changes: `secrets` first, `aisec` deferred

🔴 **Condition 1's stated premise is FALSE and has been for some time.** It orders `aisec` first
because it is *"pure pattern matching, zero external tool dependencies."* It is not:
`scripts/engine_aisec.py:28` imports `json`, and `_scan_mcp` at :552 calls `json.loads`, then
`isinstance(data, dict)`, then `data.get("mcpServers")` — structural parsing of attacker-controlled
MCP manifests.

`secrets` is 25 regex patterns plus base64, so it now fits condition 1's *rationale* better than
`aisec` fits its own *name*. The ordering follows the reason, not the label.

**`aisec` is DEFERRED, not cancelled.** Porting it requires a JSON parser, which is a separate
dependency decision that has NOT been made and must not be assumed to follow from Part A. A bespoke
JSON parser inside a scanner is new, unaudited parsing code running against attacker-controlled
input — the case Amendment 1's table exists to catch — so that decision genuinely matters.

**Condition 2 is unchanged and still binding:** no Rust backend merges before its never-execute
invariant test does. `rust/praetor-core/src/sca.rs` exists for exactly that reason and is argv
construction only, never execution.

### How the stale premise was found

The builder was assigned the port and refused it, twice: first because the assignment named the wrong
engine against condition 1, then because condition 1's own premise did not survive contact with the
code. Neither was caught by review of the ADR — both were caught by someone trying to execute it.
⇒ **An ADR's premises rot exactly like any other measured claim, and the ordering it derives from
them rots with them. Re-derive a condition's REASON, not just its instruction.**

## Amendment 3 (2026-08-24 researched, 🔴 RATIFIED 2026-09-02) — a JSON crate for `aisec`

**Ratified by the operator, 2026-09-02, against the measured numbers below** — not against the crate's
name, per this amendment's own stated purpose. `serde_json` is authorised: `aisec` is un-deferred, and
the JSON-parsing dependency for its MCP-manifest scan may be built. The build.rs disclosure below stays
in the record as the honest cost of this ratification, not as an unresolved objection.

### The blocker this would clear

`aisec` is deferred (Amendment 2, Part B) specifically because `scripts/engine_aisec.py`'s `_scan_mcp`
(currently line 552) calls `json.loads()` on MCP manifest content, then `isinstance(data, dict)`, then
`data.get("mcpServers")` — structural parsing of attacker-controlled JSON. Rust's standard library has
no JSON parser. Re-verified 2026-08-24: still exactly one call site.

### Applying Amendment 1's bar

> *a dependency is justified only when writing it ourselves would be worse for security, not merely
> slower to build.*

| Option | Verdict |
|---|---|
| Hand-write a parser | **Worse for security, more clearly than the `base64` case.** JSON is a recursive grammar over attacker-controlled bytes — nested objects/arrays, string escaping, number parsing — a materially larger attack surface than a fixed base64 alphabet, which was already ruled "genuinely borderline" for a bespoke implementation. A bespoke JSON parser is exactly the case Amendment 1's table exists to catch, more so than either crate authorised so far. |
| Take `serde_json` | Researched below; not yet adopted. |

### Measured cost (2026-08-24, methodology identical to Amendment 1's)

`cargo add serde_json --dry-run` in `praetor-core`, then a real add + `cargo tree`, then reverted
(`git checkout --`, confirmed restored byte-identical to the pre-measurement `Cargo.toml`) — nothing
here is committed or authorised by having been measured.

```text
praetor-core v0.1.0
├── base64 v0.23.1                (existing, Amendment 2)
├── regex v1.13.1  + 4 transitive  (existing, Amendment 1)
└── serde_json v1.0.151
    ├── itoa v1.0.18
    ├── memchr v2.8.3              (already shared with regex)
    ├── serde_core v1.0.229
    └── zmij v1.0.23
```

**4 new crates**, not the 10 `cargo add` initially listed for the lockfile — `serde`, `serde_derive`,
`syn`, `quote`, `proc-macro2`, `unicode-ident` are pulled into `Cargo.lock` but never appear in
`cargo tree`'s actual compile graph, because parsing a generic `serde_json::Value` (what `_scan_mcp`
needs) does not use `serde`'s derive machinery. **Verify this stays true** if the port ever needs to
deserialize into a typed struct instead of a generic value — that would pull the derive chain in for
real.

### 🔴 The finding that breaks with Amendment 1's own precedent, disclosed rather than absorbed

**Amendment 1 measured and stated as load-bearing: "No `build.rs` anywhere in the tree — nothing
executes at build time."** That property does NOT hold for `serde_json`. Checked directly, not
assumed:

```text
serde_json-1.0.151/build.rs   PRESENT
serde_core-1.0.229/build.rs   PRESENT
zmij-1.0.23/build.rs          PRESENT
itoa-1.0.18/build.rs          absent
base64-0.22.1 and 0.23.1      absent (checked for comparison -- Amendment 2's crate has none either)
```

**Read all three, in full, not just detected their presence** (the same discipline this file's own
"How the stale premise was found" section demands):

- `serde_json`'s reads `CARGO_CFG_TARGET_ARCH`/`CARGO_CFG_TARGET_POINTER_WIDTH` (both cargo-supplied
  env vars) to pick a `fast_arithmetic` cfg. No filesystem write, no subprocess, no network.
- `serde_core`'s and `zmij`'s each run `rustc --version` — via the `RUSTC` env var cargo itself sets,
  i.e. the same compiler already trusted to build everything else — to gate version-conditional `cfg`
  flags for older toolchains (the standard ecosystem pattern the `autocfg`/`rustc_version` crates exist
  to formalise). `serde_core`'s also writes one generated file into cargo's own `OUT_DIR`. No network,
  no execution of anything outside PRAETOR's own trusted build environment.

**None of the three touch scanned/target content** — PRAETOR's actual invariant (never execute the
CODE IT SCANS) is not implicated by any of them; they inspect PRAETOR's own build environment, the
same category of thing `rustc` itself already does. But Amendment 1 explicitly measured and celebrated
zero build-time execution as a property of the crate it authorised, and that property is genuinely
absent here — stated plainly rather than quietly satisfied by a narrower reading of "the invariant"
than Amendment 1 itself used.

### Compatibility

`serde_json`'s default features (`std` only; `unbounded_depth` is OFF by default) mean recursion depth
is bounded against attacker-controlled deeply-nested JSON out of the box — relevant for a security
scanner parsing untrusted MCP manifests, and not something a hand-rolled parser would get for free
without deliberately adding the check.

### Ratification record

Ratified 2026-09-02. `serde_json = "=1.0.151"` pinned in `praetor-core/Cargo.toml`, default features
only (matching the measured `cargo tree` above: 4 new crates, no `serde_derive`/`syn`/`quote` pulled
into the compile graph for a generic `Value` parse). `aisec` un-deferred as of this ratification.

**Condition on the ratification, not a caveat to revisit later:** if `_scan_mcp`'s port ever needs to
deserialize into a typed struct instead of a generic `serde_json::Value`, the derive-macro chain
(`serde_derive`, `syn`, `quote`, `proc-macro2`) enters the real compile graph for the first time, and
that is a new measurement, not an extension of this one — re-run `cargo tree` before assuming the "4
new crates" figure still holds.

**Progress, 2026-09-04.** `_scan_mcp` is ported (`rust/praetor-core/src/aisec.rs`) and
differential-tested against a 42-case corpus (`references/differential/mcp.jsonl` /
`mcp.expected`) — `python == rust == committed contract`, verified. An independent adversarial
review then found two real, empirically confirmed HIGH-severity parity gaps the corpus didn't
exercise — `serde_json`'s bounded recursion depth and its rejection of lone UTF-16 surrogates
both make Rust silently return zero findings on inputs Python correctly flags. Documented, not
fixed, in `references/audits/2026-09-04-mcp-rust-port-review.md` — closing them needs its own
design decision (most likely `unbounded_depth` plus a stack-guard crate, itself a new dependency
needing this same ADR-001 amendment process). **Not wired into the live CLI** — `rust/praetor/src/main.rs`
still refuses to scan, which is what keeps these two gaps from mattering today. Do not wire this
port into any live path before they're closed.

**Progress, 2026-12-19.** The two HIGH gaps from the 2026-09-04 review are no
longer silent. Lone UTF-16 surrogate escapes are rewritten before the Rust
parse. **Superseded by the 2026-12-20 text:** a rewrite inside an object
key can merge distinct entries, so a real server entry can still be
dropped; that case is disclosed, not closed. `_scan_mcp` emits
`mcp-manifest-unparsed` on both sides for a parse failure of a named
manifest or of a `.json` / `.jsonc` / `.json5` file; a Markdown or source
file that fails for a reason Python also rejects stays silent.
**Superseded for a non-finite literal, an out-of-range number, and the
recursion limit by the 2026-12-21 note.** A real scan never opens a
`.json5` file, and never opens a file named exactly `.json`, `.jsonc` or
`.json5`, so those parse failures produce no finding on the CLI.
A leading UTF-8 BOM is stripped before parse on both sides. `serde_json`'s
default recursion limit is unchanged: past that limit Rust discloses and
Python still emits the real findings. The differential corpus is 51 cases.
**Not wired into the live CLI** — `rust/praetor/src/main.rs` still refuses to
scan.

**Progress, 2026-12-20.** Lone surrogates can no longer blind the Rust port
silently. In a value they are replaced and findings are kept. In a key,
entries may merge. Whenever the surrogate pre-pass rewrote inside an
object key and `scan_mcp` went on to scan servers in that document, the
scan discloses that, whatever the file name. The file-type scope stays
for a parse failure Python also rejects. It does not cover a non-finite
literal, an out-of-range number, or the recursion limit (see the
2026-12-21 note). This key-merge case is not closed.
`_scan_mcp` treats a file named exactly `.json`, `.jsonc` or `.json5` as
in scope on both sides for a parse failure. A real scan never opens those
names. Known Python/Rust differences: the
nesting-depth band (the Python `json.loads` limit varies by version and
build; measured here, CPython 3.14.11 parsed 20000 nested arrays and
the RecursionError start depth varied across runs, while CPython 3.12.3
raised it at depth 9998; the gap band is therefore version-dependent);
`NaN`, `Infinity` and `-Infinity` (Python accepts them, `serde_json`
rejects them, so Rust discloses where Python finds); the lone-surrogate
key merge; after a key rewrite, a non-object top level or a missing
`mcpServers` object (Rust emits the key-merge disclosure, Python returns
nothing); and IEEE-754 overflow such as `1e999`. The list cannot cover
unmeasured parser differences or fields the identity set does not
compare. The identical-set differential corpus is 53 cases.
**Not wired into the live CLI** — `rust/praetor/src/main.rs` still refuses to
scan.

**Progress, 2026-12-21.** A first `serde_json` error that Python's
`json.loads` accepts is disclosed for every file that passes the same
first filter as Python, whatever the suffix. Those errors are a non-finite
literal (`NaN`, `Infinity`, `-Infinity`), a number out of range (`1e999`),
and nesting past the recursion limit. The kind comes from the parser error
category; the literal is read from the text at the error's line and column.
A prose file or a truncated snippet stays silent unless the name is a
manifest or a `.json` / `.jsonc` / `.json5` suffix. The identical-set corpus
is 54 cases.
**Not wired into the live CLI** — `rust/praetor/src/main.rs` still refuses to
scan.

**Pin moved, 2026-12-11.** The exact pin moved from `=1.0.151` to `=1.0.157` for RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659. Default features are unchanged. The `cargo tree` re-measure lists 11 crate names, and no crate name was added or removed.

## Binding SAST coverage predicate (Python and future Rust)

`ALIASES` is one fixed table in code from each language PRAETOR detects to the
Semgrep language IDs for it. In particular: `shell -> {bash, sh}`, `python ->
{python, python3, py}`, `javascript -> {javascript, js}`, and `typescript ->
{typescript, ts}`. A detected language with no table entry is never covered.
The conformance guard asks the installed Semgrep for its supported-language
list and requires every alias in the table to appear there; its evidence records
the installed Semgrep version used for that check.
Every scan report also records the installed Semgrep version that resolved and
ran its SAST rules. Docker uses the same exact version pin as tracked installs.

The in-effect rules are the pinned rules plus every operator config actually
supplied to Semgrep: the built-in registry packs when registry use is enabled,
and every `--semgrep-config`, including registry packs. Each source is resolved
to its rule list through the same Semgrep config loader and validator the scan
uses. A config found inside the scanned target never counts. When the target is
a single file, the directory of that file is the target here. Pinned rules that
cannot be resolved are an eligibility error, and the scan fails closed. An operator
config or registry pack that cannot be resolved, for any reason, does not stop the
scan. Semgrep still runs it, it never counts, and the detail names it as unresolved. A
local config directory that contains or is an ancestor of the scanned target is
also target-controlled and never counts. No step of the resolution may lie in the
target: the given path, each link, each linked parent folder and the final file.
This holds also when a link of the target leads out of it again, and for each entry
of a config directory. A dead link, a loop, a folder that cannot be read and a
directory of more than 20,000 entries are not proven and never count either. This
is an authority boundary, not a
scan exclusion: every explicitly supplied operator config still executes and
its findings remain enforceable even when it cannot establish trusted coverage.
In Docker mode, resolution and scanning bind each local config from the same
exact read-only host source under a path unique to that source.
Registry identifiers such as `p/security-audit` remain semantic identifiers
even when an attacker-controlled relative path with that spelling exists.
Local operator paths are expanded and made absolute once; trust classification,
resolution, and native, WSL, or Docker execution all consume that same identity.
Existing-path containment is decided by filesystem identity rather than
case-sensitive spelling. Both config and target paths are canonicalized before
their parents are compared, so symlinked leaves, symlinked parents, and a
symlinked target cannot cross the authority boundary. Uncertainty fails closed.

The resolved pinned source must account for every canonical language declared
by the shipped pinned YAML. Any unrecognized resolved language token, or any
declared language absent after resolution, is dump-format or language-ID drift
and is an eligibility error. It must never collapse into `NO COVERAGE`.
Neither may a failed query for the engine path or for the list of file
extensions: the scan runs and its findings stay, and the status is an error that
names the query. The list must hold every language that has pinned rules,
each once and with at least one suffix; otherwise the query failed.
Field-shaped rule-controlled text cannot supply eligibility facts: if the
resolved dump contains ambiguous selector or paths fields, source resolution
fails closed, including when a real field wraps and quoted text supplies the
only single-line field-shaped string. Rule boundaries come from the `Rule.id` lines.
Quotes and brackets are not counted, because Semgrep prints characters, compiled globs
and regexes bare, with their line breaks. Such text can hold a line that looks like a
boundary. But its source is in the dump as a string too, where a line break is an
escape. So one `Rule.id`, `Rule_fetching.rules` or `invalid_rules` that is not at its
own place makes the source unresolved. The one true top-level final
`invalid_rules` field in every `Rule_fetching` record must be empty. Multi-file
config directories aggregate only when every emitted record validates;
quoted metadata cannot spoof it. A validated `target_selector = None` rule is
preserved with an empty language set, so generic rules run but never establish
language coverage.

A rule counts for detected language `L` only when all four conditions hold:

1. It parsed and validated.
2. Its `languages` list contains at least one ID from `ALIASES[L]`.
3. It is not `generic`, `regex`, or `none` only; those never count for any `L`.
4. It has no `paths.include` filter. An include filter can scope a rule away
   from every file of `L`, so it cannot establish coverage.

`covers(L)` is true only when at least one in-effect rule counts for `L`.
Findings never enter this decision.

For every detected language, a covered result names every covering source and
its count of counting rules, for example `SAST: shell covered by operator config
<path> (3 rules)`. It emits no `NO COVERAGE` line for that language. A language
that is not covered emits `SAST: NO COVERAGE (<language>)`. The named gap is
nonblocking by itself and other selected engines
continue running. It is trusted evidence of a gap, not evidence that SAST
examined source. Coverage classification never suppresses the Semgrep run:
PRAETOR's walker population is not Semgrep's target population, so an uncovered
detected file cannot hide findings in a file only Semgrep classified. A gated
scan in which `NO COVERAGE` is the only enabled engine
result fails the existing `NOTHING WAS MEASURED` floor. The gap remains
nonblocking when another selected engine actually measured, and a mixed target
remains measured when SAST ran for a covered language while naming another
language's gap.

The scan has two stages. Stage 1 is one Semgrep scan of the target, and it names no file
of it. Stage 2 is for each file that needs a language `L` for which its suffix is not
admitted by the list of file extensions, and for each file in `.git/hooks`, which stage
1 leaves out by default. A file needs `L` when its `#!` line proves or only mentions
`L`, or when its suffix is one of `L` in any letter case. On a `.ts` or `.tsx`
file a `node` line means TypeScript. Git never runs a `*.sample` file in `.git/hooks`, so
none is a script of the target. All such files of one language are copied, never through a link, into a
private directory outside the target, under generated names with a suffix that is
admitted for `L`, and that directory gets one scan. Nothing in it is run, and each
finding is reported for the original file and line. No finding of either stage is
filtered because of a `#!` line. A mention alone is not coverage; without a rule for `L`
it is a named gap.

A rule with a path filter (`paths.include` or `paths.exclude`) sees the generated name
of a copy and not the real path. PRAETOR does not apply the filter itself. Such a rule
never counts for a file of stage 2. When a source has such rules that can open the copies
for `L`, the report names the source, the number of these rules, `L` and the number of
files, and it emits `SAST: PATH FILTER GAP (<language>)` before any `NO COVERAGE` line.
This is asked of every source that Semgrep runs, also of one that never counts because
of the target, and of rules with any language id, regex and generic included. A source
that the target controls is not resolved, because a rule file of the target could use up
the time or the memory of the scan. For such a source, and for one that cannot be
resolved, the report says that its path filters were not checked, whether
it has any or not, and it emits the same gap. This named gap
alone does not make the status untrusted: a registry pack can hold such rules, and then
every scan with it would fail.

A file counts as scanned for `L` only when its suffix is admitted for `L` and stage 1
opened it, or when stage 2 for `L` opened its copy. A path that a generic or regex
rule opened proves nothing. When a file that needs `L` is not scanned (stage 2 failed
or ended early, or the file is too large or cannot be read), the status is an error
that gives the number of files and the first names. One case is no error: stage 2 for
`L` succeeded and opened no copy at all, and every rule of every source that can open one
has a path filter. Then both named gaps stand for `L`, and the detail gives the number of
files. Findings of stage 1 stay active
whatever stage 2 does. A Semgrep exit code of 2 or more is an error also beside
valid output, and the findings in that output stay.

Eligibility resolution and the Semgrep scan receive the same effective timeout:
the explicit CLI override when present, otherwise `PRAETOR_SEMGREP_TIMEOUT`,
otherwise the shipped default. All SAST subprocesses of one scan share that one
total budget: runtime probes, the filename-metadata queries, rule-source
resolution, stage 1, and one stage 2 scan per language. Each one receives only the
remaining time, and stage 1 is before stage 2. The resolution of all operator configs and
registry packs together receives at most half of the time that is left when it starts. A
source that is not resolved by then is unresolved. In native and WSL runtimes each
filename-metadata query receives at most a quarter of the time that is left. When the
budget ends, the status is an error that names what was not scanned, and findings already
returned stay.
There is no second timeout policy. Resolution disables metrics and version
checks just as the scan does, propagating that policy inside native, WSL, and
Docker runtimes rather than relying only on the parent process environment.

Known ceiling: for the files of stage 1, rule-level `paths.exclude` and Semgrep's own per-language
file-extension matching are not modelled. Either can narrow a counted rule, in
the worst case to no file of `L`, so the report can overstate coverage for `L`.
That is the unsafe direction. It is accepted because an exclude that removes
every file of a language is not a normal rule pattern. If one is ever observed,
condition 4 must change to reject any `paths` filter, including `paths.exclude`.

This predicate is binding word for word on the future Rust SAST port. Its
wrapper and differential corpus must preserve the same source resolution,
counting conditions, evidence, and named-gap behavior.
