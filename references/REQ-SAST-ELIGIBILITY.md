# SAST language eligibility requirement

**Status:** binding for the shipped Python scanner and any future Rust SAST port.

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

## Tracked follow-up

- [ ] **SAST-SHELL-001 / issue #2:** design, pin and positive-control a shell
  Semgrep ruleset before any downstream shell enforcement hook is enabled.
  This release deliberately ships truthful `NO COVERAGE` reporting instead of
  shell rules: https://github.com/GrowBridge-LLC/praetor-security/issues/2
