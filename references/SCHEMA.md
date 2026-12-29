# PRAETOR JSON schema history

The current `schema_version` is **5.4**. Read `scripts/report.py` for the
number in the code. The engine-status contract is in `README.md`. This page
holds the history of each `schema_version`.

A MINOR bump only adds keys. A MAJOR bump removes, renames, or re-types a key,
or adds a status word. See `references/VERSIONING.md`.

### schema_version 5.4 — files that were not read in full

`meta.scope.not_read_in_full` is always present:

```json
{"count": 0, "files": []}
```

`count` is the number of distinct selected files of the target tree that were
not read in full. `files` holds the first 20 of those names, sorted, with `/`
as the separator. The count is 0 when every selected file was read in full.
The list also holds manifests that osv-scanner did not read, and folders that
could not be listed.
A 5.3 consumer that ignores unknown keys keeps working.

`meta.compare.packages_no_longer_checked` is a list of file names. It is always
there with `--new-since`. Without `--new-since`, `meta.compare` is `null`.

### schema_version 5.3 — new and known findings, and the compare block

Every finding gains **`baseline_state`**. `meta.compare` is always present.

Without `--new-since`, `baseline_state` is `""` and `meta.compare` is `null`.
With `--new-since`, `baseline_state` is one of `new`, `known`, or
`known-file-changed`. A filtered finding keeps `""`.

`known-file-changed` means the finding is known, and the file is not the same
bytes as in every base. The text report shows those findings at or above HIGH
(or at `--fail-on` when that level is lower) under
`KNOWN, BUT THIS FILE CHANGED`. They do not change the exit code.

`meta.compare` holds:

- `new` — count of active findings marked `new`, including findings that `--min-severity` hides
- `known` — count of active findings marked `known` or `known-file-changed`, including findings that `--min-severity` hides
- `hidden` — number of active findings that `--min-severity` hid; `0` without that option
- `gone` — count of active findings of the first base that this state no longer holds
- `old_unread_files` — files that an engine still could not read, unchanged since a base
- `skipped_new` — new or changed files that the walker skipped, and new files that were not examined, each with `file` and `kind` (the skip kind, or the rule)
- `could_not_tell` — `true` when the compare has a fact that gives exit 3 with `--fail-on`
- `base_engines` — for each base, each engine's `status` and `detail`

A 5.2 consumer that ignores unknown keys keeps working.

### schema_version 5.2 — inline ignore markers are reported, and opt-in

`meta.inline_ignores` is always present:

```json
{"honored": false, "marker_findings": 0}
```

`honored` is whether `--honor-inline-ignores` was given. `marker_findings`
counts raw findings, before de-duplication, whose flagged line's comment
carried `nosec`, `nosemgrep`, `praetor:ignore` or `praetor-ignore`. With
`--honor-inline-ignores` on a Semgrep that rejects `--disable-nosem`, Semgrep
drops `nosemgrep` lines before PRAETOR sees them, so those findings are not
counted and do not appear in FILTERED. By default those markers do **not**
filter: the scanned tree writes its own comments, so a downloaded package, a
stranger's pull request, or an agent skill could otherwise hide a real finding
and `--fail-on` would exit 0. If Semgrep rejects `--disable-nosem`, Semgrep
itself drops `nosemgrep` lines; a default scan is then an engine malfunction
and exits 3 even with no `--fail-on`, unless `--allow-degraded`, which exits 0. Pass
`--honor-inline-ignores` only on a tree you own. `.pre-commit-hooks.yaml`
users who rely on `# nosec` / `nosemgrep` / `praetor:ignore` in their own
repository should add `--honor-inline-ignores` to `args:`. A 5.1 consumer that
ignores unknown `meta` keys keeps working.

The published 1.2.0 reports 5.1. It has no `meta.inline_ignores` and no
`--honor-inline-ignores`, and it always honours these markers, except
`dangerous-permission-flag` in Markdown, which stays active.

### schema_version 5.1 — which Semgrep established the SAST result

`meta.semgrep_version` is the version of the Semgrep that resolved the rules and
ran the scan, or `null` when SAST did not identify one. The `sast` engine record
can also carry `scanned_file_count`, the number of files that Semgrep says it
opened. Both are additive; a 5.0 consumer ignores them.

### schema_version 5.0 — SAST names languages without pinned coverage

`meta.engines.sast.status` can now be `no-coverage`. SAST eligibility comes from
validated in-effect rules, not a separately maintained extension allowlist.
The bundled pinned rules cover Python, JavaScript and TypeScript `.ts`/`.tsx`; `.cts`/`.mts` remain a named `typescript-module` gap
because the pinned Semgrep runtime does not open them. With only the bundled
rules, a shell-only change produces:

```text
[GAP]      sast     SAST: NO COVERAGE (shell)
```

This names a missing-rules gap, not an `ok`/PASS result or an engine malfunction.
It is nonblocking when another selected engine measures the target; if nothing
measures it, a gated scan still exits `3` (`NOTHING WAS MEASURED`). On a mixed
Python/shell target, Python is scanned and the text report uses `[ran+GAP]` with
the shell phrase appended to the engine detail. SARIF carries each gap as a
warning tool-execution notification. `SAST: PATH FILTER GAP (python)` is also a named
gap: rules with a path filter saw only the name of a copy for some scripts, or the filters
of a source were not checked. The detail says which source and how many files. It does
not block a gated scan.

Enabled registry packs and trusted `--semgrep-config` sources can enlarge
in-effect eligibility and replace a named gap with evidence naming the covering
source and counting rules. Rules must validate, match a canonical language alias,
and have no `paths.include` filter; generic-only rules cannot establish coverage.
Target-controlled configs cannot grant coverage, though explicitly supplied
configs still run and their findings remain enforceable. A missing, unreadable
or malformed bundled ruleset fails closed. A registry pack or `--semgrep-config` whose
rules cannot be read still runs, but it grants no coverage, and the detail names it
after `unresolved:`.
See the [binding requirement](REQ-SAST-ELIGIBILITY.md) for the exact
predicate and its disclosed limits. Consumers that exhaustively match status words must add `no-coverage`; that wire change is why this is schema
major 5. The pinned-shell-rules follow-up is
[issue #2](https://github.com/GrowBridge-LLC/praetor-security/issues/2).

### schema_version 4.3 — the whole-scan measurement, exposed

`meta.scope.walked_nothing` — **`true` when no file was opened at all.** It is
what exit code `3` and SARIF's `executionSuccessful: false` are both computed
from, published so a consumer does not have to re-derive a safety question.
Additive; a 4.2 consumer ignores it.

🔴 **A zero finding count means nothing when this is `true`.** Read it alongside
`meta.engines[<name>].status` before treating any clean result as a result.

⚠️ **This key shipped before the version moved, and that is worth knowing if you
pinned 4.2.** For a few hours two different reports both declared themselves 4.2
and one carried a key the other did not. Nothing in the test suite related the
report's contents to the number describing them; 646 tests passed over the
mismatch. `tests/test_schema_version_tracks_the_report_keys.py` now pins the key
set of every fixed surface per version, so it cannot recur silently.

### schema_version 4.2 — a cross-scan identity for every finding

Every finding gains a **`fingerprint`**: a stable identity that survives the
finding MOVING within its file. Additive; a 4.1 consumer ignores it.

🔴 **`fingerprint` and `dedup_key` answer different questions and are not
interchangeable.**

| Field | Question it answers | Includes the line? |
|---|---|---|
| `dedup_key` | are these the same finding **in this scan**? | **yes**, deliberately |
| `fingerprint` | is this the same finding as one in a **previous scan**? | **no**, deliberately |

If you are building a dashboard or a triage record that must stay attached to
its finding, **key on `fingerprint`.** Keying on `dedup_key`, or on `file:line`,
reports a wall of false "new findings" on any commit that adds an import above
them.

A gate that must fail only on new findings uses `--new-since`. Another secret
with the same masked text has the same fingerprint. Text far to the right in a
line is not in the fingerprint. `fingerprint` stays good for tracking and for
display.

The basis is `(rule_id, file, normalised snippet)`. It deliberately ignores
severity and confidence, so a rule re-rating does not orphan an existing triage
record: the issue did not change, the tool's opinion of it did.

⚠️ **Two identical lines in one file share a fingerprint.** (Two private keys do
not: see below.) Without a line number
there is nothing to tell them apart. Group by fingerprint and count. SARIF's own
`partialFingerprints` has the same property for the same reason.

For a `secrets` finding other than a private key, the fingerprint holds the text before
the first secret of the line and the place of the secret on it. A second reported secret
on a known line is new. Another value in the same place is not, and a new line in the
same file with the same text before its secret shares the fingerprint too. One exception:
when the value also stands earlier on the line, the text ends there. Then a change of the
value can change the fingerprint, and a known finding shows as new. A private key is
different: its fingerprint holds nothing of the line. It holds the rule, the file and the
number of the key among the keys of that rule in the file. So the second and each later
key has its own fingerprint, and a key that is added above moves the fingerprints of the
keys below it.
Keys of the same rule on one line are reported as one finding, with the fingerprint of the first.

⚠️ The snippet is redacted at the `Finding` boundary before the fingerprint is
computed. A secret that still shows in a snippet is in the fingerprint as a hash:
see `LIMITS.md`. `tests/test_finding_fingerprint.py` tests the order.

### schema_version 4.1 — two additive report sections

MINOR, not major, and the distinction is the point: nothing was renamed, removed
or re-typed. A 4.0 consumer keeps working and simply ignores two new top-level
keys.

- **`chains`** — an array of attack chains: findings that COMPOSE into one path.
  Always present; an empty array means no chain matched, which (like an empty
  findings list) is not a statement that the tree is safe. Each entry carries
  `chain_id`, `title`, `severity`, `proximity`, `scope`, `why_it_composes`,
  `what_to_verify`, and `links`.
  🔴 **Read `proximity` before you act on `severity`.** `same-file` means both
  links came from one file — real evidence of composition. `same-tree` means only
  that both appeared somewhere in the scan, which in a large repository is close
  to certain; those chains are capped at MEDIUM and are a prompt to look, not an
  escalation. `scope` names the file (or says the whole tree).
- **`capability_profile`** — one entry per capability dimension, answering "if I
  open this repository in an agent right now, what have I authorised?" Each
  carries `status` (`present` / `none` — **never** `safe`), `evidence_count`,
  `production_evidence_count`, `test_or_example_evidence_count`,
  `worst_severity`, and up to three `examples`.
  ⚠️ It is computed from ACTIVE findings, so it inherits every miss they have. A
  capability reported `none` means no rule matched one.

Both sections only ADD. Neither suppresses, downgrades or re-buckets a finding,
and neither changes an exit code. See `LIMITS.md` for what each one
does not claim.

### schema_version 4.0 — a new SAST status word

`meta.engines.sast.status` can now be `partial-parse`: semgrep ran, and every
error it reported was `PartialParsing` — some source in the target could not
be parsed. If you match engine status by an exhaustive list rather than a
"is it `ok`" check, add this value to whatever set you treat as blocking.

- **Still a blind spot, deliberately, even though most of the file measured
  cleanly.** The exit code, the `[BLIND]` report mark, and `--fail-on`'s
  refusal to certify the scan clean are all identical to a plain `error` —
  only `meta.engines.sast.detail` is more specific. An earlier version of
  this addition treated it as a lesser carve-out (like `unavailable`) and
  was reverted after an adversarial audit demonstrated a live exploit: unlike
  `unavailable`, which the *environment* chooses, `partial-parse` is chosen
  by the *scanned tree* — a file missing one bracket decides, on its own,
  whether SAST reports itself degraded, and a report-only run must refuse it
  exactly as it refuses `error`.
- **Not a new exit code, not a new report mark.** Nothing else in this
  section changes.

### schema_version 3.0 — engine statuses split, and a second file count

Two breaking changes had shipped under an unchanged `2.0`. If you consume the
JSON, check `schema_version` before these:

| what | 2.0 | 3.0 |
|---|---|---|
| an engine with nothing to scan | `unavailable` | **`not-applicable`** |
| an engine that could not scan | `unavailable` | `unavailable` (unchanged) |
| files the secrets engine read | *(not reported)* | **`meta.secret_file_count`** |

- **`unavailable` was two facts under one word.** "No dependency manifests here"
  and "the SCA backend is missing" are different, and a gate must treat them
  differently — one is a clean answer, the other is a blind spot. If you key on
  `unavailable`, you now want `not-applicable` for the benign case.
- **`meta.file_count` no longer covers every finding.** The secrets engine
  deliberately walks wider than the others (vendored and build directories are
  skipped for SAST but scanned for credentials), so a finding can be reported in a
  file `file_count` never counted. Use `meta.secret_file_count` alongside it.
  ⚠️ **Treating `file_count == 0` as "nothing was scanned" is now wrong.**

### schema_version 2.0 — breaking change to two `rule_id`s

If you match on `rule_id`, update these:

| 1.0 | 2.0 |
|---|---|
| `claude-hook-autorun` | `agent-hook-autorun` |
| `claude-hook-autorun-dangerous` | `agent-hook-autorun-dangerous` |

The auto-run hook detector is no longer Claude-specific — it recognises Cursor,
Windsurf, Cline and Roo hook configurations too, so a vendor-named id had become
misleading. Nothing else in the schema changed.
