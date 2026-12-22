# `_scan_mcp` Rust port — independent adversarial review, 2026-09-04

**Status of the port as of this review: differential-tested against its own
42-case corpus (`references/differential/mcp.jsonl`), passing end to end
(`py -3.14 tests/differential/run_differential.py` exits 0, `python == rust
== committed contract`). Not wired into the live CLI** — `rust/praetor/src/main.rs`
still refuses to scan anything and exits 2, unchanged. Two real, empirically
confirmed parity gaps below must be closed before this port is ever wired into
anything that runs against untrusted target repos — landing the differential
infrastructure now, with these documented, is a deliberate choice: rushing a
fix under time pressure has repeatedly cost this project more than it saved
(see this repo's own audit history), and nothing here is live-exposed today.

**Status update, 2026-12-19.** Findings 1 and 2 are no longer silent. `_scan_mcp`
emits one `mcp-manifest-unparsed` COVERAGE finding instead of an empty list
for a parse failure of a named manifest, or of a file whose suffix is
`.json`, `.jsonc` or `.json5`. A real scan never opens a `.json5` file,
because `.json5` is not in the walker text-extension list, so a broken
`.json5` manifest gets no finding on the CLI. A Markdown or source file that
merely contains the quoted key and fails for a reason Python also rejects
stays silent, because a loader does not read that file as a manifest.
**Superseded for a non-finite literal, an out-of-range number, and the
recursion limit by the 2026-12-21 note:** those are disclosed for every
name that passed the first filter. Lone UTF-16 surrogate escapes are rewritten to `\uFFFD` before the
Rust parse. **Superseded by the 2026-12-20 text:** a rewrite inside an
object key can merge distinct entries, so a real server entry can still be
dropped; that case is disclosed, not closed. A leading UTF-8 BOM
is stripped on both sides before parse. `serde_json`'s default recursion limit
is unchanged (`unbounded_depth` stays off): past that limit Rust emits the
disclosure while Python still emits the real MCP findings. That remaining
depth band is disclosed and is kept out of the identical-set corpus. The
corpus is now 51 cases. **Still not wired into the live CLI.**

**Status update, 2026-12-20.** Lone surrogates can no longer blind the Rust
port silently. In a value they are replaced and findings are kept. In a key,
entries may merge. Whenever the surrogate pre-pass rewrote inside an object
key and `scan_mcp` went on to scan servers in that document, the scan
discloses that, whatever the file name. The file-type scope stays for a
parse failure Python also rejects. It does not cover a non-finite literal,
an out-of-range number, or the recursion limit: those are disclosed for
every name that passed the first filter (see the 2026-12-21 note). The
key-merge case is not closed. `_scan_mcp`
treats a file named exactly `.json`, `.jsonc` or `.json5` as in scope on
both sides for a parse failure. A real scan never opens those names,
because the walker takes no extension from a bare dot-name. Known
Python/Rust differences now listed: the nesting-depth
band (the Python limit varies by version and build; measured here, CPython
3.14.11 parsed 20000 nested arrays and the RecursionError start depth
varied across runs, while CPython 3.12.3 raised it at depth 9998),
`NaN` / `Infinity` / `-Infinity`, the lone-surrogate key merge, a key
rewrite whose top level is not an object or whose `mcpServers` value is
not an object (Rust emits the key-merge disclosure, Python returns
nothing), and IEEE-754 overflow such as `1e999`. The identical-set corpus
is 53 cases.
**Still not wired into the live CLI.**

**Status update, 2026-12-21.** A parse failure Python's `json.loads` also
rejects (prose, a truncated snippet) is still disclosed only for a manifest
name or a `.json` / `.jsonc` / `.json5` suffix. A first error Python accepts
and `serde_json` rejects is disclosed for every file that passes the same
first filter as Python, whatever the suffix. Those errors are a non-finite
literal (`NaN`, `Infinity`, `-Infinity`), a number out of range (`1e999`),
and nesting past the recursion limit. The kind comes from the parser error
category; the literal is read from the text at the error's line and column.
A `config.txt`, `notes.md`, or `settings.yaml` file in that set is not
silent. The file-type limit stated in the 2026-12-19 and 2026-12-20 notes
does not cover these three failures. The identical-set corpus is 54 cases.
Nine known-difference cases record `NaN`, `1e999`, and depth 200 on
`config.txt`, `notes.md`, and `settings.yaml`. One prose `.md` file with a
broken snippet stays silent on both sides.
**Still not wired into the live CLI.**

## Method

A 5-step pipeline (design → build corpus → Rust port → wire differential gate
→ independent adversarial review) produced the port. The review agent had no
context from the earlier four steps and verified everything empirically —
building two scratch crates outside this repo that call the real
`praetor_core::aisec::scan_mcp` and the real `engine_aisec._scan_mcp` side by
side, not just reading code and reasoning about it.

## HIGH — Finding 1: deep JSON nesting silently blinds the Rust scanner

**A manifest with a real, dangerous MCP server entry plus unrelated JSON
nested past ~127 levels anywhere in the document causes the Rust port to
return zero findings for the whole file — including the real threat.**
`serde_json`'s default bounded recursion depth (128) makes the entire
document fail to parse, hitting `_scan_mcp`'s fail-safe `Err(_) => return
Vec::new()`. Python's `json.loads` at the same depths (verified to depth
1500) never fails. Empirically confirmed:

```
depth=126 -> rule=mcp-server-autostart-remote line=1  (Rust: correctly flags it)
depth=127 -> NO FINDINGS                              (Rust: silently blind)
depth=200 -> NO FINDINGS                              (Rust: silently blind)
```

None of the 42 corpus cases nest beyond ~4 levels, so this was entirely
unexercised. This is a real, trivially attacker-reachable evasion primitive
specific to which implementation ends up deployed — exactly the "goes quiet
under exactly the conditions an attacker creates" failure class this
project's own CLAUDE.md names as the central risk, except here it's an
unintended side effect of a parser-limit mismatch nobody decided on, not a
suppression decision.

**Not fixed in this pass.** Fixing it correctly needs a real design decision,
not a quick patch: either raise `serde_json`'s recursion limit via the
`unbounded_depth` feature (which requires a stack-guard crate like
`serde_stacker` to avoid reintroducing genuine stack-overflow risk — a new
dependency needing its own ADR-001-style authorization, the same process
Amendment 3 went through for `serde_json` itself), or add a disclosed
COVERAGE-style finding on the Rust side specifically for "this file could not
be fully parsed, results may be incomplete" so the gap is at least visible
rather than silent. Either approach changes the port's finding set and needs
its own corpus cases and differential-contract handling, not a rushed edit.

**Status, 2026-12-19.** The silent empty list is closed. Past `serde_json`'s
default recursion limit the Rust port now emits `mcp-manifest-unparsed`. The
limit itself is unchanged, so Python can still emit the real MCP findings at
depths where Rust discloses. That band is a known difference, not a silent
miss.

## HIGH — Finding 2: a lone/unpaired UTF-16 surrogate escape has the same effect

**Any JSON string anywhere in the manifest containing a single unpaired
`\ud800`-style escape drops the whole file in Rust, not in Python.** Python's
`json.loads` accepts CPython's documented lone-surrogate leniency and
produces the real finding; `serde_json::from_str` returns
`Err("unexpected end of hex escape")`, so `_scan_mcp` returns nothing.
Same failure class as Finding 1 (a narrower parser-acceptance boundary in
Rust causing a total, silent parse failure) — arguably cheaper for an
attacker to trigger (one malformed escape anywhere in the file, vs. 127
levels of nesting) — and, like Finding 1, entirely unexercised by the
corpus (zero cases contain a `\u` escape at all).

**Not fixed in this pass**, same reasoning as Finding 1 — this needs its own
considered decision (pre-validating manifest text for lone surrogates with a
lenient fallback path, or another approach), not a rushed patch.

**Status, 2026-12-19.** Lone surrogate escapes inside JSON strings
are rewritten to `\uFFFD` before `serde_json` parses, matching the finding
Python already emitted. Valid surrogate pairs and an escaped backslash
followed by `ud800` are left unchanged.

**Status, 2026-12-20.** Lone surrogates can no longer blind the Rust port
silently. In a value they are replaced and findings are kept. In a key,
entries may merge. Whenever the surrogate pre-pass rewrote inside an object
key and `scan_mcp` went on to scan servers in that document, the scan
discloses that, whatever the file name. The file-type scope stays for a
parse failure Python also rejects, and does not cover a non-finite literal,
an out-of-range number, or the recursion limit (see the 2026-12-21 note).
The key-merge case is not closed: Python
still keeps both keys. Known remaining Python/Rust differences include the
nesting-depth band, `NaN` / `Infinity` / `-Infinity`, the key merge, a
key rewrite whose top level is not an object or whose `mcpServers` value
is not an object, and IEEE-754 overflow such as `1e999`.

## MEDIUM — Finding 3: non-string `command`/`args` values diverge in content

Python's `str(cfg.get("command", ""))` stringifies *any* JSON value (numbers,
bools, null, nested objects) if present but not a string; the Rust port does
the same via a `json_scalar_str` helper, and the two representations agree in
every construction tested — **except** for integers outside safe
`i64`/`u64`/`f64`-exact range, where `serde_json::Number::to_string()` loses
precision and switches to scientific notation (e.g. a 20-digit exact integer
`command` renders as `"1e+20"` in Rust vs. the exact digits in Python). In
every case tested this didn't flip a `rule_id` (the only thing the
differential gate checks), so it's a content-level gap, not an
identity-level one — but the corpus has zero cases with any non-string
`command`/`args` element, so the space is unexercised beyond the six
constructions the review tried by hand. Lower urgency than Findings 1-2;
worth a corpus case and a corrected doc comment (the current one in
`aisec.rs` claims numbers/bools/null get "a correct rendering," which
undersells the big-integer precision gap) as a follow-up, not a blocker.

## Cleared

- **Server name containing an embedded quote** — both implementations
  independently fall back to line 1 for the same underlying reason (a
  pre-existing Python quirk, faithfully reproduced, not a new divergence).
- **Basename path-separator handling** (`os.path.basename` is
  platform-dependent on `/` vs `\`; the Rust port always splits on both) —
  self-disclosed in the port's own comment, low real-world impact, not
  exercised by the corpus but not believed to matter for how `rel` values
  actually get constructed upstream.
- **Panics on attacker-controlled input** — none found. Every `.unwrap()`/
  `.expect()`/`panic!` in the file is confined to either hardcoded static
  regex compilation (via `OnceLock`, never attacker-influenced) or the
  differential corpus loader (`pub mod differential`, only ever runs against
  the trusted checked-in corpus file, never a scanned target). `scan_mcp`
  itself is fail-safe throughout, matching Python's
  `except (ValueError, RecursionError): return []` at every branch.
- **The never-execute-the-target invariant** — confirmed clean. No
  `Command`/`process`/`spawn`/`exec`/filesystem-path-following of any kind in
  the scanning path; purely structural JSON parsing and textual regex
  matching.
- **Uncached per-server regex compilation** (LOW/informational, not a
  correctness bug) — `mcp_line_of` compiles a fresh `Regex` per server name
  instead of caching, measurably slow in debug builds (5.25s vs Python's
  0.44s on a 3000-server manifest) though faster than Python in release
  builds (220ms vs 437ms). Not security-relevant; a real but low-priority
  cleanup.

## What must happen before this port is ever wired into a live scan path

1. Findings 1 and 2 get a real, considered fix — not a rushed patch — and new
   corpus cases proving the fix, following the same design → build → verify
   discipline this whole port used. **2026-12-19:** Finding 2 is no longer
   silent. Finding 1 is no longer silent; the recursion-limit band remains a
   disclosed difference. **2026-12-20:** a lone surrogate in a value is
   replaced and findings are kept; a lone surrogate in a key may merge
   entries. Whenever the surrogate pre-pass rewrote inside an object key
   and `scan_mcp` went on to scan servers in that document, the scan
   discloses that, whatever the file name. The file-type scope stays for a
   parse failure Python also rejects, and does not cover a non-finite
   literal, an out-of-range number, or the recursion limit (see the
   2026-12-21 note). The key-merge case is not closed.
2. Finding 3 gets at least one corpus case so the gate can see the
   divergence class going forward, and the misleading doc comment in
   `aisec.rs` gets corrected.
3. Until then, `rust/praetor/src/main.rs` continues to refuse to scan, as it
   does today — that refusal is the actual safety mechanism protecting
   against these two gaps mattering in practice right now.
