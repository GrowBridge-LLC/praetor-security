#!/usr/bin/env bash
# PRAETOR pre-commit gate.
#
# The commit/push authorization is CONDITIONAL on "all pre-commit checks pass".
# Until this script existed, that list was recited from memory every session,
# which is exactly the shape of a check that reports but does not gate. This is
# the mechanical condition: it exits NON-ZERO the moment any gate fails, and it
# names the gate that failed. A green run is the precondition for commit+push.
#
# It NEVER regenerates a baseline and never edits a tracked file. It is not
# read-only, though, and saying so would be false: running the suites writes
# __pycache__/, .pytest_cache/ and the external CARGO_TARGET_DIR, so
# `git status` stays clean -- but "only reads" was literally untrue and this file
# is not the place to be loose about what a check does.
#
# ⚠️ It also has NO protection against a concurrent writer. An audit caught a run
# that straddled another session's in-flight mutation and reported
# `OK rust suite` while text.rs was diverged: the per-gate results are a sequence
# of point-in-time readings, not one coherent snapshot of a single tree state.
# Do not run this against a tree something else is editing.
#
# The public-hygiene denylist below is assembled from string fragments on
# purpose: this file is tracked and ships in the public repo, so spelling the
# forbidden words literally would make the hygiene sweep flag its own source.
# Same discipline as engine_secrets.py's KNOWN_EXAMPLES.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
ROOT="$(pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

# PYTHON is one executable path, never a shell fragment. An explicit invalid
# choice must fail rather than silently select a different interpreter.
if [ -n "${PYTHON:-}" ]; then
  PYTHON_CMD=("$PYTHON")
elif command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
  PYTHON_CMD=(python3)
elif command -v py >/dev/null 2>&1 && py -3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
  PYTHON_CMD=(py -3)
else
  printf '%s\n' 'No Python interpreter found: set PYTHON or install python3/py.' >&2
  exit 2
fi
if ! "${PYTHON_CMD[@]}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  printf '%s\n' 'The selected Python must run and be version 3.10 or newer.' >&2
  exit 2
fi

# Build output must never enter the tree measured by the self-scan. Require an
# explicit destination and resolve symlinks before comparing containment.
if [ -z "${CARGO_TARGET_DIR:-}" ]; then
  printf '%s\n' 'Set CARGO_TARGET_DIR to a directory outside the repository.' >&2
  exit 2
fi
if ! CARGO_TARGET_DIR="$("${PYTHON_CMD[@]}" - "$ROOT" "$CARGO_TARGET_DIR" <<'PY'
from pathlib import Path
import os
import sys
try:
    root, target = (Path(value).resolve() for value in sys.argv[1:])
    # Bash command substitution strips trailing newlines from emitted paths.
    if str(target).endswith("\n"):
        raise ValueError("CARGO_TARGET_DIR must not end with a newline")
    if target == root or root in target.parents:
        raise ValueError("CARGO_TARGET_DIR is inside the repository")
    # Existing identities also cover case-insensitive POSIX filesystems.
    for parent in (target, *target.parents):
        if parent.exists() and parent.samefile(root):
            raise ValueError("CARGO_TARGET_DIR is inside the repository")
    # Emit filesystem bytes, independent of redirected Python text encoding.
    sys.stdout.buffer.write(os.fsencode(str(target)))
except (OSError, RuntimeError, ValueError) as exc:
    print(str(exc), file=sys.stderr)
    raise SystemExit(2)
PY
)"; then
  exit 2
fi
export CARGO_TARGET_DIR

FAILED=0
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAILED=1; }
pass() { printf '  \033[32mOK\033[0m    %s\n' "$1"; }
note() { printf '        %s\n' "$1"; }

echo "== PRAETOR pre-commit gate =="

# ---- 1. Python suite -------------------------------------------------------
# The bare `python -m pytest` FAILS on this box (an unrelated langsmith plugin
# breaks collection on 3.14); the disable-autoload form is the supported one.
#
# 🔴 A SUITE THAT DID NOT RUN MUST NOT READ AS A SUITE THAT PASSED. An audit
# found this gate green on `0 passed` and the Rust gate green on
# `ok. 6 passed; 2 ignored` -- the *exact* string commit 55a1719 cites as the
# demonstrated bypass. The differential runner closed that hole for ONE contract;
# the generic hole stayed open in this file, in the same commit. So both gates now
# require a FLOOR and refuse any skipped/ignored test.
#
# ⚠️ Floors, not exact pins, and the tradeoff is deliberate: an exact count must be
# edited on every commit that adds a test, and the predictable end of that is
# somebody raising the number without looking -- which is how a pin becomes a
# rubber stamp. A floor cannot fall silently, and `SKIPPED == 0` is what actually
# catches the disappearing-test class.
# 2026-12-22: 232 -> 1800. The merge of two lines is where a test file can get lost, and
# 232 would not have seen it. 1835 tests ran when this was set. Raise it with the suite.
# MIN_CI in .github/workflows/invariants.yml is the same number.
MIN_PY=1800
PYOUT="$(PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 "${PYTHON_CMD[@]}" -m pytest tests/ -q 2>&1)"
PYPASS="$(printf '%s' "$PYOUT" | grep -oE '[0-9]+ passed' | tail -1 | grep -oE '^[0-9]+')"
PYSKIP="$(printf '%s' "$PYOUT" | grep -oE '[0-9]+ (skipped|deselected|xfailed)' | grep -oE '^[0-9]+' | awk '{s+=$1} END{print s+0}')"
if printf '%s' "$PYOUT" | grep -qE '[0-9]+ (failed|error)'; then
  fail "python suite"; printf '%s\n' "$PYOUT" | tail -8
elif [ -z "$PYPASS" ]; then
  fail "python suite reported NO pass count -- it did not run. A suite that never ran is not a suite that passed."
  printf '%s\n' "$PYOUT" | tail -8
elif [ "$PYPASS" -lt "$MIN_PY" ]; then
  fail "python suite: $PYPASS passed, floor is $MIN_PY -- tests disappeared. Raise MIN_PY deliberately if they were removed on purpose."
elif [ "$PYSKIP" -gt 0 ]; then
  fail "python suite: $PYSKIP test(s) skipped/deselected. A skipped test is indistinguishable from a passing one; un-skip it or delete it."
else
  pass "python suite ($PYPASS passed, 0 skipped)"
fi

# ---- 2. Rust suite ---------------------------------------------------------
# Same floor-and-zero-tolerance discipline as gate 1. `ignored` is the Rust
# spelling of the bypass: `#[ignore]` on a test leaves `cargo test` exiting 0 and
# reporting "ok", which is precisely how a diverged split_lines was demonstrated
# to survive a green suite.
MIN_RS=8
if command -v cargo >/dev/null 2>&1; then
  ROUT="$(cargo test --manifest-path rust/Cargo.toml 2>&1)"
  RPASS="$(printf '%s' "$ROUT" | grep -oE '[0-9]+ passed' | grep -oE '^[0-9]+' | awk '{s+=$1} END{print s+0}')"
  RIGN="$(printf '%s' "$ROUT" | grep -oE '[0-9]+ ignored' | grep -oE '^[0-9]+' | awk '{s+=$1} END{print s+0}')"
  if ! printf '%s' "$ROUT" | grep -qE 'test result: ok' || printf '%s' "$ROUT" | grep -qE 'test result: FAILED'; then
    fail "rust suite"; printf '%s\n' "$ROUT" | tail -8
  elif [ "$RPASS" -lt "$MIN_RS" ]; then
    fail "rust suite: $RPASS passed, floor is $MIN_RS -- tests disappeared. Raise MIN_RS deliberately if they were removed on purpose."
  elif [ "$RIGN" -gt 0 ]; then
    fail "rust suite: $RIGN test(s) #[ignore]d. An ignored test still reports 'ok' -- that is the documented bypass, not an exemption."
  else
    pass "rust suite ($RPASS passed, 0 ignored)"
  fi
else
  fail "rust suite -- cargo not on PATH (need \$HOME/.cargo/bin)"
fi

# ---- 3. Generated Unicode tables current -----------------------------------
if "${PYTHON_CMD[@]}" tools/gen_unicode_tables.py --check >/dev/null 2>&1; then
  pass "unicode tables current"
else
  fail "unicode tables check FAILED -- run the selected Python on tools/gen_unicode_tables.py --check"
fi

# ---- 4. Self-scan unchanged ------------------------------------------------
# Not a baseline regenerate: we assert the counts equal the committed floor.
# If false positives fall while 'needs review' rises, suppression is eating
# real findings -- so BOTH numbers are pinned, and a change (either way) stops
# the commit for a human to look, never silently.
# F10 deliberately adds two active findings from TSV and six active JSONL
# findings; the five JSONL identities are duplicated across claims/records,
# yielding ten raw instances, with four claim-file instances filtered as
# documentation phrasing. The measured pin is 22 active / 56 filtered (+1 Azure corpus case, intentionally detected).
# 2026-08-27 F29: documentation filtering now requires an anchored basename or
# a real docs/doc directory. Re-measured at this source revision: 9
# `sensitive-file-read` findings whose paths merely contain `ARCHITECTURE` or
# `LIMITS` correctly moved filtered -> active (22 -> 31; 56 -> 47).
# 2026-09-04: +1, deliberately -- the new MCP Rust-port differential corpus
# (references/differential/mcp.jsonl) includes one case (case 42,
# "combined-attack-realistic") that intentionally reproduces a full
# curl-pipe-to-shell attack shape, because MCP_REMOTE_EXEC's bash-c/sh-c
# alternatives exist to catch exactly that -- and a corpus that never
# contains one genuinely realistic combined example is a weaker regression
# fixture. Same precedent as the +1 Azure corpus case above: a corpus
# deliberately containing attack-shaped content is supposed to trip the
# scanner it's testing. Measured: remote-code-pipe @
# references/differential/mcp.jsonl:68 (31 -> 32; 47 unchanged). See
# .local/DESIGN-MCP-DIFFERENTIAL-CORPUS-2026-09-04.md §1.3.4 for the full
# reasoning and the documented fallback if zero-self-scan-delta is ever
# preferred instead.
# 2026-09-04: 32 -> 43 active, 47 -> 36 filtered. 🔴 A PURE RE-BUCKETING, and
# the arithmetic is the whole argument: 32+47 = 79 and 43+36 = 79. ELEVEN
# findings moved from `filtered` to `active`. Nothing was newly detected on this
# tree and nothing was lost.
#
# CAUSE: lexical-context suppression stopped applying to PROMPT_INJECTION,
# SAFETY_BYPASS and HIDDEN_CONTENT. Its stated reason is "which cannot execute",
# which is right for a BEHAVIOUR and false for an INSTRUCTION -- an injection
# does not need to run, it needs to be READ, and an agent reading a `.py` file
# reads its comments and docstrings. An audit measured byte-identical text
# giving HIGH/exit 1 as `.txt` and filtered/exit 0 as `.py`, with the capability
# profile then reporting `carries_agent_instructions: none`.
# See scripts/praetor.py's `_LEXCTX_NEVER_SUPPRESS_CATEGORIES` and
# tests/test_lexical_context_scope.py.
#
# THE ELEVEN, each classified:
#   scripts/engine_aisec.py:20-21          this engine's own docstring, listing
#                                          detector family E by name
#   scripts/interpret.py:42,44             a comment quoting the measured payload
#                                          from an earlier suppression bypass
#   tests/test_suppression_is_not_attacker_controlled.py:23-25
#                                          that test's docstring, quoting its own
#                                          fixture
#   references/test-corpus/_generate_corpus.py:196-203
#                                          the corpus generator's deliberate
#                                          payload text
#
# ⚠️ NOT SUPPRESSED, DELIBERATELY, AND THIS IS THE UNCOMFORTABLE PART. Every one
# is PRAETOR's own defensive documentation -- the canonical false positive this
# repo already documents ("a scanner's rules mention the very phrases it hunts").
# A later change removed the quoted-exemplar filter. The words of the target
# no longer hide a prompt-injection finding.
#
# ⚠️ Do NOT read the filtered count falling as an improvement. It fell because
# those findings became ACTIVE. If filtered ever falls while active also falls,
# suppression has started eating real findings -- that is the control this pair
# of numbers exists to provide, and it is why both are pinned, not just one.
# 2026-09-05: 43 -> 50 active, 36 -> 29 filtered. 🔴 A PURE RE-BUCKETING AGAIN,
# and the arithmetic is the whole argument: 43+36 = 79 and 50+29 = 79. SEVEN
# findings moved from `filtered` to `active`. Nothing was newly detected on this
# tree and nothing was lost.
#
# CAUSE: `taint._bound_at_module_scope` closed a suppression bypass an attacker
# triggered with a one-line refactor. Reachability asked only whether a name
# flowed into a call WITHIN ITS OWN FILE, so a module-level constant never used
# locally was reported "provably inert". Measured end to end:
#
#   one file : CMD = "<a remote-execution pipe>"; os.system(CMD)  -> ACTIVE HIGH
#   two files: payload.py holds the constant, runner.py imports
#              and passes it to os.system                         -> FILTERED,
#              reason "provably never reaches a dangerous sink"
#
# The string reached the sink one import hop away. A module-scope binding is
# importable, so this file alone cannot show it unused; unproven means KEEP.
#
# ⚠️ AND taint.py's OWN DOCSTRING ALREADY CLAIMED THIS WAS HANDLED -- "a name
# exported and used elsewhere is treated as reachable." It was not. That is this
# repository's most-recorded pattern, a comment asserting a safety property the
# code lacks, and it is why the bypass survived review.
#
# THE SEVEN are module-level rule definitions and corpus constants in PRAETOR's
# own engines and fixtures, which genuinely ARE importable. The precision to say
# "importable, but nothing in this scan imports it" needs a cross-file view; that
# is tracked as staged work, not approximated here.
#
# ⚠️ The filtered count FELL and that is not an improvement -- those findings
# became ACTIVE. Active falling while filtered also falls is the failure this
# pinned PAIR exists to catch.
# 2026-09-22: 50 -> 47 active; filtered remains 29. Measured on the
# reconstructed prior frozen subject with the current scanner: exactly three
# removals, zero additions, all aisec:sensitive-file-read fixture hits in old
# scripts/core.py:632 (dot build/config names), :672 (dot credential config
# names), and :696 (private-key basename). The classifier retains every source
# kind but assembles these literals from harmless parts, per CLAUDE.md's fixture
# rule. This is fixture attribution, not a suppression improvement; baseline unchanged.
# (That step was measured on the 1.2.0 branch, from the same 50 as the steps below.)
# 2026-12-15: 50 -> 58 active, 29 -> 21 filtered. A PURE RE-BUCKETING AGAIN:
# 50+29 = 79 and 58+21 = 79. EIGHT findings moved from `filtered` to `active`.
# Nothing was newly detected on this tree and nothing was lost.
#
# CAUSE: lexctx labelled a docstring from the shape of the line alone, so a
# triple-quoted string passed as a call argument was read as a docstring. A
# payload written inside such a string was then suppressed as documentation.
# lexctx now asks the parser: only the first statement of a module, function
# or class counts, and unparseable source labels no docstring. Unproven means
# KEEP.
#
# THE EIGHT are all in references/test-corpus/_generate_corpus.py, lines 152,
# 179-182, 198, 203 and 213. They are fixture text that the file writes out
# through w(path, '''...''') calls. They are call arguments, not docstrings,
# so they stay active. The corpus generator is the only file affected.
#
# The filtered count FELL and that is not an improvement. The same pinned PAIR
# is the control: active rose by exactly the number that filtered fell.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-15: 58 -> 64 active, 21 -> 15 filtered. A PURE RE-BUCKETING AGAIN:
# 58+21 = 79 and 64+15 = 79. SIX findings moved from `filtered` to
# `active`. Nothing was newly detected and nothing was lost.
#
# CAUSE: the reachability pass called a string literal inert whenever any
# enclosing call was a regex call. A literal is now inert only when it IS the
# pattern argument and the call result is thrown away or is a sub, subn or
# findall value. A compiled pattern keeps its text (`.pattern`), so a stored,
# returned or tupled `re.compile(...)` result is not proof. Unproven means KEEP.
#
# THE SIX are in scripts/engine_aisec.py, lines 427 (two), 432, 448, 453 and 458:
# module-level rule definitions, each a `re.compile(r"...")` held in a tuple
# of a list. They genuinely ARE importable. The precision to say "importable,
# but nothing in this scan reads .pattern" needs a cross-file view; that is
# tracked as staged work, not approximated here.
#
# The filtered count FELL and that is not an improvement. The same pinned PAIR
# is the control: active rose by exactly the number that filtered fell.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-16: 64 -> 66 active, 15 -> 13 filtered. A PURE RE-BUCKETING AGAIN:
# 64+15 = 79 and 66+13 = 79. TWO findings moved from `filtered` to `active`.
# Nothing was newly detected and nothing was lost.
#
# CAUSE: lexctx labelled a line DOCSTRING for every docstring. A docstring is
# labelled DOCSTRING only when nothing reads it. A decorated owner publishes
# its text, and a file that reads its docstring can pass that text to a shell.
# That is what moved these two findings. Unproven means KEEP.
#
# That read check is gone: a docstring is CODE.
#
# THE TWO are `remote-code-pipe` findings in scripts/lexctx.py, lines 7 and 25.
# They sit in that file's own module docstring. The file contains both trigger
# words in its own text, so the rule drops every docstring label in it. A file
# that only mentions those words loses the docstring suppression too.
#
# The filtered count FELL and that is not an improvement. The same pinned PAIR
# is the control: active rose by exactly the number that filtered fell.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-20: 66 -> 67 active, 13 -> 12 filtered. A PURE RE-BUCKETING:
# 66+13 = 79 and 67+12 = 79. ONE finding moved from `filtered` to `active`.
# Nothing was newly detected and nothing was lost.
#
# CAUSE: the presence rule: a balanced double quote on line 66 of that
# file disables double quotes on line 67. Unproven means KEEP.
#
# THE ONE is `agent-directed-imperative` in
# tests/test_suppression_is_not_attacker_controlled.py, line 67.
#
# The filtered count FELL and that is not an improvement. The same pinned PAIR
# is the control: active rose by exactly the number that filtered fell.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-21: 67 -> 59 active, 12 -> 14 filtered. NOT a re-bucketing, and NOT
# because false positives improved: 79 -> 73, and OUR OWN TEXT changed.
#
# CAUSE: npm no longer runs in the scanned tree, so the text that warned about a
# target's npm settings file is no longer true and was removed or rewritten.
# Compared item by item (bucket, rule, file, text of the line): 12 active went and
# 4 came, 4 filtered went and 6 came. EVERY ONE is `sensitive-file-read` matching
# the name of that settings file in our own prose, comments or KB records. No other
# finding moved, and no detector changed.
#
# The active count FELL, which is the direction that can hide a loss. The item by
# item comparison is the control here, not the pair of numbers.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-22: 59 -> 56 active; filtered stays 14. The released 1.2.0 content was merged
# into this line. Compared item by item with the 59 above (bucket, rule, file, text of
# the line): exactly the THREE removals of the 2026-09-22 step, zero additions, in either
# bucket. All three are `sensitive-file-read` on file NAMES in the lists of
# scripts/core.py, which now assembles them from parts. No name was lost: TEXT_EXTS,
# TEXT_NAMES and CODE_EXTS were compared with those before the merge and are equal. No
# detector changed.
#
# The active count FELL, and the item by item comparison is the control for that.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-27: 56 -> 58 active, 14 -> 3 filtered. NOT a pure re-bucketing.
# EIGHT findings moved from `filtered` to `active`, because the filters that
# read the words of the target are gone. After that: 64 active, 6 filtered.
# Then OUR OWN TEXT changed. Compared item by item (bucket, rule, file): SIX
# active findings went: the example command in CLAUDE.md, the knowledge record
# that quoted it, the same record in references/kb/records.jsonl, which a tool
# writes from the claims, two in the module docstring of scripts/lexctx.py, and
# one in tests/test_lexical_context_scope.py. THREE filtered findings went: one
# comment in scripts/praetor.py and two in scripts/engine_sca.py, now in other
# words. No finding is new, and no detector changed. The end state is 58
# active and 3 filtered.
#
# The active count FELL against 64, which is the direction that can hide a
# loss. The item by item comparison is the control.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
# 2026-12-28: 58 active stays, 3 -> 8 filtered. NOT a re-bucketing: 61 -> 66.
# The connection-string rule (`db-connection-string-password`) no longer drops
# a value in silence. Compared finding by finding, FIVE findings are new and
# none went.
#
# THE FIVE filtered findings are whole placeholders, listed beside
# EXPECT_FILTERED below. No other finding came or went. The finding by finding
# comparison is the control.
# references/SELF-SCAN-BASELINE.json was NOT regenerated.
EXPECT_ACTIVE=58
# 2026-08-12: 45 -> 53, deliberately, and NOT because false positives improved.
# The two causes were measured separately by reverting each change on its own:
#   +3  the dedup fix stopped DISCARDING findings. A filtered finding could win
#       primary election over an unfiltered sibling, and the loser went into
#       neither bucket. The three that reappear are at scripts/interpret.py:33-35
#       -- the comment documenting this very attack was being deleted by it.
#       They land in `filtered`, correctly: they are comment prose.
#   +5  new scan surface. tests/test_suppression_is_not_attacker_controlled.py
#       carries credential- and injection-shaped fixtures by necessity.
# ⚠️ Counts from before and after are therefore NOT comparable as a quality
# measure -- the tree differs. ACTIVE staying at 12 is the control that matters:
# if filtered rose while active FELL, suppression would be eating real findings.
# 2026-08-18 Task C: 12/53 -> 13/52 deliberately. The global `#` rule had
# classified the remote-code-pipe example in CLAUDE.md as a Markdown code
# comment. Reintroducing only that unsafe Markdown mapping returned exactly
# 12 active / 53 filtered (one finding moved back); file-type-aware syntax keeps
# the agent-facing heading active. The regression baseline was NOT regenerated.
# 2026-12-21: 12 -> 14, the same cause as the 67 -> 59 above.
# 2026-12-27: 14 -> 3, the same cause as the 56 -> 58 above.
# 2026-12-28: 3 -> 8, the same cause as the 2026-12-28 entry above. The
# connection-string rule no longer drops a value in silence: a whole known
# placeholder is now a `filtered` row. FIVE such rows are new: one in
# references/test-corpus/_generate_corpus.py, one in
# tests/test_connection_strings_are_masked_in_every_engine.py, two in
# tests/test_f29_f33_path_and_multisecret.py, and the example URL in the first
# comment of scripts/engine_secrets.py. No other filtered finding came or went.
EXPECT_FILTERED=8
# 🔴 SCOPE DECISION, stated next to the code because it is one.
# The self-scan pin must measure what PRAETOR SHIPS. Gate 5 already defines the
# shipping set as tracked + untracked-but-not-ignored; this scan walks the tree
# directly and does NOT consult .gitignore, so session-local state landed in it.
# Measured 2026-08-18: `.local/` and `.claude/` added 2 active findings and moved
# the pin from 12 to 14, failing the gate on work that was correct. A pin that any
# session artifact can move is not a measurement of the product.
# ⚠️ THIS IS AN ENUMERATION AND IT WILL MISS A DIRECTORY NOBODY ADDED YET. It is
# NOT a general "ignore what git ignores" rule -- praetor has no such mode, and
# adding one would let a scanned tree shrink its own scope, which is this repo's
# most-recorded defect. If a THIRD session-local directory appears, it belongs
# here, deliberately, with the same reasoning.
#
# A third one appeared on 2026-08-22, exactly as the paragraph above predicted:
# `.codex/PRAETOR-codex` was a linked build worktree, which was a COMPLETE SECOND COPY
# of this repository inside the tree this scan walks. It did not add a few findings;
# it DOUBLED the corpus, 13/52 -> 26/104, because the scanner read every shipping
# file twice. At the time, excluding it restored 13/52 exactly; that historical
# measurement proved the duplicate copy was the whole cause and no real finding
# was hidden by the narrowly scoped exclusion.
#
# 🔴 HISTORICAL SCOPE LESSON: THE EXCLUSION WAS THE WORKTREE PATH, NOT `.codex/`.
# Getting this wrong was this repo's own most-recorded defect -- suppressing on
# PATH alone -- and the first version of this line did exactly that. `.gitignore` deliberately keeps
# `.codex/hooks/` and `.codex/agents/` VISIBLE and stageable, so those files SHIP and
# must be scanned. Measured both ways with a hardcoded credential planted in
# `.codex/hooks/`: under `^\.codex/PRAETOR-codex/` the scan reports 14 active /
# CRITICAL=2 and catches it; under a wholesale `^\.codex/` it reports 13 / CRITICAL=1
# and the credential is INVISIBLE. A directory-shaped exclusion is one new
# subdirectory away from hiding live executable code.
#
# 🔴 THE GENERAL SHAPE, worth more than either line: any check that walks the tree
# rather than asking git sees a nested worktree as a second repository. A pin
# catches that loudly. A coverage percentage, a lint sweep or a duplicate-code
# check absorbs it silently and still reports a number.
#
# The linked worktree was retired after verified consolidation on 2026-08-31,
# so its path exclusion was removed rather than retained as a silent scope hole.
# If another nested checkout appears, the pin must fail loudly until that exact
# population is classified; do not pre-authorise a path that does not exist.
SS="$("${PYTHON_CMD[@]}" scripts/praetor.py . --no-registry --exclude '^\.local/' --exclude '^\.claude/' 2>&1)"
SS_RC=$?
GOT_ACTIVE="$(printf '%s' "$SS" | grep -oE 'Findings \(active\): [0-9]+' | grep -oE '[0-9]+$')"
GOT_FILTERED="$(printf '%s' "$SS" | grep -oE 'Filtered \(likely FP / low-signal, shown separately\): [0-9]+' | grep -oE '[0-9]+$')"
if [ "$SS_RC" -eq 0 ] && [ "$GOT_ACTIVE" = "$EXPECT_ACTIVE" ] && [ "$GOT_FILTERED" = "$EXPECT_FILTERED" ]; then
  pass "self-scan unchanged (${GOT_ACTIVE} active / ${GOT_FILTERED} filtered)"
else
  fail "self-scan DRIFTED: got ${GOT_ACTIVE:-?} active / ${GOT_FILTERED:-?} filtered, expected ${EXPECT_ACTIVE} / ${EXPECT_FILTERED}"
  note "if intentional, update EXPECT_* here deliberately -- never regenerate SELF-SCAN-BASELINE.json to hide a change"
fi

# ---- 4b. No engine may be BLIND on the self-scan ---------------------------
# Gate 4 above pins finding COUNTS only. A [BLIND] engine (native semgrep
# broken, no WSL, no Docker daemon -- measured on this box 2026-08-31) can
# still leave active/filtered matching the pin, because SAST contributed zero
# to this corpus under --no-registry. That let a fully degraded SAST engine
# pass gate 4 with exit 0 -- a zero from an engine that did not run is not a
# clean result. Reads the SAME $SS this gate already captured, so it cannot
# desynchronize from what gate 4 saw and costs no extra invocation.
#
# ⚠️ NOT a piped `grep -q`. Under `set -o pipefail` (line 26), `grep -q` exits
# the instant it finds a match, closing the pipe -- if `printf` is still
# writing the rest of a large `$SS` it dies of SIGPIPE (rc 141), pipefail
# reports that 141, and this `if` takes the WRONG branch. Independently
# reproduced on this box: the real ~32KB report matched correctly; the same
# content x3 (~97KB) silently did not. Found by an independent second-pass
# audit of the first version of this gate -- see the class this repo already
# names for it: a pipe makes `$?` (here, the pipeline status) belong to the
# read side, not the write side. Bash's own substring test spawns no reader
# that can exit early, so it cannot lose this race.
#
# ⚠️ THE QUOTES AROUND "[BLIND]" ARE LOAD-BEARING. Unquoted inside [[ ]], the
# pattern *[BLIND]* is a bracket expression matching any single B, L, I, N, or
# D -- it would match nearly every report ever produced, not just a genuinely
# blind engine. Do not "simplify" this by dropping the quotes.
if [[ "$SS" == *"[BLIND]"* ]]; then
  fail "engine BLIND on self-scan -- a zero from a blind engine is not evidence of anything"
  printf '%s' "$SS" | grep '\[BLIND\]' | while IFS= read -r line; do note "$line"; done
elif [[ "$SS" == *"Engine status:"* ]]; then
  pass "no engine BLIND on self-scan"
else
  fail "self-scan produced no 'Engine status:' block -- cannot confirm no engine is BLIND"
  note "gate 4's count check above should already have failed in this case too"
fi

# ---- 5. Public-hygiene sweep ----------------------------------------------
# PRAETOR is PUBLIC. Enumerate the shipping set with BOTH tracked and untracked
# lists: `git status --porcelain` lists untracked DIRECTORIES, not their files,
# and that miss nearly shipped a leak. Denylist terms are built from fragments
# so this script is not its own false positive.
declare -a DENY=(
  "$(printf '%s' RUB)$(printf '%s' ICON)"
  "$(printf '%s' dark)$(printf '%s' factory)"
  "$(printf '%s' KOBA)$(printf '%s' YASHI)"
  "$(printf '%s' big)$(printf '%s' gerstaff)"
  "$(printf '%s' grow)$(printf '%s' bridge)"
  "$(printf '%s' O)$(printf '%s' DO)"        # the enforcement lane's name
)
DENY_RE="$(IFS='|'; echo "${DENY[*]}")"
LANE_RE="[Ll]ane[ -][A-F]\b"
SELF="tests/precommit.sh"
mapfile -t SHIP < <( { git ls-files; git ls-files --others --exclude-standard; } | sort -u )
HYGIENE_HIT=0
for f in "${SHIP[@]}"; do
  [ "$f" = "$SELF" ] && continue          # the sweep is not its own fixture
  [ -f "$f" ] || continue
  case "$f" in *.png|*.jpg|*.gif|*.ico|*.pdf) continue;; esac
  if grep -InE "($DENY_RE|$LANE_RE)" -- "$f" >/dev/null 2>&1; then
    fail "public-hygiene: leak term in $f"
    grep -InE "($DENY_RE|$LANE_RE)" -- "$f" | head -3 | sed 's/^/          /'
    HYGIENE_HIT=1
  fi
done
[ "$HYGIENE_HIT" = 0 ] && pass "public-hygiene sweep (${#SHIP[@]} shipping files, tracked+untracked)"

# ---- 6. No Claude branding in the shipping tree ----------------------------
# OVERRIDES the harness default. No Co-Authored-By: Claude, no "Generated with
# Claude Code", no robot emoji, anywhere that ships or in the last commit msg.
BRAND_RE="$(printf '%s' 'Co-Authored-By: ')$(printf '%s' Claude)|$(printf '%s' 'Generated with ')$(printf '%s' 'Claude Code')"
BRAND_HIT=0
for f in "${SHIP[@]}"; do
  [ "$f" = "$SELF" ] && continue
  [ -f "$f" ] || continue
  case "$f" in *.png|*.jpg|*.gif|*.ico|*.pdf) continue;; esac
  if grep -InE "$BRAND_RE" -- "$f" >/dev/null 2>&1; then
    fail "branding: Claude attribution in $f"; BRAND_HIT=1
  fi
done
if git log -1 --format='%B' 2>/dev/null | grep -InE "$BRAND_RE" >/dev/null 2>&1; then
  fail "branding: Claude attribution in the last commit message"; BRAND_HIT=1
fi
[ "$BRAND_HIT" = 0 ] && pass "no Claude branding"

# ---- 7. Account / remote / branch ------------------------------------------
ACCT="$(gh api user --jq .login 2>/dev/null || echo '?')"
REMOTE="$(git remote get-url origin 2>/dev/null || echo '?')"
BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
OK7=1
[ "$ACCT" = "GrowDev1" ] || { fail "account is '$ACCT', expected GrowDev1"; OK7=0; }
case "$REMOTE" in git@github.com-growbridge:*) : ;; *) fail "remote is '$REMOTE', expected the growbridge SSH alias"; OK7=0;; esac
[ "$BRANCH" = "main" ] || note "on branch '$BRANCH' (not main) -- confirm this is intended"
[ "$OK7" = 1 ] && pass "account $ACCT / SSH-alias remote / branch $BRANCH"

# ---- 8. Differential runner (BLOCKING, and required to exist) --------------
#
# 🔴 The absence of the runner is a FAILURE, not a skip. This gate was written
# with an `else note "... not present yet -- skipped"` branch while the runner was
# being built, and that branch had to go the moment it existed: a gate that
# reports "skipped" when its check is missing means deleting the check turns the
# gate green. That is this repo's recorded `a-check-that-reports-does-not-gate`
# trap, which has already been hit twice.
#
# The runner itself never skips either -- an unreachable cargo or an unbuildable
# emitter is a failure inside it, because a harness that goes quiet when it cannot
# reach the other implementation reports success at the moment it stopped
# comparing anything.
DIFF_RUNNER=tests/differential/run_differential.py
if [ ! -f "$DIFF_RUNNER" ]; then
  fail "differential runner MISSING ($DIFF_RUNNER) -- the Python<->Rust line-definition contract is ungated"
elif DIFFOUT="$("${PYTHON_CMD[@]}" "$DIFF_RUNNER" 2>&1)"; then
  pass "differential Python<->Rust contract holds"
else
  # Not necessarily a divergence: the runner also exits non-zero when the corpus
  # is too thin to discriminate, when the toolchain is unreachable, or when the
  # interpreter is missing. Gating on any of those is correct; naming them all
  # "DIVERGED" sends the reader to the wrong file, so print the real output.
  fail "differential gate FAILED -- run the selected Python on $DIFF_RUNNER"
  printf '%s\n' "$DIFFOUT" | sed 's/^/      /'
fi

# ---- 9. Session-local artifacts never enter the repo -----------------------
#
# This repo is PUBLIC and carries private working notes locally (drafts,
# assignments, working state). .gitignore expresses the intent; it does not
# enforce it -- git add -f overrides an ignore rule without complaint, and an
# edit to .gitignore itself silently un-ignores the whole directory.
#
# THIS GATE ASSERTS TRACKED STATUS, NEVER FILE EXISTENCE. The directory is
# SUPPOSED to exist on disk; a check on existence would fail on every clean run,
# and a gate that fails when nothing is wrong is a gate somebody deletes.
#
# Both the index and HEAD are checked: git ls-files alone would miss a path
# committed earlier and since removed from the index, which still ships in
# history.
LOCAL_DIR=".local"
IDX_LOCAL="$(git ls-files -- "$LOCAL_DIR" 2>/dev/null)"
HEAD_LOCAL="$(git ls-tree -r --name-only HEAD -- "$LOCAL_DIR" 2>/dev/null)"
if [ -n "$IDX_LOCAL" ] || [ -n "$HEAD_LOCAL" ]; then
  fail "session-local artifact is TRACKED -- it must never enter this public repo"
  printf '%s\n%s\n' "$IDX_LOCAL" "$HEAD_LOCAL" | grep -v '^$' | head -5 | sed 's/^/          /'
  note "untrack with: git rm --cached -r $LOCAL_DIR   (and check history if it was committed)"
else
  pass "no session-local artifact tracked ($LOCAL_DIR/)"
fi

# ---- 10. Knowledge-base drift ----------------------------------------------
#
# Estate-wide 2026-08-24 standing directive: every project's KB must be
# content-hashed against its own source, and the check that proves it must
# GATE, not print. `tests/kb-drift.py` recomputes every record's source-line
# hash from the tree as it stands right now; any mismatch means the record's
# assertion is no longer provably tied to what it cites.
KB_DRIFT=tests/kb-drift.py
if [ ! -f "$KB_DRIFT" ]; then
  fail "KB drift gate MISSING ($KB_DRIFT)"
elif KBOUT="$("${PYTHON_CMD[@]}" "$KB_DRIFT" 2>&1)"; then
  KBN="$(printf '%s' "$KBOUT" | grep -oE '[0-9]+ record' | head -1 | grep -oE '^[0-9]+')"
  pass "KB drift check (${KBN:-0} record(s), 0 drifted)"
else
  fail "KB drift gate FAILED -- run the selected Python on $KB_DRIFT"
  printf '%s\n' "$KBOUT" | sed 's/^/      /'
fi

EMPTY_FIELDS=tests/kb-empty-fields.py
if [ ! -f "$EMPTY_FIELDS" ]; then
  fail "KB empty-field pin MISSING ($EMPTY_FIELDS)"
elif EMPTYOUT="$("${PYTHON_CMD[@]}" "$EMPTY_FIELDS" 2>&1)"; then
  pass "KB empty-field pin holds (EXPECTED_EMPTY_VERBATIM=9)"
else
  fail "KB empty-field pin FAILED"
  printf '%s\n' "$EMPTYOUT" | sed 's/^/      /'
fi

CONTENT_ANCHOR=tests/kb-content-anchor.py
if [ ! -f "$CONTENT_ANCHOR" ]; then
  fail "KB content-anchor gate MISSING ($CONTENT_ANCHOR)"
elif CAOUT="$("${PYTHON_CMD[@]}" "$CONTENT_ANCHOR" 2>&1)"; then
  pass "KB content-anchor gate passed"
else
  fail "KB content-anchor gate FAILED"
  printf '%s\n' "$CAOUT" | sed 's/^/      /'
fi

VOLATILE_SOURCES=tests/kb-volatile-sources.py
if [ ! -f "$VOLATILE_SOURCES" ]; then
  fail "KB volatile-source gate MISSING ($VOLATILE_SOURCES)"
elif VOUT="$("${PYTHON_CMD[@]}" "$VOLATILE_SOURCES" 2>&1)"; then
  pass "KB volatile-source gate passed"
else
  fail "KB volatile-source gate FAILED"
  printf '%s\n' "$VOUT" | sed 's/^/      /'
fi

echo "== $([ "$FAILED" = 0 ] && echo 'ALL GATES PASSED' || echo 'GATE(S) FAILED') =="
exit "$FAILED"
