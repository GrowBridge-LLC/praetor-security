# Contributing to PRAETOR

Contributions welcome. PRAETOR is a security scanner, so the bar for a change is
a little different from an ordinary tool: **the failure mode here is a scanner
that reports "nothing found" while something is there**, and that failure is
silent.

Read [`CLAUDE.md`](CLAUDE.md) before changing detection or suppression logic. It
is written for both humans and AI agents and covers the reasoning that is easy to
get wrong — particularly that by default no pass filters a secret because of a
comment, docstring or quotation.

## Setup

```bash
git clone https://github.com/GrowBridge-LLC/praetor-security
cd praetor-security
pip install -e ".[dev]"
python -m pytest tests/ -q
```

The test suite needs `semgrep` on PATH. Some tests run the real `semgrep`.
`osv-scanner`, `pip-audit` and `npm` are optional. Some tests run the real
`osv-scanner` when it is on PATH, and skip when it is not. Most tests capture
subprocess arguments or use a fake program.

## The three rules that matter most

**1. Never execute, import, install or build the scanned target.** This is the
whole promise of the tool and it has been broken twice. If you add an engine or a
backend, add a test to `tests/test_invariant_never_executes_target.py` that
asserts its argv, and never invoke a package manager in a mode that resolves or
builds from the target tree.

**2. Suppression must fail safe and carry a reason.** Unproven findings
are kept. Findings are moved to a FILTERED bucket with a stated `filter_reason`,
never dropped. And never suppress on file path alone — an earlier predicate did
that and hid a real credential. By default no comment, docstring, quotation or
marker of a scanned file filters a finding.

**3. Prove your test can fail.** After adding a guard, change the real code it
protects and confirm the *named* test goes red, then restore. A green suite proves
nothing until you have seen it red. Assert both directions: what must be
suppressed, and what must be kept.

## Adding a detection rule

- Put a fixture in `references/test-corpus/_generate_corpus.py` rather than
  committing a real payload.
- **Assemble attack strings and credential-shaped tokens from parts** (`"curl x | "
  + "sh"`), or your own test file becomes a finding in the next self-scan. This
  happens reliably; it is not a hypothetical.
- Re-run the self-scan afterwards:
  ```bash
  python scripts/praetor.py . --no-registry
  ```

## Reporting a false positive

Open an issue with the smallest snippet that reproduces it, the rule ID, and
whether the match was in live code, a comment, a docstring, or documentation.
By default no comment of a scanned file filters a finding.

## Reporting a vulnerability

Please report security issues affecting PRAETOR itself privately through GitHub's
security advisory flow rather than a public issue.

## Pull requests

Keep them focused, include tests, and say in the description what you mutated to
prove the tests fail. If a change alters what gets suppressed, say how you
verified it does not suppress anything real — and do not regenerate
`references/SELF-SCAN-BASELINE.json`, which is the committed "before" that makes
such a claim checkable.

Licensed under GNU Affero General Public License, version 3 or later; contributions are accepted under the same terms.
