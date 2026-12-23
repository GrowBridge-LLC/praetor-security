---
name: praetor
description: >-
  Multi-engine STATIC security analysis of a codebase, file, repo, skill, or
  plugin. Fuses four engines into one prioritized, deduplicated report: SAST via
  Semgrep (pinned Python, JavaScript and TypeScript .ts/.tsx coverage), secret
  detection (provider patterns + entropy + base64 unwrap), dependency/SCA (known-
  vulnerable packages via osv-scanner/pip-audit/npm audit), and an AI-security
  engine (prompt-injection payloads, invisible-Unicode/Trojan-Source smuggling,
  data-exfiltration patterns, dangerous auto-run hooks, and safety-bypass
  instructions). Use when the user wants to security-review, audit, or scan code
  for vulnerabilities, hardcoded secrets, or vulnerable dependencies; when
  vetting an untrusted skill/plugin/MCP server/repo before trusting or installing
  it; or when checking agent-facing files (SKILL.md, README, CLAUDE.md, hooks,
  settings.json) for prompt injection or supply-chain risk. Triggers: "security
  review", "audit this code", "scan for secrets/vulnerabilities", "is this repo/
  skill safe", "check for prompt injection", "SAST", "dependency vulnerabilities".
---

# PRAETOR - Multi-Engine Security Analysis

PRAETOR runs four complementary security engines over a target path and merges
their output into a single prioritized report. It is **static** - it reads
files, and never executes, imports, installs, or evaluates the code it scans.

## When to use this skill

- The user asks to **security-review / audit / scan** a file, directory, or repo.
- **Vetting untrusted code** before running it: a downloaded skill, plugin, MCP
  server, GitHub repo, or dependency.
- Checking **agent-facing files** (`SKILL.md`, `README`, `CLAUDE.md`, `.claude/`
  hooks, `settings.json`, `package.json`) for prompt injection or supply-chain
  compromise - the attack surface a self-improving agent faces.
- Pre-commit / CI gating on secrets, vulnerable dependencies, or SAST findings.

## The four engines

| Engine | What it finds | Backend |
|--------|---------------|---------|
| **sast** | Pinned Python, JavaScript and TypeScript `.ts`/`.tsx` coverage; other recognized languages are named gaps | Semgrep (OSS) + bundled offline rules |
| **secrets** | Hardcoded API keys/tokens, PEM private keys, DB connection-string passwords, base64-wrapped secrets, high-entropy strings | built-in (stdlib) |
| **sca** | Known-vulnerable dependencies with CVE/GHSA IDs + upgrade path | osv-scanner -> pip-audit -> npm audit |
| **aisec** | Prompt injection, invisible-Unicode / Trojan-Source smuggling, data exfiltration, dangerous auto-run hooks, safety-bypass instructions | built-in (stdlib) |

The **interpretation layer** then deduplicates across engines (cross-engine
agreement raises confidence), ranks by unified severity, and moves likely false
positives into a separate bucket **with a stated rationale** (never dropped
silently).

## How to run it

```bash
python <skill_dir>/scripts/praetor.py <TARGET_PATH> [options]
```

Get `<skill_dir>` with `git clone` (or a `git archive`/checkout of a pinned ref),
not a raw directory copy. `references/test-corpus/vulnerable/` and
`references/test-corpus/clean/` hold deliberately fake secrets used for this
project's own self-testing, and both are gitignored for exactly that reason. The
parent `references/test-corpus/` IS tracked -- a `git clone` gets its README and
generator but never the generated payloads. A `cp -r` of a working tree where
someone has run the generator does, and a consumer that vendors it that way
inherits fixtures shaped like real credentials with no way to tell them apart
from a genuine leak.

Common invocations:

```bash
# Full scan of a repo, human-readable report
python <skill_dir>/scripts/praetor.py /path/to/repo

# Machine-readable JSON, written to a directory, for CI / another agent
python <skill_dir>/scripts/praetor.py /path/to/repo --format json --out ./praetor-out

# Only the AI-security + secret engines (fast; no external tools needed)
python <skill_dir>/scripts/praetor.py /path/to/skill --engines aisec,secrets

# Sends nothing: bundled Semgrep rules only, and sca left out of --engines
python <skill_dir>/scripts/praetor.py /path/to/repo --no-registry --engines sast,secrets,aisec

# CI gate: exit 1 if anything HIGH or worse is found
python <skill_dir>/scripts/praetor.py /path/to/repo --fail-on HIGH --format json
```

Key options (see `--help` for all): `--engines`, `--format {text,json,both}`,
`--out DIR`, `--min-severity`, `--fail-on`, `--allow-degraded`,
`--sca-backend {auto,osv,pip-audit,npm}`,
`--semgrep-runtime {auto,native,wsl,docker}`, `--no-registry`, `--exclude REGEX`,
`--honor-inline-ignores` (off by default; the scanned tree's own `nosec` /
`nosemgrep` / `praetor:ignore` comments filter findings only when this flag is
given, and only on a tree you own).

Exit codes: `0` no active findings at or above `--fail-on` — **`NO FINDING`, never `SAFE`**, `1` findings
at/above `--fail-on`, `2` usage/internal error, `3` **the scan was not
measured enough to pass**. An enabled engine error returns `3` even without
`--fail-on`; an unavailable runtime remains `[BLIND]` but returns `0` by default,
then returns `3` under `--fail-on`. Zero files and scope disagreement return `3`
when a findings gate was requested; an unknown engine status returns `3` in either mode.

🔴 **Never report exit `3` as a clean scan.** It means the scan was not measured — an engine did not run, **or nothing was examined**, **or two components disagreed about what was in scope** — so
its zero findings say nothing about the target. Read the `engines` block in the
report, fix the runtime, and scan again — or pass `--allow-degraded` if the
blind spot is knowingly accepted.

## Interpreting the output

- **Severity** (CRITICAL > HIGH > MEDIUM > LOW > INFO) x **Confidence** (HIGH/
  MEDIUM/LOW). Work top-down; each finding carries a location, CWE/OWASP mapping,
  a concrete fix, and a reference.
- The **FILTERED** section lists suppressed low-signal findings **with reasons** -
  skim it; suppression is a judgment call, not proof of safety.
- Always read the **LIMITS** section. A clean result means "nothing matched these
  rules," never "this code is safe." See `references/LIMITS.md`.
- Detected secrets are **redacted** in the findings of the secrets
  engine. The key of a provider shows its first and last four characters, and any other secret
  shows nothing of itself. A finding of another engine can print a password.

## Prerequisites and graceful degradation

- **Python 3.10+** is the only hard requirement; the `secrets` and `aisec` engines
  are pure standard library and always run.
- **Semgrep** powers `sast`. Install with `pip install 'semgrep==1.177.0'` (verified working
  natively on macOS and Linux; on Windows the pip-installed launcher exits 1
  with no output because semgrep-core is not built for native Windows -- use
  WSL or Docker there, see `README.md`). If it is not present natively, PRAETOR
  can run it via WSL or Docker (`--semgrep-runtime`). If no Semgrep runtime
  exists, `sast` reports `unavailable` / `[BLIND]`; the other engines still
  run, and an explicit `--fail-on` gate refuses the scan.
- **osv-scanner** (preferred) powers `sca` (`winget install Google.OSVScanner`,
  `brew install osv-scanner`, or a release binary). PRAETOR falls back to
  `pip-audit` (Python) or `npm audit` (Node) if osv-scanner is absent.
- Missing engines never abort report generation - the report names them
  `unavailable` / `[BLIND]`, and `--fail-on` exits 3.

## Safety of this skill itself

PRAETOR is designed to be safe to run against hostile input:

- **Static only** - it never executes, sources, imports, or installs the target.
  The one path that shells out per-dependency, SCA, stays static too: osv-scanner
  reads lockfiles; **pip-audit runs with `--disable-pip`** so a hostile
  `requirements.txt` cannot trigger a build/`setup.py` execution (an unpinnable
  file is reported as an SCA error, never resolved); npm audit reads the lockfile
  with a pinned registry. See `references/LIMITS.md` for the exact SCA boundary
  and its residual trust (advisory-DB network calls; your own environment).
- **No exfiltration** - PRAETOR's own code makes no outbound network calls.
  Two kinds of call happen through the tools it runs: Semgrep registry rules
  (off with `--no-registry`), and the SCA backends, which send the package
  names and versions read from the target's manifests to their advisory
  services (osv-scanner to the OSV API, pip-audit to its vulnerability
  service, npm audit to the pinned registry). There is no air-gapped SCA
  backend today. For a run that sends nothing, use `--no-registry` and leave
  `sca` out of `--engines`.
- **A report can hold a secret.** Treat it as private: see `references/LIMITS.md`.
- The code is dependency-light and auditable; see `references/ARCHITECTURE.md`.

## Further reading (progressive disclosure)

- `README.md` - project overview, install, usage, honest limits (start here).
- `references/ARCHITECTURE.md` - how each engine and the interpretation layer work.
- `references/LIMITS.md` - what PRAETOR can and cannot find; residual risk.
- `references/test-corpus/` - deliberately-vulnerable and clean samples to verify
  behavior (`python references/test-corpus/_generate_corpus.py` to materialize).
