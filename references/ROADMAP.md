# PRAETOR roadmap

This page is the current plan. `references/ROADMAP-V1.md` and
`references/PLAN-TO-V1.md` are historical records of the way to v1.

## Released

Facts below come from `CHANGELOG.md`.

- **2.0.0.** Inline ignore markers are off by default. A comment such as
  `nosec` or `nosemgrep` filters a finding only with `--honor-inline-ignores`.
  Tools planted in the scanned tree are not run.
- **2.0.1.** Small repairs. The second and each later private key in one file
  has its own fingerprint. A `secrets` finding on a long line names its column.
  The `--no-redact` help text says the flag has no effect.
- **2.1.0.** Fail only on new findings. `--new-since` marks each active finding
  new or known. `ci/only-new.sh` and the Action input `only-new` use that
  compare. Exit 0 means no new finding. It does not mean safe.
  2.1.0 was not published. Its changes come with 2.2.0.
- **2.2.0.** Faster scans with `--jobs` worker processes for secrets and aisec, and Semgrep runs beside them. With `--new-since`, a file that is equal in both folders is scanned one time. By default no comment, docstring, quotation or marker of a scanned file filters a finding. Reviewed heuristics and known example tokens stay. An ignore marker filters only with `--honor-inline-ignores`.
- **2.2.1.** A PATCH. A package with a malware record is CRITICAL. Missed findings and false alarms are repaired. No option and no report key is new. `schema_version` stays 5.4.

## Next

The first engine in Rust is the one for dependencies. Engines in Rust come one at a time, each with the same findings as Python. Python stays the reference until the differential runner proves equality. The program and its own data are not part of a release yet.

## Later, not promised

- Self-authored Semgrep rule packs, so a hosted service need not run the
  registry packs.
- Command-position analysis: whether a matched token would be passed to a
  program, or is prose about it.
- Later cross-file stages: a payload passed as a function parameter, a string
  assembled from fragments, a relative import, and a language other than
  Python. The first stage is in `scripts/crossfile.py`.
- Editor integration.
- SBOM.
- A measurement on a public corpus.

## Not planned

- Execute, import, install or build the target. PRAETOR reads files. It does
  not run the code it scans.
- Phone home. There is no telemetry, no licence check, and no usage counting.
- Claim a repository is safe. A scan reports what matched these rules.
- Suppress on path alone. A credential in an example file is still a
  credential.
- Runtime, logic and authorization flaws. Static analysis cannot see them.
- Decode more than one level. Attacker-chosen nesting to attacker-chosen depth
  is unbounded work.
