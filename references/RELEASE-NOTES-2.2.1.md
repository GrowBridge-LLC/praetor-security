# PRAETOR 2.2.1 — what changes for you

2.2.1 is a PATCH. Missed findings and false alarms are repaired. No option and no report key is new. `schema_version` stays 5.4. A gate can newly fail, because a package with a malware record is CRITICAL now. Before, it was MEDIUM, and `--fail-on HIGH` passed it.

[CHANGELOG.md](../CHANGELOG.md) has the full list. This page has the short form.

There is no setting to change. When a gate newly fails because of malware, remove the package. Do not only upgrade it. Treat each secret on a machine that installed it as leaked.

- A dependency whose ID or alias starts with `MAL-` is CRITICAL. The record comes from osv-scanner and pip-audit. The finding has a new title and a new fix. With `--new-since`, such a finding can count as new one time. A gate can newly fail.
- A hook or npm command without a closing quote behind an escaped key, or with an escape that is cut at the end, is found. A gate can newly fail.
- A shell script below `.claude/` with an unclosed `"command"` text no longer gives a false HIGH when no double quote follows it.
- Usual placeholders in connection strings are FILTERED again: `$(db-password)`, `{{db-password}}`, `{{0}}`, `$mysql_password`, `$pw`, `${module.db.0.password}`. A real password that has one of these shapes is a FILTERED row and does not fail a gate.
- An advisory whose ID is not text gives exit 3 with `--fail-on`, when no finding reaches that level. The finding stays in the report.

The notes of 2.2.0: [references/RELEASE-NOTES-2.2.0.md](RELEASE-NOTES-2.2.0.md).

`README.md` and `references/LIMITS.md` say more.

Walkthroughs: [docs/WALKTHROUGHS.md](../docs/WALKTHROUGHS.md).
