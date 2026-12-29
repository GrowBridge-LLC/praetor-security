# PRAETOR 2.1.0 — what changes for you

2.1.0 was not published. Its changes come with 2.2.0.

2.1.0 adds `--new-since`. A gate can fail only on a finding that the older folder does not hold.
Without that option, findings, exit codes and masking are those of 2.0.1. The report uses
`schema_version` 5.3. More findings of `secrets` and `aisec` name their last line.

`CHANGELOG.md` has the full list. This page has the short form.

```bash
praetor HEAD --new-since BASE --fail-on HIGH
```

A required check can use the Action. Pin it to a full commit. README, part "only-new", has the workflow.

```yaml
      - uses: GrowBridge-LLC/praetor-security@0000000000000000000000000000000000000000
        with:
          only-new: "true"
```

You do nothing, unless you want the option.

- Earlier versions let Semgrep ask semgrep.dev for a newer Semgrep version at the start of a scan, also with `--no-registry`. PRAETOR gave Semgrep no code and no file name in that call. Now the check is off in every call.
- When the Semgrep version probe fails, the report names the last line of the error, so a permission fault on the settings folder is visible.

With `--new-since` and `--fail-on`, the exit code is the first matching row:

| Exit | Meaning |
|---|---|
| `2` | A wrong command. For example, a base that is not a folder, or an option that does not go with `--new-since`. |
| `3` | Nothing was examined. No file was opened. |
| `1` | A new finding at or above `--fail-on` comes from an engine that worked in each base. |
| `3` | The compare could not tell. |
| `0` | No new finding at or above `--fail-on`. This does not mean safe. |

Four limits count most. Exit 0 is not "safe". Files with a name or type that PRAETOR does not know
are not opened. The caller chooses the base. A file that is read only in part does not give exit 3.
Text behind that limit is not seen.

`README.md` and `references/LIMITS.md` say more.

Walkthroughs: [docs/WALKTHROUGHS.md](../docs/WALKTHROUGHS.md).
