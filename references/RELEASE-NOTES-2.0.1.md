# PRAETOR 2.0.1 — what changes for you

2.0.1 holds small corrections. The number, place, rule and severity of the findings are the same as
in 2.0.0. The report keeps its `schema_version`.

`CHANGELOG.md` has the full list. This page has the short form.

| Change | What you do |
|---|---|
| The second and each later private key in one file has its own fingerprint. Keys of the same rule on one line are still one finding. | Make a stored baseline again if a file holds more than one private key. An old finding can show as new. |
| A `secrets` finding on a line of more than 1000 characters names its column. | Nothing. |
| `--no-redact` had no effect in 2.0.0. It still has none, and its help text says so now. | Remove it from your commands. |

The masking of secrets does not change in this version. A report can still hold a secret, so treat it
as private. `references/LIMITS.md` says more about it.
