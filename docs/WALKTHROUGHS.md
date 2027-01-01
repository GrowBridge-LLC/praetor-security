# Walkthroughs

Each part is one job. Read the engine status before the findings. A clean scan is no finding. It is never safe.

## a. First scan

When to use it: you want a first report of a folder on your machine.

Commands:

```bash
pipx install praetor-security==2.2.0
praetor --version
```

If pipx is absent, make a new virtual environment outside the project, then install the same pin there.

```bash
python3 -m venv ../praetor-venv
../praetor-venv/bin/pip install praetor-security==2.2.0
../praetor-venv/bin/praetor --version
```

On Windows the venv programs sit under `Scripts`.

With Docker and no other Semgrep, this command downloads the Semgrep image.

Add `sca` to look for known faults in packages. With osv-scanner, pip-audit, or npm present, it sends package names and versions to an advisory service. See [part g](#g-a-run-that-sends-nothing).

```bash
praetor ./my-folder --no-registry --engines sast,secrets,aisec,model
```

If you installed into the virtual environment:

```bash
../praetor-venv/bin/praetor ./my-folder --no-registry --engines sast,secrets,aisec,model
```

![Terminal report of a first scan: engine status, then finding counts.](images/report.svg)

What you see: progress on stderr, then the report. Read **Engine status** first. A real run of a sample folder printed:

```text
Engine status:
  [ran]      secrets  19 raw finding(s); provider patterns + entropy + base64-unwrap
  [ran]      aisec    19 raw finding(s); injection/unicode/exfil/hooks/bypass
  [ran+GAP]  sast     semgrep 1.177.0; ran configs=['/tmp/demo/praetor-2.1.0/rules/semgrep-praetor.yaml']; scan errors=0; Semgrep opened 2 file(s) (11 finding(s)) via native; SAST: javascript covered by pinned rules (4 rules); SAST: python covered by pinned rules (12 rules); SAST: NO COVERAGE (shell)
  [off]      sca      not selected
  [n/a]      model    no model-shaped file (.pt/.pth/.ckpt/.pkl/.npy/.npz/.h5/.hdf5/.keras/.bin/.joblib/.dill/.safetensors) found in target
```

`[ran]` means that engine measured. `[n/a]` means there was nothing of that kind to scan. `[GAP]` means no pinned rules cover that language. `[off]` means the engine was not selected. `[BLIND]` means the engine did not measure. `[error]` means the engine launched and failed. `[ran+GAP]` means SAST ran and named a language it did not cover.

Then read findings, most dangerous first. The same run printed:

```text
Findings (active): 40    CRITICAL=6  HIGH=28  MEDIUM=6  LOW=0  INFO=0
Filtered (likely FP / low-signal, shown separately): 1
```

Then read FILTERED. Each row has a reason. Then read LIMITS at the end of the report.

To hide findings below HIGH in the text, add `--min-severity HIGH`. That option does not change `--fail-on`.

Exit code, without `--fail-on`: `0` means the process finished. Findings may still be in the report. `2` means a usage or internal error. `3` means the scan was not measured: an enabled engine had an error, or a status word was unknown. An unavailable engine stays `[BLIND]` and still exits `0` without `--fail-on`.

With `--fail-on HIGH`: `0` means no active finding at HIGH or worse, and the scan was measured. `1` means such a finding. `3` means the scan was not measured enough to pass. `1` outranks `3`, except a scan that opened no file, which exits `3` even when a finding is present. With `--new-since` and `--fail-on`, the first matching row of the README table wins: the first row is exit `3` when nothing was examined and no file was opened; that row is ahead of exit `1`.

What to do next: fix or accept each active finding. Read FILTERED. If any engine is `[BLIND]` or `[ran+GAP]`, treat that part of the tree as not measured.

## b. Vet a skill, plugin, or MCP server

When to use it: you have files you do not yet trust, and you have not installed or started them.

Get the files without running or installing anything. Copy or unpack an archive. Or clone a repository. Do not run an install script. Do not start the MCP server. Do not load the skill into an agent.

Commands:

```bash
praetor ./untrusted-skill --engines secrets,aisec,model --no-registry
```

What you see: a real scan of a sample skill folder printed:

```text
Engine status:
  [ran]      secrets  0 raw finding(s); provider patterns + entropy + base64-unwrap
  [ran]      aisec    13 raw finding(s); injection/unicode/exfil/hooks/bypass
  [off]      sast     not selected
  [off]      sca      not selected
  [n/a]      model    no model-shaped file (.pt/.pth/.ckpt/.pkl/.npy/.npz/.h5/.hdf5/.keras/.bin/.joblib/.dill/.safetensors) found in target

Findings (active): 12    CRITICAL=1  HIGH=10  MEDIUM=1  LOW=0  INFO=0
Filtered (likely FP / low-signal, shown separately): 1
```

Then read the capability profile and the chains. The same run printed:

```text
  This repository: hides content from review [CRITICAL], executes on load [HIGH], reaches network [HIGH], carries agent instructions [HIGH], runs unpinned code [HIGH].
```

```text
[C1] MEDIUM  Planted instruction co-occurs with an auto-run execution path
     chain   : chain-injection-to-autorun
     basis   : same-tree -- (across the scanned tree)
```

A capability reads present or no. No means no rule matched. A chain is a hypothesis. Read `same-file` before `same-tree`.

![Terminal report of a skill scan with secrets, aisec, and model.](images/vet-skill.svg)

Exit code: same as part a. Without `--fail-on`, findings do not change exit `0`.

What to do next: do not install or start the package while CRITICAL or HIGH findings remain unread. No finding is not a permit. SAST and SCA did not run in this command. Add them only after you choose to, and still treat no finding as no finding.

## c. Fail only on new findings

When to use it: the tree already has findings, and you want a gate that fails only when a finding is new.

The caller makes two folders. PRAETOR does not start git. Scan the newer folder and name the older folder with `--new-since`.

Commands:

With Docker and no other Semgrep, this command downloads the Semgrep image.

```bash
praetor ./after --new-since ./before --fail-on HIGH --engines sast,secrets,aisec --no-registry
```

What you see: a real compare of two folders printed:

```text
NEW (1)
```

```text
KNOWN, BUT THIS FILE CHANGED (1)
```

```text
KNOWN (0)
none

GONE: 0  not in this state any more; this does not say that they are fixed
Exit 0 with --new-since means: no new finding. It does not mean: safe. Known findings: 1.
```

A known finding whose file changed is still known. It does not change the exit code.

![Terminal report that marks one finding NEW and one finding known after the file changed.](images/new-since.svg)

For two commits, use the installed script. Both arguments are full hashes. The caller takes the commit of the default branch from the server.

```bash
praetor --only-new-script
```

That command prints one line: the full path of `only-new.sh` in this install. Then:

```bash
bash /full/path/from/only-new-script MAIN_COMMIT HEAD_COMMIT ./praetor-only-new-out
```

The script runs inside a full git clone of the project, not a shallow one. It needs Git 2.41 or later, the GNU tools `timeout`, `sort` and `comm`, a git project whose object format is `sha1` or `sha256`, and two full commit hashes. Details: [README](../README.md), part only-new.

Exit code with `--new-since` and `--fail-on`: `2` wrong use. `3` nothing examined, or the compare could not tell. `1` a new finding at or above `--fail-on`. `0` no new finding at that level. Exit `0` is not safe.

What to do next: act on NEW. Read KNOWN as still present. If exit is `3`, read stderr and scan again after the cause is gone.

## d. A check for each pull request

When to use it: each pull request must fail when the change adds a finding at HIGH or worse.

Use the workflow in [README](../README.md), part only-new. Pin the Action to a full commit hash. The input is `only-new: "true"`.

```yaml
name: only-new
on:
  pull_request_target:
    types: [opened, synchronize, reopened, edited]
  merge_group:
permissions:
  contents: read
jobs:
  only-new:
    runs-on: ubuntu-latest
    steps:
      - uses: GrowBridge-LLC/praetor-security@0000000000000000000000000000000000000000
        with:
          only-new: "true"
```

Replace the placeholder hash with the full commit of the Action you pin.

The only-new script runs the engines `all` on the tree and `secrets` on the
range, both with `--no-registry`: SCA runs on the tree scan and sends package
names and versions to advisory services, and Semgrep registry packs are not
fetched. See [part g](#g-a-run-that-sends-nothing).

What you see: the job summary holds the only-new text reports. The process exit of the Action is the exit of the script.

What "required" needs:

- Branch protection names this job as a required check.
- The event is `pull_request_target` or `merge_group`. `pull_request_target` takes the workflow file from the default branch, so the change cannot edit its own check. The change is never checked out. Nothing of the change is run.
- Branches must be up to date before a merge. Two changes checked against the same old main can both be green and together be a problem.
- The job has no `if:`. A skipped job counts as passed.
- The job asks for `contents: read` only.

Exit code of the script: `1` a new finding. `2` it cannot decide. `3` a scan was not measured. `0` no new finding. Exit `0` is not safe.

What to do next: a new secret must be replaced at its provider. A new branch with one clean commit is the way out. Submodules and links are named. They are not read.

## e. SARIF for the code scanning page

When to use it: you want findings on the code scanning page of the repository.

Read [action.yml](../action.yml). The Action input is `format: sarif`. The output name is `report-sarif`. The upload step needs `if: always()`, because the Action exits with the scan code.

Least permissions for this job: `contents: read` and `security-events: write`. The second permission is what the upload of SARIF needs.

```yaml
name: praetor-sarif
on:
  push:
  pull_request:
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: GrowBridge-LLC/praetor-security@0000000000000000000000000000000000000000
        id: praetor
        with:
          format: sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ${{ steps.praetor.outputs.report-sarif }}
```

Pin both Actions to full commits in a real repository. The snippet uses a tag on the upload Action only as the name GitHub documents.

A pull request from a fork gets no `security-events: write`, so its upload fails.

This job runs the Action default engines `all` without `--no-registry`, so SCA
sends package names and versions to advisory services and Semgrep registry
packs are fetched. See [part g](#g-a-run-that-sends-nothing).

What you see: a file `praetor-report.sarif` under `praetor-report/` in the workspace, and alerts on the code scanning page after a successful upload.

Exit code: the Action uses the PRAETOR exit code. Upload still runs because of `if: always()`.

What to do next: read each alert. A missing alert is no finding from this scan. It is not safe.

This SARIF job is not the only-new gate. only-new does not use `format`.

## f. Commit hook

When to use it: you want a scan on commit or on push, from pre-commit.

The ids come from [.pre-commit-hooks.yaml](../.pre-commit-hooks.yaml): `praetor` and `praetor-full`.

`praetor` runs `--engines secrets --fail-on HIGH`.
`praetor-full` runs `--engines all --fail-on HIGH`. SAST and SCA stay `[BLIND]` unless you add their programs, for example `semgrep==1.177.0`. With Docker on the machine and no Semgrep, the hook uses Docker and downloads the image on its first run.

The `praetor` hook runs the engine `secrets`, so SCA does not run and Semgrep
registry packs are not fetched; the `praetor-full` hook runs the engines `all`,
so SCA sends package names and versions to advisory services and Semgrep
registry packs are fetched. See [part g](#g-a-run-that-sends-nothing).

```yaml
- repo: https://github.com/GrowBridge-LLC/praetor-security
  rev: PIN_TO_A_FULL_COMMIT_OR_RELEASE_TAG
  hooks:
    - id: praetor
```

For a heavier pre-push stage, use `id: praetor-full`.

Inline ignore comments in the tree do not filter findings unless you add `--honor-inline-ignores`. Use that only on a tree you own.

What you see: the same text report as a local scan. The hook fails when the exit code is not `0`.

Exit code: `--fail-on HIGH` is on. `1` means a finding at HIGH or worse. `3` means the scan was not measured.

What to do next: fix the finding or record why it stays. Do not treat a hook pass as safe.

## g. A run that sends nothing

When to use it: the scan must not send package names or fetch registry rules.

PRAETOR's own code makes no network call. Two kinds of call happen through the tools it runs, as [README](../README.md) states in its first part:

- Semgrep registry rules. Off with `--no-registry`. Any value that is not the absolute path of a file or folder that exists goes to Semgrep as it is, and Semgrep can fetch it from the network even with `--no-registry`: `p/...`, `r/...`, `auto`, a URL.
- SCA backends send the package names and versions read from the manifests. osv-scanner sends them to the OSV API. pip-audit sends them to its vulnerability service. npm audit sends them to the pinned registry.

With the docker runtime, the first run also downloads the Semgrep image; get it
before with `docker pull semgrep/semgrep:1.177.0`.

There is no air-gapped SCA backend today.

Commands:

```bash
# (on native Windows: --semgrep-runtime wsl)
praetor ./my-folder --no-registry --semgrep-runtime native --engines sast,secrets,aisec,model
```

On native Windows use `--semgrep-runtime wsl` or `docker`. Without one of them the sast engine is blind.

`sca` is left out. Semgrep then uses the bundled rules only. Without Semgrep on PATH, SAST is then `[BLIND]`.

What you see: engine status with `sca` marked `[off]` and detail `not selected`. SAST, if Semgrep ran, names the bundled rules.

Exit code: same as part a.

What to do next: if you later add `sca`, that run can send package names and versions. Say so before you run it.

## When something is wrong

| What you see | Why | What to do |
|---|---|---|
| Exit `3`, and stderr names a degraded scan or an engine | The scan was not measured enough to pass. An engine had an error, a status was unknown, or `--fail-on` met a blind engine, zero files, or a scope disagreement. | Read stderr and Engine status. Repair the cause. Scan again. `--allow-degraded` is for a person who accepts the blind spot. An agent does not pass it on its own. |
| `[BLIND]    sast     no semgrep on PATH` | Semgrep is not on PATH, or the copy on PATH was refused because it sits inside the scan target. A real run printed that line, then `SCAN DEGRADED -- sast did not measure`. | Install Semgrep 1.177.0 outside the project, or set `--semgrep-runtime` to `wsl` or `docker`. Then scan again. |
| Engine status names a Semgrep version other than 1.177.0 | This tree pins Semgrep 1.177.0. The native and WSL probes accept any Semgrep that answers `--version`. Coverage queries were written for 1.177.0. Docker uses the image `semgrep/semgrep:1.177.0`. | Read `meta.semgrep_version` in the JSON. Install 1.177.0 for native or WSL. Use Docker if you need the pinned image. |
| On native Windows, SAST is `[BLIND]` or `[error]`, and Semgrep prints nothing | A native Semgrep install has no `semgrep-core` for native Windows. The launcher can exit 1 with no output. | Use WSL or Docker, and pass `--semgrep-runtime wsl` or `--semgrep-runtime docker`. |
| SCA is `[BLIND]`, and the detail says osv-scanner is not installed | No SCA backend ran. With `--sca-backend auto`, PRAETOR then tries pip-audit and npm audit. If none of those can run, SCA is unavailable. If the tree has no manifest, SCA is `[n/a]`, which is a different fact. | Install osv-scanner, or accept the fallback that is present. Leave `sca` out when the run must send nothing. |
| A finding you think is false | FILTERED holds findings that a pass moved aside, each with a reason. Nothing is deleted. Secrets are not moved by comment context. A low-confidence, low-entropy secret-named assignment can still land in FILTERED. | Read the reason. If the reason does not hold, treat the row as active. Read [LIMITS](../references/LIMITS.md). |

![Engine status with sast marked BLIND because Semgrep is not on PATH.](images/blind.svg)
