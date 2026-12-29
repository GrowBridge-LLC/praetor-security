#!/usr/bin/env bash
# Installs the wheel in dist/ and runs it. For the CI runner, which has a system Python.
#
# Three ways to install, away from the source tree: a venv, the Python of Debian or Ubuntu
# (`--root` keeps it out of the system; the folders are those of a system install), and a
# folder inside a project that has a `rules` folder of its own.
#
# The first check compares each rule file with the source. The second runs the installed
# program, which must REPORT a finding of a bundled rule, and with the rules of that very
# install. A status alone does not tell, because missing rules are `error` and not
# `unavailable`. It runs offline and as a user starts it, with the registry packs. Without
# a semgrep, PRAETOR uses its docker image.
set -eu
check="$RUNNER_TEMP/praetor-install-check"
python -m venv "$check"
"$check/bin/pip" install dist/*.whl
system_python="${SYSTEM_PYTHON:-/usr/bin/python3}"
"$system_python" -m pip install --root "$check/system" --break-system-packages dist/*.whl
mkdir -p "$check/project/rules"
echo 'rules: []' > "$check/project/rules/semgrep-praetor.yaml"
"$check/bin/pip" install --target "$check/project/tools" dist/*.whl
venv="$(echo "$check"/lib/python3*/site-packages)"
system="$(echo "$check"/system/usr/local/lib/python3*/dist-packages)"
folder="$check/project/tools"
for modules in "$venv" "$system" "$folder"; do
  for rule in semgrep-praetor.yaml aisec-flag-allowlist.json; do
    cmp "rules/$rule" "$modules/praetor_rules/$rule"
  done
  test "$(ls -A "$modules/praetor_rules" | wc -l)" = 2    # and nothing else
  cmp "ci/only-new.sh" "$modules/praetor_ci/only-new.sh"
  test "$(ls -A "$modules/praetor_ci" | wc -l)" = 1
done
mkdir "$check/target"
echo 'eval(input())' > "$check/target/app.py"
echo 'key = "AKIA'"R4T7WQ2M"'X9KD3VZB"' >> "$check/target/app.py"
cd "$check"
run_both() {
  way="$1"; shift
  "$@" --version
  "$@" target --no-registry --engines sast --format json --out "$way-offline"
  "$@" target --engines sast --format json --out "$way-default"
}
run_jobs() {
  way="$1"; shift
  "$@" target --jobs 2 --engines secrets,aisec --format json --out "$way-jobs"
}
run_both venv bin/praetor
run_both system env PYTHONPATH="$system" "$system_python" -m praetor
run_both folder env PYTHONPATH="$folder" bin/python -m praetor
run_jobs venv bin/praetor
run_jobs system env PYTHONPATH="$system" "$system_python" -m praetor
run_jobs folder env PYTHONPATH="$folder" bin/python -m praetor
test "$(bin/praetor --only-new-script)" = "$(cd "$venv" && pwd)/praetor_ci/only-new.sh"
test "$(env PYTHONPATH="$system" "$system_python" -m praetor --only-new-script)" = "$(cd "$system" && pwd)/praetor_ci/only-new.sh"
test "$(env PYTHONPATH="$folder" bin/python -m praetor --only-new-script)" = "$(cd "$folder" && pwd)/praetor_ci/only-new.sh"
bin/python -c "
import json, sys
for way, modules in zip(('venv', 'system', 'folder'), sys.argv[1:]):
    for run in (way + '-offline', way + '-default'):
        report = json.load(open(run + '/praetor-report.json', encoding='utf-8'))
        sast = report['meta']['engines']['sast']
        detail = sast.get('detail', '')
        found = [f['rule_id'] for f in report['findings']]
        if (sast['status'] != 'ok' or 'praetor-py-eval-exec' not in found
                or modules + '/praetor_rules/semgrep-praetor.yaml' not in detail):
            sys.exit(f'{run}: no finding of a bundled rule of this install: {found} {sast}')
        if 'unresolved:' in detail:
            # A pack changes without us. It still runs, so this is no reason to stop.
            print('::warning::a registry pack grants no coverage:', detail)
        print(run + ': bundled rules work from the installed wheel:', sast)
    report = json.load(open(way + '-jobs/praetor-report.json', encoding='utf-8'))
    secrets = report['meta']['engines']['secrets']
    aisec = report['meta']['engines']['aisec']
    found = [f['rule_id'] for f in report['findings']]
    engines = {f['engine'] for f in report['findings']}
    if (secrets['status'] != 'ok' or aisec['status'] != 'ok'
            or not ({'secrets', 'aisec'} & engines)):
        sys.exit(f'{way}-jobs: workers did not report a finding: {found} {secrets} {aisec}')
    print(way + '-jobs: workers found a secrets or aisec finding')
" "$venv" "$system" "$folder"
