#!/usr/bin/env bash
# Installs the wheel in dist/ and runs it. For the CI runner, which has a system Python.
#
# The bundled ruleset ships via [tool.setuptools.data-files], not package-data, because
# this project ships flat py-modules and package-data only attaches to a package. Where
# data-files land depends on the way of the install: in a venv below its prefix, and with
# the Python of Debian or Ubuntu below /usr/local, although its prefix is /usr. So both
# are tried here, away from the source tree. `--root` keeps the second one out of the system;
# the folders and the file list are those of a system install.
#
# The first check compares each rule file with the source. The second runs the installed
# program, which must REPORT a finding of a bundled rule: a status alone does not tell,
# because missing rules are `error` and not `unavailable`. It runs offline and as a user
# starts it, with the registry packs. Without a semgrep, PRAETOR uses its docker image.
set -eu
check="$RUNNER_TEMP/praetor-install-check"
python -m venv "$check"
"$check/bin/pip" install dist/*.whl
for rule in rules/*.yaml rules/*.json; do
  cmp "$rule" "$check/share/praetor/$rule"
done
system_python="${SYSTEM_PYTHON:-/usr/bin/python3}"
"$system_python" -m pip install --root "$check/system" --break-system-packages dist/*.whl
modules="$(echo "$check"/system/usr/local/lib/python3*/dist-packages)"
mkdir "$check/target"
echo 'eval(input())' > "$check/target/app.py"
cd "$check"
run_both() {
  way="$1"; shift
  "$@" --version
  "$@" target --no-registry --engines sast --format json --out "$way-offline"
  "$@" target --engines sast --format json --out "$way-default"
}
run_both venv bin/praetor
run_both system env PYTHONPATH="$modules" "$system_python" -m praetor
bin/python -c "
import json, sys
for run in ('venv-offline', 'venv-default', 'system-offline', 'system-default'):
    report = json.load(open(run + '/praetor-report.json', encoding='utf-8'))
    sast = report['meta']['engines']['sast']
    found = [f['rule_id'] for f in report['findings']]
    if sast['status'] != 'ok' or 'praetor-py-eval-exec' not in found:
        sys.exit(f'{run}: no finding of a bundled rule from the installed wheel: {found} {sast}')
    if 'unresolved:' in sast.get('detail', ''):
        # A pack changes without us. It still runs, so this is no reason to stop.
        print('::warning::a registry pack grants no coverage:', sast['detail'])
    print(run + ': bundled rules work from the installed wheel:', sast)
"
