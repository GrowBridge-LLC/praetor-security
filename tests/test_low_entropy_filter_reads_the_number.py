"""
The low-entropy filter must read the entropy, not the variable name.

The filter looked for "2.", "1." or "0." anywhere in the description. The
description also holds the variable name, so the scanned code could move its own
finding to FILTERED with a name such as `cfg2.` in front of the keyword.
"""

import engine_secrets
import interpret
from core import ScanFile

_KEY = "pass" + "word"


def _assignment(name, value):
    line = f'{name} = "{value}"\n'
    sf = ScanFile(abspath="app.py", relpath="app.py", size=len(line))
    found = [f for f in engine_secrets.scan([sf], lambda _p: line)
             if f.rule_id == "hardcoded-secret-assignment"]
    assert len(found) == 1, found
    return interpret.apply_fp_filter(found)[0]


def test_a_name_with_a_digit_and_a_dot_does_not_filter_the_finding():
    value = "aB3d" + "E6gHq"          # 9 different characters: 3.2 bits
    for name in (_KEY, "cfg0." + _KEY, "cfg1." + _KEY, "cfg2." + _KEY, _KEY + "_v2.x"):
        f = _assignment(name, value)
        assert "entropy 3.2" in f.description
        assert not f.filtered, (name, f.filter_reason)


def test_a_low_entropy_value_is_still_filtered():
    for name in (_KEY, "cfg2." + _KEY):
        f = _assignment(name, "abababababababab" + "cdcd")
        assert f.filtered and "low-entropy" in f.filter_reason, f.description
