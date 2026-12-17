"""v0.2 defensive pass: new modules must not shell out, eval, unsafe-load YAML, or use the network."""
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))
NEW = ["kalkan/fixes.py", "kalkan/history.py", "kalkan/compliance.py", "kalkan/licenses.py",
       "kalkan/commands/fix.py", "kalkan/commands/track.py", "kalkan/commands/compliance.py",
       "kalkan/commands/rules_new.py", "kalkan/commands/watch.py", "kalkan/commands/licenses.py"]
BANNED = [r"\bsubprocess\b", r"\bos\.system\b", r"\bos\.popen\b", r"\beval\(", r"\bexec\(", r"\bpickle\b",
          r"yaml\.load\(", r"yaml\.unsafe_load", r"\bshell\s*=\s*True", r"\burllib\.request\b", r"\bimport socket\b",
          r"\brequests\b", r"\bhttp\.client\b"]


@pytest.mark.parametrize("rel", NEW)
def test_no_dangerous_calls(rel):
    src = open(os.path.join(ROOT, rel), encoding="utf-8").read()
    for pat in BANNED:
        assert not re.search(pat, src), f"{rel}: {pat}"


def test_sql_never_built_with_format_strings():
    src = open(os.path.join(ROOT, "kalkan/history.py"), encoding="utf-8").read()
    for m in re.finditer(r"execute(?:many)?\(\s*(f?)\"", src):
        assert m.group(1) == "", "f-string SQL"
    assert "% " not in "".join(re.findall(r"execute\([^)]*\)", src))
