"""The development environment (pyproject.toml) must describe the same tool as the script's own
PEP 723 header, which is what `uv run isp-flow-test.py` uses on a downloaded copy."""
import ast
import os
import re

from conftest import ROOT, SCRIPT


def _pyproject():
    with open(os.path.join(ROOT, "pyproject.toml")) as fh:
        return fh.read()


def _project_table(text):
    return text.split("[project]", 1)[1].split("\n[", 1)[0]


def _header():
    with open(SCRIPT) as fh:
        head = fh.read().split("# ///", 2)[1]
    return {k: ast.literal_eval(v) for k, v in re.findall(r"^# (\S+) = (.+)$", head, re.M)}


def test_version_matches_script(ift):
    m = re.search(r'^version = "([^"]+)"', _project_table(_pyproject()), re.M)
    assert m and m.group(1) == ift.VERSION, "bump version in pyproject.toml and VERSION in the script together"


def test_runtime_dependencies_match_script_header():
    deps = ast.literal_eval(re.search(r"^dependencies = (\[.*?\])", _project_table(_pyproject()), re.M | re.S).group(1))
    assert sorted(deps) == sorted(_header()["dependencies"])


def test_requires_python_matches_script_header():
    m = re.search(r'^requires-python = "([^"]+)"', _project_table(_pyproject()), re.M)
    assert m and m.group(1) == _header()["requires-python"]
