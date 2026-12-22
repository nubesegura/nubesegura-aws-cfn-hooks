import importlib
import sys
from pathlib import Path

import pytest

from cfnhooks.domain.registry import discover

MODULE = """
from types import SimpleNamespace

CONTROL = SimpleNamespace(spec=SimpleNamespace(control_id="SC-AWS-TEST-001"))
"""


def package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, *modules: str):  # type: ignore[no-untyped-def]
    (tmp_path / name).mkdir()
    (tmp_path / name / "__init__.py").write_text("", encoding="utf-8")
    for module in modules:
        text = "" if module.startswith("_") else MODULE
        (tmp_path / name / f"{module}.py").write_text(text, encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, name, raising=False)
    return importlib.import_module(name)


def test_helper_modules_are_not_controls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    controls = package(tmp_path, monkeypatch, "with_helper", "_shared", "one")

    assert len(discover(controls)) == 1


def test_two_modules_with_one_id_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    controls = package(tmp_path, monkeypatch, "repeated", "one", "two")

    with pytest.raises(ValueError, match="SC-AWS-TEST-001"):
        discover(controls)
