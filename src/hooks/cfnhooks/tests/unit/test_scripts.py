"""The checks of scripts/: catalog and identifiers."""

import copy
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import check_catalog
import check_leaks
import generate_tag_types

RECORDS = Path(__file__).parents[5] / "controls"
NAME = "SC-AWS-LAMBDA-002.json"


def test_published_records_pass() -> None:
    assert check_catalog.check(RECORDS) == []


def broken(tmp_path: Path, change: Callable[[dict[str, Any]], Any], name: str = NAME) -> str:
    shutil.copytree(RECORDS, tmp_path, dirs_exist_ok=True)
    record = json.loads((RECORDS / NAME).read_text(encoding="utf-8"))
    changed = copy.deepcopy(record)
    change(changed)
    (tmp_path / name).write_text(json.dumps(changed), encoding="utf-8")
    return "\n".join(check_catalog.check(tmp_path))


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["mode"].update(prod="WARN"),
        lambda r: r.update(extra="x"),
        lambda r: r.pop("prevents"),
        lambda r: r.update(schema_version="0.2"),
        lambda r: r.update(title="Another title"),
        lambda r: r.update(environments=["dev"]),
        lambda r: r["security_hub"].update(severity="URGENT"),
        lambda r: r["resources"]["terraform"].pop("type"),
        lambda r: r["examples"]["terraform"].update(compliant=""),
        lambda r: r["coverage"].update(cloudformation="yes"),
    ],
)
def test_record_outside_the_contract_fails_and_names_the_control(
    tmp_path: Path, change: Callable[[dict[str, Any]], Any]
) -> None:
    assert "SC-AWS-LAMBDA-002" in broken(tmp_path, change)


def test_repeated_id_fails(tmp_path: Path) -> None:
    assert "repeated" in broken(tmp_path, lambda r: None, name="SC-AWS-LAMBDA-003.json")


def test_missing_record_and_invalid_json_fail(tmp_path: Path) -> None:
    assert "SC-AWS-LAMBDA-002: no record" in check_catalog.check(tmp_path)

    (tmp_path / NAME).write_text("{", encoding="utf-8")

    assert any("not valid JSON" in error for error in check_catalog.check(tmp_path))


# Built at run time so that this file passes the scan it tests.
ACCOUNT = "4" * 12
EMAIL = "person" + "@" + "company.test"


@pytest.mark.parametrize("text", [f"arn:aws:iam::{ACCOUNT}:role/x", f"bckt-{ACCOUNT}-org", EMAIL])
def test_identifiers_are_found_and_not_repeated(tmp_path: Path, text: str) -> None:
    path = tmp_path / "file.txt"
    path.write_text(f"ok\n{text}\n", encoding="utf-8")

    (finding,) = check_leaks.scan([path])

    assert finding.startswith(f"{path}:2: ")
    assert ACCOUNT not in finding and EMAIL not in finding


def test_fake_identifiers_hashes_and_binaries_pass(tmp_path: Path) -> None:
    text = tmp_path / "file.txt"
    fake = "someone" + "@" + "example.com"
    text.write_text(f"000000000000 123456789012 ab{ACCOUNT}cd 1{ACCOUNT} {fake}", encoding="utf-8")
    binary = tmp_path / "image.bin"
    binary.write_bytes(b"\0" + ACCOUNT.encode())

    assert check_leaks.scan([text, binary, tmp_path / "gone"]) == []


ORG = "o-" + "a1b2c3d4e5"
OU = "ou-" + "ab12-cd34ef56"
ROOT = "r-" + "ab12"
FAIL = "FA" + "IL"


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"aws:PrincipalOrgID: {ORG}", "organization ID"),
        (f"{ORG}/{ROOT}/{OU}/*", "organizational unit ID"),
        (f"root {ROOT}", "root ID"),
        (f"ModeS3005: {FAIL}", "prod mode"),
        (f"ParameterKey=ModeTag002,ParameterValue={FAIL}", "prod mode"),
        (f'"SC-AWS-LAMBDA-002": "{FAIL}"', "prod mode"),
    ],
)
def test_organization_ids_and_prod_modes_are_found(tmp_path: Path, text: str, kind: str) -> None:
    path = tmp_path / "file.txt"
    path.write_text(text, encoding="utf-8")

    assert f"{path}:1: {kind}" in check_leaks.scan([path])


def test_prose_patterns_and_test_modes_pass(tmp_path: Path) -> None:
    text = tmp_path / "file.txt"
    text.write_text(
        f"SC-AWS-LAMBDA-002 may move to {FAIL}\n!Equals [!Ref ModeS3005, {FAIL}]\n"
        "o-0000000000 ou-0000-00000000 r-0000 '^o-[a-z0-9]{10,32}$' user-data\n",
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    in_tests = tmp_path / "tests" / "file.txt"
    in_tests.write_text(f"ModeS3005: {FAIL}\n", encoding="utf-8")

    assert check_leaks.scan([text, in_tests]) == []


def test_tag_types_are_what_the_generator_writes() -> None:
    text = generate_tag_types.MODULE.read_text(encoding="utf-8")

    assert generate_tag_types.render() == text, "run scripts/generate_tag_types.py"


def test_tag_types_need_the_pinned_cfn_lint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generate_tag_types, "version", lambda name: "0.0.0")

    with pytest.raises(SystemExit, match=r"is required.*installed: 0\.0\.0"):
        generate_tag_types.render()
