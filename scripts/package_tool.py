"""Reproducible function package and configuration hash. Needs only uv and the standard library.

build <zip>                 handler.py, cfnhooks/ and the pure-Python yaml/ of the locked version
release-check               fails on a file in cfnhooks/ that a release must not be built with
hashes <zip> [template]     hex and base64 SHA-256; writes them as defaults into the template
config-hash <template>      writes the hash of the function Properties into the version Description
"""

import base64
import hashlib
import pathlib
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
HANDLER = ROOT / "src/hooks/services/check/handler.py"
REQUIREMENTS = ROOT / "src/hooks/requirements.txt"
PACKAGE = ROOT / "src/hooks/cfnhooks/src/cfnhooks"
# Data files the code of cfnhooks/ reads, besides its .py files.
PACKAGE_DATA: tuple[str, ...] = ()
CONFIG = re.compile(r"cfg=([0-9a-f]{16})")


def yaml_files() -> dict[str, bytes]:
    """The .py files of the locked yaml/, installed with its hashes checked."""
    with tempfile.TemporaryDirectory() as folder:
        command = ["uv", "pip", "install", "--quiet", "--require-hashes", "--no-deps"]
        command += ["--python-version", "3.15", "--target", folder, "-r", str(REQUIREMENTS)]
        subprocess.run(command, check=True)  # noqa: S603
        root = pathlib.Path(folder)
        files = {
            p.relative_to(root).as_posix(): p.read_bytes() for p in (root / "yaml").rglob("*.py")
        }
    if not files:
        raise SystemExit("the locked requirements install no yaml package")
    return files


def package_files() -> list[pathlib.Path]:
    return [p for p in PACKAGE.rglob("*") if p.is_file() and "__pycache__" not in p.parts]


def wanted(path: pathlib.Path) -> bool:
    return path.suffix == ".py" or path.relative_to(PACKAGE).as_posix() in PACKAGE_DATA


def git_files(*options: str) -> set[pathlib.Path]:
    command = ["git", "-C", str(ROOT), "ls-files", "-z", *options, "--", str(PACKAGE)]
    output = subprocess.run(command, check=True, capture_output=True, text=True).stdout  # noqa: S603
    return {ROOT / name for name in output.split("\0") if name}


def release_check() -> None:
    """Refuse other file types, ignored files and, once the package is committed, untracked ones."""
    files = package_files()
    strays = {path for path in files if not wanted(path)}
    if not strays:
        strays = git_files("--others", "--ignored", "--exclude-standard")
        if git_files("--cached"):
            strays |= git_files("--others", "--exclude-standard")
        strays &= set(files)
    if strays:
        names = ", ".join(sorted(path.relative_to(ROOT).as_posix() for path in strays))
        raise SystemExit(f"release refused, stray files in the package: {names}")


def build(target: pathlib.Path) -> None:
    files = yaml_files()
    files["handler.py"] = HANDLER.read_bytes()
    for path in package_files():
        if wanted(path):
            files[f"cfnhooks/{path.relative_to(PACKAGE).as_posix()}"] = path.read_bytes()
    target.parent.mkdir(parents=True, exist_ok=True)
    # Stored, not compressed: compressed bytes differ between zlib builds, and the hash must not.
    with zipfile.ZipFile(target, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, files[name])


def hashes(package: pathlib.Path, template: pathlib.Path | None) -> None:
    digest = hashlib.sha256(package.read_bytes())
    encoded = base64.b64encode(digest.digest()).decode()
    values = {"PackageHash": digest.hexdigest(), "PackageCodeSha256": encoded}
    for name, value in values.items():
        print(f"{name}={value}")
    if template is None:
        return
    text = template.read_text(encoding="utf-8")
    for name, value in values.items():
        pattern = rf'(?ms)(^  {name}:\n.*?^    Default: )"[^"\n]*"'
        text, count = re.subn(pattern, rf'\g<1>"{value}"', text, count=1)
        if count != 1:
            raise SystemExit(f"{name} has no default in the template")
    template.write_bytes(text.encode())


def config_hash(text: str) -> str:
    """Hash of the Properties of CheckFunction as written, without comments and blank lines."""
    block = re.search(
        r"(?m)^  CheckFunction:\n(?:    [^\n]*\n)*?    Properties:\n((?:(?:      [^\n]*)?\n)+)",
        text,
    )
    if block is None:
        raise SystemExit("CheckFunction has no Properties")
    lines = [line.rstrip() for line in block[1].splitlines()]
    lines = [line for line in lines if line and not line.lstrip().startswith("#")]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]


def main(arguments: list[str]) -> None:
    match arguments:
        case ["release-check"]:
            release_check()
        case ["build", target]:
            build(pathlib.Path(target))
        case ["hashes", package, *template] if len(template) < 2:
            hashes(pathlib.Path(package), pathlib.Path(template[0]) if template else None)
        case ["config-hash", name]:
            path = pathlib.Path(name)
            text = path.read_text(encoding="utf-8")
            path.write_bytes(CONFIG.sub(f"cfg={config_hash(text)}", text, count=1).encode())
        case _:
            raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
