"""Print a local build inventory. No signing material, network access or publication."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path, PurePosixPath

ABIS = ("arm64-v8a", "armeabi-v7a", "universal")
PUBLIC_ABIS = ("arm64-v8a", "armeabi-v7a", "x86", "x86_64", "universal")
ROOT = Path(__file__).resolve().parents[2]
ROOT_FILES = {
    "xraylab/native/exports.map", "LICENSE", "THIRD_PARTY_LICENSES.txt", "xraylab/src/main/assets/xray-notices.txt",
    "xraylab/src/main/assets/zxing-core-notices.txt",
    "build.gradle.kts", "settings.gradle.kts", "gradle/libs.versions.toml",
    "gradle/wrapper/gradle-wrapper.properties", "app/build.gradle.kts", "xraylab/build.gradle.kts",
    "app/proguard-rules.pro", "xraylab/consumer-rules.pro", "rust-core/Cargo.toml",
    "rust-core/Cargo.lock", "rust-core/.cargo/config.toml",
}
EXTENSIONS = {".kt", ".kts", ".java", ".xml", ".png", ".webp", ".pro", ".rs", ".toml",
              ".so", ".go", ".c", ".h", ".sum", ".mod", ".ttf", ".otf"}


def is_input(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        return False
    if name in ROOT_FILES:
        return True
    if any(part.startswith(".") or part in {"build", "target", "node_modules", "graphify-out"}
           for part in path.parts):
        return False
    return (name.startswith(("app/src/main/", "xraylab/src/main/", "xraylab/native/", "rust-core/crates/"))
            and path.suffix in EXTENSIONS
            and not re.search(r"^(secrets?|credentials?|tokens?|private[_-]?key)([._-]|$)", path.name, re.IGNORECASE))


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_inventory(root, paths):
    digest = hashlib.sha256()
    count = 0
    for name in sorted(set(filter(is_input, paths))):
        path = root / name
        if not path.exists():
            continue  # git ls-files includes tracked files removed from the working tree
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
            raise ValueError("Invalid source input")
        digest.update(name.encode("utf-8") + b"\0" + bytes.fromhex(sha256(path)))
        count += 1
    return {"selectedFiles": count, "sha256": digest.hexdigest()}


def packages(directory):
    sums = directory / "SHA256SUMS.txt"
    if sums.is_symlink() or not sums.is_file():
        raise ValueError("Missing or invalid checksum manifest")
    manifest = sums.read_bytes().decode("ascii")
    found = {}
    prefix = None
    abis = PUBLIC_ABIS
    for line in manifest.splitlines(keepends=True):
        match = re.fullmatch(
            r"([0-9a-f]{64})  (Vela-Mirel-\d+\.\d+\.\d+(?:-CHG-\d+)?)-([a-z0-9_-]+)\.apk\n", line
        )
        if not match:
            raise ValueError("Expected lowercase SHA256SUMS with LF")
        expected, build, abi = match.groups()
        if prefix is None:
            prefix = build
            abis = ABIS if "-CHG-" in build else PUBLIC_ABIS
        if abi not in abis or abi in found or prefix != build:
            raise ValueError("Unexpected APK set")
        apk = directory / f"{build}-{abi}.apk"
        if apk.is_symlink() or not apk.is_file() or sha256(apk) != expected:
            raise ValueError("APK checksum mismatch")
        found[abi] = {"name": apk.name, "sha256": expected, "size": apk.stat().st_size}
    expected_names = {sums.name} | {item["name"] for item in found.values()}
    if set(found) != set(abis) or {p.name for p in directory.iterdir()} != expected_names:
        raise ValueError("Expected only the checksum manifest and the complete APK set")
    return [found[key] for key in abis]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode("utf-8")


def snapshot():
    paths = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
    return {"baseRevision": git("rev-parse", "HEAD").strip(),
            "branch": git("branch", "--show-current").strip(),
            "dirty": bool(git("status", "--porcelain")),
            "inputs": source_inventory(ROOT, paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path)
    parser.add_argument("--before", type=Path)
    args = parser.parse_args()
    state = snapshot()
    if args.packages:
        if not args.before or json.loads(args.before.read_text("utf-8-sig")) != state:
            parser.error("Record matching inputs before building")
        state = {"kind": "local-inventory", "source": state, "artifacts": packages(args.packages)}
    print(json.dumps(state, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
