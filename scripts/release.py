#!/usr/bin/env python3
"""The steps of .github/workflows/release.yml.

version   Picks the next release and prints GITHUB_OUTPUT lines: tag, go_tag, base and
          prerelease. It compares the Go module's API with the last release's, by running
          apidiff on a checkout of that release's tag, and compares the ABI hash.
assemble  Packs each target's release library into a tarball, and writes SHA256SUMS, the
          header and upstream.json.
notes     Writes the release notes.

Run it with `python3 -I` from the repository root. It needs only the standard library,
plus git, go and, for notes, gh.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import upstream  # noqa: E402

MODULE = "github.com/valargroup/bindings/go"
APIDIFF = "golang.org/x/exp/cmd/apidiff@v0.0.0-20261214193729-c46b427933ef"
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin")
RELEASE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
TEST_TAG = re.compile(r"v\d+\.\d+\.\d+-[0-9A-Za-z.-]+")


def run(*cmd, cwd=None, env=None, capture=True):
    print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
    return subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=capture, check=True)


def last_release(root):
    """Returns the newest vX.Y.Z tag as a tuple, or None. Prereleases do not count."""
    tags = run("git", "tag", "--list", "v[0-9]*", cwd=root).stdout.split()
    versions = [tuple(map(int, m.groups())) for t in tags if (m := RELEASE.fullmatch(t))]
    return max(versions, default=None)


def next_version(base, incompatible, compatible, abi_changed):
    """Follows Go's rules for the module: an incompatible API change raises the major
    version, or the minor version while it is 0. An added API or a changed ABI hash raises
    the minor version, and anything else the patch."""
    if base is None:
        return (0, 1, 0)
    major, minor, patch = base
    if incompatible and major > 0:
        return (major + 1, 0, 0)
    if incompatible or compatible or abi_changed:
        return (major, minor + 1, 0)
    return (major, minor, patch + 1)


def abi_hash(text):
    m = re.search(r"VB_ABI_HASH: u64 = (0x[0-9a-f]+);", text or "")
    return m[1] if m else None


def headers_only_pkg_config(tree, directory):
    """Writes a pkg-config file with which cgo type-checks tree's Go module against its
    committed header, without the library."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "valar-bindings.pc").write_text(
        "Name: valar-bindings\nDescription: headers only\nVersion: 0\n"
        f"Cflags: -I{tree}/ffi/include\nLibs: -lvalar_bindings\n"
    )
    return {**os.environ, "PKG_CONFIG_PATH": str(directory)}


def api_changes(root, base_tag):
    """Returns apidiff's report on the Go module between base_tag and the working tree."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        old = tmp / "old"
        run("git", "worktree", "add", "--quiet", "--detach", str(old), base_tag, cwd=root)
        try:
            env = headers_only_pkg_config(old, tmp / "old-pc")
            run("go", "run", APIDIFF, "-m", "-w", str(tmp / "old.api"), MODULE,
                cwd=old / "go", env=env)
        finally:
            run("git", "worktree", "remove", "--force", str(old), cwd=root)
        env = headers_only_pkg_config(root, tmp / "new-pc")
        out = run("go", "run", APIDIFF, "-m", str(tmp / "old.api"), MODULE,
                  cwd=root / "go", env=env)
    return out.stdout.strip()


def version(root, test_tag, changes_path):
    """Prints the GITHUB_OUTPUT lines of the next release, and writes what changed since
    the last one to changes_path."""
    base = last_release(root)
    base_tag = "v{}.{}.{}".format(*base) if base else ""
    if test_tag:
        if not TEST_TAG.fullmatch(test_tag):
            sys.exit(f"release: a test tag needs a prerelease part, such as v0.0.0-test.1: {test_tag}")
        changes_path.write_text("A test release.\n")
        print(f"tag={test_tag}\ngo_tag=\nbase={base_tag}\nprerelease=true")
        return
    report, abi_changed = "", True
    if base:
        report = api_changes(root, base_tag)
        # A release before the ABI hash has no abi.rs; its ABI counts as changed.
        old = subprocess.run(["git", "show", f"{base_tag}:ffi/src/abi.rs"], cwd=root,
                             text=True, capture_output=True).stdout
        abi_changed = abi_hash(old) != abi_hash((root / "ffi/src/abi.rs").read_text())
    incompatible = "Incompatible changes:" in report
    compatible = "Compatible changes:" in report
    tag = "v{}.{}.{}".format(*next_version(base, incompatible, compatible, abi_changed))
    lines = []
    if not base:
        lines.append("The first release.")
    else:
        lines.append(
            "The ABI hash changes: a program built against an earlier release refuses this "
            "library at start-up."
            if abi_changed
            else "The ABI hash stays the same."
        )
        lines.append(f"The Go API, against {base_tag}:\n\n" + upstream.fence(report)
                     if report else f"The Go API stays the same as {base_tag}'s.")
    changes_path.write_text("\n\n".join(lines) + "\n")
    print(f"tag={tag}\ngo_tag=go/{tag}\nbase={base_tag}\nprerelease=false")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tarball(source, prefix, out):
    """Writes source's files under prefix/ into a tar.gz that depends only on their bytes."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            info = tarfile.TarInfo(f"{prefix}/{path.relative_to(source).as_posix()}")
            info.size, info.mode, info.mtime = path.stat().st_size, 0o644, 0
            tar.addfile(info, io.BytesIO(path.read_bytes()))
    with open(out, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", mtime=0, filename="") as gz:
        gz.write(data.getvalue())


def assemble(root, artifacts, tag, out):
    """Checks each target's SHA256SUMS, packs each target, and writes the release files:
    one tarball per target, the header, SHA256SUMS of every library file by target, and
    upstream.json."""
    out.mkdir(parents=True, exist_ok=True)
    sums, headers = [], set()
    for target in TARGETS:
        source = artifacts / f"valar-bindings-{target}"
        for line in (source / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ", 1)
            if sha256(source / name) != digest:
                sys.exit(f"release: {target}/{name} does not match its SHA256SUMS")
            sums.append(f"{digest}  {target}/{name}")
        headers.add((source / "include/valar_bindings.h").read_bytes())
        tarball(source, target, out / f"valar-bindings-{tag}-{target}.tar.gz")
    if len(headers) != 1:
        sys.exit("release: the targets' headers differ")
    (out / "valar_bindings.h").write_bytes(headers.pop())
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    toolchain = re.search(r'channel = "([^"]+)"', (root / "rust-toolchain.toml").read_text())
    pins = upstream.read_pins(root)
    (out / "upstream.json").write_text(json.dumps({
        "release": tag,
        "rust": toolchain[1],
        "abi_hash": abi_hash((root / "ffi/src/abi.rs").read_text()),
        "direct": {crate: str(v) for crate, v in sorted(pins.items())},
        "locked": {crate: str(v) for crate, v in sorted(upstream.read_lock(root).items())},
    }, indent=2) + "\n")


def bump_changelogs(sha):
    """Returns the changelog sections of the upstream bump PR that sha merged, if any."""
    repository = os.environ.get("GITHUB_REPOSITORY")
    if not repository:
        return ""
    out = subprocess.run(["gh", "api", f"repos/{repository}/commits/{sha}/pulls"],
                         text=True, capture_output=True)
    if out.returncode != 0:
        return ""
    for pr in json.loads(out.stdout):
        if pr["head"]["ref"] == upstream.BRANCH:
            blocks = re.findall(r"<details><summary>.*?</details>", pr["body"] or "", re.S)
            return "\n\n".join(b for b in blocks if "<summary>Log</summary>" not in b)
    return ""


def notes(root, tag, base_tag, changes_path, out):
    sha = run("git", "rev-parse", "HEAD", cwd=root).stdout.strip()
    pins = upstream.read_pins(root)
    lines = [
        f"Built from {sha}.",
        "",
        "## Verify",
        "",
        "Each library builds to the same bytes on any machine with the pinned Rust "
        "toolchain and zig 0.17.1. To check one target:",
        "",
        "```sh",
        f"git clone --branch {tag} https://github.com/valargroup/bindings",
        "cd bindings",
        "make release CROSS=zig TARGET=x86_64-unknown-linux-gnu",
        "(cd release && sha256sum x86_64-unknown-linux-gnu/lib/libvalar_bindings.a)",
        "```",
        "",
        "Compare the hash with the target's line in `SHA256SUMS`.",
        "",
        "## Changes",
        "",
        changes_path.read_text().strip(),
        "",
        "## Upstream",
        "",
        "| Crate | Version |",
        "|---|---|",
        *[f"| `{crate}` | {version} |" for crate, version in sorted(pins.items())],
    ]
    changelogs = bump_changelogs(sha)
    if changelogs:
        lines += ["", "Changelogs since the previous upstream versions:", "", changelogs]
    span = f"{base_tag}..HEAD" if base_tag else "HEAD"
    log = run("git", "log", "--no-merges", "--format=- %s (%h)", span, cwd=root).stdout.strip()
    lines += ["", "## Commits", "", log or "None."]
    out.write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    v = sub.add_parser("version")
    v.add_argument("--test-tag", default="")
    v.add_argument("--changes", type=Path, required=True)
    a = sub.add_parser("assemble")
    a.add_argument("--artifacts", type=Path, required=True)
    a.add_argument("--tag", required=True)
    a.add_argument("--out", type=Path, required=True)
    n = sub.add_parser("notes")
    n.add_argument("--tag", required=True)
    n.add_argument("--base", default="")
    n.add_argument("--changes", type=Path, required=True)
    n.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = Path.cwd()
    if args.command == "version":
        version(root, args.test_tag, args.changes)
    elif args.command == "assemble":
        assemble(root, args.artifacts, args.tag, args.out)
    else:
        notes(root, args.tag, args.base, args.changes, args.out)


if __name__ == "__main__":
    main()
