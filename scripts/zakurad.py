#!/usr/bin/env python3
"""Fetches and checks the newest signed zakurad release, for the Regtest tests.

Zakura publishes each release with SHA256SUMS.txt, and a maintainer signs that file with
minisign later, by hand (zakura-core/zakura scripts/sign-release.sh). This script:

1. Lists zakura-core/zakura's releases and picks the newest one whose assets include
   SHA256SUMS.txt.minisig and the tarball for --arch. It reports each newer release that
   lacks its signature, as a GitHub warning.
2. Checks SHA256SUMS.txt against the maintainer's key with `minisign -V`, and checks that
   the signed trusted comment names the release's tag.
3. Checks the tarball against SHA256SUMS.txt and extracts bin/zakurad into --dir.

It prints the binary's path, and writes `zakurad` and `tag` to $GITHUB_OUTPUT when set.
With --list it only prints the newest signed tag and the newer unsigned tags. Run it with
`python3 -I`. It reads GITHUB_TOKEN, if set, to raise the API rate limit.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

REPOSITORY = "zakura-core/zakura"

# The maintainer's minisign key, as zakura-core/zakura publishes it in docs/verify.md and
# scripts/sign-release.sh.
PUBLIC_KEY = "RWTZkHOmfhxdQf43RZJyOawUNvMSlbPH539O9Y2Sir/ZHTihqnSO1RZn"

SUMS = "SHA256SUMS.txt"
SIGNATURE = SUMS + ".minisig"


def request(url, token=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "valar-bindings-ci"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return r.read()


def tarball(tag, arch):
    return f"zakurad-{tag}-linux-{arch}.tar.gz"


def signed(release, arch):
    """Reports whether release has SHA256SUMS.txt, its signature and the tarball for arch."""
    names = {asset["name"] for asset in release.get("assets", [])}
    return {SUMS, SIGNATURE, tarball(release["tag_name"], arch)} <= names


def choose(releases, arch, tag=None):
    """Returns the newest signed release with a tarball for arch, or the release named tag,
    and the tags of the newer releases that are not signed. `releases` is newest first, as
    the API lists them."""
    unsigned = []
    for release in releases:
        if release.get("draft"):
            continue
        if tag is not None and release["tag_name"] != tag:
            continue
        if signed(release, arch):
            return release, unsigned
        unsigned.append(release["tag_name"])
    return None, unsigned


def download(release, name, directory):
    """Downloads a public asset. It sends no token: the download redirects to another host."""
    url = next(a["browser_download_url"] for a in release["assets"] if a["name"] == name)
    path = directory / name
    path.write_bytes(request(url))
    return path


def verify_signature(sums, tag):
    """Checks the signature of sums with minisign, and that its trusted comment names tag,
    so that an old signed file cannot stand in for a new release's."""
    result = subprocess.run(
        ["minisign", "-V", "-m", str(sums), "-P", PUBLIC_KEY],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.exit(f"zakurad: {sums.name} of {tag} fails its signature: {result.stderr.strip()}")
    comment = next(
        line for line in sums.with_name(SIGNATURE).read_text().splitlines()
        if line.startswith("trusted comment: ")
    )
    if tag not in comment.split():
        sys.exit(f"zakurad: the signed comment {comment!r} does not name {tag}")


def verify_sum(sums, path):
    """Checks path against its line in sums."""
    want = None
    for line in sums.read_text().splitlines():
        digest, _, name = line.partition("  ")
        if name.removeprefix("./") == path.name:
            want = digest
    if want is None:
        sys.exit(f"zakurad: {SUMS} lists no {path.name}")
    have = hashlib.sha256(path.read_bytes()).hexdigest()
    if have != want:
        sys.exit(f"zakurad: {path.name} has SHA-256 {have}, and {SUMS} says {want}")


def extract(archive, directory):
    """Extracts bin/zakurad, and nothing else, from archive."""
    with tarfile.open(archive) as tar:
        member = next(
            (m for m in tar.getmembers() if m.name.removeprefix("./") == "bin/zakurad"), None
        )
        if member is None or not member.isfile():
            sys.exit(f"zakurad: {archive.name} holds no bin/zakurad")
        source = tar.extractfile(member)
        binary = directory / "zakurad"
        binary.write_bytes(source.read())
    binary.chmod(0o755)
    return binary


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--arch", default="x86_64", choices=["x86_64", "aarch64"])
    parser.add_argument("--dir", type=Path, help="where to put the downloads and the binary")
    parser.add_argument("--tag", help="the release to fetch; the default is the newest signed")
    parser.add_argument("--list", action="store_true", help="only print the tags")
    parser.add_argument(
        "--releases", type=Path, help="read the release list from this JSON file (for tests)"
    )
    args = parser.parse_args()

    if args.releases:
        releases = json.loads(args.releases.read_text())
    else:
        releases = json.loads(
            request(
                f"https://api.github.com/repos/{REPOSITORY}/releases?per_page=30",
                os.environ.get("GITHUB_TOKEN"),
            )
        )
    release, unsigned = choose(releases, args.arch, args.tag)
    for tag in unsigned:
        print(f"::warning::zakura {tag} has no {SIGNATURE} or {args.arch} tarball yet", file=sys.stderr)
    if release is None:
        sys.exit(f"zakurad: {args.tag or 'no release'} of {REPOSITORY} is not signed")
    tag = release["tag_name"]
    if args.list:
        print(json.dumps({"signed": tag, "unsigned": unsigned}))
        return
    if args.dir is None:
        sys.exit("zakurad: --dir is required unless --list")

    args.dir.mkdir(parents=True, exist_ok=True)
    sums = download(release, SUMS, args.dir)
    download(release, SIGNATURE, args.dir)
    verify_signature(sums, tag)
    archive = download(release, tarball(tag, args.arch), args.dir)
    verify_sum(sums, archive)
    binary = extract(archive, args.dir)
    print(binary)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a") as f:
            f.write(f"zakurad={binary}\ntag={tag}\n")


if __name__ == "__main__":
    main()
