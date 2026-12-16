"""Tests of release.py that need no network and no build."""

import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import release
import test_upstream


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


class VersionTest(unittest.TestCase):
    def test_follows_go_rules(self):
        cases = [
            (None, False, False, False, (0, 1, 0)),
            ((0, 1, 0), False, False, False, (0, 1, 1)),
            ((0, 1, 4), False, False, True, (0, 2, 0)),
            ((0, 1, 4), False, True, False, (0, 2, 0)),
            ((0, 1, 4), True, False, False, (0, 2, 0)),
            ((1, 2, 3), True, True, True, (2, 0, 0)),
            ((1, 2, 3), False, True, False, (1, 3, 0)),
        ]
        for base, incompatible, compatible, abi, want in cases:
            with self.subTest(base=base, incompatible=incompatible, compatible=compatible, abi=abi):
                self.assertEqual(release.next_version(base, incompatible, compatible, abi), want)

    def repo(self, *tags):
        root = Path(tempfile.mkdtemp())
        git(root, "init", "--quiet")
        git(root, "-c", "user.name=t", "-c", "user.email=t@invalid", "commit", "--quiet",
            "--allow-empty", "-m", "first")
        for tag in tags:
            git(root, "tag", tag)
        return root

    def test_the_first_release_is_v0_1_0(self):
        root = self.repo()
        changes = root / "changes.md"
        out = io.StringIO()
        with redirect_stdout(out):
            release.version(root, "", changes)
        self.assertEqual(out.getvalue(), "tag=v0.1.0\ngo_tag=go/v0.1.0\nbase=\nprerelease=false\n")
        self.assertEqual(changes.read_text(), "The first release.\n")

    def test_prereleases_are_not_the_base(self):
        root = self.repo("v0.2.0", "v0.3.0-test.1", "go/v0.2.0")
        self.assertEqual(release.last_release(root), (0, 2, 0))

    def test_a_test_tag_needs_a_prerelease_part(self):
        root = self.repo("v0.2.0")
        out = io.StringIO()
        with redirect_stdout(out):
            release.version(root, "v0.0.0-test.1", root / "changes.md")
        self.assertIn("tag=v0.0.0-test.1\ngo_tag=\nbase=v0.2.0\nprerelease=true", out.getvalue())
        with self.assertRaises(SystemExit):
            release.version(root, "v0.3.0", root / "changes.md")

    def test_reads_the_abi_hash(self):
        text = "pub const VB_ABI_HASH: u64 = 0x2f6bd2d20db12ac7;\n"
        self.assertEqual(release.abi_hash(text), "0x2f6bd2d20db12ac7")
        self.assertIsNone(release.abi_hash("pub const VB_ABI_VERSION: u32 = 1;"))


class AssembleTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "ffi/src").mkdir(parents=True)
        (self.root / "ffi/Cargo.toml").write_text(test_upstream.MANIFEST)
        (self.root / "Cargo.lock").write_text(test_upstream.lock())
        (self.root / "ffi/src/abi.rs").write_text("pub const VB_ABI_HASH: u64 = 0x1;\n")
        (self.root / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.98.0"\n')
        self.artifacts = self.root / "artifacts"
        for target in release.TARGETS:
            source = self.artifacts / f"valar-bindings-{target}"
            files = {
                "lib/libvalar_bindings.a": target.encode(),
                "include/valar_bindings.h": b"header",
                "lib/pkgconfig/valar-bindings.pc": b"pc",
            }
            for name, data in files.items():
                (source / name).parent.mkdir(parents=True, exist_ok=True)
                (source / name).write_bytes(data)
            (source / "SHA256SUMS").write_text("".join(
                f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()
            ))

    def test_packs_each_target(self):
        out = self.root / "out"
        release.assemble(self.root, self.artifacts, "v0.1.0", out)
        names = sorted(p.name for p in out.iterdir())
        self.assertEqual(names, sorted([
            "SHA256SUMS", "upstream.json", "valar_bindings.h",
            *[f"valar-bindings-v0.1.0-{t}.tar.gz" for t in release.TARGETS],
        ]))
        sums = (out / "SHA256SUMS").read_text()
        digest = hashlib.sha256(b"aarch64-apple-darwin").hexdigest()
        self.assertIn(f"{digest}  aarch64-apple-darwin/lib/libvalar_bindings.a\n", sums)
        with tarfile.open(out / "valar-bindings-v0.1.0-aarch64-apple-darwin.tar.gz") as tar:
            self.assertIn("aarch64-apple-darwin/lib/pkgconfig/valar-bindings.pc", tar.getnames())
        info = json.loads((out / "upstream.json").read_text())
        self.assertEqual(info["direct"]["zakura-pczt"], "0.2.0-rc.3")
        self.assertEqual(info["locked"]["zakura-orchard"], "7.0.0")
        self.assertEqual((info["rust"], info["abi_hash"]), ("1.98.0", "0x1"))

    def test_a_tarball_depends_only_on_the_bytes(self):
        source = self.artifacts / "valar-bindings-aarch64-apple-darwin"
        first, second = self.root / "a.tar.gz", self.root / "b.tar.gz"
        release.tarball(source, "t", first)
        (source / "SHA256SUMS").touch()
        release.tarball(source, "t", second)
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_refuses_a_file_that_misses_its_sum(self):
        (self.artifacts / "valar-bindings-x86_64-unknown-linux-gnu/lib/libvalar_bindings.a").write_bytes(b"x")
        with self.assertRaises(SystemExit):
            release.assemble(self.root, self.artifacts, "v0.1.0", self.root / "out")


if __name__ == "__main__":
    unittest.main()
