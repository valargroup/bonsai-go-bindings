"""Tests of zakurad.py that need no network and no minisign."""

import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

import zakurad


def release(tag, *names, draft=False):
    return {
        "tag_name": tag,
        "draft": draft,
        "assets": [{"name": n, "browser_download_url": "https://example/" + n} for n in names],
    }


def signed(tag):
    return release(tag, "SHA256SUMS.txt", "SHA256SUMS.txt.minisig", zakurad.tarball(tag, "x86_64"))


class ChooseTest(unittest.TestCase):
    def test_skips_unsigned_and_draft_releases(self):
        releases = [
            signed("v2.0.0") | {"draft": True},
            release("v1.10.1", "SHA256SUMS.txt", zakurad.tarball("v1.10.1", "x86_64")),
            signed("v1.10.0"),
            signed("v1.9.3"),
        ]
        chosen, unsigned = zakurad.choose(releases, "x86_64")
        self.assertEqual(chosen["tag_name"], "v1.10.0")
        self.assertEqual(unsigned, ["v1.10.1"])

    def test_fetches_a_named_signed_release(self):
        releases = [signed("v1.10.0"), signed("v1.9.3")]
        chosen, _ = zakurad.choose(releases, "x86_64", "v1.9.3")
        self.assertEqual(chosen["tag_name"], "v1.9.3")
        unsigned = release("v1.10.1", "SHA256SUMS.txt")
        chosen, missing = zakurad.choose([unsigned], "x86_64", "v1.10.1")
        self.assertIsNone(chosen)
        self.assertEqual(missing, ["v1.10.1"])

    def test_needs_the_tarball_for_the_arch(self):
        chosen, unsigned = zakurad.choose([signed("v1.10.0")], "aarch64")
        self.assertIsNone(chosen)
        self.assertEqual(unsigned, ["v1.10.0"])


class FilesTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def archive(self, member):
        path = self.dir / zakurad.tarball("v1.10.0", "x86_64")
        with tarfile.open(path, "w:gz") as tar:
            data = b"\x7fELF fake"
            info = tarfile.TarInfo(member)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        return path

    def test_checks_the_sum_and_extracts_the_binary(self):
        archive = self.archive("./bin/zakurad")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        sums = self.dir / "SHA256SUMS.txt"
        sums.write_text(f"{'0' * 64}  ./other\n{digest}  ./{archive.name}\n")
        zakurad.verify_sum(sums, archive)
        binary = zakurad.extract(archive, self.dir)
        self.assertEqual(binary.read_bytes(), b"\x7fELF fake")

    def test_refuses_a_wrong_sum(self):
        archive = self.archive("./bin/zakurad")
        sums = self.dir / "SHA256SUMS.txt"
        sums.write_text(f"{'0' * 64}  ./{archive.name}\n")
        with self.assertRaises(SystemExit):
            zakurad.verify_sum(sums, archive)

    def test_refuses_an_archive_without_the_binary(self):
        archive = self.archive("./bin/other")
        with self.assertRaises(SystemExit):
            zakurad.extract(archive, self.dir)


if __name__ == "__main__":
    unittest.main()
