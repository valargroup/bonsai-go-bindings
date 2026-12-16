"""Tests of upstream.py against a fake index: a directory of index files."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import upstream
from upstream import Version, matches

COMMON = ("zakura-transparent", "zakura-primitives", "zakura-protocol", "zakura-address")

MANIFEST = """[package]
name = "valar-bindings"

[dependencies]
zpq-blake2-160 = { version = "=0.4.0", default-features = false }
zakura-pq-keys = "=0.2.0-rc.3"
pczt = { package = "zakura-pczt", version = "=0.2.0-rc.3" }
transparent = { package = "zakura-transparent", version = "=7.0.0" }
zcash_primitives = { package = "zakura-primitives", version = "=7.0.0", features = ["std"] }
zcash_protocol = { package = "zakura-protocol", version = "=7.0.0" }
zcash_address = { package = "zakura-address", version = "=7.0.0" }
zcash_script = { package = "zakura-zcash-script", version = "=0.0.4" }
"""


def lock(extra=()):
    packages = [
        ("zpq-blake2-160", "0.4.0"),
        ("zakura-pq-keys", "0.2.0-rc.3"),
        ("zakura-pczt", "0.2.0-rc.3"),
        ("zakura-zcash-script", "0.0.4"),
        ("zakura-orchard", "7.0.0"),
        *[(c, "7.0.0") for c in COMMON],
        *extra,
    ]
    return "version = 4\n" + "".join(
        f'\n[[package]]\nname = "{n}"\nversion = "{v}"\n' for n, v in packages
    )


def dep(name, req, kind="normal", package=None):
    d = {"name": name, "req": req, "kind": kind, "optional": False}
    if package:
        d["package"] = package
    return d


def entry(name, vers, deps=(), yanked=False, rust="1.97"):
    return {"name": name, "vers": vers, "deps": list(deps), "yanked": yanked,
            "rust_version": rust}


def common(vers, bonsai="=0.4.0", rust="1.97"):
    deps = [dep("zpq-blake2-160", bonsai), dep("zakura-zcash-script", "^0.0.4")]
    return {c: [entry(c, vers, deps, rust=rust)] for c in COMMON} | {
        "zakura-orchard": [entry("zakura-orchard", vers)]
    }


def wallet(vers, common_req):
    return {
        "zakura-pczt": [entry("zakura-pczt", vers, [
            dep("transparent", common_req, package="zakura-transparent"),
            dep("orchard", common_req, package="zakura-orchard"),
            dep("hex", "^0.4", kind="dev"),
        ])],
        "zakura-pq-keys": [entry("zakura-pq-keys", vers, [
            dep("zakura-protocol", common_req), dep("zpq-blake2-160", "=0.4.0"),
        ])],
    }


def merge(*parts):
    out = {}
    for part in parts:
        for crate, entries in part.items():
            out.setdefault(crate, []).extend(entries)
    return out


TODAY = merge(
    wallet("0.2.0-rc.3", "^7.0.0"),
    common("7.0.0"),
    {"zakura-zcash-script": [entry("zakura-zcash-script", "0.0.4")]},
    {"zpq-blake2-160": [entry("zpq-blake2-160", "0.4.0", rust="1.87")]},
)


class Repo:
    """A repository root with ffi/Cargo.toml, Cargo.lock and a fake index directory."""

    def __init__(self, crates):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "ffi").mkdir()
        (self.root / "ffi/Cargo.toml").write_text(MANIFEST)
        (self.root / "Cargo.lock").write_text(lock())
        self.index = self.root / "index"
        for crate, entries in crates.items():
            path = self.index / upstream.index_path(crate)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join(json.dumps(e) + "\n" for e in entries))

    def plan(self, channel="prerelease"):
        return upstream.make_plan(self.root, str(self.index), channel)


class FakeGitHub(upstream.GitHub):
    """Records each change, and answers reads from fixed pull requests and issues."""

    def __init__(self, pr=None, issue=None):
        super().__init__(dry_run=False)
        self.pr, self.issue, self.calls = pr, issue, []

    def read(self, *args):
        raise AssertionError(f"unexpected read: {args}")

    def open_pr(self):
        return self.pr

    def open_issue(self):
        return self.issue

    def write(self, *args, body=None, check=True):
        self.calls.append((args, body))
        return "https://github.com/valargroup/bindings/pull/9" if args[:2] == ("pr", "create") else ""


class VersionTest(unittest.TestCase):
    def test_orders_prereleases_before_their_release(self):
        order = ["7.0.0-alpha.8", "7.0.0-rc.1", "7.0.0-rc.2", "7.0.0-rc.10", "7.0.0", "7.0.1-rc.1"]
        self.assertEqual(sorted(map(Version, reversed(order))), list(map(Version, order)))

    def test_matches_as_cargo_does(self):
        cases = [
            ("^7.0.0", "7.0.0", True),
            ("^7.0.0", "7.9.1", True),
            ("^7.0.0", "8.0.0", False),
            ("^7.0.0", "7.0.1-rc.1", False),
            ("^7.0.1-rc.1", "7.0.1-rc.1", True),
            ("^7.0.1-rc.1", "7.0.1-rc.2", True),
            ("^7.0.1-rc.1", "7.0.1", True),
            ("^7.0.1-rc.1", "7.0.2-rc.1", False),
            ("^7.0.1-rc.1", "7.0.0", False),
            ("^0.0.4", "0.0.4", True),
            ("^0.0.4", "0.0.5", False),
            ("^0.2.0-rc.1", "0.2.0", True),
            ("^0.2.0-rc.1", "0.3.0", False),
            ("=0.4.0", "0.4.0", True),
            ("=0.4.0", "0.4.1", False),
            ("~1.2.3", "1.2.9", True),
            ("~1.2.3", "1.3.0", False),
            (">=1.2, <1.5", "1.4.9", True),
            (">=1.2, <1.5", "1.5.0", False),
            ("1.*", "1.8.0", True),
            ("*", "3.0.0", True),
            ("*", "3.0.0-rc.1", False),
        ]
        for req, version, want in cases:
            with self.subTest(req=req, version=version):
                self.assertEqual(matches(req, Version(version)), want)


class PlanTest(unittest.TestCase):
    def test_nothing_new_changes_nothing(self):
        plan = Repo(TODAY).plan()
        self.assertFalse(plan["changed"])
        self.assertEqual(plan["held"], [])

    def test_a_newer_common_that_wallet_libraries_accepts_moves_common_alone(self):
        plan = Repo(merge(TODAY, common("7.0.1"))).plan()
        self.assertTrue(plan["changed"])
        self.assertEqual({c: plan["chosen"][c] for c in COMMON}, dict.fromkeys(COMMON, "7.0.1"))
        self.assertEqual(plan["chosen"]["zakura-pczt"], "0.2.0-rc.3")
        self.assertEqual(plan["held"], [])
        self.assertEqual(upstream.pr_title(plan), "Move to Common 7.0.1")

    def test_a_prerelease_common_moves_with_the_wallet_libraries_release_that_needs_it(self):
        crates = merge(TODAY, common("7.0.1-rc.1"), wallet("0.2.0-rc.4", "^7.0.1-rc.1"))
        plan = Repo(crates).plan()
        self.assertEqual(plan["chosen"]["zakura-pczt"], "0.2.0-rc.4")
        self.assertEqual(plan["chosen"]["zakura-transparent"], "7.0.1-rc.1")
        self.assertEqual(
            upstream.pr_title(plan), "Move to wallet-libraries 0.2.0-rc.4 and Common 7.0.1-rc.1"
        )

    def test_a_prerelease_common_alone_waits(self):
        # Cargo does not match 7.0.1-rc.1 against wallet-libraries' ^7.0.0.
        plan = Repo(merge(TODAY, common("7.0.1-rc.1"))).plan()
        self.assertFalse(plan["changed"])
        self.assertEqual(len(plan["held"]), 1)
        self.assertIn("Common 7.0.1-rc.1 is out. The binding stays at 7.0.0", plan["held"][0])
        self.assertIn("zakura-pczt 0.2.0-rc.3 requires zakura-transparent ^7.0.0", plan["held"][0])

    def test_the_stable_channel_skips_prereleases(self):
        crates = merge(TODAY, common("7.0.1-rc.1"), wallet("0.2.0-rc.4", "^7.0.1-rc.1"))
        plan = Repo(crates).plan("stable")
        self.assertFalse(plan["changed"])
        self.assertEqual(plan["held"], [])

    def test_a_common_major_that_wallet_libraries_refuses_is_held_back(self):
        plan = Repo(merge(TODAY, common("7.0.1"), common("8.0.0"))).plan()
        self.assertEqual(plan["chosen"]["zakura-transparent"], "7.0.1")
        self.assertEqual(len(plan["held"]), 1)
        self.assertIn("Common 8.0.0 is out. The binding stays at 7.0.1", plan["held"][0])

    def test_a_wallet_libraries_crate_released_alone_waits(self):
        crates = merge(TODAY, {"zakura-pczt": wallet("0.2.0-rc.4", "^7.0.0")["zakura-pczt"]})
        plan = Repo(crates).plan()
        self.assertFalse(plan["changed"])
        self.assertIn("zakura-pczt 0.2.0-rc.4 is out, and not every wallet-libraries crate",
                      plan["held"][0])

    def test_two_bonsai_revisions_are_incoherent(self):
        # Common moves to Bonsai 0.5.0 while wallet-libraries still pins 0.4.0.
        crates = merge(
            TODAY,
            common("7.0.1", bonsai="=0.5.0"),
            {"zpq-blake2-160": [entry("zpq-blake2-160", "0.5.0")]},
        )
        plan = Repo(crates).plan()
        self.assertFalse(plan["changed"])
        held = "\n".join(plan["held"])
        self.assertIn("Common 7.0.1 is out", held)
        self.assertIn("zpq-blake2-160 =0.5.0", held)
        self.assertIn("Bonsai 0.5.0 is out", held)

    def test_yanked_releases_are_skipped(self):
        newer = common("7.0.1")
        for entries in newer.values():
            entries[0]["yanked"] = True
        self.assertFalse(Repo(merge(TODAY, newer)).plan()["changed"])

    def test_reports_the_rust_that_the_set_needs(self):
        plan = Repo(merge(TODAY, common("7.0.1", rust="1.99"))).plan()
        self.assertEqual(plan["rust_version"], "1.99")
        self.assertEqual(plan["rust_version_crate"], "zakura-transparent 7.0.1")


class EditTest(unittest.TestCase):
    def test_sets_pins_in_place(self):
        text = upstream.set_pins(MANIFEST, {
            "zakura-pczt": ("0.2.0-rc.3", "0.2.0-rc.4"),
            "zakura-pq-keys": ("0.2.0-rc.3", "0.2.0-rc.4"),
        })
        self.assertIn('pczt = { package = "zakura-pczt", version = "=0.2.0-rc.4" }', text)
        self.assertIn('zakura-pq-keys = "=0.2.0-rc.4"', text)
        self.assertEqual(text.count("0.2.0-rc.3"), 0)
        with self.assertRaises(SystemExit):
            upstream.set_pins(MANIFEST, {"zakura-pczt": ("0.1.0", "0.2.0")})

    def test_raises_the_toolchain_only_when_needed(self):
        text = '[toolchain]\nchannel = "1.98.0"\n'
        self.assertIsNone(upstream.raise_toolchain(text, "1.97"))
        self.assertEqual(upstream.raise_toolchain(text, "1.99"), '[toolchain]\nchannel = "1.99.0"\n')

    def test_refuses_a_bump_that_touches_the_expectations(self):
        upstream.check_paths(["Cargo.lock", "ffi/src/upstream.rs", "go/internal/ffi/zz_generated.go"])
        with self.assertRaises(SystemExit):
            upstream.check_paths(["Cargo.lock", "upstream-expectations.toml"])
        with self.assertRaises(SystemExit):
            upstream.check_paths(["ffi/src/lib.rs"])

    def test_excerpts_the_changelog_between_versions(self):
        text = (
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0-rc.4] - 2026-12-15\n\n- four\n\n"
            "## [0.2.0-rc.3] - 2026-12-14\n\n- three\n\n## 0.2.0-rc.2 (2026-12-13)\n\n- two\n"
        )
        got = upstream.changelog(text, Version("0.2.0-rc.2"), Version("0.2.0-rc.4"))
        self.assertIn("- four", got)
        self.assertIn("- three", got)
        self.assertNotIn("- two", got)
        self.assertNotIn("Unreleased", got)

    def test_a_fence_holds_backticks(self):
        fenced = upstream.fence("a ```` b")
        self.assertTrue(fenced.startswith("`````text\n"))


class ClassifyTest(unittest.TestCase):
    OUTPUT = """
failures:

---- expectations::bonsai_kat_json_sha256 stdout ----

thread 'x' panicked at ffi/src/expectations.rs:74:5:
tripwire bonsai.kat_json_sha256: upstream-expectations.toml expects "a", the build gives "b"

---- withdrawal::tests::withdrawal_fee_and_sizes stdout ----

thread 'y' panicked at ffi/src/withdrawal.rs:1384:9:
tripwire withdrawal.one_input_fee: upstream-expectations.toml expects 100000, the build gives 20000

failures:
"""

    def test_names_the_tripped_wires(self):
        wires, broken = upstream.failures(self.OUTPUT)
        self.assertEqual(wires, ["bonsai.kat_json_sha256", "withdrawal.one_input_fee"])
        self.assertEqual(broken, [])
        self.assertEqual(upstream.classify(wires, broken, ["Cargo.lock"]), "bonsai-revision")
        self.assertEqual(
            upstream.classify(["withdrawal.one_input_fee"], [], ["Cargo.lock"]), "behavior-change"
        )

    def test_a_failure_without_a_wire_is_a_break(self):
        output = self.OUTPUT + "\n---- tx::tests::parse stdout ----\n\nassertion failed\n"
        wires, broken = upstream.failures(output)
        self.assertEqual(broken, ["tx::tests::parse"])
        self.assertEqual(upstream.classify(wires, broken, []), "upstream-break")

    def test_a_generated_api_change_needs_review(self):
        self.assertEqual(upstream.classify([], [], ["Cargo.lock"]), "routine")
        self.assertEqual(
            upstream.classify([], [], ["Cargo.lock", "ffi/src/abi.rs"]), "behavior-change"
        )


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.plan = Repo(merge(TODAY, common("7.0.1"))).plan()
        self.routine = upstream.Build(one_copy="passes", changed_paths=("Cargo.lock",))

    def test_opens_the_bump_pr_for_a_newer_common(self):
        gh = FakeGitHub()
        upstream.sync_pr(gh, self.plan, self.routine, "abc", auto_merge=True)
        (create, body), (merge_,) = gh.calls[0], gh.calls[1][:1]
        self.assertEqual(create[:2], ("pr", "create"))
        self.assertIn("Move to Common 7.0.1", create)
        self.assertIn("routine", create)
        self.assertNotIn("--draft", create)
        self.assertIn("| `zakura-transparent` | 7.0.0 | 7.0.1 |", body)
        self.assertEqual(upstream.marker(body), {"set": self.plan["chosen"], "base": "abc"})
        self.assertEqual(merge_, ("pr", "merge", "9", "--auto", "--squash"))

    def test_auto_merge_waits_for_the_variable(self):
        gh = FakeGitHub()
        upstream.sync_pr(gh, self.plan, self.routine, "abc", auto_merge=False)
        self.assertEqual([c[0][:2] for c in gh.calls], [("pr", "create")])

    def test_a_break_turns_the_open_pr_into_a_draft(self):
        pr = {"number": 7, "body": "", "isDraft": False, "labels": [{"name": "routine"}]}
        gh = FakeGitHub(pr=pr)
        result = upstream.Build(cls="upstream-break", broken=["cargo test"], one_copy="passes")
        upstream.sync_pr(gh, self.plan, result, "abc", auto_merge=True)
        calls = [c[0] for c in gh.calls]
        self.assertEqual(calls[0][:3], ("pr", "edit", "7"))
        self.assertIn("--add-label", calls[0])
        self.assertIn("--remove-label", calls[0])
        self.assertEqual(calls[1], ("pr", "ready", "7", "--undo"))
        self.assertEqual(calls[2], ("pr", "merge", "7", "--disable-auto"))

    def test_opens_a_tracking_issue_for_an_incoherent_set(self):
        plan = Repo(merge(TODAY, common("7.0.1-rc.1"))).plan()
        gh = FakeGitHub()
        upstream.sync_issue(gh, plan)
        (args, body), = gh.calls
        self.assertEqual(args[:2], ("issue", "create"))
        self.assertIn("- Common 7.0.1-rc.1 is out.", body)
        # An unchanged issue is left alone, and a resolved one is closed.
        gh = FakeGitHub(issue={"number": 3, "body": body})
        upstream.sync_issue(gh, plan)
        self.assertEqual(gh.calls, [])
        gh = FakeGitHub(issue={"number": 3, "body": body})
        upstream.sync_issue(gh, self.plan)
        self.assertEqual(gh.calls[0][0][:3], ("issue", "close", "3"))

    def test_apply_skips_a_pr_that_shows_the_set(self):
        repo = Repo(merge(TODAY, common("7.0.1")))
        plan = repo.plan()
        base = "0" * 40
        body = upstream.pr_body(plan, self.routine, base)
        gh = FakeGitHub(pr={"number": 7, "body": body, "isDraft": False, "labels": []})
        gh.labels = lambda: None
        original = upstream.run

        def fake_run(*cmd, **kwargs):
            self.assertEqual(cmd, ("git", "rev-parse", "HEAD"))
            return type("Out", (), {"stdout": base + "\n"})()

        upstream.run = fake_run
        try:
            with redirect_stdout(io.StringIO()):
                upstream.apply(repo.root, plan, gh, True, [])
        finally:
            upstream.run = original
        self.assertEqual(gh.calls, [])


if __name__ == "__main__":
    unittest.main()
