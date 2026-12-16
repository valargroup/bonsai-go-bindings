#!/usr/bin/env python3
"""The upstream watcher.

It moves the binding to new releases of wallet-libraries, Common and Bonsai, and runs the
Regtest tests against each new signed Zakura release. .github/workflows/upstream.yml runs
it every hour. Subcommands:

plan    Reads the pins in ffi/Cargo.toml and the crates' entries in a sparse index, and
        prints the plan as JSON: the newest coherent set of versions, and the newer
        releases that the set holds back, each with the reason.
apply   Carries out a plan. For a new set it sets the pins, updates the zakura-* and zpq-*
        crates in Cargo.lock, raises rust-toolchain.toml if a crate needs a newer Rust,
        runs `make gen` and the Rust tests, commits to the branch automation/upstream, and
        opens or updates the bump PR. It keeps one tracking issue for the releases that
        the set holds back.
zakura  Dispatches the regtest workflow for the newest signed Zakura release, unless a
        dispatched run for that tag exists.

Run it with `python3 -I` from the repository root. It needs only the standard library,
plus cargo, git, make and gh. With --dry-run, apply and zakura push nothing and print each
change to GitHub instead of making it.
"""

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.request
from dataclasses import dataclass
from functools import total_ordering
from pathlib import Path

# Importing zakurad must not write scripts/__pycache__ into the bump's working tree.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import zakurad  # noqa: E402

INDEX = "https://index.crates.io"
BRANCH = "automation/upstream"
EXPECTATIONS = "upstream-expectations.toml"
ISSUE_TITLE = "Upstream releases that the binding cannot take yet"
MARKER = re.compile(r"<!-- upstream-set: (\{.*?\}) -->")

LABELS = {
    "routine": ("0e8a16", "Upstream bump: the Rust tests pass and no tripwire trips"),
    "behavior-change": ("fbca04", "Upstream bump: a tripwire trips, or the ABI or Go API changes"),
    "bonsai-revision": ("b60205", "Upstream bump: the Bonsai revision changes"),
    "upstream-break": ("d93f0b", "Upstream bump: the build or a test fails"),
    "toolchain": ("5319e7", "Upstream bump: rust-toolchain.toml changes"),
    "upstream-waiting": ("c5def5", ISSUE_TITLE),
}
CLASSES = ("routine", "behavior-change", "bonsai-revision", "upstream-break")

# The paths a bump may change: the pins, the lock file, the toolchain and the files that
# `make gen` writes. A bump that changes only the first four keeps the ABI and the Go API.
BUMP_PATHS = ("ffi/Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "ffi/src/upstream.rs")
GENERATED = ("ffi/src/abi.rs", "ffi/include/valar_bindings.h", "go/*zz_generated*.go")


@dataclass(frozen=True)
class Family:
    """Crates that one upstream publishes together, at one version. With `transitive`, the
    family also owns every zakura-* crate that Cargo.lock holds at the family's version,
    such as zakura-orchard for Common."""

    name: str
    crates: tuple
    transitive: bool = False


# The watcher picks each family's newest release that the families before it accept.
FAMILIES = (
    Family("wallet-libraries", ("zakura-pczt", "zakura-pq-keys")),
    Family(
        "Common",
        ("zakura-transparent", "zakura-primitives", "zakura-protocol", "zakura-address"),
        transitive=True,
    ),
    Family("zakura-zcash-script", ("zakura-zcash-script",)),
    Family("Bonsai", ("zpq-blake2-160",)),
)


# Versions and requirements, with Cargo's rules.

VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")


def pre_key(pre):
    """Orders prerelease identifiers as SemVer does. A release sorts after its prereleases."""
    if not pre:
        return (1,)
    return (0,) + tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre)


@total_ordering
class Version:
    def __init__(self, text):
        m = VERSION.fullmatch(text)
        if not m:
            raise ValueError(f"not a version: {text!r}")
        self.text = text
        self.major, self.minor, self.patch = int(m[1]), int(m[2]), int(m[3])
        self.pre = tuple(m[4].split(".")) if m[4] else ()

    def key(self):
        return (self.major, self.minor, self.patch, pre_key(self.pre))

    def __eq__(self, other):
        return self.key() == other.key()

    def __lt__(self, other):
        return self.key() < other.key()

    def __hash__(self):
        return hash(self.key())

    def __str__(self):
        return self.text

    def __repr__(self):
        return f"Version({self.text!r})"


COMPARATOR = re.compile(
    r"(=|>=|>|<=|<|~|\^)?\s*(\d+)(?:\.(\d+|[*xX]))?(?:\.(\d+|[*xX]))?"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?"
)


@dataclass(frozen=True)
class Comparator:
    op: str
    major: int
    minor: int | None
    patch: int | None
    pre: tuple


def parse_req(text):
    """Parses a Cargo version requirement into comparators. `*` has none."""
    if text.strip() in ("*", "x", "X"):
        return []
    comparators = []
    for part in text.split(","):
        m = COMPARATOR.fullmatch(part.strip())
        if not m:
            raise ValueError(f"not a version requirement: {text!r}")
        wildcard = any(x is not None and not x.isdigit() for x in (m[3], m[4]))
        minor = int(m[3]) if m[3] and m[3].isdigit() else None
        patch = int(m[4]) if minor is not None and m[4] and m[4].isdigit() else None
        op = m[1] or ("=" if wildcard else "^")
        pre = tuple(m[5].split(".")) if m[5] else ()
        comparators.append(Comparator(op, int(m[2]), minor, patch, pre))
    return comparators


def _exact(c, v):
    return (
        v.major == c.major
        and c.minor in (None, v.minor)
        and c.patch in (None, v.patch)
        and v.pre == c.pre
    )


def _greater(c, v):
    if v.major != c.major:
        return v.major > c.major
    if c.minor is None:
        return False
    if v.minor != c.minor:
        return v.minor > c.minor
    if c.patch is None:
        return False
    if v.patch != c.patch:
        return v.patch > c.patch
    return pre_key(v.pre) > pre_key(c.pre)


def _less(c, v):
    if v.major != c.major:
        return v.major < c.major
    if c.minor is None:
        return False
    if v.minor != c.minor:
        return v.minor < c.minor
    if c.patch is None:
        return False
    if v.patch != c.patch:
        return v.patch < c.patch
    return pre_key(v.pre) < pre_key(c.pre)


def _tilde(c, v):
    if v.major != c.major or c.minor not in (None, v.minor):
        return False
    if c.patch is not None and v.patch != c.patch:
        return v.patch > c.patch
    return pre_key(v.pre) >= pre_key(c.pre)


def _caret(c, v):
    if v.major != c.major:
        return False
    if c.minor is None:
        return True
    if c.patch is None:
        return v.minor >= c.minor if c.major > 0 else v.minor == c.minor
    if c.major > 0:
        if v.minor != c.minor:
            return v.minor > c.minor
        if v.patch != c.patch:
            return v.patch > c.patch
    elif c.minor > 0:
        if v.minor != c.minor:
            return False
        if v.patch != c.patch:
            return v.patch > c.patch
    elif v.minor != c.minor or v.patch != c.patch:
        return False
    return pre_key(v.pre) >= pre_key(c.pre)


OPS = {
    "=": _exact,
    ">": _greater,
    ">=": lambda c, v: _exact(c, v) or _greater(c, v),
    "<": _less,
    "<=": lambda c, v: _exact(c, v) or _less(c, v),
    "~": _tilde,
    "^": _caret,
}


def matches(req, version):
    """Reports whether version meets the Cargo requirement req. As in Cargo, a prerelease
    meets it only if a comparator names a prerelease of the same major.minor.patch."""
    comparators = parse_req(req)
    if not all(OPS[c.op](c, version) for c in comparators):
        return False
    return not version.pre or any(
        (c.major, c.minor, c.patch) == (version.major, version.minor, version.patch) and c.pre
        for c in comparators
    )


# The index.


def request(url, token=None):
    headers = {"User-Agent": "valar-bindings-upstream-watcher"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
        return r.read()


def index_path(name):
    name = name.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


class Index:
    """A sparse registry index: crates.io's, or a directory of index files for tests."""

    def __init__(self, source):
        self.source = source
        self.cache = {}

    def releases(self, crate):
        """Returns {Version: entry} for every release of crate, yanked ones included."""
        if crate not in self.cache:
            if self.source.startswith("https://"):
                text = request(f"{self.source.rstrip('/')}/{index_path(crate)}").decode()
            else:
                text = (Path(self.source) / index_path(crate)).read_text()
            entries = (json.loads(line) for line in text.splitlines() if line.strip())
            self.cache[crate] = {Version(e["vers"]): e for e in entries}
        return self.cache[crate]


def requirements(entry):
    """Yields (crate, requirement) for each dependency that a build of entry can link."""
    for dep in entry["deps"]:
        if dep.get("kind") in (None, "normal", "build"):
            yield dep.get("package") or dep["name"], dep["req"]


# The plan.


def read_pins(root):
    """Returns {crate: Version} of the exact pins in ffi/Cargo.toml that FAMILIES name."""
    manifest = tomllib.loads((root / "ffi/Cargo.toml").read_text())
    tracked = {crate for family in FAMILIES for crate in family.crates}
    pins = {}
    for key, value in manifest["dependencies"].items():
        crate = value.get("package", key) if isinstance(value, dict) else key
        version = value.get("version", "") if isinstance(value, dict) else value
        if crate in tracked:
            if not version.startswith("="):
                sys.exit(f"upstream: ffi/Cargo.toml must pin {crate} with =")
            pins[crate] = Version(version[1:])
    for family in FAMILIES:
        if len({pins.get(crate) for crate in family.crates} - {None}) != 1 or not all(
            crate in pins for crate in family.crates
        ):
            sys.exit(f"upstream: ffi/Cargo.toml must pin every {family.name} crate at one version")
    return pins


def read_lock(root):
    """Returns {crate: Version} of the zakura-* and zpq-* crates in Cargo.lock."""
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    return {
        p["name"]: Version(p["version"])
        for p in lock["package"]
        if p["name"].startswith(("zakura-", "zpq-"))
    }


def allowed(version, entry, current, channel):
    if version == current:
        return True
    return (
        version > current
        and not entry.get("yanked")
        and (channel == "prerelease" or not version.pre)
    )


def candidates(index, family, current, channel):
    """The family's versions at or after current, newest first, that every crate of the
    family publishes. They exclude yanked releases and, in the stable channel,
    prereleases."""
    shared = None
    for crate in family.crates:
        if current not in index.releases(crate):
            sys.exit(f"upstream: the index has no {crate} {current}")
        versions = {v for v, e in index.releases(crate).items() if allowed(v, e, current, channel)}
        shared = versions if shared is None else shared & versions
    return sorted(shared, reverse=True)


def conflicts(index, chosen, owners):
    """Returns one line for each requirement of a chosen crate that the version chosen for
    the required crate does not meet. chosen maps a family's name to its version; owners
    maps a crate to the name of the family whose version it follows."""
    lines = []
    for family in FAMILIES:
        version = chosen[family.name]
        for crate in family.crates:
            for dep, req in requirements(index.releases(crate)[version]):
                owner = owners.get(dep)
                if owner and not matches(req, chosen[owner]):
                    lines.append(
                        f"{crate} {version} requires {dep} {req}, "
                        f"which {owner} {chosen[owner]} does not meet"
                    )
    return lines


def resolve(index, pins, locked, channel):
    """Returns the newest coherent set as {family name: Version}, or None, plus each
    family's candidates and the crate owners."""
    owners = {}
    for family in FAMILIES:
        version = pins[family.crates[0]]
        owned = set(family.crates)
        if family.transitive:
            owned |= {c for c, v in locked.items() if c.startswith("zakura-") and v == version}
        owners.update(dict.fromkeys(owned, family.name))
    options = {f.name: candidates(index, f, pins[f.crates[0]], channel) for f in FAMILIES}

    def search(i, chosen):
        if i == len(FAMILIES):
            return None if conflicts(index, chosen, owners) else chosen
        for version in options[FAMILIES[i].name]:
            found = search(i + 1, {**chosen, FAMILIES[i].name: version})
            if found:
                return found
        return None

    return search(0, {}), options, owners


def held(index, chosen, options, owners, channel, pins):
    """Returns one line for each newer release that the chosen set leaves out, with why."""
    lines = []
    for family in FAMILIES:
        current = pins[family.crates[0]]
        for crate in family.crates:
            newest = max(
                (v for v, e in index.releases(crate).items() if allowed(v, e, current, channel)),
                default=current,
            )
            if newest > options[family.name][0]:
                lines.append(
                    f"{crate} {newest} is out, and not every {family.name} crate has "
                    f"{newest}: the {family.name} crates move together."
                )
        newest = options[family.name][0]
        if chosen is None or newest == chosen[family.name]:
            continue
        why = conflicts(index, {**chosen, family.name: newest}, owners)
        reason = "; ".join(why) if why else "no release of the other upstreams fits it"
        lines.append(
            f"{family.name} {newest} is out. The binding stays at "
            f"{chosen[family.name]}: {reason}."
        )
    return lines


def rust_version(index, chosen):
    """Returns the highest rust_version of the chosen crates, and a crate that needs it."""
    best = ((0,), None)
    for family in FAMILIES:
        version = chosen[family.name]
        for crate in family.crates:
            text = index.releases(crate)[version].get("rust_version")
            if text:
                parts = tuple(int(x) for x in text.split("."))
                if parts > best[0]:
                    best = (parts, f"{crate} {version}")
    return ".".join(map(str, best[0])), best[1]


def make_plan(root, source, channel):
    index = Index(source)
    pins = read_pins(root)
    locked = read_lock(root)
    chosen, options, owners = resolve(index, pins, locked, channel)
    current = {crate: str(version) for crate, version in pins.items()}
    plan = {"channel": channel, "current": current, "held": []}
    if chosen is None:
        plan["held"] = ["No set of releases fits together, not even the pinned one."]
        plan.update(chosen=current, changed=False)
        return plan
    plan["chosen"] = {crate: str(chosen[f.name]) for f in FAMILIES for crate in f.crates}
    plan["changed"] = plan["chosen"] != current
    plan["held"] = held(index, chosen, options, owners, channel, pins)
    plan["rust_version"], plan["rust_version_crate"] = rust_version(index, chosen)
    return plan


# Applying a plan.


def run(*cmd, check=True, capture=False, cwd=None):
    print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
    return subprocess.run(cmd, check=check, text=True, capture_output=capture, cwd=cwd)


def set_pins(text, moves):
    """Rewrites exact pins in Cargo.toml text. moves maps a crate to (old, new)."""
    lines, done = [], set()
    for line in text.splitlines(keepends=True):
        key = re.match(r"\s*([A-Za-z0-9_-]+)\s*=", line)
        package = re.search(r'package\s*=\s*"([^"]+)"', line)
        crate = package[1] if package else key[1] if key else None
        if crate in moves:
            old, new = moves[crate]
            if line.count(f'"={old}"') != 1:
                sys.exit(f"upstream: cannot find {crate}'s pin ={old} in ffi/Cargo.toml")
            line = line.replace(f'"={old}"', f'"={new}"')
            done.add(crate)
        lines.append(line)
    if done != set(moves):
        sys.exit(f"upstream: ffi/Cargo.toml has no pin for {sorted(set(moves) - done)}")
    return "".join(lines)


def raise_toolchain(text, needed):
    """Returns rust-toolchain.toml's text with the channel raised to needed, or None if
    the channel already meets it."""
    m = re.search(r'^channel = "(\d+)\.(\d+)\.(\d+)"$', text, re.M)
    if not m:
        sys.exit('upstream: rust-toolchain.toml needs a line channel = "X.Y.Z"')
    have = tuple(int(x) for x in m.groups())
    want = tuple(int(x) for x in (needed.split(".") + ["0", "0"])[:3])
    if want <= have:
        return None
    return text[: m.start()] + 'channel = "{}.{}.{}"'.format(*want) + text[m.end() :]


def failures(output):
    """Returns the tripwires that tripped and the names of the other failed tests, from
    the output of `cargo test --no-fail-fast`."""
    parts = re.split(r"^---- (\S+) stdout ----$", output, flags=re.M)
    wires, broken = set(), []
    for name, text in zip(parts[1::2], parts[2::2]):
        found = re.findall(r"tripwire ([\w.]+):", text)
        if found:
            wires.update(found)
        else:
            broken.append(name)
    return sorted(wires), broken


def classify(wires, broken, changed_paths):
    if broken:
        return "upstream-break"
    if any(wire.startswith("bonsai.") for wire in wires):
        return "bonsai-revision"
    if wires or any(path not in BUMP_PATHS for path in changed_paths):
        return "behavior-change"
    return "routine"


def check_paths(paths):
    """Refuses a bump that touches upstream-expectations.toml, or any path that a bump has
    no reason to change."""
    if EXPECTATIONS in paths:
        sys.exit(f"upstream: the bump changes {EXPECTATIONS}; only a reviewed commit may")
    stray = [
        p for p in paths
        if p not in BUMP_PATHS and not any(fnmatch.fnmatch(p, g) for g in GENERATED)
    ]
    if stray:
        sys.exit(f"upstream: the bump changes paths it has no reason to change: {stray}")


def changelog(text, old, new):
    """Returns the sections of a changelog for the versions after old, up to new."""
    keep, lines = False, []
    for line in text.splitlines():
        if line.startswith("## "):
            m = re.search(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*[0-9A-Za-z])?", line)
            try:
                keep = bool(m) and old < Version(m[0]) <= new
            except ValueError:
                keep = False
        if keep:
            lines.append(line)
    return "\n".join(lines).strip()


def changelogs(root, plan):
    """Returns {crate: excerpt} for each moved crate whose source ships a CHANGELOG.md."""
    out = run(
        "cargo", "metadata", "--locked", "--format-version", "1",
        capture=True, check=False, cwd=root,
    )
    if out.returncode != 0:
        return {}
    paths = {
        (p["name"], p["version"]): Path(p["manifest_path"]).parent
        for p in json.loads(out.stdout)["packages"]
    }
    excerpts = {}
    for crate, new in plan["chosen"].items():
        old = plan["current"][crate]
        source = paths.get((crate, new))
        if old == new or source is None or not (source / "CHANGELOG.md").exists():
            continue
        text = changelog((source / "CHANGELOG.md").read_text(), Version(old), Version(new))
        if text:
            excerpts[crate] = text
    return excerpts


@dataclass
class Build:
    cls: str = "routine"
    toolchain: str | None = None
    wires: tuple = ()
    broken: tuple = ()
    log: str = ""
    one_copy: str = ""
    changed_paths: tuple = ()
    changelogs: dict | None = None


def build(root, plan):
    """Applies the plan's versions to the working tree, then generates and tests. Returns
    the Build that describes the result."""
    result = Build(changelogs={})
    moves = {
        crate: (plan["current"][crate], new)
        for crate, new in plan["chosen"].items()
        if new != plan["current"][crate]
    }
    manifest = root / "ffi/Cargo.toml"
    manifest.write_text(set_pins(manifest.read_text(), moves))
    toolchain = root / "rust-toolchain.toml"
    raised = raise_toolchain(toolchain.read_text(), plan["rust_version"])
    if raised:
        toolchain.write_text(raised)
        result.toolchain = re.search(r'channel = "([^"]+)"', raised)[1]

    tracked = sorted(read_lock(root))
    steps = [
        ("cargo update", ["cargo", "update", "--quiet"] + [a for c in tracked for a in ("-p", c)]),
        ("make gen", ["make", "gen"]),
        ("cargo test", ["cargo", "test", "--locked", "--all-features", "--no-fail-fast"]),
    ]
    for name, cmd in steps:
        out = run(*cmd, capture=True, check=False, cwd=root)
        if out.returncode != 0:
            result.log = (out.stdout + out.stderr)[-6000:]
            if name == "cargo test":
                result.wires, result.broken = failures(out.stdout + out.stderr)
                if not result.wires and not result.broken:
                    result.broken = ["the build"]
            else:
                result.broken = [name]
            break

    status = run("git", "status", "--porcelain", capture=True, cwd=root).stdout
    result.changed_paths = tuple(sorted(line[3:] for line in status.splitlines()))
    check_paths(result.changed_paths)
    one_copy = run("make", "one-copy", capture=True, check=False, cwd=root)
    result.one_copy = "passes" if one_copy.returncode == 0 else "fails: " + (
        one_copy.stdout + one_copy.stderr
    ).strip()[-500:]
    result.cls = classify(result.wires, result.broken, result.changed_paths)
    if result.cls != "upstream-break" or result.broken != ["cargo update"]:
        result.changelogs = changelogs(root, plan)
    return result


def family_moves(plan):
    """Returns [(family name, old, new)] for each family that the plan moves."""
    return [
        (f.name, plan["current"][f.crates[0]], plan["chosen"][f.crates[0]])
        for f in FAMILIES
        if plan["current"][f.crates[0]] != plan["chosen"][f.crates[0]]
    ]


def and_list(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def fence(text):
    """Wraps untrusted text in a code fence that it cannot close."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}text\n{text}\n{ticks}"


CLASS_TEXT = {
    "routine": "**Routine.** The Rust tests pass, no tripwire trips, and the ABI and the Go "
    "API stay the same. With auto-merge on, GitHub merges this once every required check "
    "passes.",
    "behavior-change": "**Behavior change.** The PR waits for review.",
    "bonsai-revision": "**Bonsai revision.** The Bonsai tripwire trips: every key that a "
    "seed derives would change. The PR stays blocked until a plan exists for coins at "
    "today's keys.",
    "upstream-break": "**Break.** The PR stays a draft until a fix lands on this branch.",
}


def pr_title(plan):
    return "Move to " + and_list(f"{name} {new}" for name, _, new in family_moves(plan))


def pr_body(plan, result, base):
    lines = [
        "The upstream watcher (`scripts/upstream.py`) opened this pull request. It updates "
        "it in place when a newer set of releases appears.",
        "",
        "| Crate | From | To |",
        "|---|---|---|",
    ]
    for crate, new in plan["chosen"].items():
        old = plan["current"][crate]
        if old != new:
            lines.append(f"| `{crate}` | {old} | {new} |")
    lines += ["", CLASS_TEXT[result.cls]]
    if result.wires:
        lines += ["", "Tripped wires: " + ", ".join(f"`{w}`" for w in result.wires) + "."]
    if result.broken:
        lines += ["", "Failed: " + ", ".join(f"`{b}`" for b in result.broken) + "."]
    if result.toolchain:
        lines += [
            "",
            f"The toolchain moves to {result.toolchain}, because "
            f"{plan['rust_version_crate']} needs Rust {plan['rust_version']}. "
            "The release libraries' bytes change with it.",
        ]
    lines += ["", f"One copy of each `zakura-*` and `zpq-*` crate: {result.one_copy}."]
    stray = [p for p in result.changed_paths if p not in BUMP_PATHS]
    if stray:
        lines += ["", "Generated files change: " + ", ".join(f"`{p}`" for p in stray) + "."]
    if result.log:
        lines += ["", "<details><summary>Log</summary>", "", fence(result.log), "", "</details>"]
    budget = 40000
    for crate, text in (result.changelogs or {}).items():
        text = "\n".join(text.splitlines()[:80])
        if len(text) > budget:
            break
        budget -= len(text)
        old, new = plan["current"][crate], plan["chosen"][crate]
        lines += [
            "",
            f"<details><summary>{crate} {old} to {new}</summary>",
            "",
            fence(text),
            "",
            "</details>",
        ]
    marker = json.dumps({"set": plan["chosen"], "base": base}, sort_keys=True)
    lines += ["", f"<!-- upstream-set: {marker} -->"]
    return "\n".join(lines) + "\n"


def issue_body(plan):
    lines = [
        "The upstream watcher (`scripts/upstream.py`) keeps this issue. It lists the newer "
        "upstream releases that the binding cannot take yet, and closes the issue once "
        "none is left.",
        "",
    ]
    lines += [f"- {line}" for line in plan["held"]]
    return "\n".join(lines) + "\n"


class GitHub:
    """Reads and changes pull requests, issues and workflows through gh. In a dry run it
    still reads, when gh can, and prints each change instead of making it."""

    def __init__(self, dry_run):
        self.dry_run = dry_run

    def read(self, *args):
        out = run("gh", *args, capture=True, check=not self.dry_run)
        if out.returncode != 0:
            print(f"upstream: gh {args[0]} fails in the dry run; assuming nothing exists")
            return []
        return json.loads(out.stdout or "[]")

    def write(self, *args, body=None, check=True):
        if self.dry_run:
            print("would run: gh " + " ".join(args))
            if body:
                print(body)
            return ""
        out = subprocess.run(["gh", *args], input=body, text=True, capture_output=True)
        if check and out.returncode != 0:
            sys.exit(f"upstream: gh {' '.join(args[:2])} fails: {out.stderr.strip()}")
        return out.stdout.strip()

    def labels(self):
        for name, (color, description) in LABELS.items():
            self.write("label", "create", name, "--color", color,
                       "--description", description, "--force")

    def open_pr(self):
        prs = self.read("pr", "list", "--head", BRANCH, "--state", "open",
                        "--json", "number,body,isDraft,labels")
        return prs[0] if prs else None

    def open_issue(self):
        issues = self.read("issue", "list", "--label", "upstream-waiting", "--state", "open",
                           "--json", "number,body")
        return issues[0] if issues else None


def marker(body):
    m = MARKER.search(body or "")
    return json.loads(m[1]) if m else None


def sync_pr(gh, plan, result, base, auto_merge):
    """Opens the bump PR, or updates the open one, to show plan and result. Returns the
    PR's number."""
    title, body = pr_title(plan), pr_body(plan, result, base)
    labels = {result.cls} | ({"toolchain"} if result.toolchain else set())
    draft = result.cls == "upstream-break"
    pr = gh.open_pr()
    if pr is None:
        url = gh.write(
            "pr", "create", "--base", "main", "--head", BRANCH, "--title", title,
            "--body-file", "-", *[a for label in sorted(labels) for a in ("--label", label)],
            *(["--draft"] if draft else []), body=body,
        )
        number = url.rsplit("/", 1)[-1] or "<new>"
    else:
        number = str(pr["number"])
        have = {label["name"] for label in pr["labels"]}
        stale = (have & (set(CLASSES) | {"toolchain"})) - labels
        edits = [a for label in sorted(labels - have) for a in ("--add-label", label)]
        edits += [a for label in sorted(stale) for a in ("--remove-label", label)]
        gh.write("pr", "edit", number, "--title", title, "--body-file", "-", *edits, body=body)
        if pr["isDraft"] != draft:
            gh.write("pr", "ready", number, *(["--undo"] if draft else []))
    if result.cls == "routine" and auto_merge:
        gh.write("pr", "merge", number, "--auto", "--squash")
    elif pr is not None:
        # gh fails when auto-merge is already off.
        gh.write("pr", "merge", number, "--disable-auto", check=False)
    return number


def sync_issue(gh, plan):
    """Keeps the tracking issue: open with the held releases, or closed when none is."""
    issue = gh.open_issue()
    if plan["held"]:
        body = issue_body(plan)
        if issue is None:
            gh.write("issue", "create", "--title", ISSUE_TITLE, "--label", "upstream-waiting",
                     "--body-file", "-", body=body)
        elif issue["body"].strip() != body.strip():
            gh.write("issue", "edit", str(issue["number"]), "--body-file", "-", body=body)
    elif issue is not None:
        gh.write("issue", "close", str(issue["number"]), "--comment",
                 "The binding can take every upstream release now.")


def summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write(text + "\n")
    print(text)


def apply(root, plan, gh, auto_merge, identity):
    gh.labels()
    sync_issue(gh, plan)
    pr = gh.open_pr()
    if not plan["changed"]:
        summary("main already has the newest coherent set.")
        if pr is not None:
            gh.write("pr", "close", str(pr["number"]), "--comment",
                     "main already has these releases or newer ones.")
        return
    base = run("git", "rev-parse", "HEAD", capture=True, cwd=root).stdout.strip()
    if pr is not None and marker(pr["body"]) == {"set": plan["chosen"], "base": base}:
        summary(f"The bump PR #{pr['number']} already shows this set on this base.")
        return
    result = build(root, plan)
    summary(f"{pr_title(plan)}: {result.cls}")
    run("git", "switch", "--quiet", "-C", BRANCH, cwd=root)
    run("git", "add", "--update", cwd=root)
    staged = run("git", "diff", "--cached", "--name-only", capture=True, cwd=root).stdout.split()
    check_paths(staged)
    run("git", *identity, "commit", "--quiet", "-m", pr_title(plan), cwd=root)
    if gh.dry_run:
        print(f"would run: git push --force origin {BRANCH}")
    else:
        run("git", "push", "--quiet", "--force", "origin", f"HEAD:refs/heads/{BRANCH}", cwd=root)
    number = sync_pr(gh, plan, result, base, auto_merge)
    # The workflow hands a broken bump to the agent of upstream-fix.yml, when it is on.
    output = os.environ.get("GITHUB_OUTPUT")
    if output and result.cls == "upstream-break" and not gh.dry_run:
        with open(output, "a") as f:
            f.write(f"break_pr={number}\n")


def identity(gh, slug):
    """Returns git -c options that commit as the app's bot user."""
    if gh.dry_run or not slug:
        return ["-c", "user.name=upstream-watcher", "-c", "user.email=upstream-watcher@invalid"]
    user = json.loads(run("gh", "api", f"users/{slug}[bot]", capture=True).stdout)
    email = f"{user['id']}+{slug}[bot]@users.noreply.github.com"
    return ["-c", f"user.name={slug}[bot]", "-c", f"user.email={email}"]


def zakura(gh, arch):
    """Dispatches the regtest workflow for the newest signed Zakura release, unless a
    dispatched run for that tag exists."""
    releases = gh.read("api", f"repos/{zakurad.REPOSITORY}/releases?per_page=30")
    release, unsigned = zakurad.choose(releases, arch)
    for tag in unsigned:
        print(f"::warning::zakura {tag} has no signature or {arch} tarball yet")
    if release is None:
        sys.exit("upstream: no Zakura release is signed")
    tag = release["tag_name"]
    runs = gh.read("run", "list", "--workflow", "regtest.yml", "--event", "workflow_dispatch",
                   "--limit", "100", "--json", "displayTitle")
    if any(tag in r["displayTitle"].split() for r in runs):
        summary(f"Regtest already ran against zakura {tag}.")
        return
    summary(f"Dispatching Regtest against zakura {tag}.")
    gh.write("workflow", "run", "regtest.yml", "--ref", "main", "-f", f"zakura_tag={tag}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan", help="print the plan as JSON")
    p.add_argument("--index", default=INDEX, help="a sparse index URL, or a directory")
    p.add_argument("--channel", default="prerelease", choices=["prerelease", "stable"])
    a = sub.add_parser("apply", help="carry out a plan")
    a.add_argument("--plan", type=Path, required=True)
    a.add_argument("--dry-run", action="store_true")
    z = sub.add_parser("zakura", help="dispatch Regtest for a new signed Zakura release")
    z.add_argument("--arch", default="x86_64")
    z.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    root = Path.cwd()

    if args.command == "plan":
        print(json.dumps(make_plan(root, args.index, args.channel), indent=2))
    elif args.command == "apply":
        gh = GitHub(args.dry_run)
        plan = json.loads(args.plan.read_text())
        auto_merge = os.environ.get("UPSTREAM_AUTO_MERGE") == "true"
        apply(root, plan, gh, auto_merge, identity(gh, os.environ.get("APP_SLUG")))
    else:
        zakura(GitHub(args.dry_run), args.arch)


if __name__ == "__main__":
    main()
