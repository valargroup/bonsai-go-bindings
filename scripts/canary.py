#!/usr/bin/env python3
"""The canary: builds and tests the binding against the main branches of Bonsai, Common
and wallet-libraries.

It clones each main branch, points every zakura-* and zpq-* crate of Cargo.lock that a
clone holds at that clone through [patch.crates-io], moves the exact pins in ffi/Cargo.toml
to the versions on main, updates those crates in Cargo.lock, and runs `make gen`,
`make one-copy` and `make test`. It changes the working tree, so run it in a throwaway
checkout, as .github/workflows/canary.yml does.

With --issue it keeps one issue: open, with the log, while main breaks the binding, and
closed once main builds again. Run it with `python3 -I` from the repository root.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import upstream  # noqa: E402

UPSTREAMS = {
    "Bonsai": "https://github.com/valargroup/bonsai",
    "Common": "https://github.com/zakura-core/common",
    "wallet-libraries": "https://github.com/zakura-core/wallet-libraries",
}
ISSUE_TITLE = "Canary: upstream main breaks the binding"
LABEL = "upstream-canary"


def run(*cmd, cwd=None, check=True):
    print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=check)


def step(*cmd, cwd):
    """Runs a build step with its stderr merged into stdout, in order, so the end of the
    log shows the failure."""
    print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
    return subprocess.run(cmd, cwd=cwd, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)


def packages(clone):
    """Returns {name: (version, directory)} of the packages in clone's workspace."""
    out = run("cargo", "metadata", "--no-deps", "--format-version", "1",
              "--manifest-path", str(clone / "Cargo.toml"))
    return {
        p["name"]: (p["version"], str(Path(p["manifest_path"]).parent))
        for p in json.loads(out.stdout)["packages"]
    }


def patch_section(patches):
    """Returns a [patch.crates-io] section that points each crate at its directory."""
    lines = ["", "# Written by scripts/canary.py; never committed.", "[patch.crates-io]"]
    lines += [f'{name} = {{ path = {json.dumps(directory)} }}'
              for name, directory in sorted(patches.items())]
    return "\n".join(lines) + "\n"


def canary(root, workdir):
    """Applies the main branches and tests. Returns (report lines, failed step, log)."""
    locked = upstream.read_lock(root)
    pins = upstream.read_pins(root)
    report, patches, vectors = [], {}, None
    for name, url in UPSTREAMS.items():
        clone = workdir / name
        run("git", "clone", "--quiet", "--depth", "1", url, str(clone))
        sha = run("git", "rev-parse", "HEAD", cwd=clone).stdout.strip()
        found = {n: v for n, v in packages(clone).items() if n in locked}
        report.append(f"- {name} `main` at {sha[:12]}: "
                      + ", ".join(f"{n} {v}" for n, (v, _) in sorted(found.items())))
        patches.update({n: d for n, (_, d) in found.items()})
        if "zpq-blake2-160" in found:
            vectors = Path(found["zpq-blake2-160"][1]) / "vectors"
        moves = {
            crate: (str(pins[crate]), found[crate][0])
            for crate in pins
            if crate in found and found[crate][0] != str(pins[crate])
        }
        manifest = root / "ffi/Cargo.toml"
        manifest.write_text(upstream.set_pins(manifest.read_text(), moves))
    workspace = root / "Cargo.toml"
    workspace.write_text(workspace.read_text() + patch_section(patches))
    tracked = [a for crate in sorted(locked) for a in ("-p", crate)]
    # The Makefile finds Bonsai's vectors in the registry's source directory, which a path
    # patch replaces.
    overrides = [f"BONSAI_VECTORS={vectors}"] if vectors else []
    steps = [
        ("cargo update", ["cargo", "update", "--quiet", *tracked]),
        ("make gen", ["make", "gen"]),
        ("make one-copy", ["make", "one-copy"]),
        ("make test", ["make", "test", *overrides]),
    ]
    for name, cmd in steps:
        out = step(*cmd, cwd=root)
        if out.returncode != 0:
            return report, name, out.stdout[-6000:]
    return report, None, ""


def issue_body(report, step, log):
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "The canary (`scripts/canary.py`) keeps this issue. It builds and tests the binding "
        "every night against the main branches of Bonsai, Common and wallet-libraries, and "
        "closes the issue once they build again. Nothing waits on it: it shows a break "
        "before the release that carries it.",
        "",
        f"Last run {when}: `{step}` fails.",
        "",
        *report,
        "",
        "<details><summary>Log</summary>",
        "",
        upstream.fence(log),
        "",
        "</details>",
    ]
    return "\n".join(lines) + "\n"


def sync_issue(report, step, log):
    issues = json.loads(run("gh", "issue", "list", "--label", LABEL, "--state", "open",
                            "--json", "number").stdout)
    if step is None:
        for issue in issues:
            run("gh", "issue", "close", str(issue["number"]), "--comment",
                "The binding builds and passes its tests against upstream main again.")
        return
    color, description = "e99695", "Upstream main breaks the binding"
    run("gh", "label", "create", LABEL, "--color", color, "--description", description, "--force")
    body = issue_body(report, step, log)
    if issues:
        subprocess.run(["gh", "issue", "edit", str(issues[0]["number"]), "--body-file", "-"],
                       input=body, text=True, check=True)
    else:
        subprocess.run(["gh", "issue", "create", "--title", ISSUE_TITLE, "--label", LABEL,
                        "--body-file", "-"], input=body, text=True, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--issue", action="store_true", help="keep the canary issue")
    args = parser.parse_args()
    root = Path.cwd()
    with tempfile.TemporaryDirectory() as workdir:
        report, step, log = canary(root, Path(workdir))
    print("\n".join(report))
    print(f"canary: {step} fails\n{log}" if step else "canary: main builds and passes")
    if args.issue:
        sync_issue(report, step, log)
    sys.exit(1 if step else 0)


if __name__ == "__main__":
    main()
