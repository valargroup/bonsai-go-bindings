# bindings

Language bindings for Bonsai post-quantum signatures and Zcash PQ threshold spends. The bindings wrap the Rust code that Zakura and its wallets run:

- [valargroup/bonsai](https://github.com/valargroup/bonsai): `zpq-blake2-160`, the Bonsai signature scheme.
- [zakura-core/common](https://github.com/zakura-core/common): threshold bodies, addresses, the transaction builder and the PQ PCZT signer.
- [zakura-core/wallet-libraries](https://github.com/zakura-core/wallet-libraries): PCZT v3 and ZIP 48 Revision 1 key batches and policies.

They implement no cryptography. One protocol piece is their own for now: `ffi/src/zip48.rs` implements the key batch and policy encodings of [zcash/zips#1579](https://github.com/zcash/zips/pull/1579), a draft, until wallet-libraries ships them.

## Layout

| Path | Contents |
|---|---|
| `ffi/` | The `valar-bindings` crate: one static library with the whole C ABI, and its header `ffi/include/valar_bindings.h` |
| `gen/` | `vb-gen`, which writes the generated files |
| `go/` | The Go module `github.com/valargroup/bindings/go` |
| `go/internal/ffi/` | The only cgo package. `vb-gen` writes its glue, one Go function per entry point. |
| `go/bonsai/` | Bonsai keys, signatures and verification |
| `go/threshold/` | ZIP 48 Revision 1 policies, bodies, commitments and addresses |
| `go/pczt/` | Withdrawals from threshold addresses as PCZT v3 |
| `go/zcashtx/` | Parsing of raw transactions of every version through v7, for deposit indexing |
| `go/examples/pilot/` | A command that runs a 2-of-3 deposit and withdrawal against a Zakura node |
| `go/internal/regtest/` | A Zakura Regtest node for tests |
| `scripts/` | Wrappers that let `zig cc` compile the C code of a cross build |
| `.github/workflows/ci.yml` | Tests on three platforms, lint, and reproducible release builds |

A binding for another language gets its own top-level directory beside `go/` and links the same library.

## Build

The Go module links the library through pkg-config. Build the library, the header and the pkg-config file into `dist/`, then point `PKG_CONFIG_PATH` at them:

```sh
make dist
export PKG_CONFIG_PATH="$PWD/dist/lib/pkgconfig"
cd go && go build ./...
```

## Generated files

`make gen` runs `vb-gen`, which writes these files:

- `ffi/include/valar_bindings.h`, the C header. cbindgen writes it from `ffi/src` with the settings in `ffi/cbindgen.toml`. Each comment in the header comes from the Rust source.
- `go/internal/ffi/zz_generated.go` and `zz_generated_testing.go`: one Go function per entry point, one Go type per record and per handle, and the size constants. The hand-written helpers in `go/internal/ffi/ffi.go` lock the thread, read errors, copy buffers and guard handles.
- `ffi/src/abi.rs`: `VB_ABI_HASH`, a hash of every entry point's name and parameter types, every record and every constant. The header, the library (`vb_abi_hash`) and the Go glue carry it, and the Go package refuses a header or library whose hash differs. Any change to the ABI changes the hash.
- `go/pczt/zz_generated_json.go` and `go/zcashtx/zz_generated_json.go`: Go types for the JSON of the review and of a parsed transaction, from the `#[derive(Serialize)]` structs in `ffi/src/withdrawal.rs` and `ffi/src/tx.rs`. `[json_types]` in `gen/vb-gen.toml` gives a field another Go type, such as `hex32` for 32 bytes in hex. `decodeJSON` refuses unknown fields, so a Rust field that the Go types lack fails the Go tests.
- `ffi/src/upstream.rs`, the version of each crate of Bonsai, Common and wallet-libraries that the library depends on, from `Cargo.lock`. `vb_version` reports them, and `vb_bonsai_revision` reports the `zpq-blake2-160` version. `vb-gen` fails if `Cargo.lock` holds two versions of one upstream crate.

`vb-gen` reads each `extern "C" fn vb_*` and classifies its parameters by the conventions in `ffi/src/lib.rs`. It refuses an entry point that fits none of them, so a new entry point either follows the conventions or fails `make gen`. The Go names follow two rules:

- A function named `vb_<handle>_<rest>` whose first parameter is that handle becomes the method `<Rest>` on the handle's Go type: `vb_policy_address` becomes `(*Policy).Address`.
- Any other function keeps its name without `vb_`, in Go's case: `vb_pczt_finalize` becomes `PCZTFinalize`.

`gen/vb-gen.toml` lists the `*mut [u8; N]` parameters that a call reads and wipes, such as `vb_bonsai_key_new`'s key material. Every other `*mut` parameter is an output.

Run `make gen` after changing an entry point or `Cargo.lock`, and commit the result. `make lint` and `cargo test` fail while a generated file is stale.

## Tripwires

`upstream-expectations.toml` holds the values that Bonsai, Common, wallet-libraries and zcash/zips#1579 control and that Unit depends on: the Bonsai revision and the SHA-256 of its `kat.json`, the fee and sizes of a 2-of-3 withdrawal, and #1579's example sizes. `ffi/src/expectations.rs` and the tests that use it check each value. An upstream release that changes one fails the tests with the wire's name, such as `tripwire bonsai.kat_json_sha256`.

The Bonsai wires matter most. The Go tests read every known answer from the crate's own `kat.json`, so on another Bonsai revision they would pass while every key that a seed derives changed. Change a value only in a reviewed commit; `CODEOWNERS` assigns the file to its owner, and the upstream watcher never edits it.

## Upstream tracking

`.github/workflows/upstream.yml` runs the upstream watcher, `scripts/upstream.py`, every hour. It reads crates.io's index and picks the newest coherent set of releases in this order: wallet-libraries (`zakura-pczt`, `zakura-pq-keys`), the newest Common (`zakura-transparent`, `-primitives`, `-protocol`, `-address`) that wallet-libraries accepts, `zakura-zcash-script`, and the Bonsai crate (`zpq-blake2-160`) that both pin. The crates of one upstream move together, and Common also owns every `zakura-*` crate that `Cargo.lock` holds at Common's version, such as `zakura-orchard`. A set is coherent when every requirement of a chosen crate accepts the version chosen for the required crate, under Cargo's rules for prereleases.

For a new set, the watcher sets the pins in `ffi/Cargo.toml`, runs `cargo update` on the `zakura-*` and `zpq-*` crates only, raises `rust-toolchain.toml` if a crate needs a newer Rust, runs `make gen` and the Rust tests, and commits to the branch `automation/upstream`. It refuses a commit that touches `upstream-expectations.toml` or any file a bump has no reason to change. The bump PR lists the old and new versions, the changelog sections between them, the one-copy check and a class:

| Class | When | What happens |
|---|---|---|
| `routine` | The Rust tests pass, no tripwire trips, and only the pins, the lock file, the toolchain and `ffi/src/upstream.rs` change. | With the variable `UPSTREAM_AUTO_MERGE=true`, the watcher turns on auto-merge, and GitHub merges once every required check passes. |
| `behavior-change` | A tripwire trips, or another generated file changes. | The PR waits for review. |
| `bonsai-revision` | A `bonsai.*` tripwire trips. | The PR waits until a plan exists for coins at today's keys. |
| `upstream-break` | `cargo update`, `make gen` or a test other than a tripwire fails. | The PR stays a draft. |

A newer set updates the open bump PR in place, as does a new commit on `main`. Newer releases that no coherent set includes go into one tracking issue, labelled `upstream-waiting`, with the requirement that holds each back. The watcher closes the issue once none is left.

The watcher also dispatches the `regtest` workflow for each new signed Zakura release.

With the variable `UPSTREAM_AGENT=true` and the secret `ANTHROPIC_API_KEY`, the watcher hands each `upstream-break` PR to `.github/workflows/upstream-fix.yml`. There Claude Code tries a fix on the bump branch, with the PR's log and changelogs as data and a read-only token. `scripts/fix.py` then refuses any change to the tripwires, the automation, the manifests, the lock file, the toolchain or the Makefile. It runs `make gen` and the Rust tests, commits as the app, pushes, and comments with the agent's summary. The PR stays a draft labelled `upstream-break`, so a fix waits for review. A newer set of releases, or a new commit on `main`, replaces the branch and with it the fix.

It acts as a GitHub App, because GitHub starts no CI for a pull request that `GITHUB_TOKEN` opens. Until the variable `BINDINGS_APP_CLIENT_ID` and the secret `BINDINGS_APP_PRIVATE_KEY` exist, each run is a dry run that prints the bump and the issue in its log. Run it locally with `python3 -I scripts/upstream.py plan`, or `apply --plan <file> --dry-run` in a scratch checkout.

`make one-copy`, part of `make lint`, fails on a second copy of any `zakura-*` or `zpq-*` crate. Dependabot updates every other dependency weekly.

## Release libraries

`make release TARGET=<Rust target> CROSS=zig` builds a release library for one target into `release/<target>/`, with its header, a relocatable pkg-config file and `SHA256SUMS`. `CROSS=zig` compiles the C code of `secp256k1-sys` with `zig cc`, so one Linux host builds all three supported targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`. Install each Rust target with `rustup target add` first.

The build remaps the source, Cargo home and target directories, and zig's, so two builds of one commit with the same Rust and zig versions give the same bytes wherever they run. `make dist` and `make release` remove the LLVM bitcode that rustc leaves in the library, with the pinned toolchain's `llvm-objcopy`: `go build` refuses a library with bitcode when the library sits inside the Go module, the module cache or the temp directory. `rust-toolchain.toml` pins Rust, and CI pins zig. CI builds each target twice, from two checkouts at different paths, and compares the hashes.

To build against a release, point `PKG_CONFIG_PATH` at `release/<target>/lib/pkgconfig`. A cross build of a Go program also needs a C compiler and linker for the target, such as `CC="zig cc -target aarch64-linux-gnu"`. A macOS link needs the macOS SDK.

## Releases

`.github/workflows/release.yml` releases each push to `main` that changes the library or the Go module. `scripts/release.py` picks the version from the last `vX.Y.Z` tag, with `apidiff` on a checkout of that tag:

- An incompatible Go API change raises the minor version while the major version is 0, and the major version after.
- An added Go API, or a changed ABI hash, raises the minor version.
- Anything else raises the patch version.

The run builds each target twice, from two checkouts, and requires the same bytes. It then tags the commit `vX.Y.Z` and `go/vX.Y.Z` and creates a GitHub release with one tarball per target, the header, `SHA256SUMS` of each target's files and `upstream.json`, which lists the toolchain, the ABI hash and every upstream crate's version. The notes list the upstream versions, the changelog sections of the bump PR that the commit merged, and the commits since the last release.

Releases carry no signature. To check one, build the library from its tag with `make release CROSS=zig` and compare it with `SHA256SUMS`. On a checkout of a release tag, `make` puts the tag into `vb_version` and the pkg-config file, as the release did.

A dispatch with `test_tag`, such as `v0.0.0-test.1`, releases the commit as a prerelease under that tag, without a `go/` tag. A pull request that changes the workflow or `scripts/release.py` builds and assembles a release and publishes nothing.

## Test

`make test` runs:

- The Rust tests, with the `testing` feature.
- The Go tests under `-race`, against the release library. The Bonsai tests run every case of the `zpq-blake2-160` crate's `vectors/kat.json`, which the Makefile finds through `cargo metadata`.
- The Bonsai tests also check the crate's ten shipped signatures, messages 130 to 139, against `SHA256SUMS` and `pk.bin`.
- The `pczt` and `zcashtx` tests under `-race` with the build tag `vbtesting`. They link a library built with the `testing` feature (`make dist-testing`), which adds `vb_testing_funding` to make fake funding transactions. Release libraries never include it.
- Every Go test again under `GOEXPERIMENT=cgocheck2`.

`make test-regtest VB_ZAKURAD=/path/to/zakurad` runs a 2-of-3 withdrawal against a real Zakura node on Regtest. The node mines to a policy address, and the test spends the coinbase and checks that the node mines the withdrawal. `zcashtx` parses both transactions, and the test checks the parsed outpoints against the node's. It is not part of `make test`, because it needs a `zakurad` binary.

The `regtest` workflow runs `make test-regtest` against the newest signed Zakura release, or against the tag that a dispatch names. `scripts/zakurad.py` picks that release, checks the maintainer's minisign signature over `SHA256SUMS.txt` and that the signed comment names the release, checks the tarball against `SHA256SUMS.txt`, and extracts `zakurad`. A maintainer signs each release by hand after it publishes, so the job warns about a newer release that is not signed yet and tests the last signed one. To fetch the same binary locally, run `python3 -I scripts/zakurad.py --dir <dir>` with `minisign` installed.

`make test-regtest` also runs each pilot command against a Regtest node.

`make bench` times key builds, signing, verification, key export and one guardian's share of a withdrawal. Run it on the guardians' CPU.

`make lint` runs rustfmt, clippy with `-D warnings`, gofmt and go vet.

## Pilot

`go/examples/pilot` runs a 2-of-3 policy against a Zakura node, as the Testnet pilot does. One process plays the coordinator and all three guardians, and it keeps the three seeds unencrypted in one directory, so it is for Testnet and Regtest only:

```sh
go run ./examples/pilot setup -dir pilot -network testnet
go run ./examples/pilot address -dir pilot -index 0      # send Testnet ZEC here
go run ./examples/pilot balance -dir pilot -rpc http://127.0.0.1:18232/ -cookie ~/.cache/zakura/.cookie
go run ./examples/pilot withdraw -dir pilot -rpc http://127.0.0.1:18232/ -cookie ~/.cache/zakura/.cookie \
    -to <address> -amount <zatoshis>
```

`withdraw` finds the policy's coins through `getaddressutxos`, checks each against its funding transaction with `zcashtx`, and skips coinbase coins that have not matured. Two guardians check the PCZT against the funding, approve only the requested payment and change, and sign. The coordinator finalizes the transaction and sends it with `sendrawtransaction`. The cookie path depends on the node's `rpc.cookie_dir`.

## Status

Built: Bonsai keys, signatures and verification (`go/bonsai`); ZIP 48 Revision 1 seeds, key batches, policies, updates, guardians and addresses (`go/threshold`); withdrawals as PCZT v3, from the coordinator's build through each guardian's review and signature to the extracted transaction (`go/pczt`); transaction parsing (`go/zcashtx`); CI; and reproducible release libraries for three targets.

CI passes on linux/amd64, linux/arm64 and macOS/arm64, and each release library builds to the same bytes twice. Not yet run: the pilot on public Testnet.

ZIP 48 Revision 1 is a draft, so the library refuses Mainnet threshold keys and addresses.

## License

MIT OR Apache-2.0.
