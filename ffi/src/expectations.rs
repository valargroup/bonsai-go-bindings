//! Tripwires: the values in `upstream-expectations.toml` that Bonsai, Common,
//! wallet-libraries and zcash/zips#1579 control. Each test names the wire that trips.

use std::sync::LazyLock;

static EXPECTATIONS: LazyLock<toml::Table> = LazyLock::new(|| {
    toml::from_str(include_str!("../../upstream-expectations.toml"))
        .expect("upstream-expectations.toml parses")
});

/// The expected value of `wire`, such as `bonsai.revision`.
pub(crate) fn expected(wire: &str) -> &'static toml::Value {
    let (table, key) = wire.split_once('.').expect("a wire is table.key");
    EXPECTATIONS
        .get(table)
        .and_then(|t| t.get(key))
        .unwrap_or_else(|| panic!("upstream-expectations.toml has no {wire}"))
}

/// Fails the test, naming `wire`, unless `actual` is its expected integer.
#[track_caller]
pub(crate) fn check_int(wire: &str, actual: impl TryInto<i64> + std::fmt::Debug + Copy) {
    let expected = expected(wire).as_integer().expect("an integer wire");
    let actual_int = actual.try_into().ok();
    assert!(
        actual_int == Some(expected),
        "tripwire {wire}: upstream-expectations.toml expects {expected}, the build gives {actual:?}"
    );
}

/// Fails the test, naming `wire`, unless `actual` is its expected string.
#[track_caller]
pub(crate) fn check_str(wire: &str, actual: &str) {
    let expected = expected(wire).as_str().expect("a string wire");
    assert!(
        actual == expected,
        "tripwire {wire}: upstream-expectations.toml expects {expected:?}, the build gives \
         {actual:?}"
    );
}

/// The directory of Bonsai's vectors: `VB_BONSAI_VECTORS` if set, or the `vectors`
/// directory of the zpq-blake2-160 crate that `cargo metadata` finds.
fn bonsai_vectors() -> std::path::PathBuf {
    if let Some(dir) = std::env::var_os("VB_BONSAI_VECTORS") {
        return dir.into();
    }
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .expect("cargo metadata runs");
    assert!(output.status.success(), "cargo metadata fails");
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let manifest = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "zpq-blake2-160")
        .expect("the lock file holds zpq-blake2-160")["manifest_path"]
        .as_str()
        .unwrap();
    std::path::Path::new(manifest).with_file_name("vectors")
}

#[test]
fn bonsai_revision() {
    check_str("bonsai.revision", crate::BONSAI_REVISION);
}

#[test]
fn bonsai_kat_json_sha256() {
    use sha2::Digest;
    let kat = std::fs::read(bonsai_vectors().join("kat.json")).expect("kat.json reads");
    let hash: String = sha2::Sha256::digest(&kat)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    check_str("bonsai.kat_json_sha256", &hash);
}
