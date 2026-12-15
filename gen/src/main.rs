//! `vb-gen` writes the files of this repository that follow from the valar-bindings crate
//! and `Cargo.lock`:
//!
//! - `ffi/src/upstream.rs`: the version of each upstream crate that the library links.
//! - `ffi/src/abi.rs`: the ABI hash, which the header, the library and Go all carry.
//! - `ffi/include/valar_bindings.h`: the C header, which cbindgen writes from `ffi/src`.
//! - `go/internal/ffi/zz_generated.go` and `zz_generated_testing.go`: the Go cgo glue.
//! - `go/<package>/zz_generated_json.go`: Go types for the JSON that entry points return.
//!
//! `make gen` runs `vb-gen`, which rewrites every file that differs. `vb-gen --check`
//! changes nothing and fails if any file differs, which CI's lint job runs.

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

mod abi;
mod gojson;
mod golang;
mod upstream;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// A file that `vb-gen` writes: its path from the repository root and its contents.
struct Output {
    path: String,
    contents: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let check = match args.as_slice() {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => {
            eprintln!("usage: vb-gen [--check]");
            return ExitCode::from(2);
        }
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("vb-gen sits one directory below the repository root");
    match run(root, check) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("vb-gen: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Generates every output. Returns whether the files on disk match, after writing them
/// unless `check` is set.
fn run(root: &Path, check: bool) -> Result<bool> {
    let config: toml::Table = toml::from_str(&fs::read_to_string(root.join("gen/vb-gen.toml"))?)?;
    let wiped = wiped_inputs(&config)?;
    let abi = abi::read(&root.join("ffi/src"), &wiped)?;
    let hash = abi.hash(&wiped);
    let lock = fs::read_to_string(root.join("Cargo.lock"))?;

    // cbindgen reads the Rust outputs from disk, so they come first.
    let rust = [
        Output {
            path: "ffi/src/upstream.rs".into(),
            contents: upstream::rust(&upstream::resolve(&lock)?),
        },
        Output {
            path: "ffi/src/abi.rs".into(),
            contents: abi_rust(hash),
        },
    ];
    let mut current = sync(root, &rust, check)?;

    let (go, go_testing) = golang::files(&abi, hash)?;
    let mut rest = vec![
        Output {
            path: "ffi/include/valar_bindings.h".into(),
            contents: header(root, &abi)?,
        },
        Output {
            path: "go/internal/ffi/zz_generated.go".into(),
            contents: go,
        },
        Output {
            path: "go/internal/ffi/zz_generated_testing.go".into(),
            contents: go_testing,
        },
    ];
    let (json_outputs, json_types) = gojson::config(&config)?;
    let mut used = Vec::new();
    for output in &json_outputs {
        let (contents, keys) = gojson::file(root, output, &json_types)?;
        used.extend(keys);
        rest.push(Output {
            path: format!("go/{}/zz_generated_json.go", output.package),
            contents,
        });
    }
    if let Some(unused) = json_types.keys().find(|k| !used.contains(k)) {
        return Err(format!("json_types names {unused}, which no JSON output has").into());
    }
    current &= sync(root, &rest, check)?;
    Ok(!check || current)
}

/// Compares each output with the file on disk, and writes it unless `check` is set.
/// Returns whether every file matched.
fn sync(root: &Path, outputs: &[Output], check: bool) -> Result<bool> {
    let mut current = true;
    for output in outputs {
        let path = root.join(&output.path);
        if fs::read_to_string(&path).ok().as_deref() == Some(output.contents.as_str()) {
            continue;
        }
        current = false;
        if check {
            eprintln!(
                "vb-gen: {} differs from its generated contents; run `make gen`",
                output.path
            );
        } else {
            fs::write(&path, &output.contents)?;
            eprintln!("vb-gen: wrote {}", output.path);
        }
    }
    Ok(current)
}

/// The `*mut [u8; N]` parameters that `gen/vb-gen.toml` lists as inputs that the call
/// reads and wipes.
fn wiped_inputs(config: &toml::Table) -> Result<Vec<String>> {
    let list = config
        .get("wiped_inputs")
        .and_then(|v| v.as_array())
        .ok_or("gen/vb-gen.toml has no wiped_inputs")?;
    list.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "a wiped input is not a string".into())
        })
        .collect()
}

/// The source of `ffi/src/abi.rs`.
fn abi_rust(hash: u64) -> String {
    format!(
        "//! Generated by vb-gen (`make gen`) from ffi/src. Do not edit.\n\
         \n\
         /// A hash of this ABI: each function's name and parameter types, each record's\n\
         /// fields and each constant. A binding refuses a library whose hash differs.\n\
         pub const {}: u64 = {hash:#x};\n",
        abi::HASH_CONSTANT
    )
}

/// The C header, which cbindgen writes from the crate's source with the settings in
/// `ffi/cbindgen.toml`. `vb-gen` adds a rename from each `VbName` type to `vb_name`.
fn header(root: &Path, abi: &abi::Abi) -> Result<String> {
    let mut config = cbindgen::Config::from_file(root.join("ffi/cbindgen.toml"))?;
    let renames: Vec<(String, String)> = abi
        .records
        .iter()
        .map(|r| &r.name)
        .chain(abi.handles.iter().map(|h| &h.name))
        .map(|name| (name.clone(), abi::c_type_name(name)))
        .collect();
    config.export.rename.extend(renames.iter().cloned());
    let bindings = cbindgen::Builder::new()
        .with_config(config)
        .with_src(root.join("ffi/src/lib.rs"))
        .generate()?;
    let mut header = Vec::new();
    bindings.write(&mut header);
    Ok(tidy(&String::from_utf8(header)?, &renames))
}

/// Adapts cbindgen's output to C readers. It puts each negative constant in parentheses,
/// so that `x-VB_ERR_PANIC` stays a subtraction. It turns the Rust doc links in comments,
/// such as `[`VbBuffer`]`, into plain C names.
fn tidy(header: &str, renames: &[(String, String)]) -> String {
    let mut out = String::with_capacity(header.len());
    for line in header.lines() {
        let mut line = line.replace("[`", "`").replace("`]", "`");
        if let Some(rest) = line.strip_prefix("#define ")
            && let Some((name, value)) = rest.split_once(' ')
            && value.starts_with('-')
        {
            line = format!("#define {name} ({value})");
        }
        for (rust, c) in renames {
            line = line.replace(&format!("`{rust}`"), &format!("`{c}`"));
        }
        out += &line;
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tidy_wraps_negative_constants_and_renames_doc_links() {
        let renames = [("VbBuffer".to_owned(), "vb_buffer".to_owned())];
        let header = "#define VB_OK 0\n#define VB_ERR_PANIC -2\n * Frees a [`VbBuffer`].\n";
        assert_eq!(
            tidy(header, &renames),
            "#define VB_OK 0\n#define VB_ERR_PANIC (-2)\n * Frees a `vb_buffer`.\n"
        );
    }

    #[test]
    fn type_names_become_snake_case() {
        assert_eq!(abi::c_type_name("VbBuffer"), "vb_buffer");
        assert_eq!(abi::c_type_name("VbBonsaiKey"), "vb_bonsai_key");
    }

    /// The committed files match what `vb-gen` generates.
    #[test]
    fn generated_files_are_current() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert!(run(root, true).unwrap(), "run `make gen`");
    }
}
