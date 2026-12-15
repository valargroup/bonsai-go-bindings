//! `vb-gen` writes the files of this repository that follow from the valar-bindings crate
//! and `Cargo.lock`:
//!
//! - `ffi/src/upstream.rs`: the version of each upstream crate that the library links.
//! - `ffi/include/valar_bindings.h`: the C header, which cbindgen writes from `ffi/src`.
//!
//! `make gen` runs `vb-gen`, which rewrites every file that differs. `vb-gen --check`
//! changes nothing and fails if any file differs, which CI's lint job runs.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod upstream;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// A file that `vb-gen` writes: its path from the repository root and its contents.
struct Output {
    path: &'static str,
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
    let lock = fs::read_to_string(root.join("Cargo.lock"))?;
    let outputs = [
        Output {
            path: "ffi/src/upstream.rs",
            contents: upstream::rust(&upstream::resolve(&lock)?),
        },
        Output {
            path: "ffi/include/valar_bindings.h",
            contents: header(root)?,
        },
    ];
    let mut current = true;
    for output in &outputs {
        let path: PathBuf = root.join(output.path);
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
    Ok(!check || current)
}

/// The C header, which cbindgen writes from the crate's source with the settings in
/// `ffi/cbindgen.toml`. `vb-gen` adds a rename from each `VbName` type to `vb_name`.
fn header(root: &Path) -> Result<String> {
    let mut config = cbindgen::Config::from_file(root.join("ffi/cbindgen.toml"))?;
    let renames: Vec<(String, String)> = type_names(&root.join("ffi/src"))?
        .into_iter()
        .map(|name| {
            let renamed = c_type_name(&name);
            (name, renamed)
        })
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

/// The names of the public `Vb` types that the crate's modules define.
fn type_names(src: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut files: Vec<PathBuf> = fs::read_dir(src)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::result::Result<_, _>>()?;
    files.sort();
    for file in files {
        let parsed = syn::parse_file(&fs::read_to_string(&file)?)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        for item in parsed.items {
            if let syn::Item::Struct(item) = item
                && matches!(item.vis, syn::Visibility::Public(_))
                && item.ident.to_string().starts_with("Vb")
            {
                names.push(item.ident.to_string());
            }
        }
    }
    Ok(names)
}

/// `VbSigningKey` becomes `vb_signing_key`.
fn c_type_name(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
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
        assert_eq!(c_type_name("VbBuffer"), "vb_buffer");
        assert_eq!(c_type_name("VbSigningKey"), "vb_signing_key");
    }

    /// The committed files match what `vb-gen` generates.
    #[test]
    fn generated_files_are_current() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert!(run(root, true).unwrap(), "run `make gen`");
    }
}
