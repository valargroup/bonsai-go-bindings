//! The Go cgo glue in `go/internal/ffi`: one Go function or method per entry point, a Go
//! type per record and per handle, and the size constants.
//!
//! The names follow fixed rules. A function named `vb_<handle>_<rest>` whose first
//! parameter is that handle becomes the method `<Rest>` on it. Any other function becomes
//! `<Name>`, its name without `vb_` in Go's case. The output is already formatted as
//! `gofmt` would format it.

use std::fmt::Write;

use crate::Result;
use crate::abi::{Abi, Function, Int, Len, Member, Param, Ty, c_type_name};

/// Words that Go spells in capitals.
const INITIALISMS: [(&str, &str); 4] = [
    ("abi", "ABI"),
    ("id", "ID"),
    ("pczt", "PCZT"),
    ("txid", "TxID"),
];

/// Go's keywords and the predeclared names that a parameter must not shadow.
const RESERVED: [&str; 12] = [
    "break", "func", "go", "len", "map", "range", "select", "string", "type", "var", "cap", "error",
];

/// `public_key` becomes `PublicKey`.
pub(crate) fn exported(snake: &str) -> String {
    snake
        .split('_')
        .map(|word| match INITIALISMS.iter().find(|(w, _)| *w == word) {
            Some((_, spelled)) => (*spelled).to_owned(),
            None => {
                let mut chars = word.chars();
                chars
                    .next()
                    .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
                    .unwrap_or_default()
            }
        })
        .collect()
}

/// `target_height` becomes `targetHeight`, and `pczt` stays `pczt`.
fn local(snake: &str) -> String {
    let (first, rest) = snake.split_once('_').unwrap_or((snake, ""));
    let mut out = first.to_owned() + &exported(rest);
    if RESERVED.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

/// `["a", "b", "c"]` becomes `a, b and c`.
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// The Go name of a `Vb` type: `VbBonsaiKey` becomes `BonsaiKey`.
fn type_name(rust: &str) -> &str {
    rust.strip_prefix("Vb").unwrap_or(rust)
}

/// The Go function that converts a C record to Go: `VbBatchInfo` gives `batchInfoFromC`.
fn from_c_name(record: &str) -> String {
    local(c_type_name(record).trim_start_matches("vb_")) + "FromC"
}

/// The C name of a `Vb` type as cgo spells it.
fn c_type(rust: &str) -> String {
    format!("C.{}", c_type_name(rust))
}

fn go_int(int: Int) -> Result<&'static str> {
    Ok(match int {
        Int::U8 => "uint8",
        Int::U32 => "uint32",
        Int::U64 => "uint64",
        _ => return Err(format!("no Go type for {}", int.rust()).into()),
    })
}

fn c_int(int: Int) -> Result<&'static str> {
    Ok(match int {
        Int::U8 => "C.uint8_t",
        Int::U32 => "C.uint32_t",
        Int::U64 => "C.uint64_t",
        _ => return Err(format!("no C type for {}", int.rust()).into()),
    })
}

/// The Go name of an array length.
fn go_len(len: &Len) -> String {
    match len {
        Len::Number(n) => n.to_string(),
        Len::Constant(name) => exported(&name.trim_start_matches("VB_").to_ascii_lowercase()),
    }
}

/// Lines that `gofmt` aligns: each `(left, right)` pair becomes `left` padded to the
/// widest, a space, and `right`.
fn aligned(out: &mut String, indent: &str, rows: &[(String, String)]) {
    let width = rows.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
    for (left, right) in rows {
        let _ = writeln!(out, "{indent}{left:width$} {right}");
    }
}

/// The two Go files: the glue of every build, and the glue of builds with the testing
/// feature.
pub(crate) fn files(abi: &Abi, hash: u64) -> Result<(String, String)> {
    let mut main = Body::default();
    let mut testing = Body::default();

    let _ = writeln!(
        main.text,
        "// abiHash is the hash of the ABI that this file was generated from. The header and\n\
         // the library carry the same hash.\n\
         const abiHash = {hash:#x}\n"
    );
    let sizes: Vec<(String, String)> = abi
        .constants
        .iter()
        .filter(|c| c.ty == Int::Usize)
        .map(|c| {
            (
                go_len(&Len::Constant(c.name.clone())),
                format!("= C.{}", c.name),
            )
        })
        .collect();
    if !sizes.is_empty() {
        main.text += "// Sizes from the header.\nconst (\n";
        aligned(&mut main.text, "\t", &sizes);
        main.text += ")\n\n";
    }

    for handle in &abi.handles {
        let go = type_name(&handle.name);
        let c = c_type(&handle.name);
        let free = format!("{}_free", c_type_name(&handle.name));
        if !abi.functions.iter().any(|f| f.name == free) {
            return Err(format!("handle {} has no {free}", handle.name).into());
        }
        let _ = write!(
            main.text,
            "// {go} holds a {c_name} handle.\n\
             type {go} struct{{ h *handle }}\n\
             \n\
             func new{go}(p *{c}) *{go} {{\n\
             \tx := &{go}{{}}\n\
             \tx.h = newHandle(x, unsafe.Pointer(p), func(p unsafe.Pointer) {{ C.{free}((*{c})(p)) }})\n\
             \treturn x\n\
             }}\n\
             \n\
             // Close frees the handle once every call on it returns. A call after Close\n\
             // returns ErrClosed.\n\
             func (x *{go}) Close() {{ x.h.close() }}\n\n",
            c_name = c_type_name(&handle.name),
        );
        main.unsafe_ = true;
    }

    for record in &abi.records {
        if record.name == "VbBuffer" {
            continue;
        }
        let body = if record.testing {
            &mut testing
        } else {
            &mut main
        };
        let go = type_name(&record.name);
        let c = c_type(&record.name);
        let mut rows = Vec::new();
        let mut to_c = String::new();
        let mut from_c = String::new();
        for (name, ty) in &record.fields {
            let field = exported(name);
            match ty {
                Ty::Int(int) => {
                    rows.push((field.clone(), go_int(*int)?.to_owned()));
                    let _ = writeln!(to_c, "\tc.{name} = {}(r.{field})", c_int(*int)?);
                    let _ = writeln!(from_c, "\tr.{field} = {}(c.{name})", go_int(*int)?);
                }
                Ty::Bytes(len) => {
                    let n = go_len(len);
                    rows.push((field.clone(), format!("[{n}]byte")));
                    let _ = writeln!(
                        to_c,
                        "\tc.{name} = *(*[{n}]C.uint8_t)(unsafe.Pointer(&r.{field}))"
                    );
                    let _ = writeln!(
                        from_c,
                        "\tr.{field} = *(*[{n}]byte)(unsafe.Pointer(&c.{name}))"
                    );
                    body.unsafe_ = true;
                }
                _ => return Err(format!("{}.{name}: no Go type", record.name).into()),
            }
        }
        let _ = writeln!(
            body.text,
            "// {go} is a {} record.\ntype {go} struct {{",
            c_type_name(&record.name)
        );
        aligned(&mut body.text, "\t", &rows);
        let _ = write!(
            body.text,
            "}}\n\
             \n\
             func (r *{go}) toC() {c} {{\n\
             \tvar c {c}\n\
             {to_c}\
             \treturn c\n\
             }}\n\
             \n\
             func {from_c_fn}(c *{c}) {go} {{\n\
             \tvar r {go}\n\
             {from_c}\
             \treturn r\n\
             }}\n\n",
            from_c_fn = from_c_name(&record.name),
        );
    }

    for f in &abi.functions {
        let Some(params) = &f.params else { continue };
        let body = if f.testing { &mut testing } else { &mut main };
        function(body, f, params)?;
    }

    Ok((main.file(""), testing.file("//go:build vbtesting\n\n")))
}

/// The text of one Go file and the imports it uses.
#[derive(Default)]
struct Body {
    text: String,
    fmt: bool,
    unsafe_: bool,
}

impl Body {
    fn file(&self, build: &str) -> String {
        let define = if build.is_empty() {
            ""
        } else {
            "#define VB_TESTING 1\n"
        };
        let mut imports = Vec::new();
        if self.fmt {
            imports.push("\"fmt\"");
        }
        if self.unsafe_ {
            imports.push("\"unsafe\"");
        }
        let imports = match imports.as_slice() {
            [] => String::new(),
            [one] => format!("import {one}\n\n"),
            many => format!("import (\n\t{}\n)\n\n", many.join("\n\t")),
        };
        format!(
            "// Code generated by vb-gen from ffi/src. DO NOT EDIT.\n\
             \n\
             {build}package ffi\n\
             \n\
             /*\n\
             {define}#include <valar_bindings.h>\n\
             */\n\
             import \"C\"\n\
             \n\
             {imports}{}",
            self.text.trim_end().to_owned() + "\n"
        )
    }
}

/// Writes the Go function or method for one entry point.
fn function(body: &mut Body, f: &Function, params: &[Param]) -> Result<()> {
    // A method if the first parameter is the handle that the name starts with.
    let receiver = match params.first() {
        Some(Param::Handle { name, handle })
            if f.name.starts_with(&format!("{}_", c_type_name(handle))) =>
        {
            Some((name.clone(), handle.clone()))
        }
        _ => None,
    };
    let go_name = match &receiver {
        Some((_, handle)) => exported(&f.name[c_type_name(handle).len() + 1..]),
        None => exported(&f.name["vb_".len()..]),
    };

    let mut args = Vec::new(); // Go parameters
    let mut prelude = String::new(); // conversions before the call
    let mut c_args = Vec::new(); // arguments of the C call
    let mut handles = Vec::new(); // (Go expression of the handle, C type) to lock
    let mut results = Vec::new(); // (Go type, returned value, zero value)
    let mut buffers = Vec::new(); // buffer locals, freed on an error
    let mut temp = 0;
    let mut next = |prefix: &str| {
        temp += 1;
        format!("{prefix}{}", temp - 1)
    };

    let mut checks = Vec::new(); // length checks of groups
    for (i, param) in params.iter().enumerate() {
        match param {
            Param::Int { name, int } => {
                let go = local(name);
                args.push(format!("{go} {}", go_int(*int)?));
                c_args.push(format!("{}({go})", c_int(*int)?));
            }
            Param::Bytes { name, .. } => {
                let go = local(name);
                args.push(format!("{go} []byte"));
                c_args.push(format!("bytesPtr({go}), C.size_t(len({go}))"));
            }
            Param::Fixed { name, len, .. } => {
                let go = local(name);
                let n = go_len(len);
                args.push(format!("{go} *[{n}]byte"));
                c_args.push(format!("(*[{n}]C.uint8_t)(unsafe.Pointer({go}))"));
                body.unsafe_ = true;
            }
            Param::Handle { name, handle } => {
                let p = next("p");
                if i == 0 && receiver.is_some() {
                    handles.push(("x".to_owned(), p.clone()));
                } else {
                    let go = local(name);
                    args.push(format!("{go} *{}", type_name(handle)));
                    handles.push((go, p.clone()));
                }
                c_args.push(format!("(*{})({p})", c_type(handle)));
                body.unsafe_ = true;
            }
            Param::Group { members } => {
                let mut lens = Vec::new();
                for member in members {
                    match member {
                        Member::List { name } => {
                            let go = local(name);
                            let l = next("l");
                            args.push(format!("{go} [][]byte"));
                            let _ = writeln!(prelude, "\t{l} := newList({go})");
                            c_args.push(format!("{l}.dataPtr(), {l}.lensPtr()"));
                            lens.push(go);
                        }
                        Member::Array { name, elem } => {
                            let go = local(name);
                            match elem {
                                Ty::Int(int) => {
                                    args.push(format!("{go} []{}", go_int(*int)?));
                                    c_args.push(format!(
                                        "(*{})(unsafe.Pointer(unsafe.SliceData({go})))",
                                        c_int(*int)?
                                    ));
                                }
                                Ty::Named(record) => {
                                    let c = next("c");
                                    args.push(format!("{go} []{}", type_name(record)));
                                    let _ = write!(
                                        prelude,
                                        "\t{c} := make([]{}, len({go}))\n\
                                         \tfor i := range {go} {{\n\
                                         \t\t{c}[i] = {go}[i].toC()\n\
                                         \t}}\n",
                                        c_type(record)
                                    );
                                    c_args.push(format!("unsafe.SliceData({c})"));
                                }
                                _ => {
                                    return Err(format!("{}: no Go type for {elem}", f.name).into());
                                }
                            }
                            body.unsafe_ = true;
                            lens.push(go);
                        }
                    }
                }
                c_args.push(format!("C.size_t(len({}))", lens[0]));
                if lens.len() > 1 {
                    checks.push(lens);
                }
            }
            Param::IntOut { int } => {
                let r = next("r");
                let _ = writeln!(prelude, "\tvar {r} {}", c_int(*int)?);
                c_args.push(format!("&{r}"));
                results.push((
                    go_int(*int)?.to_owned(),
                    format!("{}({r})", go_int(*int)?),
                    "0".to_owned(),
                ));
            }
            Param::FixedOut { len } => {
                let r = next("r");
                let n = go_len(len);
                let _ = writeln!(prelude, "\tvar {r} [{n}]byte");
                c_args.push(format!("(*[{n}]C.uint8_t)(unsafe.Pointer(&{r}))"));
                results.push((format!("[{n}]byte"), r, format!("[{n}]byte{{}}")));
                body.unsafe_ = true;
            }
            Param::RecordOut { record } => {
                let r = next("r");
                let _ = writeln!(prelude, "\tvar {r} {}", c_type(record));
                c_args.push(format!("&{r}"));
                results.push((
                    type_name(record).to_owned(),
                    format!("{}(&{r})", from_c_name(record)),
                    format!("{}{{}}", type_name(record)),
                ));
            }
            Param::HandleOut { handle } => {
                let r = next("r");
                let _ = writeln!(prelude, "\tvar {r} *{}", c_type(handle));
                c_args.push(format!("&{r}"));
                results.push((
                    format!("*{}", type_name(handle)),
                    format!("new{}({r})", type_name(handle)),
                    "nil".to_owned(),
                ));
            }
            Param::BufferOut => {
                let r = next("r");
                let _ = writeln!(prelude, "\tvar {r} C.vb_buffer");
                c_args.push(format!("&{r}"));
                results.push(("[]byte".to_owned(), format!("take({r})"), "nil".to_owned()));
                buffers.push(r);
            }
        }
    }

    let result_types: Vec<&str> = results.iter().map(|(t, _, _)| t.as_str()).collect();
    let signature = match result_types.as_slice() {
        [] => "error".to_owned(),
        types => format!("({}, error)", types.join(", ")),
    };
    let zeros: Vec<&str> = results.iter().map(|(_, _, z)| z.as_str()).collect();
    let fail = |err: &str| -> String {
        let mut values = zeros.clone();
        values.push(err);
        format!("return {}", values.join(", "))
    };

    let mut text = String::new();
    let head = match &receiver {
        Some((_, handle)) => format!("func (x *{}) {go_name}", type_name(handle)),
        None => format!("func {go_name}"),
    };
    let _ = writeln!(text, "// {go_name} calls {}.", f.name);
    let _ = writeln!(text, "{head}({}) {signature} {{", args.join(", "));
    for lens in &checks {
        body.fmt = true;
        let condition: Vec<String> = lens[1..]
            .iter()
            .map(|l| format!("len({}) != len({l})", lens[0]))
            .collect();
        let _ = writeln!(text, "\tif {} {{", condition.join(" || "));
        let _ = writeln!(
            text,
            "\t\t{}",
            fail(&format!(
                "fmt.Errorf(\"%w: {} differ in length\", ErrInvalidArgument)",
                and_list(lens)
            ))
        );
        text += "\t}\n";
    }
    text += &prelude;

    // The call, inside one `with` per handle, innermost last.
    let call = format!("C.{}({})", f.name, c_args.join(", "));
    let depth = handles.len();
    let mut nested = String::new();
    for (d, (go, p)) in handles.iter().enumerate() {
        let tabs = "\t".repeat(d + 1);
        let prefix = if d == 0 { "err := " } else { "return " };
        let _ = writeln!(
            nested,
            "{tabs}{prefix}{go}.h.with(func({p} unsafe.Pointer) error {{"
        );
    }
    let tabs = "\t".repeat(depth + 1);
    let prefix = if depth == 0 { "err := " } else { "return " };
    let _ = write!(
        nested,
        "{tabs}{prefix}call(func() C.int32_t {{\n\
         {tabs}\treturn {call}\n\
         {tabs}}})\n"
    );
    for d in (0..depth).rev() {
        let tabs = "\t".repeat(d + 1);
        let _ = writeln!(nested, "{tabs}}})");
    }
    text += &nested;
    text += "\tif err != nil {\n";
    for b in &buffers {
        let _ = writeln!(text, "\t\tC.vb_buffer_free({b})");
    }
    let _ = writeln!(text, "\t\t{}", fail("err"));
    text += "\t}\n";
    let mut values: Vec<&str> = results.iter().map(|(_, v, _)| v.as_str()).collect();
    values.push("nil");
    let _ = writeln!(text, "\treturn {}", values.join(", "));
    text += "}\n\n";
    body.text += &text;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_go_case() {
        assert_eq!(exported("public_key"), "PublicKey");
        assert_eq!(exported("pczt_finalize"), "PCZTFinalize");
        assert_eq!(exported("txid"), "TxID");
        assert_eq!(local("target_height"), "targetHeight");
        assert_eq!(local("len"), "len_");
        assert_eq!(local("pczt"), "pczt");
        assert_eq!(local("txid_out"), "txidOut");
        assert_eq!(
            and_list(&["a".into(), "b".into(), "c".into()]),
            "a, b and c"
        );
        assert_eq!(
            go_len(&Len::Constant("VB_PUBLIC_KEY_BYTES".into())),
            "PublicKeyBytes"
        );
    }
}
