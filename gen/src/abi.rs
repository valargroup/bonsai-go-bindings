//! The C ABI of the valar-bindings crate, read from its source.
//!
//! [`read`] parses every `extern "C" fn vb_*`, every `pub const VB_*` and every
//! `pub struct Vb*` in `ffi/src`, and classifies each parameter of an entry point by the
//! conventions that `ffi/src/lib.rs` documents. An entry point that fits no convention
//! fails generation.

use std::fs;
use std::path::{Path, PathBuf};

use crate::Result;

/// The constant that holds the hash. The hash covers every other constant.
pub(crate) const HASH_CONSTANT: &str = "VB_ABI_HASH";

/// Entry points that the generated glue leaves to the hand-written helpers. The same
/// holds for every `vb_*_free`.
const HAND_WIRED: [&str; 3] = ["vb_abi_hash", "vb_last_error", "vb_buffer_free"];

/// The record that carries a variable-size output. The hand-written helpers handle it.
const BUFFER: &str = "VbBuffer";

/// An integer type that crosses the boundary by value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Int {
    U8,
    U32,
    U64,
    I32,
    Usize,
}

impl Int {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "u8" => Self::U8,
            "u32" => Self::U32,
            "u64" => Self::U64,
            "i32" => Self::I32,
            "usize" => Self::Usize,
            _ => return None,
        })
    }

    pub(crate) fn rust(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I32 => "i32",
            Self::Usize => "usize",
        }
    }
}

/// The length of a fixed-size array: a number or a `VB_*` constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Len {
    Number(u64),
    Constant(String),
}

impl std::fmt::Display for Len {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::Constant(name) => f.write_str(name),
        }
    }
}

/// A Rust type at the boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ty {
    Int(Int),
    /// `[u8; N]`, the only array type at the boundary.
    Bytes(Len),
    /// A `Vb*` type: a record or a handle.
    Named(String),
    CChar,
    Ptr {
        mutable: bool,
        to: Box<Ty>,
    },
}

impl std::fmt::Display for Ty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Int(int) => f.write_str(int.rust()),
            Self::Bytes(len) => write!(f, "[u8; {len}]"),
            Self::Named(name) => f.write_str(name),
            Self::CChar => f.write_str("c_char"),
            Self::Ptr { mutable, to } => {
                write!(f, "*{} {to}", if *mutable { "mut" } else { "const" })
            }
        }
    }
}

/// A `pub const VB_*`.
pub(crate) struct Constant {
    pub(crate) name: String,
    pub(crate) ty: Int,
    pub(crate) value: i128,
}

/// A `#[repr(C)]` struct whose fields cross the boundary by value.
pub(crate) struct Record {
    pub(crate) name: String,
    pub(crate) fields: Vec<(String, Ty)>,
    pub(crate) testing: bool,
}

/// A `pub struct Vb*` without `#[repr(C)]`, which C sees only behind a pointer.
pub(crate) struct Handle {
    pub(crate) name: String,
}

/// An array argument of a group that shares one count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Member {
    /// `*const u8, *const usize`: byte strings, one after another, and their lengths.
    List { name: String },
    /// `*const T` for an integer or a record `T`.
    Array { name: String, elem: Ty },
}

/// What a parameter, or a run of parameters, means to a binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Param {
    /// An integer by value.
    Int { name: String, int: Int },
    /// `*const u8, usize`, or `*mut u8, usize` for bytes that the call wipes.
    Bytes { name: String, wiped: bool },
    /// Arrays that share the count that follows them.
    Group { members: Vec<Member> },
    /// `*const [u8; N]`, or a `*mut [u8; N]` that the call reads and wipes.
    Fixed { name: String, len: Len, wiped: bool },
    /// `*const VbHandle`.
    Handle { name: String, handle: String },
    /// `*mut u8`, `*mut u32` or `*mut u64`.
    IntOut { int: Int },
    /// `*mut [u8; N]`.
    FixedOut { len: Len },
    /// `*mut VbRecord`.
    RecordOut { record: String },
    /// `*mut *mut VbHandle`.
    HandleOut { handle: String },
    /// `*mut VbBuffer`.
    BufferOut,
}

/// An `extern "C" fn vb_*`.
pub(crate) struct Function {
    pub(crate) name: String,
    /// The parameters as the source declares them.
    pub(crate) raw: Vec<(String, Ty)>,
    pub(crate) ret: Option<Ty>,
    pub(crate) testing: bool,
    /// The classified parameters, for every entry point but the hand-wired ones.
    pub(crate) params: Option<Vec<Param>>,
}

/// The whole ABI.
pub(crate) struct Abi {
    pub(crate) constants: Vec<Constant>,
    pub(crate) records: Vec<Record>,
    pub(crate) handles: Vec<Handle>,
    pub(crate) functions: Vec<Function>,
}

impl Abi {
    pub(crate) fn record(&self, name: &str) -> Option<&Record> {
        self.records.iter().find(|r| r.name == name)
    }

    pub(crate) fn handle(&self, name: &str) -> Option<&Handle> {
        self.handles.iter().find(|h| h.name == name)
    }

    /// A 63-bit FNV-1a hash of every function's name and parameter types, every record's
    /// fields and every constant but the hash. It changes whenever the ABI changes, and
    /// fits a C `long long` and a Go untyped constant.
    pub(crate) fn hash(&self, wiped: &[String]) -> u64 {
        let mut text = String::new();
        for c in &self.constants {
            text += &format!("const {} {} {}\n", c.name, c.ty.rust(), c.value);
        }
        for r in &self.records {
            text += &format!("record {} testing={}\n", r.name, r.testing);
            for (name, ty) in &r.fields {
                text += &format!("  {name} {ty}\n");
            }
        }
        for h in &self.handles {
            text += &format!("handle {}\n", h.name);
        }
        for f in &self.functions {
            let ret = f.ret.as_ref().map(|r| r.to_string()).unwrap_or_default();
            text += &format!("fn {} -> {ret} testing={}\n", f.name, f.testing);
            for (name, ty) in &f.raw {
                let wiped = wiped.contains(&format!("{}.{name}", f.name));
                text += &format!("  {ty} wiped={wiped}\n");
            }
        }
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in text.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash >> 1
    }
}

/// The C name of a `Vb` type: `VbBonsaiKey` becomes `vb_bonsai_key`.
pub(crate) fn c_type_name(name: &str) -> String {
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

/// Reads the ABI from `src`, the crate's source directory. `wiped` names the
/// `*mut [u8; N]` parameters, as `function.parameter`, that the call reads and wipes
/// rather than writes.
pub(crate) fn read(src: &Path, wiped: &[String]) -> Result<Abi> {
    let lib = syn::parse_file(&fs::read_to_string(src.join("lib.rs"))?)?;
    // Modules that only a build with the testing feature has.
    let testing_modules: Vec<String> = lib
        .items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(m) if is_testing(&m.attrs) => Some(m.ident.to_string()),
            _ => None,
        })
        .collect();
    let mut files: Vec<PathBuf> = fs::read_dir(src)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::result::Result<_, _>>()?;
    files.retain(|f| f.extension().is_some_and(|e| e == "rs"));
    files.sort();

    let mut abi = Abi {
        constants: Vec::new(),
        records: Vec::new(),
        handles: Vec::new(),
        functions: Vec::new(),
    };
    for file in &files {
        let module = file.file_stem().unwrap().to_string_lossy().into_owned();
        let module_testing = testing_modules.contains(&module);
        let parsed = syn::parse_file(&fs::read_to_string(file)?)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        for item in parsed.items {
            let context = |name: &str| format!("{}: {name}", file.display());
            match item {
                syn::Item::Const(c) if is_pub(&c.vis) && c.ident.to_string().starts_with("VB_") => {
                    let name = c.ident.to_string();
                    if name == HASH_CONSTANT {
                        continue;
                    }
                    let ty = match ty(&c.ty) {
                        Some(Ty::Int(int)) => int,
                        _ => return Err(format!("{}: not an integer", context(&name)).into()),
                    };
                    let value = int_value(&c.expr)
                        .ok_or_else(|| format!("{}: not an integer literal", context(&name)))?;
                    abi.constants.push(Constant { name, ty, value });
                }
                syn::Item::Struct(s) if is_pub(&s.vis) && s.ident.to_string().starts_with("Vb") => {
                    let name = s.ident.to_string();
                    if !is_repr_c(&s.attrs) {
                        abi.handles.push(Handle { name });
                        continue;
                    }
                    let mut fields = Vec::new();
                    for field in &s.fields {
                        let field_name = field
                            .ident
                            .as_ref()
                            .ok_or_else(|| format!("{}: unnamed field", context(&name)))?
                            .to_string();
                        let field_ty = ty(&field.ty).filter(|t| match t {
                            Ty::Int(_) | Ty::Bytes(_) => true,
                            Ty::Ptr { .. } => name == BUFFER,
                            _ => false,
                        });
                        let field_ty = field_ty.ok_or_else(|| {
                            format!(
                                "{}.{field_name}: no convention covers its type",
                                context(&name)
                            )
                        })?;
                        fields.push((field_name, field_ty));
                    }
                    let testing = module_testing || is_testing(&s.attrs);
                    abi.records.push(Record {
                        name,
                        fields,
                        testing,
                    });
                }
                syn::Item::Fn(f) if is_entry_point(&f) => {
                    let name = f.sig.ident.to_string();
                    let mut raw = Vec::new();
                    for input in &f.sig.inputs {
                        let syn::FnArg::Typed(arg) = input else {
                            return Err(format!("{}: takes self", context(&name)).into());
                        };
                        let syn::Pat::Ident(pat) = &*arg.pat else {
                            return Err(
                                format!("{}: a parameter has no name", context(&name)).into()
                            );
                        };
                        let param_ty = ty(&arg.ty).ok_or_else(|| {
                            format!(
                                "{}.{}: no convention covers its type",
                                context(&name),
                                pat.ident
                            )
                        })?;
                        raw.push((pat.ident.to_string(), param_ty));
                    }
                    let ret = match &f.sig.output {
                        syn::ReturnType::Default => None,
                        syn::ReturnType::Type(_, t) => Some(ty(t).ok_or_else(|| {
                            format!("{}: no convention covers its return type", context(&name))
                        })?),
                    };
                    let testing = module_testing || is_testing(&f.attrs);
                    abi.functions.push(Function {
                        name,
                        raw,
                        ret,
                        testing,
                        params: None,
                    });
                }
                _ => {}
            }
        }
    }
    abi.functions.sort_by(|a, b| a.name.cmp(&b.name));
    abi.records.sort_by(|a, b| a.name.cmp(&b.name));
    abi.handles.sort_by(|a, b| a.name.cmp(&b.name));
    abi.constants.sort_by(|a, b| a.name.cmp(&b.name));

    for i in 0..abi.functions.len() {
        let f = &abi.functions[i];
        if is_hand_wired(f, &abi) {
            continue;
        }
        if f.ret != Some(Ty::Int(Int::I32)) {
            return Err(format!("{}: an entry point returns i32", f.name).into());
        }
        let params = classify(f, &abi, wiped).map_err(|e| format!("{}: {e}", f.name))?;
        abi.functions[i].params = Some(params);
    }
    for w in wiped {
        let (function, param) = w
            .split_once('.')
            .ok_or("a wiped input is not function.parameter")?;
        let found = abi.functions.iter().any(|f| {
            f.name == function && f.raw.iter().any(|(name, ty)| {
                name == param
                    && matches!(ty, Ty::Ptr { mutable: true, to } if matches!(**to, Ty::Bytes(_)))
            })
        });
        if !found {
            return Err(format!("the wiped input {w} is no *mut [u8; N] parameter").into());
        }
    }
    Ok(abi)
}

fn is_hand_wired(f: &Function, abi: &Abi) -> bool {
    if HAND_WIRED.contains(&f.name.as_str()) {
        return true;
    }
    // `vb_x_free(x: *mut VbX)` for a handle `VbX`.
    matches!(f.raw.as_slice(), [(_, Ty::Ptr { mutable: true, to })]
        if matches!(&**to, Ty::Named(n) if abi.handle(n).is_some()
            && f.name == format!("{}_free", c_type_name(n))))
}

fn classify(f: &Function, abi: &Abi, wiped: &[String]) -> std::result::Result<Vec<Param>, String> {
    let raw = &f.raw;
    let mut params = Vec::new();
    let mut group: Vec<Member> = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let (name, ty) = &raw[i];
        let next = raw.get(i + 1).map(|(_, t)| t);
        let is_count = |t: Option<&Ty>| t == Some(&Ty::Int(Int::Usize));
        let fail = |why: &str| Err(format!("{name}: {why}"));
        match ty {
            Ty::Int(Int::Usize) if !group.is_empty() => {
                params.push(Param::Group {
                    members: std::mem::take(&mut group),
                });
            }
            Ty::Int(int @ (Int::U8 | Int::U32 | Int::U64)) if group.is_empty() => {
                params.push(Param::Int {
                    name: name.clone(),
                    int: *int,
                });
            }
            Ty::Ptr { mutable, to } => match &**to {
                // `*const u8, *const usize`: a list of byte strings.
                Ty::Int(Int::U8)
                    if !mutable
                        && next
                            == Some(&Ty::Ptr {
                                mutable: false,
                                to: Box::new(Ty::Int(Int::Usize)),
                            }) =>
                {
                    group.push(Member::List { name: name.clone() });
                    i += 1;
                }
                // `*const u8, usize` or `*mut u8, usize`: bytes.
                Ty::Int(Int::U8) if group.is_empty() && is_count(next) => {
                    params.push(Param::Bytes {
                        name: name.clone(),
                        wiped: *mutable,
                    });
                    i += 1;
                }
                Ty::Int(int @ (Int::U8 | Int::U32 | Int::U64)) if *mutable && group.is_empty() => {
                    params.push(Param::IntOut { int: *int });
                }
                Ty::Int(Int::U32 | Int::U64) if !mutable => {
                    group.push(Member::Array {
                        name: name.clone(),
                        elem: (**to).clone(),
                    });
                }
                Ty::Named(n) if !mutable && abi.record(n).is_some() && n != BUFFER => {
                    group.push(Member::Array {
                        name: name.clone(),
                        elem: (**to).clone(),
                    });
                }
                _ if !group.is_empty() => return fail("an array group ends without its count"),
                Ty::Bytes(len) => {
                    let is_wiped = wiped.contains(&format!("{}.{name}", f.name));
                    if *mutable && !is_wiped {
                        params.push(Param::FixedOut { len: len.clone() });
                    } else {
                        params.push(Param::Fixed {
                            name: name.clone(),
                            len: len.clone(),
                            wiped: is_wiped,
                        });
                    }
                }
                Ty::Named(n) if n == BUFFER && *mutable => params.push(Param::BufferOut),
                Ty::Named(n) if abi.handle(n).is_some() && !mutable => {
                    params.push(Param::Handle {
                        name: name.clone(),
                        handle: n.clone(),
                    });
                }
                Ty::Named(n) if abi.record(n).is_some() && *mutable => {
                    params.push(Param::RecordOut { record: n.clone() });
                }
                Ty::Ptr { mutable: true, to } if *mutable => match &**to {
                    Ty::Named(n) if abi.handle(n).is_some() => {
                        params.push(Param::HandleOut { handle: n.clone() });
                    }
                    _ => return fail("no convention covers its type"),
                },
                _ => return fail("no convention covers its type"),
            },
            _ => return fail("no convention covers its type"),
        }
        i += 1;
    }
    if !group.is_empty() {
        return Err("an array group ends without its count".into());
    }
    // Outputs come after every input.
    let first_output = params.iter().position(is_output).unwrap_or(params.len());
    if params[first_output..].iter().any(|p| !is_output(p)) {
        return Err("an input follows an output".into());
    }
    Ok(params)
}

pub(crate) fn is_output(param: &Param) -> bool {
    matches!(
        param,
        Param::IntOut { .. }
            | Param::FixedOut { .. }
            | Param::RecordOut { .. }
            | Param::HandleOut { .. }
            | Param::BufferOut
    )
}

fn is_pub(vis: &syn::Visibility) -> bool {
    matches!(vis, syn::Visibility::Public(_))
}

fn is_entry_point(f: &syn::ItemFn) -> bool {
    is_pub(&f.vis)
        && f.sig.ident.to_string().starts_with("vb_")
        && f.sig
            .abi
            .as_ref()
            .and_then(|abi| abi.name.as_ref())
            .is_some_and(|name| name.value() == "C")
}

fn is_repr_c(attrs: &[syn::Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("repr") && a.parse_args::<syn::Ident>().is_ok_and(|i| i == "C"))
}

/// Whether `attrs` hold `#[cfg(feature = "testing")]`.
fn is_testing(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.parse_args::<syn::MetaNameValue>().is_ok_and(|m| {
                m.path.is_ident("feature")
                    && matches!(&m.value, syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. })
                        if s.value() == "testing")
            })
    })
}

fn ty(t: &syn::Type) -> Option<Ty> {
    match t {
        syn::Type::Path(p) => {
            let name = p.path.segments.last()?.ident.to_string();
            if let Some(int) = Int::parse(&name) {
                Some(Ty::Int(int))
            } else if name == "c_char" {
                Some(Ty::CChar)
            } else if name.starts_with("Vb") {
                Some(Ty::Named(name))
            } else {
                None
            }
        }
        syn::Type::Ptr(p) => Some(Ty::Ptr {
            mutable: p.mutability.is_some(),
            to: Box::new(ty(&p.elem)?),
        }),
        syn::Type::Array(a) => {
            if ty(&a.elem)? != Ty::Int(Int::U8) {
                return None;
            }
            let len = match &a.len {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(n),
                    ..
                }) => Len::Number(n.base10_parse().ok()?),
                syn::Expr::Path(p) => {
                    let name = p.path.get_ident()?.to_string();
                    name.starts_with("VB_").then_some(Len::Constant(name))?
                }
                _ => return None,
            };
            Some(Ty::Bytes(len))
        }
        _ => None,
    }
}

fn int_value(e: &syn::Expr) -> Option<i128> {
    match e {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(n),
            ..
        }) => n.base10_parse().ok(),
        syn::Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Neg(_),
            expr,
            ..
        }) => int_value(expr).map(|v| -v),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abi(functions: Vec<Function>) -> Abi {
        Abi {
            constants: vec![],
            records: vec![Record {
                name: "VbCoin".into(),
                fields: vec![("value".into(), Ty::Int(Int::U64))],
                testing: false,
            }],
            handles: vec![Handle {
                name: "VbPolicy".into(),
            }],
            functions,
        }
    }

    fn function(name: &str, source: &str) -> Function {
        let item: syn::ItemFn = syn::parse_str(source).unwrap();
        let raw = item
            .sig
            .inputs
            .iter()
            .map(|input| {
                let syn::FnArg::Typed(arg) = input else {
                    unreachable!()
                };
                let syn::Pat::Ident(pat) = &*arg.pat else {
                    unreachable!()
                };
                (pat.ident.to_string(), ty(&arg.ty).unwrap())
            })
            .collect();
        Function {
            name: name.into(),
            raw,
            ret: Some(Ty::Int(Int::I32)),
            testing: false,
            params: None,
        }
    }

    fn classified(source: &str) -> std::result::Result<Vec<Param>, String> {
        let f = function("vb_policy_spend", source);
        classify(&f, &abi(vec![]), &[])
    }

    #[test]
    fn classifies_each_convention() {
        let params = classified(
            "fn f(policy: *const VbPolicy, height: u32, coins: *const VbCoin, coin_count: usize, \
             addresses: *const u8, address_lens: *const usize, amounts: *const u64, \
             count: usize, memo: *const u8, memo_len: usize, txid: *mut [u8; 32], \
             out: *mut VbBuffer) -> i32 {}",
        )
        .unwrap();
        assert_eq!(
            params,
            [
                Param::Handle {
                    name: "policy".into(),
                    handle: "VbPolicy".into()
                },
                Param::Int {
                    name: "height".into(),
                    int: Int::U32
                },
                Param::Group {
                    members: vec![Member::Array {
                        name: "coins".into(),
                        elem: Ty::Named("VbCoin".into())
                    }]
                },
                Param::Group {
                    members: vec![
                        Member::List {
                            name: "addresses".into()
                        },
                        Member::Array {
                            name: "amounts".into(),
                            elem: Ty::Int(Int::U64)
                        },
                    ]
                },
                Param::Bytes {
                    name: "memo".into(),
                    wiped: false
                },
                Param::FixedOut {
                    len: Len::Number(32)
                },
                Param::BufferOut,
            ]
        );
    }

    #[test]
    fn refuses_entry_points_outside_the_conventions() {
        for (source, why) in [
            (
                "fn f(data: *const u8) -> i32 {}",
                "data: no convention covers its type",
            ),
            (
                "fn f(count: usize) -> i32 {}",
                "count: no convention covers its type",
            ),
            (
                "fn f(amounts: *const u64, out: *mut VbBuffer) -> i32 {}",
                "out: an array group ends without its count",
            ),
            (
                "fn f(out: *mut VbBuffer, height: u32) -> i32 {}",
                "an input follows an output",
            ),
        ] {
            assert_eq!(classified(source).unwrap_err(), why, "{source}");
        }
    }

    #[test]
    fn a_listed_mut_array_is_a_wiped_input() {
        let f = function("vb_key_new", "fn f(material: *mut [u8; 60]) -> i32 {}");
        let wiped = ["vb_key_new.material".to_owned()];
        assert_eq!(
            classify(&f, &abi(vec![]), &wiped).unwrap(),
            [Param::Fixed {
                name: "material".into(),
                len: Len::Number(60),
                wiped: true
            }]
        );
    }

    #[test]
    fn the_hash_follows_every_parameter_type() {
        let a = abi(vec![function("vb_f", "fn f(height: u32) -> i32 {}")]);
        let b = abi(vec![function("vb_f", "fn f(height: u64) -> i32 {}")]);
        assert_ne!(a.hash(&[]), b.hash(&[]));
        assert_eq!(a.hash(&[]), a.hash(&[]));
        assert!(a.hash(&[]) < 1 << 63);
    }
}
