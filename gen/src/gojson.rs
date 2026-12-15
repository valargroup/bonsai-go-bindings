//! Go types for the JSON that entry points return, such as the review of a prepared PCZT.
//!
//! For each `[[json]]` entry of `gen/vb-gen.toml`, vb-gen reads the `#[derive(Serialize)]`
//! structs of one Rust source file that the root struct reaches, and writes a Go struct
//! with JSON tags for each into the Go package. `[json_types]` gives a field another Go
//! type than the one its Rust type implies, such as `hex32` for 32 bytes in hex. The
//! file also holds `decodeJSON`, which refuses unknown fields, so a Rust field that the
//! Go types lack fails the Go tests.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::fs;
use std::path::Path;

use crate::Result;
use crate::golang::exported;

/// One JSON output: the Rust file that defines its types, the Go package that decodes
/// it, and the root type.
pub(crate) struct Output {
    pub(crate) source: String,
    pub(crate) package: String,
    pub(crate) root: String,
}

/// Reads the `[[json]]` entries and the `[json_types]` table of `gen/vb-gen.toml`.
pub(crate) fn config(config: &toml::Table) -> Result<(Vec<Output>, BTreeMap<String, String>)> {
    let mut outputs = Vec::new();
    for entry in config
        .get("json")
        .and_then(|j| j.as_array())
        .into_iter()
        .flatten()
    {
        let field = |key: &str| -> Result<String> {
            Ok(entry
                .get(key)
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("a [[json]] entry lacks {key}"))?
                .to_owned())
        };
        outputs.push(Output {
            source: field("source")?,
            package: field("package")?,
            root: field("root")?,
        });
    }
    let mut types = BTreeMap::new();
    for (key, value) in config
        .get("json_types")
        .and_then(|t| t.as_table())
        .into_iter()
        .flatten()
    {
        let value = value
            .as_str()
            .ok_or_else(|| format!("json_types.{key} is not a string"))?;
        types.insert(key.clone(), value.to_owned());
    }
    Ok((outputs, types))
}

/// A field's Rust type, reduced to what JSON carries.
#[derive(Debug, PartialEq, Eq)]
enum Ty {
    String,
    Int(&'static str),
    Bool,
    Option(Box<Ty>),
    Vec(Box<Ty>),
    Struct(String),
}

/// Helper types that `[json_types]` may name, with their Go definitions.
const HELPERS: [(&str, &str); 3] = [
    (
        "hex32",
        "// hex32 is 32 bytes that JSON holds as 64 hex digits.\n\
         type hex32 [32]byte\n\
         \n\
         func (h *hex32) UnmarshalText(text []byte) error { return unhex(h[:], text) }\n",
    ),
    (
        "hex40",
        "// hex40 is 40 bytes that JSON holds as 80 hex digits.\n\
         type hex40 [40]byte\n\
         \n\
         func (h *hex40) UnmarshalText(text []byte) error { return unhex(h[:], text) }\n",
    ),
    (
        "hexBytes",
        "// hexBytes is bytes that JSON holds as hex digits.\n\
         type hexBytes []byte\n\
         \n\
         func (h *hexBytes) UnmarshalText(text []byte) error {\n\
         \t*h = make([]byte, hex.DecodedLen(len(text)))\n\
         \t_, err := hex.Decode(*h, text)\n\
         \treturn err\n\
         }\n",
    ),
];

/// The Go file for one output, and the `[json_types]` keys that it used.
pub(crate) fn file(
    root: &Path,
    output: &Output,
    types: &BTreeMap<String, String>,
) -> Result<(String, Vec<String>)> {
    let path = root.join(&output.source);
    let parsed = syn::parse_file(&fs::read_to_string(&path)?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut structs = BTreeMap::new();
    for item in parsed.items {
        if let syn::Item::Struct(s) = item
            && derives_serialize(&s.attrs)
        {
            if s.attrs.iter().any(|a| a.path().is_ident("serde"))
                || s.fields
                    .iter()
                    .any(|f| f.attrs.iter().any(|a| a.path().is_ident("serde")))
            {
                return Err(format!("{}: vb-gen reads no #[serde] attributes", s.ident).into());
            }
            let mut fields = Vec::new();
            for f in &s.fields {
                let name = f
                    .ident
                    .as_ref()
                    .ok_or("a serialized struct has unnamed fields")?;
                let ty = ty(&f.ty).ok_or_else(|| format!("{}.{name}: no JSON type", s.ident))?;
                fields.push((name.to_string(), ty));
            }
            structs.insert(s.ident.to_string(), fields);
        }
    }

    // The structs that the root reaches, in the order that the fields name them.
    let mut order = vec![output.root.clone()];
    let mut i = 0;
    while i < order.len() {
        let fields = structs
            .get(&order[i])
            .ok_or_else(|| format!("{}: no serialized struct {}", output.source, order[i]))?;
        for (_, ty) in fields {
            if let Some(name) = struct_name(ty)
                && !order.contains(&name.to_owned())
            {
                order.push(name.to_owned());
            }
        }
        i += 1;
    }

    let mut body = String::new();
    let mut helpers = Vec::new();
    let mut used = Vec::new();
    for name in &order {
        let mut rows = Vec::new();
        for (field, ty) in &structs[name] {
            let key = format!("{name}.{field}");
            let go = go_type(ty, types.get(&key).map(String::as_str))?;
            if types.contains_key(&key) {
                used.push(key.clone());
            }
            if let Some(helper) = types.get(&key)
                && HELPERS.iter().any(|(h, _)| h == helper)
                && !helpers.contains(helper)
            {
                helpers.push(helper.clone());
            }
            rows.push([exported(field), go, format!("`json:\"{field}\"`")]);
        }
        let _ = writeln!(
            body,
            "// {} is the JSON of the Rust type {name}.",
            go_name(name)
        );
        let _ = writeln!(body, "type {} struct {{", go_name(name));
        aligned3(&mut body, &rows);
        body += "}\n\n";
    }
    helpers.sort();
    let uses_hex = !helpers.is_empty();
    for helper in &helpers {
        let (_, definition) = HELPERS.iter().find(|(h, _)| h == helper).unwrap();
        body += definition;
        body.push('\n');
    }
    if uses_hex {
        body += "func unhex(dst, text []byte) error {\n\
                 \tif len(text) != 2*len(dst) {\n\
                 \t\treturn fmt.Errorf(\"%q is not %d hex bytes\", text, len(dst))\n\
                 \t}\n\
                 \t_, err := hex.Decode(dst, text)\n\
                 \treturn err\n\
                 }\n\n";
    }
    body += "// decodeJSON decodes data into v. It refuses a field that v lacks and data after the\n\
             // value.\n\
             func decodeJSON(data []byte, v any) error {\n\
             \td := json.NewDecoder(bytes.NewReader(data))\n\
             \td.DisallowUnknownFields()\n\
             \tif err := d.Decode(v); err != nil {\n\
             \t\treturn err\n\
             \t}\n\
             \tif d.More() {\n\
             \t\treturn errors.New(\"data after the JSON value\")\n\
             \t}\n\
             \treturn nil\n\
             }\n";

    let mut imports = vec!["\"bytes\"", "\"encoding/json\"", "\"errors\""];
    if uses_hex {
        imports.extend(["\"encoding/hex\"", "\"fmt\""]);
    }
    imports.sort();
    let text = format!(
        "// Code generated by vb-gen from {}. DO NOT EDIT.\n\
         \n\
         package {}\n\
         \n\
         import (\n\t{}\n)\n\
         \n\
         {body}",
        output.source,
        output.package,
        imports.join("\n\t"),
    );
    Ok((text, used))
}

fn go_name(rust: &str) -> String {
    let mut chars = rust.chars();
    let first = chars
        .next()
        .map(|c| c.to_ascii_lowercase().to_string())
        .unwrap_or_default();
    first + chars.as_str() + "JSON"
}

fn struct_name(ty: &Ty) -> Option<&str> {
    match ty {
        Ty::Option(t) | Ty::Vec(t) => struct_name(t),
        Ty::Struct(name) => Some(name),
        _ => None,
    }
}

/// The Go type of `ty`, with `leaf` in place of its innermost type if given.
fn go_type(ty: &Ty, leaf: Option<&str>) -> Result<String> {
    Ok(match ty {
        Ty::Option(t) => format!("*{}", go_type(t, leaf)?),
        Ty::Vec(t) => format!("[]{}", go_type(t, leaf)?),
        _ if leaf.is_some() => leaf.unwrap().to_owned(),
        Ty::String => "string".to_owned(),
        Ty::Int(int) => (*int).to_owned(),
        Ty::Bool => "bool".to_owned(),
        Ty::Struct(name) => go_name(name),
    })
}

/// Rows of three cells that `gofmt` aligns in columns.
fn aligned3(out: &mut String, rows: &[[String; 3]]) {
    let w0 = rows.iter().map(|r| r[0].len()).max().unwrap_or(0);
    let w1 = rows.iter().map(|r| r[1].len()).max().unwrap_or(0);
    for [a, b, c] in rows {
        let _ = writeln!(out, "\t{a:w0$} {b:w1$} {c}");
    }
}

fn derives_serialize(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("derive")
            && a.parse_args_with(
                syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|paths| paths.iter().any(|p| p.is_ident("Serialize")))
    })
}

fn ty(t: &syn::Type) -> Option<Ty> {
    match t {
        syn::Type::Reference(r) => match &*r.elem {
            syn::Type::Path(p) if p.path.is_ident("str") => Some(Ty::String),
            _ => None,
        },
        syn::Type::Path(p) => {
            let segment = p.path.segments.last()?;
            let name = segment.ident.to_string();
            let argument = || match &segment.arguments {
                syn::PathArguments::AngleBracketed(a) => match a.args.first()? {
                    syn::GenericArgument::Type(t) => ty(t),
                    _ => None,
                },
                _ => None,
            };
            Some(match name.as_str() {
                "String" => Ty::String,
                "u8" => Ty::Int("uint8"),
                "u32" => Ty::Int("uint32"),
                "u64" => Ty::Int("uint64"),
                "bool" => Ty::Bool,
                "Option" => Ty::Option(Box::new(argument()?)),
                "Vec" => Ty::Vec(Box::new(argument()?)),
                _ if name.chars().next()?.is_ascii_uppercase() => Ty::Struct(name),
                _ => return None,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_rust_types_to_go() {
        let parse = |s: &str| ty(&syn::parse_str(s).unwrap()).unwrap();
        assert_eq!(go_type(&parse("Option<String>"), None).unwrap(), "*string");
        assert_eq!(
            go_type(&parse("Vec<&'static str>"), None).unwrap(),
            "[]string"
        );
        assert_eq!(
            go_type(&parse("Vec<ReviewInput>"), None).unwrap(),
            "[]reviewInputJSON"
        );
        assert_eq!(
            go_type(&parse("Option<String>"), Some("hex32")).unwrap(),
            "*hex32"
        );
        assert!(ty(&syn::parse_str("i128").unwrap()).is_none());
    }
}
