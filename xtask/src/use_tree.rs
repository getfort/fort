//! `use` trees flattened into one path per imported item (`use std::{fs, os::unix as u};` is
//! `std::fs` and `std::os::unix` renamed), so a source rule sees grouped, renamed and glob
//! imports (build-plan M01o). Reads [`Squeezed`](crate::rust_lex::Squeezed) code.

/// One imported item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseItem {
    /// Offset of the `use` (or `extern crate`) keyword in the squeezed text (map it back with
    /// [`Squeezed::offset`](crate::rust_lex::Squeezed::offset)).
    pub offset: usize,
    /// The full path, `::`-separated, without a leading `::`.
    pub path: String,
    /// `as <name>`, if renamed.
    pub rename: Option<String>,
    /// A glob import (`path::*`).
    pub glob: bool,
    /// Declared with unrestricted `pub` (a re-export).
    pub public: bool,
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Every item of every `use` declaration and `extern crate` in squeezed `code`.
pub fn items(code: &str) -> Vec<UseItem> {
    let mut out = Vec::new();
    for (offset, _) in code.match_indices("use") {
        let before = code.get(..offset).and_then(|s| s.chars().next_back());
        let rest = code.get(offset + 3..).unwrap_or("");
        let keyword = !before.is_some_and(is_ident)
            && (rest.starts_with(' ') || rest.starts_with("::") || rest.starts_with('{'));
        if keyword {
            let mut i = 0;
            let body = rest.trim_start_matches(' ');
            let start = out.len();
            tree(body, &mut i, "", offset, &mut out);
            let head = code.get(..offset).unwrap_or("").trim_end();
            if head.ends_with("pub") && !head.ends_with("_pub") {
                for item in out.iter_mut().skip(start) {
                    item.public = true;
                }
            }
        }
    }
    for (offset, _) in code.match_indices("extern crate ") {
        let rest = code.get(offset + 13..).unwrap_or("");
        let (name, len) = ident(rest);
        let after = rest.get(len..).unwrap_or("");
        let public = code.get(..offset).unwrap_or("").trim_end().ends_with("pub");
        out.push(UseItem {
            offset,
            path: name.to_owned(),
            rename: after.strip_prefix(" as ").map(|r| ident(r).0.to_owned()),
            glob: false,
            public,
        });
    }
    out
}

/// The identifier at the start of `s` without a raw `r#` prefix, and the length it takes.
fn ident(s: &str) -> (&str, usize) {
    let body = s.strip_prefix("r#").unwrap_or(s);
    let end = body.find(|c: char| !is_ident(c)).unwrap_or(body.len());
    (body.get(..end).unwrap_or(""), end + s.len() - body.len())
}

/// Parses one use tree at `s[*i..]` under `prefix`.
fn tree(s: &str, i: &mut usize, prefix: &str, offset: usize, out: &mut Vec<UseItem>) {
    let rest = |i: usize| s.get(i..).unwrap_or("");
    if rest(*i).starts_with("::") {
        *i += 2;
    }
    let mut path = prefix.to_owned();
    loop {
        let (seg, len) = ident(rest(*i));
        if seg.is_empty() {
            break;
        }
        *i += len;
        if seg != "self" {
            path = if path.is_empty() {
                seg.to_owned()
            } else {
                format!("{path}::{seg}")
            };
        }
        if !rest(*i).starts_with("::") {
            break;
        }
        *i += 2;
    }
    if rest(*i).starts_with('*') {
        *i += 1;
        out.push(UseItem {
            offset,
            path,
            rename: None,
            glob: true,
            public: false,
        });
    } else if rest(*i).starts_with('{') {
        *i += 1;
        while !rest(*i).is_empty() && !rest(*i).starts_with('}') {
            let before = *i;
            tree(s, i, &path, offset, out);
            if rest(*i).starts_with(',') || *i == before {
                *i += 1;
            }
        }
        *i += 1;
    } else {
        let rename = rest(*i).strip_prefix(" as ").map(ident);
        if let Some((_, len)) = rename {
            *i += 4 + len;
        }
        out.push(UseItem {
            offset,
            path,
            rename: rename.map(|(r, _)| r.to_owned()),
            glob: false,
            public: false,
        });
    }
}
