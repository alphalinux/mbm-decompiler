// SPDX-License-Identifier: GPL-3.0-or-later
//! JSON annotation loaders. Same format as ip32prom-decompiler.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// A functions.json entry. Like labels.json and comments.json, the file
/// maps hex address strings to entries.
#[derive(Debug, Deserialize, Default)]
pub struct FunctionInfo {
    /// Override name (when the symbol table name is unhelpful).
    pub name: Option<String>,
    /// Human-readable description emitted as a comment above the function.
    pub description: Option<String>,
}

#[derive(Debug, Default)]
pub struct Annotations {
    pub functions: HashMap<u32, FunctionInfo>,
    /// Label names by VA: labels.json, plus the generated MMCR and RAM
    /// variable names that labels.json does not override.
    pub labels: HashMap<u32, String>,
    /// comments.json: comment text.
    pub comments: HashMap<u32, String>,
    /// constants.json: what the constant in the instruction at an address
    /// is, such as a device register or a value for one.
    pub constants: HashMap<u32, String>,
    pub bit16_entries: Vec<u32>,
}

impl Annotations {
    /// Add generated label names for the VAs labels.json does not name.
    pub fn add_default_labels(&mut self, labels: impl IntoIterator<Item = (u32, String)>) {
        for (va, name) in labels {
            self.labels.entry(va).or_insert(name);
        }
    }

    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let bit16_entries_raw: Vec<String> = load_optional_json(&dir.join("bit16_entries.json"))?;
        let bit16_entries: Vec<u32> = bit16_entries_raw
            .iter()
            .map(|s| {
                parse_hex_addr(s).with_context(|| format!("Bad address in bit16_entries.json: {s}"))
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            functions: parse_addr_map(load_optional_json(&dir.join("functions.json"))?)?,
            labels: parse_addr_map(load_optional_json(&dir.join("labels.json"))?)?,
            comments: parse_addr_map(load_optional_json(&dir.join("comments.json"))?)?,
            constants: parse_addr_map(load_optional_json(&dir.join("constants.json"))?)?,
            bit16_entries,
        })
    }

    /// The annotated name of the function at `va`, or `default`.
    pub fn function_name<'a>(&'a self, va: u32, default: &'a str) -> &'a str {
        self.functions
            .get(&va)
            .and_then(|f| f.name.as_deref())
            .unwrap_or(default)
    }

    pub fn comment(&self, va: u32) -> Option<&str> {
        self.comments.get(&va).map(String::as_str)
    }
}

/// Parse the JSON file at `path`, or return `T::default()` if it is absent.
fn load_optional_json<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> Result<T> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e).with_context(|| format!("Reading {}", path.display())),
    };
    let val: T =
        serde_json::from_str(&text).with_context(|| format!("Parsing {}", path.display()))?;
    Ok(val)
}

fn parse_addr_map<V>(raw: HashMap<String, V>) -> Result<HashMap<u32, V>> {
    raw.into_iter()
        .map(|(k, v)| {
            let addr = parse_hex_addr(&k).with_context(|| format!("Bad address key: {k}"))?;
            Ok((addr, v))
        })
        .collect()
}

/// An address in the annotation files, hex with or without `0x`.
fn parse_hex_addr(s: &str) -> Result<u32> {
    let s = strip_hex_prefix(s).unwrap_or(s);
    u32::from_str_radix(s, 16).context("Not a valid hex u32")
}

/// `s` without its `0x` or `0X` prefix, if it has one.
pub fn strip_hex_prefix(s: &str) -> Option<&str> {
    s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
}
