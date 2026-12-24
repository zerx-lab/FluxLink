//! Text form of the conformance vectors, shared by the generators and the tests of
//! `fluxlink-proto` and `fluxlink-xfer`.

use std::error::Error;
use std::fmt::Display;
use std::path::PathBuf;

pub(crate) type Failure = Box<dyn Error>;

/// Ordered `key = value` lines. The first key is always `case`, and no key repeats.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Case {
    pub(crate) fields: Vec<(String, String)>,
}

impl Case {
    pub(crate) fn accept(name: &str) -> Self {
        Self { fields: Vec::new() }
            .with("case", name)
            .with("expect", "accept")
    }

    /// `refused_at` names the first check that fails in `FluxLink`. All earlier checks pass,
    /// so the case cannot be refused for an unintended reason.
    pub(crate) fn reject(name: &str, refused_at: &str) -> Self {
        Self { fields: Vec::new() }
            .with("case", name)
            .with("expect", "reject")
            .with("refused_at", refused_at)
    }

    #[must_use]
    pub(crate) fn with(mut self, key: &str, value: &(impl Display + ?Sized)) -> Self {
        self.fields.push((key.to_owned(), value.to_string()));
        self
    }

    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    pub(crate) fn name(&self) -> &str {
        self.get("case").unwrap_or_default()
    }
}

#[derive(Debug)]
pub(crate) struct VectorFile {
    pub(crate) name: &'static str,
    /// Heading of the file, one comment per line.
    pub(crate) about: &'static str,
    pub(crate) cases: Vec<Case>,
}

impl VectorFile {
    pub(crate) fn render(&self) -> String {
        let mut text = String::new();
        for line in self.about.lines() {
            text.push_str("# ");
            text.push_str(line);
            text.push('\n');
        }
        for case in &self.cases {
            text.push('\n');
            for (key, value) in &case.fields {
                text.push_str(key);
                text.push_str(" =");
                if !value.is_empty() {
                    text.push(' ');
                    text.push_str(value);
                }
                text.push('\n');
            }
        }
        text
    }
}

/// Accepts LF and CRLF line ends.
pub(crate) fn parse(text: &str) -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !fields.is_empty() {
                cases.push(Case {
                    fields: std::mem::take(&mut fields),
                });
            }
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .map(|(key, value)| (key.trim(), value.trim()))
            .ok_or_else(|| format!("line {number}: expected `key = value`"))?;
        if fields.is_empty() && key != "case" {
            return Err(format!("line {number}: a case must start with `case = <name>`").into());
        }
        if fields.iter().any(|(name, _)| name == key) {
            return Err(format!(
                "line {number}: `{key}` repeats; separate cases with a blank line"
            )
            .into());
        }
        fields.push((key.to_owned(), value.to_owned()));
    }
    if !fields.is_empty() {
        cases.push(Case { fields });
    }
    Ok(cases)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0F])
        .filter_map(|digit| char::from_digit(u32::from(digit), 16))
        .collect()
}

/// Directory of the files, seen from any crate under `crates/`.
pub(crate) fn vector_dir() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "..", "..", "conformance", "v1"]
        .iter()
        .collect()
}
