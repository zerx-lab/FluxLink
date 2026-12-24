//! Reads vector files back. Only the tests include this module.

use std::fs;

use crate::format::{Case, Failure, VectorFile, parse, vector_dir};

/// Returns the cases of the file on disk after proving that it holds exactly the cases that
/// the code generates. `generator` is the command that writes the file.
pub(crate) fn load(expected: &VectorFile, generator: &str) -> Result<Vec<Case>, Failure> {
    let name = expected.name;
    let text = fs::read_to_string(vector_dir().join(name)).map_err(|error| {
        format!("conformance/v1/{name} is not readable ({error}): run `{generator}` and commit it")
    })?;
    let found = parse(&text).map_err(|error| format!("conformance/v1/{name}: {error}"))?;
    let problems = differences(&parse(&expected.render())?, &found);
    assert!(
        problems.is_empty(),
        "conformance/v1/{name} and the code differ:\n{}\nPublished bytes never change. Restore \
         the format, or publish the new one in a new directory. For a new case run `{generator}`.",
        problems.join("\n")
    );
    Ok(found)
}

pub(crate) fn differences(expected: &[Case], found: &[Case]) -> Vec<String> {
    let mut problems = Vec::new();
    for case in expected {
        let name = case.name();
        let mut same_name = found.iter().filter(|other| other.name() == name);
        match (same_name.next(), same_name.next()) {
            (None, _) => problems.push(format!("case `{name}` is missing from the file")),
            (Some(_), Some(_)) => problems.push(format!("case `{name}` occurs more than once")),
            (Some(other), None) if other != case => {
                let keys: Vec<&str> = case
                    .fields
                    .iter()
                    .filter(|(key, value)| other.get(key) != Some(value.as_str()))
                    .chain(
                        other
                            .fields
                            .iter()
                            .filter(|(key, _)| case.get(key).is_none()),
                    )
                    .map(|(key, _)| key.as_str())
                    .collect();
                problems.push(format!("case `{name}` differs in {keys:?}"));
            }
            (Some(_), None) => {}
        }
    }
    for case in found {
        if !expected.iter().any(|other| other.name() == case.name()) {
            problems.push(format!("case `{}` is unknown to the code", case.name()));
        }
    }
    problems
}

pub(crate) fn field<'a>(case: &'a Case, key: &str) -> Result<&'a str, Failure> {
    case.get(key)
        .ok_or_else(|| format!("case `{}` has no `{key}`", case.name()).into())
}

/// Requires an accepted case to pass every check and a refused case to fail exactly at the
/// check that it names.
pub(crate) fn verdict(case: &Case, refused_at: Option<&str>) -> Result<bool, Failure> {
    let name = case.name();
    match field(case, "expect")? {
        "accept" => assert_eq!(refused_at, None, "case `{name}` must be accepted"),
        "reject" => assert_eq!(
            refused_at,
            Some(field(case, "refused_at")?),
            "case `{name}` must be refused at this check"
        ),
        other => return Err(format!("case `{name}`: unknown expectation `{other}`").into()),
    }
    Ok(refused_at.is_none())
}
