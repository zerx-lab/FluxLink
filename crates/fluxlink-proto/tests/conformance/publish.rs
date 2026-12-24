//! Writes vector files. Only the generators include this module.

use std::fs;
use std::io::ErrorKind;

use crate::format::{Failure, VectorFile, parse, vector_dir};

/// Adds cases to the files, but never changes or removes a case that a file already holds:
/// other software relies on the published bytes.
pub(crate) fn publish(files: &[VectorFile]) -> Result<(), Failure> {
    let dir = vector_dir();
    fs::create_dir_all(&dir)?;
    for file in files {
        let text = match fs::read_to_string(dir.join(file.name)) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        let generated = parse(&file.render())?;
        for published in parse(&text)? {
            if !generated.contains(&published) {
                return Err(format!(
                    "{}: the code no longer produces the published case `{}`. Restore the \
                     format, or publish the new one in a new directory. Delete the file first \
                     only if this case was never released.",
                    file.name,
                    published.name()
                )
                .into());
            }
        }
    }
    for file in files {
        fs::write(dir.join(file.name), file.render())?;
        println!("{}: {} cases", file.name, file.cases.len());
    }
    Ok(())
}
