//! The marked tables in docs/10 and docs/11 and the code must agree in both directions.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::registry::{AppScope, StreamKind};
use fluxlink_proto::ticket::TicketFlags;

const DOCS: [&str; 2] = [
    "docs/10-protocol-specification.md",
    "docs/11-host-integration.md",
];
const REGISTRIES: [&str; 5] = [
    "app-scope",
    "stream-kind",
    "error-code",
    "ticket-flag",
    "terminal-code",
];
const REGISTRY_HEADER: [&str; 4] = ["编号", "名称", "状态", "说明"];
const REQUIREMENT_HEADER: [&str; 5] = ["编号", "级别", "要求", "强制方", "验证"];
const ASSIGNED: &str = "已分配";
const STATUSES: [&str; 4] = [ASSIGNED, "保留", "未分配", "实验"];
const LEVELS: [&str; 4] = ["必须", "不得", "应当", "可以"];
/// Every `FluxLink` code lies in this block, so that it cannot clash with other protocols.
const ERROR_CODES: RangeInclusive<u32> = 0x464C_0000..=0x464C_FFFF;

type TestResult = Result<(), Box<dyn Error>>;

#[derive(Debug)]
struct Row {
    /// `file:line`, the start of every message about this row.
    place: String,
    cells: Vec<String>,
}

impl Row {
    fn cell(&self, index: usize) -> &str {
        self.cells.get(index).map_or("", String::as_str)
    }
}

#[derive(Debug)]
struct Table {
    /// `requirements` or the name of a registry.
    marker: String,
    rows: Vec<Row>,
}

fn root() -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "..", ".."].iter().collect()
}

fn cells(line: &str) -> Option<Vec<String>> {
    let inner = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    // `\|` is a literal bar inside a cell.
    let inner = inner.replace("\\|", "\0");
    Some(
        inner
            .split('|')
            .map(|cell| cell.trim().replace('\0', "|"))
            .collect(),
    )
}

fn marker(line: &str) -> Option<&str> {
    let comment = line
        .trim()
        .strip_prefix("<!--")?
        .strip_suffix("-->")?
        .trim();
    if comment == "requirements" {
        Some(comment)
    } else {
        comment.strip_prefix("registry:")
    }
}

/// Collects the marked tables outside of code fences.
fn tables(file: &str, text: &str, problems: &mut Vec<String>) -> Vec<Table> {
    let mut tables = Vec::new();
    let mut fenced = false;
    let mut lines = (1..).zip(text.lines()).peekable();
    while let Some((number, line)) = lines.next() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        let Some(marker) = marker(line).filter(|_| !fenced) else {
            continue;
        };
        let expected = if marker == "requirements" {
            REQUIREMENT_HEADER.as_slice()
        } else {
            REGISTRY_HEADER.as_slice()
        };
        let header = lines.next_if(|(_, line)| cells(line).is_some_and(|cells| cells == expected));
        let rule = lines.next_if(|(_, line)| {
            cells(line).is_some_and(|cells| cells.iter().all(|cell| cell.starts_with([':', '-'])))
        });
        if header.is_none() || rule.is_none() {
            problems.push(format!(
                "{file}:{number}: put the table with the header `| {} |` directly below this marker",
                expected.join(" | ")
            ));
            continue;
        }
        let mut rows = Vec::new();
        while let Some((number, line)) = lines.next_if(|(_, line)| line.trim().starts_with('|')) {
            let place = format!("{file}:{number}");
            match cells(line) {
                Some(cells) if cells.len() == expected.len() => rows.push(Row { place, cells }),
                _ => problems.push(format!(
                    "{place}: a row needs {} cells and ends with `|`; write a literal bar as `\\|`",
                    expected.len()
                )),
            }
        }
        tables.push(Table {
            marker: marker.to_owned(),
            rows,
        });
    }
    tables
}

fn documents(problems: &mut Vec<String>) -> Result<Vec<Table>, Box<dyn Error>> {
    let mut found = Vec::new();
    for file in DOCS {
        let text = fs::read_to_string(root().join(file))
            .map_err(|error| format!("{file} is not readable: {error}"))?;
        found.extend(tables(file, &text, problems));
    }
    Ok(found)
}

fn unquoted(cell: &str) -> &str {
    cell.strip_prefix('`')
        .and_then(|cell| cell.strip_suffix('`'))
        .unwrap_or(cell)
}

/// Every `code` part of a cell.
fn quoted(cell: &str) -> impl Iterator<Item = &str> {
    cell.split('`').skip(1).step_by(2)
}

fn number(text: &str) -> Option<u32> {
    let text = unquoted(text.trim());
    match text.strip_prefix("0x") {
        Some(digits) => u32::from_str_radix(&digits.replace('_', ""), 16).ok(),
        None => text.parse().ok(),
    }
}

fn span(cell: &str) -> Option<RangeInclusive<u32>> {
    let cell = unquoted(cell);
    let (first, last) = match cell.split_once('–') {
        Some((first, last)) => (number(first)?, number(last)?),
        None => (number(cell)?, number(cell)?),
    };
    (first <= last).then_some(first..=last)
}

fn check_status(row: &Row, problems: &mut Vec<String>) {
    if !STATUSES.contains(&row.cell(2)) {
        problems.push(format!(
            "{}: 状态 is `{}`, use one of {STATUSES:?}",
            row.place,
            row.cell(2)
        ));
    }
}

/// Error codes read as hex, all smaller numbers as decimal.
fn show(number: u32) -> String {
    if ERROR_CODES.contains(&number) {
        format!("0x{number:08X}")
    } else {
        number.to_string()
    }
}

/// Compares the assigned rows with `code`, the assigned entries found in the code.
fn check_assigned<K: Ord>(
    registry: &str,
    rows: &BTreeMap<K, (&Row, &str)>,
    code: &BTreeMap<K, String>,
    show: fn(&K) -> String,
    problems: &mut Vec<String>,
) {
    for (key, (row, name)) in rows {
        let (place, key_text) = (&row.place, show(key));
        match code.get(key) {
            Some(actual) if actual == name => {}
            Some(actual) => problems.push(format!(
                "{place}: {registry} {key_text} is `{actual}` in the code, but the table says \
                 `{name}`. An assigned name never changes: restore the one that was published"
            )),
            None => problems.push(format!(
                "{place}: {registry} {key_text} `{name}` does not exist in the code. Implement \
                 it, or change the row to 保留"
            )),
        }
    }
    for (key, name) in code {
        if !rows.contains_key(key) {
            problems.push(format!(
                "{registry} {} `{name}` is in the code, but has no {ASSIGNED} row in {}. \
                 Register it",
                show(key),
                DOCS.join(" or ")
            ));
        }
    }
}

/// `space` holds every number that the wire field can carry. `complete` demands a row for
/// each of them.
fn check_numbers(
    registry: &str,
    rows: &[Row],
    code: &BTreeMap<u32, String>,
    space: &RangeInclusive<u32>,
    complete: bool,
    problems: &mut Vec<String>,
) {
    let mut assigned = BTreeMap::new();
    let mut spans = Vec::new();
    for row in rows {
        check_status(row, problems);
        let Some(span) = span(row.cell(0))
            .filter(|span| space.contains(span.start()) && space.contains(span.end()))
        else {
            problems.push(format!(
                "{}: 编号 `{}` is not a decimal or 0x number, or an ascending range with `–`, \
                 within {}–{}",
                row.place,
                row.cell(0),
                show(*space.start()),
                show(*space.end())
            ));
            continue;
        };
        if row.cell(2) == ASSIGNED {
            if span.start() == span.end() {
                assigned.insert(*span.start(), (row, unquoted(row.cell(1))));
            } else {
                problems.push(format!(
                    "{}: an {ASSIGNED} row holds one number, not a range",
                    row.place
                ));
            }
        }
        spans.push((*span.start(), *span.end(), &row.place));
    }
    check_assigned(registry, &assigned, code, |key| show(*key), problems);

    // In ascending order, a row must start exactly where the previous one ended.
    spans.sort_unstable();
    let mut next = Some(*space.start());
    for (first, last, place) in spans {
        if next.is_none_or(|next| first < next) {
            problems.push(format!(
                "{place}: {registry} {} already belongs to another row. Keep one",
                show(first)
            ));
        } else if let Some(gap) = next.filter(|next| complete && *next < first) {
            problems.push(format!(
                "{place}: {registry} {gap}–{} has no row. Add it, for example as 未分配",
                first.saturating_sub(1)
            ));
        }
        next = next.and_then(|next| last.checked_add(1).map(|after| after.max(next)));
    }
    if let Some(gap) = next.filter(|next| complete && space.contains(next)) {
        problems.push(format!(
            "{registry} {gap}–{} has no row. Add it, for example as 未分配",
            space.end()
        ));
    }
}

fn app_scopes() -> BTreeMap<u32, String> {
    (0..=u16::MAX)
        .filter_map(|raw| {
            let name = AppScope::new(raw).ok()?.name()?;
            Some((raw.into(), name.to_owned()))
        })
        .collect()
}

fn stream_kinds() -> BTreeMap<u32, String> {
    (0..=u8::MAX)
        .filter_map(|raw| Some((raw.into(), format!("{:?}", StreamKind::from_u8(raw)?))))
        .collect()
}

fn error_codes() -> BTreeMap<u32, String> {
    ERROR_CODES
        .filter_map(|raw| Some((raw, format!("{:?}", AppErrorCode::from_u32(raw)?))))
        .collect()
}

/// Flags have no name at run time. A flag missing here fails the comparison by its bit.
fn ticket_flags() -> BTreeMap<u32, String> {
    macro_rules! named {
        ($($flag:ident),+ $(,)?) => {
            [$((stringify!($flag), TicketFlags::$flag)),+]
        };
    }
    let names = named![
        ALLOW_RELAY_DATA,
        ALLOW_REFRESH,
        ALLOW_BIRTHDAY,
        ALLOW_TCP_FALLBACK,
        ALLOW_PEER_RELAY,
        ALLOW_ROLE_REVERSAL,
    ];
    (0..u16::BITS)
        .filter_map(|bit| {
            let flag = TicketFlags::from_bits_strict(1_u16 << bit).ok()?;
            let name = names.iter().find(|(_, known)| *known == flag).map_or(
                "add it to ticket_flags() in tests/registry.rs",
                |(name, _)| *name,
            );
            Some((bit, name.to_owned()))
        })
        .collect()
}

fn rust_files() -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut files = Vec::new();
    let mut open = vec![root().join("crates")];
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.is_dir() {
                if !path.ends_with("target") {
                    open.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    Ok(files)
}

/// `pub const TERMINAL_X: &str = "ERR_X";` as (`ERR_X`, `TERMINAL_X`). Strings have no number
/// space to enumerate, so the declarations themselves are the list.
fn terminal_code(line: &str) -> Option<(String, String)> {
    let declaration = line.trim().strip_prefix("pub const ")?;
    let (name, value) = declaration.split_once(": &str = \"")?;
    let value = value.strip_suffix("\";")?;
    name.starts_with("TERMINAL_")
        .then(|| (value.to_owned(), name.to_owned()))
}

/// Names of the functions that carry a test attribute.
fn test_functions(source: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut attribute = false;
    for line in source.lines().map(str::trim) {
        if line.starts_with("#[") {
            attribute |= line.contains("test]") || line.contains("test(");
        } else if let Some((_, rest)) = line.split_once("fn ").filter(|_| attribute) {
            names.extend(rest.split(['(', '<']).next());
            attribute = false;
        }
    }
    names
}

fn check_registries(
    tables: &[Table],
    terminal_codes: &BTreeMap<String, String>,
    problems: &mut Vec<String>,
) {
    for table in tables {
        let marker = table.marker.as_str();
        if marker != "requirements" && !REGISTRIES.contains(&marker) {
            problems.push(format!(
                "registry `{marker}` is unknown. Use one of {REGISTRIES:?}, or teach \
                 tests/registry.rs to check the new one"
            ));
        }
    }
    for registry in REGISTRIES {
        let mut matching = tables.iter().filter(|table| table.marker == registry);
        let (Some(table), None) = (matching.next(), matching.next()) else {
            problems.push(format!(
                "`<!-- registry:{registry} -->` must mark exactly one table in {}",
                DOCS.join(" or ")
            ));
            continue;
        };
        let rows = &table.rows;
        let mut numbers = |code: BTreeMap<u32, String>, space: RangeInclusive<u32>, complete| {
            check_numbers(registry, rows, &code, &space, complete, problems);
        };
        match registry {
            "app-scope" => numbers(app_scopes(), 0..=u32::from(u16::MAX), true),
            "stream-kind" => numbers(stream_kinds(), 0..=u32::from(u8::MAX), true),
            "error-code" => numbers(error_codes(), ERROR_CODES, false),
            "ticket-flag" => numbers(ticket_flags(), 0..=u16::BITS - 1, false),
            _ => {
                let mut assigned = BTreeMap::new();
                for row in rows {
                    check_status(row, problems);
                    let code = unquoted(row.cell(0)).to_owned();
                    let name = unquoted(row.cell(1));
                    if row.cell(2) == ASSIGNED && assigned.insert(code, (row, name)).is_some() {
                        problems.push(format!("{}: this code has two rows. Keep one", row.place));
                    }
                }
                check_assigned(registry, &assigned, terminal_codes, String::clone, problems);
            }
        }
    }
}

/// Splits `FLH-<AREA>-<NN>`.
fn requirement_id(id: &str) -> Option<(&str, u32)> {
    let (area, number) = id.strip_prefix("FLH-")?.rsplit_once('-')?;
    let valid = !area.is_empty()
        && area
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        && number.len() == 2
        && number.bytes().all(|byte| byte.is_ascii_digit());
    if valid {
        Some((area, number.parse().ok()?))
    } else {
        None
    }
}

fn is_function_name(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_lowercase() || first == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn check_evidence(row: &Row, tests: &BTreeSet<String>, root: &Path, problems: &mut Vec<String>) {
    let (place, evidence) = (&row.place, row.cell(4));
    let mut names = quoted(evidence).peekable();
    match row.cell(3) {
        "库" => {
            if names.peek().is_none() {
                problems.push(format!(
                    "{place}: a 库 requirement names its test functions in backticks. Without a \
                     test the library does not enforce it: write one, or change 强制方"
                ));
            }
            for name in names.filter(|name| !tests.contains(*name)) {
                problems.push(format!(
                    "{place}: no test function `{name}` under crates/. Correct the name, or \
                     restore the test"
                ));
            }
        }
        "控制面" => {
            if names.peek().is_none() {
                problems.push(format!(
                    "{place}: a 控制面 requirement names its FluxCloud test as `cloud:<fn>`"
                ));
            }
            for name in names {
                if !name.strip_prefix("cloud:").is_some_and(is_function_name) {
                    problems.push(format!(
                        "{place}: write `{name}` as `cloud:<fn>` with the bare function name"
                    ));
                }
            }
        }
        "宿主" => {
            if names.peek().is_none() && !evidence.contains("接入验收") {
                problems.push(format!(
                    "{place}: a 宿主 requirement is checked by 接入验收 or by a \
                     `conformance/v1/<file>.txt`"
                ));
            }
            for name in names {
                if !name.starts_with("conformance/") || !root.join(name).is_file() {
                    problems.push(format!(
                        "{place}: `{name}` is not a file under conformance/. Correct the path, or \
                         generate the file as conformance/README.md describes"
                    ));
                }
            }
        }
        other => problems.push(format!(
            "{place}: 强制方 is `{other}`, use exactly one of 库, 控制面, 宿主. Split a rule that \
             two parties enforce"
        )),
    }
}

fn check_requirements(
    rows: &[&Row],
    tests: &BTreeSet<String>,
    root: &Path,
    problems: &mut Vec<String>,
) {
    let mut areas: BTreeMap<&str, BTreeMap<u32, &str>> = BTreeMap::new();
    for row in rows {
        let place = row.place.as_str();
        match requirement_id(unquoted(row.cell(0))) {
            Some((area, number)) => {
                let first = areas.entry(area).or_default().insert(number, place);
                if let Some(first) = first {
                    problems.push(format!(
                        "{place}: `{}` is already used at {first}. Take the next free number",
                        row.cell(0)
                    ));
                }
            }
            None => problems.push(format!(
                "{place}: `{}` does not have the form FLH-<AREA>-<NN>",
                row.cell(0)
            )),
        }
        if !LEVELS.contains(&row.cell(1)) {
            problems.push(format!(
                "{place}: 级别 is `{}`, use one of {LEVELS:?}",
                row.cell(1)
            ));
        }
        check_evidence(row, tests, root, problems);
    }
    for (area, numbers) in &areas {
        for (expected, (number, place)) in (1..).zip(numbers) {
            if *number != expected {
                problems.push(format!(
                    "{place}: FLH-{area}-{expected:02} is missing before this row. Restore it: a \
                     published number is never removed or reused"
                ));
                break;
            }
        }
    }
}

fn assert_consistent(problems: &[String]) {
    assert!(
        problems.is_empty(),
        "documents and code disagree:\n{}",
        problems.join("\n")
    );
}

#[test]
fn registries_match_the_code() -> TestResult {
    let mut problems = Vec::new();
    let tables = documents(&mut problems)?;
    let mut terminal_codes = BTreeMap::new();
    for path in rust_files()? {
        let source = fs::read_to_string(&path)?;
        terminal_codes.extend(source.lines().filter_map(terminal_code));
    }
    check_registries(&tables, &terminal_codes, &mut problems);
    assert_consistent(&problems);
    Ok(())
}

#[test]
fn requirements_are_numbered_and_name_existing_evidence() -> TestResult {
    let mut problems = Vec::new();
    let tables = documents(&mut problems)?;
    let mut tests = BTreeSet::new();
    for path in rust_files()? {
        let source = fs::read_to_string(&path)?;
        tests.extend(test_functions(&source).into_iter().map(str::to_owned));
    }
    let rows: Vec<&Row> = tables
        .iter()
        .filter(|table| table.marker == "requirements")
        .flat_map(|table| &table.rows)
        .collect();
    if rows.is_empty() {
        problems.push(format!(
            "no table in {} follows `<!-- requirements -->`",
            DOCS.join(" or ")
        ));
    }
    check_requirements(&rows, &tests, &root(), &mut problems);
    assert_consistent(&problems);
    Ok(())
}

/// Problems of one registry table with the given rows, against a code that assigns 1 and 2.
fn registry_problems(rows: &str) -> Vec<String> {
    let text = format!(
        "<!-- registry:sample -->\r\n| 编号 | 名称 | 状态 | 说明 |\r\n|---|---|---|---|\r\n{rows}"
    );
    let mut problems = Vec::new();
    let code = BTreeMap::from([(1, "One".to_owned()), (2, "Two".to_owned())]);
    for table in tables("doc", &text, &mut problems) {
        check_numbers("sample", &table.rows, &code, &(0..=9), true, &mut problems);
    }
    problems
}

#[test]
fn registry_drift_is_reported_in_both_directions() {
    let head = "| 0 | – | 保留 | x |\n| 1 | `One` | 已分配 | a \\| b |\n";
    let tail = "| 0x03–9 | – | 未分配 | x |\n";
    let two = "| 2 | `Two` | 已分配 | x |\n";
    assert_eq!(
        registry_problems(&format!("{head}{two}{tail}")),
        Vec::<String>::new()
    );

    for (rows, expected) in [
        (format!("{head}{tail}"), "sample 2 `Two` is in the code"),
        (format!("{head}{tail}"), "sample 2–2 has no row"),
        (format!("{head}{two}"), "sample 3–9 has no row"),
        (
            format!("{head}{two}{tail}| 7 | `Seven` | 已分配 | x |\n"),
            "sample 7 `Seven` does not exist in the code",
        ),
        (
            format!("{head}{two}{tail}| 7 | – | 保留 | x |\n"),
            "sample 7 already belongs to another row",
        ),
        (
            format!("{head}| 2 | `Zwei` | 已分配 | x |\n{tail}"),
            "sample 2 is `Two` in the code",
        ),
        (
            format!("{head}{two}| 3–9 | – | free | x |\n"),
            "状态 is `free`",
        ),
        (
            format!("{head}{two}| 9–3 | – | 未分配 | x |\n"),
            "编号 `9–3` is not",
        ),
        (
            format!("{head}{two}{tail}| 9 | – | 保留 |\n"),
            "a row needs 4 cells",
        ),
    ] {
        let problems = registry_problems(&rows);
        assert!(
            problems.iter().any(|problem| problem.contains(expected)),
            "`{expected}` is missing from {problems:?}"
        );
    }
}

#[test]
fn requirement_drift_is_reported() {
    let source = "#[test]\nfn proven() {}\n#[tokio::test(start_paused = true)]\nasync fn later() {}\nfn helper() {}\n";
    let tests: BTreeSet<String> = test_functions(source)
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        tests,
        BTreeSet::from(["later".to_owned(), "proven".to_owned()])
    );

    let problems = |rows: &str| {
        let text = format!(
            "<!-- requirements -->\n| 编号 | 级别 | 要求 | 强制方 | 验证 |\n|---|---|---|---|---|\n{rows}"
        );
        let mut problems = Vec::new();
        let tables = tables("doc", &text, &mut problems);
        let rows: Vec<&Row> = tables.iter().flat_map(|table| &table.rows).collect();
        check_requirements(&rows, &tests, Path::new("/nonexistent"), &mut problems);
        problems
    };
    let sound = "| FLH-A-01 | 必须 | x | 库 | `proven`、`later` |\n\
                 | FLH-A-02 | 不得 | x | 控制面 | `cloud:some_test` |\n\
                 | FLH-B-01 | 应当 | x | 宿主 | 接入验收 |\n";
    assert_eq!(problems(sound), Vec::<String>::new());

    for (row, expected) in [
        ("| FLH-A-02 | 必须 | x | 库 | `proven` |\n", "already used"),
        (
            "| FLH-A-04 | 必须 | x | 库 | `proven` |\n",
            "FLH-A-03 is missing",
        ),
        (
            "| FLH-a-1 | 必须 | x | 库 | `proven` |\n",
            "does not have the form",
        ),
        (
            "| FLH-B-02 | MUST | x | 库 | `proven` |\n",
            "级别 is `MUST`",
        ),
        (
            "| FLH-B-02 | 必须 | x | 所有人 | `proven` |\n",
            "强制方 is `所有人`",
        ),
        (
            "| FLH-B-02 | 必须 | x | 库 | `helper` |\n",
            "no test function `helper`",
        ),
        (
            "| FLH-B-02 | 必须 | x | 库 | 待补 |\n",
            "names its test functions",
        ),
        (
            "| FLH-B-02 | 必须 | x | 控制面 | `some_test` |\n",
            "as `cloud:<fn>`",
        ),
        (
            "| FLH-B-02 | 必须 | x | 宿主 | 自查 |\n",
            "is checked by 接入验收",
        ),
        (
            "| FLH-B-02 | 必须 | x | 宿主 | `conformance/v1/none.txt` |\n",
            "is not a file under conformance/",
        ),
    ] {
        let problems = problems(&format!("{sound}{row}"));
        assert!(
            problems.iter().any(|problem| problem.contains(expected)),
            "`{expected}` is missing from {problems:?}"
        );
    }
}
