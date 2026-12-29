//! Keeps `specs/plans/assurance.md` honest: every claim states its evidence and its
//! gap, and every test it names still exists and is not ignored.

use std::fs;
use std::path::Path;

const FIELDS: [&str; 5] = ["Boundary", "Accepts", "Refuses", "Level", "Missing"];
const LEVELS: [&str; 3] = ["`fixture`", "`native`", "`installed`"];

fn problems(register: &str, read: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut found = Vec::new();
    let claims = register.split_once("\n## Claims\n").map_or("", |(_, c)| c);
    if !claims.contains("\n### ") {
        found.push("no claims".into());
    }
    for claim in claims.split("\n### ").skip(1) {
        let title = claim.lines().next().unwrap_or_default();
        for field in FIELDS {
            let label = format!("- **{field}:** ");
            let values: Vec<_> = claim
                .lines()
                .filter_map(|line| line.strip_prefix(&label))
                .collect();
            let [value] = values[..] else {
                found.push(format!("{title}: needs one {field}"));
                continue;
            };
            match field {
                "Level" if !LEVELS.contains(&value) => {
                    found.push(format!("{title}: unknown level {value}"));
                }
                "Accepts" | "Refuses" => found.extend(
                    value
                        .split(", ")
                        .filter_map(|witness| witness_problem(witness, &read))
                        .map(|problem| format!("{title}: {problem}")),
                ),
                _ if value.trim().is_empty() => found.push(format!("{title}: empty {field}")),
                _ => {}
            }
        }
    }
    found
}

fn witness_problem(witness: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
    let named = witness
        .strip_prefix('`')
        .and_then(|rest| rest.strip_suffix('`'))
        .and_then(|rest| rest.split_once("::"));
    let Some((path, name)) = named else {
        return Some(format!("{witness} is not `path::test`"));
    };
    let Some(source) = read(path) else {
        return Some(format!("{path} is missing"));
    };
    let lines: Vec<_> = source.lines().map(str::trim).collect();
    let declaration = format!("fn {name}(");
    let Some(at) = lines.iter().position(|line| line.starts_with(&declaration)) else {
        return Some(format!("{name} is missing from {path}"));
    };
    let attributes: Vec<_> = lines[..at]
        .iter()
        .rev()
        .take_while(|line| line.starts_with("#[") || line.starts_with("//"))
        .collect();
    if !attributes.contains(&&"#[test]") {
        return Some(format!("{name} is not a test"));
    }
    attributes
        .iter()
        .any(|line| line.starts_with("#[ignore"))
        .then(|| format!("{name} is ignored"))
}

#[test]
fn every_claim_names_live_witnesses_and_its_gap() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &str| fs::read_to_string(root.join(path)).ok();
    let register = read("specs/plans/assurance.md").expect("the assurance register");
    let found = problems(&register, read);
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_missing_ignored_or_unexplained_witness_is_reported() {
    let source = "#[test]\nfn live() {}\n\
                  #[test]\n#[ignore = \"slow\"]\nfn skipped() {}\n\
                  fn helper() {}\n";
    let read = |path: &str| (path == "t.rs").then(|| source.to_owned());
    let good = "\n## Claims\n\n### A\n\n- **Boundary:** b\n- **Accepts:** `t.rs::live`\n\
                - **Refuses:** `t.rs::live`\n- **Level:** `native`\n- **Missing:** m\n";
    assert_eq!(problems(good, read), [""; 0]);
    for (from, to, wanted) in [
        (
            "Accepts:** `t.rs::live`",
            "Accepts:** `t.rs::gone`",
            "A: gone is missing from t.rs",
        ),
        (
            "Refuses:** `t.rs::live`",
            "Refuses:** `t.rs::skipped`",
            "A: skipped is ignored",
        ),
        (
            "Refuses:** `t.rs::live`",
            "Refuses:** `t.rs::helper`",
            "A: helper is not a test",
        ),
        (
            "Refuses:** `t.rs::live`",
            "Refuses:** `u.rs::live`",
            "A: u.rs is missing",
        ),
        (
            "Refuses:** `t.rs::live`",
            "Refuses:** soon",
            "A: soon is not `path::test`",
        ),
        ("`native`", "`certified`", "A: unknown level `certified`"),
        ("- **Missing:** m\n", "", "A: needs one Missing"),
        ("Boundary:** b", "Boundary:**  ", "A: empty Boundary"),
        ("### A", "A", "no claims"),
    ] {
        assert_eq!(problems(&good.replace(from, to), read), [wanted]);
    }
}
