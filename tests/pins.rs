//! `tools/pins.txt` is the one place a version is pinned with a digest.

use std::collections::HashSet;
use std::path::Path;

#[test]
fn digests_are_pinned_only_in_the_pin_file() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pins = std::fs::read_to_string(root.join("tools/pins.txt")).unwrap();
    let mut names = HashSet::new();
    for line in pins.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split(' ').collect();
        assert!(fields.len() >= 3 && fields[2].contains(':'), "{line}");
        assert!(names.insert(fields[0]), "{} is pinned twice", fields[0]);
    }
    let mut pending: Vec<_> = [".github", "tools", "examples", "proofs"]
        .map(|dir| root.join(dir))
        .into();
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let extension = path.extension().and_then(|e| e.to_str());
        if !matches!(extension, Some("sh" | "py" | "yml" | "nix")) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let literal = text
            .split(|c: char| !c.is_ascii_hexdigit())
            .find(|word| word.len() == 64);
        assert_eq!(
            literal, None,
            "move this digest to tools/pins.txt: {path:?}"
        );
    }
}
