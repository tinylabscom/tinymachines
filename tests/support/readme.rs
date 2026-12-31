//! The commands README.md tells a reader to run, so that scenarios run its own
//! text and a command without one fails the tests.

/// Commands no scenario runs, and why.
const NOT_RUN: [&str; 3] = [
    // Installs system packages on the host.
    "brew install dtc e2fsprogs openssl@3",
    // These run the scenarios themselves.
    "just bdd",
    "just release-check",
];

pub struct Block {
    pub language: String,
    pub text: String,
}

impl Block {
    /// Its command lines, continuations joined and trailing comments dropped.
    fn commands(&self) -> Vec<String> {
        let (mut commands, mut joined) = (Vec::new(), String::new());
        for line in self.text.lines() {
            let line = line.split(" # ").next().unwrap_or_default().trim();
            if let Some(start) = line.strip_suffix('\\') {
                joined.push_str(start);
            } else {
                joined.push_str(line);
                if !joined.is_empty() && !joined.starts_with('#') {
                    commands.push(joined.clone());
                }
                joined.clear();
            }
        }
        commands
    }
}

pub struct Readme {
    pub blocks: Vec<Block>,
    /// `just` commands named in prose and tables.
    named: Vec<String>,
}

impl Readme {
    pub fn parse(text: &str) -> Self {
        let (mut blocks, mut named) = (Vec::new(), Vec::new());
        let mut open: Option<Block> = None;
        for line in text.lines() {
            if let Some(fence) = line.trim_start().strip_prefix("```") {
                match open.take() {
                    Some(block) => blocks.push(block),
                    None => {
                        open = Some(Block {
                            language: fence.into(),
                            text: String::new(),
                        });
                    }
                }
            } else if let Some(block) = &mut open {
                block.text.push_str(line);
                block.text.push('\n');
            } else {
                // Every other part between backticks is a code span.
                for span in line.split('`').skip(1).step_by(2) {
                    if span == "just" || span.starts_with("just ") {
                        // `just run [FOLDER]` is `just run`.
                        named.push(span.split(" [").next().unwrap_or(span).into());
                    }
                }
            }
        }
        Self { blocks, named }
    }

    fn lines(&self) -> impl Iterator<Item = String> {
        self.blocks
            .iter()
            .filter(|block| block.language == "sh")
            .flat_map(Block::commands)
    }

    /// The commands that are `selector`, or else those that contain it.
    pub fn select(&self, selector: &str) -> Vec<String> {
        let all: std::collections::BTreeSet<String> =
            self.lines().chain(self.named.clone()).collect();
        if all.contains(selector) {
            return vec![selector.into()];
        }
        self.lines()
            .filter(|line| line.contains(selector))
            .collect()
    }

    /// The `sh` blocks that hold `selector`.
    pub fn blocks_with(&self, selector: &str) -> Vec<&Block> {
        self.blocks
            .iter()
            .filter(|block| block.language == "sh" && block.text.contains(selector))
            .collect()
    }

    /// Commands that none of these line and block selectors run.
    pub fn unrun(&self, lines: &[String], blocks: &[String]) -> Vec<String> {
        let mut run: Vec<String> = lines.iter().flat_map(|line| self.select(line)).collect();
        for selector in blocks {
            run.extend(
                self.blocks_with(selector)
                    .iter()
                    .flat_map(|block| block.commands()),
            );
        }
        let mut unrun: Vec<String> = self
            .lines()
            .chain(self.named.clone())
            .filter(|command| !run.contains(command) && !NOT_RUN.contains(&command.as_str()))
            .collect();
        unrun.sort();
        unrun.dedup();
        unrun
    }
}

#[test]
fn a_command_without_a_step_is_reported() {
    let readme = Readme::parse(
        "Run `just a` or `just b [X]`.\n```sh\none \\\n  two # why\n# note\nthree\n```\n\
         ```toml\nfour\n```\n",
    );
    assert_eq!(
        readme.unrun(&["just a".into()], &[]),
        ["just b", "one two", "three"]
    );
    assert!(
        readme
            .unrun(&["just a".into(), "just b".into()], &["three".into()])
            .is_empty()
    );
}
