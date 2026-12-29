//! Shared semantic styling for terminal diagnostics.

use std::{env, fmt};

use clap::builder::styling::{AnsiColor, Style};

#[derive(Clone, Copy)]
pub(crate) enum Status {
    Pass,
    Fail,
    Skip,
    Info,
}

#[derive(Clone, Copy)]
pub(crate) struct Palette(bool);

impl Palette {
    pub(crate) fn terminal(is_terminal: bool) -> Self {
        Self::select(is_terminal, env::var_os("NO_COLOR").as_deref())
    }

    fn select(is_terminal: bool, no_color: Option<&std::ffi::OsStr>) -> Self {
        Self(is_terminal && no_color.is_none_or(|value| value.is_empty()))
    }

    pub(crate) fn label(self, status: Status) -> impl fmt::Display {
        let (text, color) = match status {
            Status::Pass => ("PASS", AnsiColor::Green),
            Status::Fail => ("FAIL", AnsiColor::Red),
            Status::Skip => ("SKIP", AnsiColor::Yellow),
            Status::Info => ("INFO", AnsiColor::Cyan),
        };
        let style = if self.0 {
            color.on_default()
        } else {
            Style::new()
        };
        Label { text, style }
    }
}

struct Label {
    text: &'static str,
    style: Style,
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}{}",
            self.style,
            self.text,
            self.style.render_reset()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Palette, Status};
    use std::ffi::OsStr;

    #[test]
    fn labels_use_color_only_on_enabled_terminals() {
        for (status, text) in [
            (Status::Pass, "PASS"),
            (Status::Fail, "FAIL"),
            (Status::Skip, "SKIP"),
            (Status::Info, "INFO"),
        ] {
            assert_eq!(Palette::select(false, None).label(status).to_string(), text);
            assert_eq!(
                Palette::select(true, Some(OsStr::new("1")))
                    .label(status)
                    .to_string(),
                text
            );
            for no_color in [None, Some(OsStr::new(""))] {
                let styled = Palette::select(true, no_color).label(status).to_string();
                assert!(
                    styled.starts_with('\x1b')
                        && styled.contains(text)
                        && styled.ends_with("\x1b[0m")
                );
            }
        }
    }
}
