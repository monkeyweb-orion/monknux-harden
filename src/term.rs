//! Terminal colors, with the same policy as `monknuxctl`.

use std::env;
use std::io::{self, IsTerminal};

pub const RED: &str = "1;31";
pub const GREEN: &str = "32";
pub const YELLOW: &str = "33";
pub const BOLD: &str = "1";
pub const DIM: &str = "2";

/// Off in files and pipes, with `NO_COLOR` or `CLICOLOR=0`, and in terminals without colors.
pub fn colors_enabled() -> bool {
    let var = |name: &str| env::var_os(name).map(|v| v.to_string_lossy().into_owned());
    use_color(var, io::stdout().is_terminal())
}

fn use_color(var: impl Fn(&str) -> Option<String>, is_tty: bool) -> bool {
    if var("NO_COLOR").is_some()
        || var("CLICOLOR").as_deref() == Some("0")
        || var("TERM").as_deref() == Some("dumb")
    {
        return false;
    }
    is_tty || var("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0")
}

pub fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// File names come from the server: control characters must not reach the terminal.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled(vars: &[(&str, &str)], is_tty: bool) -> bool {
        let var = |name: &str| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        };
        use_color(var, is_tty)
    }

    #[test]
    fn colors_follow_the_terminal_and_the_environment() {
        assert!(enabled(&[("TERM", "xterm")], true));
        assert!(!enabled(&[("TERM", "xterm")], false));
        assert!(!enabled(&[("TERM", "dumb")], true));
        assert!(!enabled(&[("CLICOLOR", "0")], true));
        assert!(enabled(&[("CLICOLOR_FORCE", "1")], false));
        assert!(!enabled(&[("CLICOLOR_FORCE", "0")], false));
        assert!(!enabled(
            &[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1")],
            true
        ));
    }
}
