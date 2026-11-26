//! Absolute-program / argv-only process grammar (no shell, no cmd/bat).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgvError {
    RelativeProgram,
    ProgramNotAllowlisted,
    ShellProgram,
    BatchScript,
    NulByte,
    ShellMetacharacter,
    OptionInjection,
    Newline,
    EmptyArgument,
}

pub type ArgvCheck = Result<(), ArgvError>;

const SHELL_NAMES: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "command.com",
];

const METACHARS: &[char] = &[
    '|', '&', ';', '`', '$', '>', '<', '(', ')', '\n', '\r', '*', '?',
];

fn basename_lower(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Independent argv grammar check. `allowlist` holds absolute, hashed program
/// paths; every argument is an opaque argv entry validated before spawn.
pub fn validate_argv(program: &str, args: &[&str], allowlist: &[&str]) -> ArgvCheck {
    if program.as_bytes().contains(&0) || args.iter().any(|a| a.as_bytes().contains(&0)) {
        return Err(ArgvError::NulByte);
    }
    if !(program.starts_with('/')
        || (program.as_bytes().len() >= 2 && program.as_bytes()[1] == b':'))
    {
        return Err(ArgvError::RelativeProgram);
    }
    let base = basename_lower(program);
    if SHELL_NAMES.contains(&base.as_str()) {
        return Err(ArgvError::ShellProgram);
    }
    if base.ends_with(".bat") || base.ends_with(".cmd") {
        return Err(ArgvError::BatchScript);
    }
    if !allowlist.iter().any(|p| *p == program) {
        return Err(ArgvError::ProgramNotAllowlisted);
    }
    for arg in args {
        if arg.is_empty() {
            return Err(ArgvError::EmptyArgument);
        }
        if arg.contains('\n') || arg.contains('\r') {
            return Err(ArgvError::Newline);
        }
        if arg.starts_with('-') {
            return Err(ArgvError::OptionInjection);
        }
        if arg.chars().any(|c| METACHARS.contains(&c)) {
            return Err(ArgvError::ShellMetacharacter);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = "C:\\tools\\runner.exe";
    const ALLOW: &[&str] = &[PROGRAM, "C:\\tools\\other.exe"];

    #[test]
    fn absolute_allowlisted_program_with_plain_args_accepted() {
        assert_eq!(validate_argv(PROGRAM, &["path", "value"], ALLOW), Ok(()));
        assert_eq!(validate_argv(PROGRAM, &[], ALLOW), Ok(()));
    }

    #[test]
    fn relative_program_refused() {
        assert_eq!(
            validate_argv("runner.exe", &[], ALLOW),
            Err(ArgvError::RelativeProgram)
        );
        assert_eq!(
            validate_argv("./runner", &[], ALLOW),
            Err(ArgvError::RelativeProgram)
        );
        assert_eq!(
            validate_argv("tools/runner.exe", &[], ALLOW),
            Err(ArgvError::RelativeProgram)
        );
    }

    #[test]
    fn non_allowlisted_program_refused() {
        assert_eq!(
            validate_argv("C:\\other\\evil.exe", &[], ALLOW),
            Err(ArgvError::ProgramNotAllowlisted)
        );
    }

    #[test]
    fn shell_programs_refused_even_if_allowlisted() {
        let wide = [
            PROGRAM,
            "C:\\Windows\\System32\\cmd.exe",
            "C:\\usr\\bin\\sh",
            "/bin/bash",
        ];
        assert_eq!(
            validate_argv("C:\\Windows\\System32\\cmd.exe", &[], &wide),
            Err(ArgvError::ShellProgram)
        );
        assert_eq!(
            validate_argv("C:\\usr\\bin\\sh", &[], &wide),
            Err(ArgvError::ShellProgram)
        );
        assert_eq!(
            validate_argv("/bin/bash", &[], &wide),
            Err(ArgvError::ShellProgram)
        );
    }

    #[test]
    fn batch_and_cmd_scripts_refused() {
        let wide = [PROGRAM, "C:\\tmp\\run.bat", "C:\\tmp\\run.cmd"];
        assert_eq!(
            validate_argv("C:\\tmp\\run.bat", &[], &wide),
            Err(ArgvError::BatchScript)
        );
        assert_eq!(
            validate_argv("C:\\tmp\\run.cmd", &[], &wide),
            Err(ArgvError::BatchScript)
        );
    }

    #[test]
    fn shell_metacharacters_in_args_refused() {
        for bad in [
            "a|b", "a&b", "a;b", "a`b", "$HOME", "a>b", "a<b", "a(b", "a*b", "a?b",
        ] {
            assert_eq!(
                validate_argv(PROGRAM, &[bad], ALLOW),
                Err(ArgvError::ShellMetacharacter),
                "arg: {bad}"
            );
        }
    }

    #[test]
    fn option_injection_and_newlines_refused() {
        assert_eq!(
            validate_argv(PROGRAM, &["-rf"], ALLOW),
            Err(ArgvError::OptionInjection)
        );
        assert_eq!(
            validate_argv(PROGRAM, &["--flag"], ALLOW),
            Err(ArgvError::OptionInjection)
        );
        assert_eq!(
            validate_argv(PROGRAM, &["a\nb"], ALLOW),
            Err(ArgvError::Newline)
        );
        assert_eq!(
            validate_argv(PROGRAM, &["a\rb"], ALLOW),
            Err(ArgvError::Newline)
        );
    }

    #[test]
    fn nul_bytes_refused() {
        assert_eq!(
            validate_argv("C:\\x\0.exe", &[], ALLOW),
            Err(ArgvError::NulByte)
        );
        assert_eq!(
            validate_argv(PROGRAM, &["a\0b"], ALLOW),
            Err(ArgvError::NulByte)
        );
    }

    #[test]
    fn empty_args_refused() {
        assert_eq!(
            validate_argv(PROGRAM, &[""], ALLOW),
            Err(ArgvError::EmptyArgument)
        );
    }

    #[test]
    fn no_grammar_path_selects_a_shell() {
        // Even a nominal `sh -c` pattern cannot reach the argv validator: the
        // program is refused before arguments are considered.
        assert_eq!(
            validate_argv(
                "C:\\Windows\\System32\\cmd.exe",
                &["/c", "whoami"],
                &[PROGRAM]
            ),
            Err(ArgvError::ShellProgram)
        );
    }
}
