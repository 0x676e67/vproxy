//! Reviewable per-user systemd unit; rendering never contacts the service manager.
//!
//! The unit must run as the account that prepared the node and owns its private
//! files. It neither changes identity nor supplies privileges. `Type=exec` only
//! confirms process execution: HTTPS readiness still requires a separate check.

use std::{io, path::Path};

use super::plan::{checked_executable, command};

/// Render direct preflight and server invocations for a Linux user service.
///
/// The executable must be an absolute UTF-8 path; all values must be free of
/// control characters. Arguments remain separate, including empty values, and
/// are never interpreted by a shell. The caller must restrict use to Linux and
/// validate that the current account can access the plan's local inputs.
pub(super) fn render(
    executable: &Path,
    check_arguments: &[String],
    serve_arguments: &[String],
) -> io::Result<String> {
    let executable = checked_executable(executable, check_arguments, serve_arguments)?;
    let check = command(executable, check_arguments, quote);
    let serve = command(executable, serve_arguments, quote);
    // Disable systemd environment expansion for literal dollars, including argv[0].
    // https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#Command%20Lines
    Ok(format!(
        "[Unit]\n\
         Description=Vproxy node management\n\
         \n\
         [Service]\n\
         Type=exec\n\
         WorkingDirectory=/\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         ExecStartPre=:{check}\n\
         ExecStart=:{serve}\n\
         Restart=on-failure\n\
         RestartSec=3s\n\
         TimeoutStopSec=60s\n\
         KillMode=control-group\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

/// The ':' prefix leaves dollars literal, but percent specifiers still expand.
/// Escape systemd's quotes, backslashes and specifiers, not shell metacharacters.
/// <https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#Command%20Lines>
fn quote(value: &str) -> String {
    let mut quoted = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' | '"' => quoted.push('\\'),
            '%' => quoted.push(character),
            _ => {}
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_expansion_markers_and_metacharacters_without_a_shell() -> io::Result<()> {
        let check = ["manage", "setup", "check", "--input", ""].map(String::from);
        let serve = [
            "manage",
            "serve",
            "--name",
            r#"路径 O'Brien \ \" %% %n $USER ${HOME}; /bin/false #"#,
            ";",
        ]
        .map(String::from);
        let path = Path::new("/opt/Program files/工具 %x $ENV/vproxy");
        let unit = render(path, &check, &serve)?;
        let quoted_executable = r#""/opt/Program files/工具 %%x $ENV/vproxy""#;
        assert!(unit.contains(&format!(
            "ExecStartPre=:{quoted_executable} \"manage\" \"setup\" \"check\" \"--input\" \"\"\n"
        )));
        assert!(unit.contains(&format!(
            "ExecStart=:{quoted_executable} {}\n",
            r#""manage" "serve" "--name" "路径 O'Brien \\ \\\" %%%% %%n $USER ${HOME}; /bin/false #" ";""#,
        )));
        Ok(())
    }
}
