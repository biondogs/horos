//! Shell integration (spec 8.3 note): bash starts with `--rcfile <state>/bashrc`, zsh with `ZDOTDIR=<state>/zsh`.
//! Both shims source the user's own startup files, then emit OSC 133 A/B/C/D;exit. Any other shell, an argv with
//! arguments, or `shell_integration: false` gets a raw PTY, where `pty.run` is unsupported.

use crate::digest;
use crate::host;
use crate::state::Daemon;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const BASHRC: &str = include_str!("shims/bashrc");
const ZSH: [(&str, &str); 4] = [
    (".zshenv", include_str!("shims/zshenv")),
    (".zprofile", include_str!("shims/zprofile")),
    (".zshrc", include_str!("shims/zshrc")),
    (".zlogin", include_str!("shims/zlogin")),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Integration {
    Bash,
    Zsh,
    Raw,
}

impl Integration {
    pub fn name(self) -> &'static str {
        match self {
            Integration::Bash => "bash",
            Integration::Zsh => "zsh",
            Integration::Raw => "none",
        }
    }
}

pub struct Launch {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub integration: Integration,
}

/// `argv: None` is the login shell (`$SHELL`); integration applies to it or to a bare `[bash]` / `[zsh]`.
pub fn launch(argv: Option<Vec<String>>, enabled: bool, daemon: &Daemon) -> io::Result<Launch> {
    let login = argv.is_none();
    let argv = argv.unwrap_or_else(|| vec![daemon.host.shell.clone()]);
    let integration = match (enabled, argv.as_slice()) {
        (true, [shell]) => match Path::new(shell).file_name().and_then(|n| n.to_str()) {
            Some("bash") => Integration::Bash,
            Some("zsh") => Integration::Zsh,
            _ => Integration::Raw,
        },
        _ => Integration::Raw,
    };
    let shell = argv[0].clone();
    let state = &daemon.state_dir;
    Ok(match integration {
        Integration::Bash => {
            let rc = state.join("bashrc");
            install(&rc, BASHRC)?;
            let env = if login { vec![("HOROS_PTY_LOGIN".into(), "1".into())] } else { vec![] };
            let argv = vec![shell, "--rcfile".into(), rc.to_string_lossy().into_owned(), "-i".into()];
            Launch { argv, env, integration }
        }
        Integration::Zsh => {
            let dir = state.join("zsh");
            host::private_dir(&dir, daemon.host.uid)?;
            for (name, body) in ZSH {
                install(&dir.join(name), body)?;
            }
            let mode = if login { "-l" } else { "-i" };
            Launch { argv: vec![shell, mode.into()], env: vec![("ZDOTDIR".into(), dir.to_string_lossy().into_owned())], integration }
        }
        Integration::Raw if login => Launch { argv: vec![shell, "-l".into()], env: vec![], integration },
        Integration::Raw => Launch { argv, env: vec![], integration },
    })
}

/// Rewrites a shim only when it differs, by atomic rename, so a shell starting meanwhile never reads half a file.
fn install(path: &Path, body: &str) -> io::Result<()> {
    if fs::read(path).is_ok_and(|b| b == body.as_bytes()) {
        return Ok(());
    }
    let tmp = path.with_extension(format!("{}.tmp", digest::random_token()?));
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?.write_all(body.as_bytes())?;
    fs::rename(&tmp, path)
}
