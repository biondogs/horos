//! Service-manager seam (spec 7.1 step 5, 7.3): real systemd (a user unit, or a system unit through `sudo -n`) or the
//! `HOROS_AGENTD_SERVICE_MANAGER=stub:<dir>` stand-in the sshd fixture tests use because containers have no systemd.
//! Every external command is a fixed argv; unit bytes reach `sudo tee` on stdin.

use crate::host::Host;
use crate::runner::{self, Limits};
use crate::{probe, selftest};
use clap::ValueEnum;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use std::fs::{self, File};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SEAM: &str = "HOROS_AGENTD_SERVICE_MANAGER";
const CMD_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum UnitChoice {
    Auto,
    User,
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    User,
    System,
}

impl UnitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            UnitKind::User => "user",
            UnitKind::System => "system",
        }
    }
}

pub struct Unit {
    pub kind: UnitKind,
    pub name: String,
    pub path: PathBuf,
}

pub enum Manager {
    Systemd,
    Stub(PathBuf),
}

fn exec(argv: &[&str], stdin: Option<Vec<u8>>, runtime_dir: Option<&Path>) -> Result<(), String> {
    let (program, args) = argv.split_first().expect("argv is never empty");
    let path = probe::which(program).ok_or_else(|| format!("{program} not found on PATH"))?;
    let mut cmd = Command::new(path);
    cmd.args(args);
    if let Some(dir) = runtime_dir {
        cmd.env("XDG_RUNTIME_DIR", dir);
    }
    let limits = Limits { timeout: CMD_TIMEOUT, max_output: 4096, spool: None };
    let out = runner::run(cmd, stdin, &limits).map_err(|e| format!("`{}`: {e}", argv.join(" ")))?;
    if out.exit_code() == Some(0) {
        return Ok(());
    }
    let how = out.exit_code().map_or_else(|| "killed or timed out".to_string(), |c| format!("exit {c}"));
    Err(format!("`{}` failed ({how}): {}", argv.join(" "), String::from_utf8_lossy(&out.stderr.head).trim()))
}

fn runtime_dir(host: &Host) -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| format!("/run/user/{}", host.uid).into(), PathBuf::from)
}

fn systemctl(kind: UnitKind, host: &Host, args: &[&str]) -> Result<(), String> {
    let (mut argv, runtime) = match kind {
        UnitKind::User => (vec!["systemctl", "--user"], Some(runtime_dir(host))),
        UnitKind::System => (vec!["sudo", "-n", "systemctl"], None),
    };
    argv.extend_from_slice(args);
    exec(&argv, None, runtime.as_deref())
}

fn linger_on(host: &Host) -> bool {
    Path::new("/var/lib/systemd/linger").join(&host.user).exists()
}

fn enable_linger(host: &Host) -> bool {
    exec(&["loginctl", "enable-linger", &host.user], None, None).is_ok()
}

/// The unit file for `bin` (an absolute path without spaces or quoting characters, checked by the caller).
pub fn render(kind: UnitKind, bin: &Path, host: &Host, runtime: Option<&Path>) -> String {
    let mut unit = String::from("[Unit]\nDescription=Horos remote agent daemon (R2-01)\n\n[Service]\n");
    if kind == UnitKind::System {
        unit.push_str(&format!("User={}\n", host.user));
        if let Some(dir) = runtime {
            unit.push_str(&format!("Environment=XDG_RUNTIME_DIR={}\n", dir.display()));
        }
    }
    unit.push_str(&format!("ExecStart={} run\nRestart=on-failure\nRestartSec=5\n\n[Install]\n", bin.display()));
    unit.push_str(match kind {
        UnitKind::User => "WantedBy=default.target\n",
        UnitKind::System => "WantedBy=multi-user.target\n",
    });
    unit
}

impl Manager {
    pub fn from_env() -> Result<Manager, String> {
        match std::env::var(SEAM) {
            Err(_) => Ok(Manager::Systemd),
            Ok(v) => match v.strip_prefix("stub:") {
                Some(dir) if dir.starts_with('/') => Ok(Manager::Stub(dir.into())),
                _ => Err(format!("{SEAM} must be stub:<absolute dir>, got {v:?}")),
            },
        }
    }

    pub fn unit(&self, kind: UnitKind, host: &Host) -> Unit {
        let name = match kind {
            UnitKind::User => "horos-agentd.service".to_string(),
            UnitKind::System => format!("horos-agentd-{}.service", host.user),
        };
        let path = match (self, kind) {
            (Manager::Stub(dir), kind) => dir.join(kind.as_str()).join(&name),
            (Manager::Systemd, UnitKind::User) => host.home.join(".config/systemd/user").join(&name),
            (Manager::Systemd, UnitKind::System) => Path::new("/etc/systemd/system").join(&name),
        };
        Unit { kind, name, path }
    }

    /// `auto`: a user unit when linger is on or can be enabled without a password, else a system unit when
    /// `sudo -n` works, else an error. The stub always takes a user unit; tests ask for `system` by name.
    pub fn choose(&self, choice: UnitChoice, host: &Host) -> Result<UnitKind, String> {
        match (choice, self) {
            (UnitChoice::User, _) | (UnitChoice::Auto, Manager::Stub(_)) => Ok(UnitKind::User),
            (UnitChoice::System, _) => Ok(UnitKind::System),
            (UnitChoice::Auto, Manager::Systemd) if linger_on(host) || enable_linger(host) => Ok(UnitKind::User),
            (UnitChoice::Auto, Manager::Systemd) if selftest::sudo_n() == Some(true) => Ok(UnitKind::System),
            (UnitChoice::Auto, Manager::Systemd) => Err("needs linger or passwordless sudo".into()),
        }
    }

    pub fn write_unit(&self, unit: &Unit, content: &str) -> Result<(), String> {
        match (self, unit.kind) {
            (Manager::Systemd, UnitKind::System) => {
                let path = unit.path.to_string_lossy();
                exec(&["sudo", "-n", "tee", &path], Some(content.as_bytes().to_vec()), None)
            }
            _ => {
                let dir = unit.path.parent().expect("unit paths have a parent");
                fs::create_dir_all(dir).and_then(|()| fs::write(&unit.path, content)).map_err(|e| format!("{}: {e}", unit.path.display()))
            }
        }
    }

    /// Reload, enable and (re)start, so an upgrade's new `ExecStart` takes effect on a unit that is already running.
    pub fn activate(&self, unit: &Unit, host: &Host, bin: &Path) -> Result<(), String> {
        match self {
            Manager::Stub(dir) => stop_stub(dir, host).and_then(|()| start_stub(dir, host, bin)),
            Manager::Systemd => systemctl(unit.kind, host, &["daemon-reload"])
                .and_then(|()| systemctl(unit.kind, host, &["enable", &unit.name]))
                .and_then(|()| systemctl(unit.kind, host, &["restart", &unit.name])),
        }
    }

    /// Stops the service; `disable` also removes its enable link (skipped while other hosts share a user unit).
    pub fn deactivate(&self, unit: &Unit, host: &Host, disable: bool) -> Result<(), String> {
        match self {
            Manager::Stub(dir) => stop_stub(dir, host),
            Manager::Systemd if disable => systemctl(unit.kind, host, &["disable", "--now", &unit.name]),
            Manager::Systemd => systemctl(unit.kind, host, &["stop", &unit.name]),
        }
    }

    pub fn remove_unit(&self, unit: &Unit, host: &Host) -> Result<(), String> {
        match (self, unit.kind) {
            (Manager::Systemd, UnitKind::System) => {
                let path = unit.path.to_string_lossy();
                exec(&["sudo", "-n", "rm", "-f", "--", &path], None, None)?;
            }
            _ => fs::remove_file(&unit.path).map_err(|e| format!("{}: {e}", unit.path.display()))?,
        }
        match self {
            Manager::Stub(_) => Ok(()),
            Manager::Systemd => systemctl(unit.kind, host, &["daemon-reload"]),
        }
    }
}

fn stub_files(dir: &Path, host: &Host) -> (PathBuf, PathBuf) {
    (dir.join(format!("{}.pid", host.hostname)), dir.join(format!("{}.log", host.hostname)))
}

fn start_stub(dir: &Path, host: &Host, bin: &Path) -> Result<(), String> {
    let (pid_file, log_file) = stub_files(dir, host);
    let io = |e: std::io::Error| format!("{}: {e}", dir.display());
    fs::create_dir_all(dir).map_err(io)?;
    let log = File::create(log_file).map_err(io)?;
    let child = Command::new(bin)
        .arg("run")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(io)?)
        .stderr(log)
        .spawn()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    fs::write(pid_file, child.id().to_string()).map_err(io)
}

fn stop_stub(dir: &Path, host: &Host) -> Result<(), String> {
    let (pid_file, log_file) = stub_files(dir, host);
    let Ok(text) = fs::read_to_string(&pid_file) else { return Ok(()) };
    let pid = Pid::from_raw(text.trim().parse::<i32>().map_err(|e| format!("{}: {e}", pid_file.display()))?);
    if kill(pid, Signal::SIGTERM).is_ok() {
        let deadline = Instant::now() + STOP_DEADLINE;
        while kill(pid, None).is_ok() {
            if Instant::now() > deadline {
                return Err(format!("stub daemon {pid} did not stop within {}s", STOP_DEADLINE.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    [pid_file, log_file].iter().try_for_each(|f| fs::remove_file(f).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) })).map_err(|e| e.to_string())
}
