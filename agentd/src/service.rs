//! Service-manager seam (spec 7.1 step 5, 7.3): real systemd (a user unit, or a system unit through `sudo -n`) or the
//! `HOROS_AGENTD_SERVICE_MANAGER=stub:<dir>` stand-in the sshd fixture tests use because containers have no systemd.
//! Every external command is a fixed argv; unit bytes reach `sudo tee` on stdin.

use crate::background;
use crate::host::Host;
use crate::runner::{self, Limits};
use crate::{probe, selftest};
use clap::ValueEnum;
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use std::fs::{self, File};
use std::io::ErrorKind;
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
    Background,
}

/// How this host runs the daemon: under one of systemd's managers, or started by the bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    User,
    System,
    Background,
}

impl UnitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            UnitKind::User => "user",
            UnitKind::System => "system",
            UnitKind::Background => "background",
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
    output(argv, stdin, runtime_dir).map(drop)
}

fn output(argv: &[&str], stdin: Option<Vec<u8>>, runtime_dir: Option<&Path>) -> Result<Vec<u8>, String> {
    let (program, args) = argv.split_first().expect("argv is never empty");
    let path = probe::which(program).ok_or_else(|| format!("{program} not found on PATH"))?;
    let mut cmd = Command::new(path);
    cmd.args(args);
    if let Some(dir) = runtime_dir {
        cmd.env("XDG_RUNTIME_DIR", dir);
    }
    let limits = Limits { timeout: CMD_TIMEOUT, max_output: 64 * 1024, spool: None };
    let out = runner::run(cmd, stdin, &limits).map_err(|e| format!("`{}`: {e}", argv.join(" ")))?;
    if out.exit_code() == Some(0) {
        let whole = !out.stdout.truncated();
        return whole.then_some(out.stdout.head).ok_or_else(|| format!("`{}` printed too much", argv.join(" ")));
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
    let (mut argv, runtime) = if kind == UnitKind::System {
        (vec!["sudo", "-n", "systemctl"], None)
    } else {
        (vec!["systemctl", "--user"], Some(runtime_dir(host)))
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
    unit.push_str(if kind == UnitKind::System { "WantedBy=multi-user.target\n" } else { "WantedBy=default.target\n" });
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

    /// The unit of a systemd way of running; background mode has none.
    pub fn unit(&self, kind: UnitKind, host: &Host) -> Option<Unit> {
        let (name, real_dir) = match kind {
            UnitKind::User => ("horos-agentd.service".to_string(), host.home.join(".config/systemd/user")),
            UnitKind::System => (format!("horos-agentd-{}.service", host.user), "/etc/systemd/system".into()),
            UnitKind::Background => return None,
        };
        let dir = match self {
            Manager::Stub(dir) => dir.join(kind.as_str()),
            Manager::Systemd => real_dir,
        };
        Some(Unit { kind, path: dir.join(&name), name })
    }

    /// The way a 0.1.0 install, which wrote no `mode`, runs here. The system unit is this machine's own; a user unit may
    /// be another host's on a shared home, so it counts only without one.
    pub fn installed(&self, host: &Host) -> Option<UnitKind> {
        [UnitKind::System, UnitKind::User].into_iter().find(|k| self.unit(*k, host).is_some_and(|u| u.path.exists()))
    }

    /// Whether `auto` may try `kind` here: a user unit needs linger, turned on now if that takes no password; a system unit
    /// needs `sudo -n`. True: this call turned linger on. The stub reads both from flag files in its directory.
    pub fn prepare(&self, kind: UnitKind, host: &Host) -> Result<bool, String> {
        match (self, kind) {
            (_, UnitKind::Background) => Ok(false),
            (Manager::Stub(dir), _) if dir.join(format!("no-{}", kind.as_str())).exists() => Err("the stub says no".into()),
            (Manager::Stub(dir), _) => Ok(kind == UnitKind::User && dir.join("linger-off").exists()),
            (Manager::Systemd, UnitKind::User) if linger_on(host) => Ok(false),
            (Manager::Systemd, UnitKind::User) if enable_linger(host) => Ok(true),
            (Manager::Systemd, UnitKind::User) => Err("linger is off and could not be turned on".into()),
            (Manager::Systemd, UnitKind::System) if selftest::sudo_n() == Some(true) => Ok(false),
            (Manager::Systemd, UnitKind::System) => Err("sudo is missing or asks for a password".into()),
        }
    }

    /// The unit file's bytes; `None` when there is no file. Sudo reads a system unit that only root may read.
    pub fn read_unit(&self, unit: &Unit) -> Result<Option<Vec<u8>>, String> {
        match (fs::read(&unit.path), self, unit.kind) {
            (Ok(bytes), ..) => Ok(Some(bytes)),
            (Err(e), ..) if e.kind() == ErrorKind::NotFound => Ok(None),
            (Err(e), Manager::Systemd, UnitKind::System) if e.kind() == ErrorKind::PermissionDenied => {
                output(&["sudo", "-n", "cat", "--", &unit.path.to_string_lossy()], None, None).map(Some)
            }
            (Err(e), ..) => Err(format!("{}: {e}", unit.path.display())),
        }
    }

    pub fn write_unit(&self, unit: &Unit, content: &[u8]) -> Result<(), String> {
        match (self, unit.kind) {
            (Manager::Systemd, UnitKind::System) => {
                let path = unit.path.to_string_lossy();
                exec(&["sudo", "-n", "tee", &path], Some(content.to_vec()), None)
            }
            _ => {
                let dir = unit.path.parent().expect("unit paths have a parent");
                fs::create_dir_all(dir).and_then(|()| fs::write(&unit.path, content)).map_err(|e| format!("{}: {e}", unit.path.display()))
            }
        }
    }

    /// On a shared home the user unit is one file for every node. Whether systemd skips it on this one: a condition, so it
    /// holds whatever version of the daemon the unit starts.
    pub fn is_skipped_here(&self, unit: &Unit, host: &Host) -> bool {
        skip_file(unit, host).exists()
    }

    pub fn skip_here(&self, unit: &Unit, host: &Host, skip: bool) -> Result<(), String> {
        if skip == self.is_skipped_here(unit, host) {
            return Ok(());
        }
        let file = skip_file(unit, host);
        let dir = file.parent().expect("it lies in the unit's drop-in directory");
        if skip {
            let text = format!("[Unit]\nConditionHost=!{}\n", host.hostname);
            fs::create_dir_all(dir).and_then(|()| fs::write(&file, text)).map_err(|e| format!("{}: {e}", file.display()))?;
        } else {
            fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let _ = fs::remove_dir(dir);
        }
        self.reload(unit, host).or_else(|e| {
            if skip && self.user_manager_runs(host) {
                return Err(e); // it would still start the unit
            }
            eprintln!("horos-agentd: {e}"); // the next user manager reads the file
            Ok(())
        })
    }

    /// Whether a user manager of this login runs here, whether or not it can be reached.
    pub fn user_manager_runs(&self, host: &Host) -> bool {
        match self {
            Manager::Stub(dir) => dir.join("no-bus").exists(),
            Manager::Systemd => background::any_process(host.uid, |line| {
                let args: Vec<&[u8]> = line.split(|b| *b == 0).collect();
                args[0].ends_with(b"systemd") && args.contains(&&b"--user"[..])
            }),
        }
    }

    fn reload(&self, unit: &Unit, host: &Host) -> Result<(), String> {
        match self {
            Manager::Stub(dir) if dir.join("no-bus").exists() => Err("stub: no-bus is set".into()),
            Manager::Stub(_) => Ok(()),
            Manager::Systemd => systemctl(unit.kind, host, &["daemon-reload"]),
        }
    }

    /// Reload, enable and (re)start, so an upgrade's new `ExecStart` takes effect on a unit that is already running.
    pub fn activate(&self, unit: &Unit, host: &Host, bin: &Path) -> Result<(), String> {
        match self {
            Manager::Stub(dir) if dir.join(format!("fail-{}", unit.kind.as_str())).exists() => {
                Err(format!("stub: fail-{} is set", unit.kind.as_str()))
            }
            Manager::Stub(dir) => stop_stub(dir, host).and_then(|()| start_stub(dir, host, bin)),
            Manager::Systemd => systemctl(unit.kind, host, &["daemon-reload"])
                .and_then(|()| systemctl(unit.kind, host, &["enable", &unit.name]))
                .and_then(|()| systemctl(unit.kind, host, &["restart", &unit.name])),
        }
    }

    /// Stops the service; `disable` also removes its enable link (skipped while other hosts share a user unit).
    pub fn deactivate(&self, unit: &Unit, host: &Host, disable: bool) -> Result<(), String> {
        match self {
            Manager::Stub(dir) if ["fail-stop", "no-bus"].iter().any(|f| dir.join(f).exists()) => Err("stub: it cannot be stopped".into()),
            Manager::Stub(dir) => stop_stub(dir, host),
            Manager::Systemd if disable => systemctl(unit.kind, host, &["disable", "--now", &unit.name]),
            Manager::Systemd => systemctl(unit.kind, host, &["stop", &unit.name]),
        }
    }

    pub fn remove_unit(&self, unit: &Unit, host: &Host) -> Result<(), String> {
        for skip in fs::read_dir(drop_ins(unit)).into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(SKIP_PREFIX)) {
            fs::remove_file(skip.path()).map_err(|e| format!("{}: {e}", skip.path().display()))?;
        }
        let _ = fs::remove_dir(drop_ins(unit));
        match (self, unit.kind) {
            (Manager::Systemd, UnitKind::System) => {
                let path = unit.path.to_string_lossy();
                exec(&["sudo", "-n", "rm", "-f", "--", &path], None, None)?;
            }
            _ => fs::remove_file(&unit.path).map_err(|e| format!("{}: {e}", unit.path.display()))?,
        }
        match (self, unit.kind) {
            (Manager::Stub(_), _) => Ok(()),
            (Manager::Systemd, UnitKind::System) => systemctl(unit.kind, host, &["daemon-reload"]),
            (Manager::Systemd, _) => {
                // Without a user manager nothing is loaded and `disable` could not run: the enable link goes by hand.
                let _ = fs::remove_file(unit.path.with_file_name("default.target.wants").join(&unit.name));
                systemctl(unit.kind, host, &["daemon-reload"]).or_else(|e| {
                    eprintln!("horos-agentd: {e}");
                    Ok(())
                })
            }
        }
    }
}

const SKIP_PREFIX: &str = "not-on-";

fn drop_ins(unit: &Unit) -> PathBuf {
    unit.path.with_file_name(format!("{}.d", unit.name))
}

fn skip_file(unit: &Unit, host: &Host) -> PathBuf {
    drop_ins(unit).join(format!("{SKIP_PREFIX}{}.conf", host.hostname))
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
