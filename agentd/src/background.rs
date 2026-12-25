//! `background` mode: the helper runs without systemd, sudo or linger. The bridge starts it when Horos connects and it is
//! not running; it outlives the ssh connection. Bridge, install and uninstall all go through [`Site`], and whoever starts
//! or stops the helper holds the lock in the socket directory, so there is never more than one.

use crate::host::{self, Host};
use crate::runner;
use crate::service::UnitKind;
use nix::errno::Errno;
use nix::fcntl::{fcntl, open, FcntlArg, FdFlag, Flock, FlockArg, OFlag};
use nix::sys::signal::{kill, Signal};
use nix::sys::socket::{connect, socket, AddressFamily, SockFlag, SockType, UnixAddr};
use nix::sys::stat::{umask, Mode};
use nix::unistd::{getpid, getuid, read, setsid, write, Pid};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// The login environment is captured before the socket opens, and that alone may take 10 s.
pub const START_DEADLINE: Duration = Duration::from_secs(30);
const STOP_GRACE: Duration = Duration::from_secs(10);
const KILL_GRACE: Duration = Duration::from_secs(5);
/// Longer than a bridge holds the lock: waiting for a helper that starts, stopping it and starting another.
const LOCK_DEADLINE: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(50);
const LOG_MAX: u64 = 1024 * 1024;
const QUOTE_MAX: usize = 300;
const PROCESS_NAME: &str = "horos-agentd";
/// Start times in /proc/<pid>/stat count USER_HZ ticks, 100 a second on x86_64 and aarch64 Linux.
const TICKS_PER_S: u64 = 100;

/// The right to start or stop the helper. Dropping it lets the next one in.
pub struct Lock(Flock<File>);

pub enum NoLock {
    /// Somebody else kept it for longer than any start or install takes.
    Busy(String),
    /// The socket directory cannot be used, so no bridge starts a helper there either.
    Unusable(String),
}

impl NoLock {
    pub fn why(self) -> String {
        match self {
            NoLock::Busy(why) | NoLock::Unusable(why) => why,
        }
    }
}

/// This login on this host: its state directory and its background socket directory.
pub struct Site {
    uid: u32,
    home: PathBuf,
    state_dir: PathBuf,
}

/// A process as `background.pid` names it. Pids are reused, so the start time belongs to its identity.
struct Process {
    pid: i32,
    start: u64,
}

#[derive(PartialEq)]
enum Role {
    Helper,
    /// It has given its memory back, but its last threads still end.
    Ending,
    Other,
}

struct Stat {
    name: String,
    start: u64,
    /// A zombie whose last thread has exited. The main thread turns zombie first, and until the others are done they hold
    /// the process's sockets open.
    is_over: bool,
}

fn stat(pid: i32) -> Option<Stat> {
    let text = String::from_utf8_lossy(&fs::read(format!("/proc/{pid}/stat")).ok()?).into_owned();
    let (open, close) = (text.find('(')?, text.rfind(')')?);
    let mut fields = text[close + 1..].split_whitespace();
    let state = fields.next()?;
    let threads: u32 = fields.nth(16)?.parse().ok()?;
    let start = fields.nth(1)?.parse().ok()?;
    Some(Stat { name: text[open + 1..close].to_string(), start, is_over: matches!(state, "Z" | "X") && threads <= 1 })
}

/// What a try to connect finds. Busy: somebody listens there, but its queue is full.
enum Answer {
    Open(UnixStream),
    Busy,
    Nobody,
}

/// Connects without waiting: a helper that hangs with a full queue would hold a plain `connect` for ever.
pub fn dial(path: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::from(socket(AddressFamily::Unix, SockType::Stream, SockFlag::empty(), None)?);
    fcntl(&stream, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    stream.set_nonblocking(true)?;
    connect(stream.as_raw_fd(), &UnixAddr::new(path)?)?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// Whether a daemon that a unit started from this home (`<bin> run`) runs here, whatever socket it listens on.
pub fn unit_daemon_runs(host: &Host) -> bool {
    let ours = host.home.join(".horos/agentd");
    let from_ours = |arg: &[u8]| Path::new(OsStr::from_bytes(arg)).starts_with(&ours);
    any_process(host.uid, |line| line.ends_with(b"\0run\0") && line.split(|b| *b == 0).any(from_ours))
}

/// Whether a process of this uid has a command line (arguments that each end in NUL) that `fits`.
pub fn any_process(uid: u32, fits: impl Fn(&[u8]) -> bool) -> bool {
    let is_one = |dir: PathBuf| {
        fits(&fs::read(dir.join("cmdline")).unwrap_or_default()) && fs::metadata(&dir).is_ok_and(|m| m.uid() == uid)
    };
    let numbered = |e: &fs::DirEntry| e.file_name().as_bytes().iter().all(u8::is_ascii_digit);
    fs::read_dir("/proc").into_iter().flatten().flatten().filter(numbered).any(|e| is_one(e.path()))
}

impl Process {
    /// Alive, and the very process that was recorded: same start time, owner and program name.
    fn is_alive(&self, uid: u32) -> bool {
        let owned = fs::metadata(format!("/proc/{}", self.pid)).is_ok_and(|m| m.uid() == uid);
        owned && stat(self.pid).is_some_and(|s| s.start == self.start && s.name == PROCESS_NAME && !s.is_over)
    }

    fn age(&self) -> Duration {
        let uptime = fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split('.').next()?.parse::<u64>().ok());
        Duration::from_secs(uptime.unwrap_or(0).saturating_sub(self.start / TICKS_PER_S))
    }
}

impl Site {
    pub fn of(host: &Host) -> Site {
        Site { uid: host.uid, home: host.home.clone(), state_dir: host.state_dir() }
    }

    /// The same without hashing the binary as [`Host::detect`] does: every bridge asks for it.
    pub fn here() -> io::Result<Site> {
        let home = host::home_dir()?;
        Ok(Site { uid: getuid().as_raw(), state_dir: host::state_dir(&home, &host::hostname_component()), home })
    }

    pub fn mode(&self) -> Option<UnitKind> {
        host::read_mode(&self.state_dir)
    }

    pub fn is_background(&self) -> bool {
        self.mode() == Some(UnitKind::Background)
    }

    fn socket(&self) -> PathBuf {
        host::socket_path(Some(UnitKind::Background), self.uid)
    }

    pub fn socket_dir(&self) -> PathBuf {
        host::tmp_socket_dir(self.uid)
    }

    fn lock_file(&self) -> PathBuf {
        self.socket_dir().join("start.lock")
    }

    fn pid_file(&self) -> PathBuf {
        self.state_dir.join("background.pid")
    }

    /// `/tmp` is shared, so another user may have made this name first. False: it does not exist. An error: it is not a
    /// real directory of ours that is closed to everyone else, and nothing may be read from it or started in it.
    fn socket_dir_is_private(&self) -> Result<bool, String> {
        let dir = self.socket_dir();
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        let why = if !meta.is_dir() {
            "it is not a directory".to_string()
        } else if meta.uid() != self.uid {
            format!("it belongs to uid {}", meta.uid())
        } else if meta.mode() & 0o077 != 0 {
            format!("other users have access (mode {:o})", meta.mode() & 0o777)
        } else {
            return Ok(true);
        };
        Err(format!("refusing the socket directory {}: {why}", dir.display()))
    }

    fn knock(&self) -> Result<Answer, String> {
        if !self.socket_dir_is_private()? {
            return Ok(Answer::Nobody);
        }
        Ok(match dial(&self.socket()) {
            Ok(stream) => Answer::Open(stream),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Answer::Busy,
            Err(_) => Answer::Nobody,
        })
    }

    /// A connection to the helper, waiting for a busy one until `deadline`.
    fn connect(&self, deadline: Instant) -> Result<Option<UnixStream>, String> {
        loop {
            match self.knock()? {
                Answer::Open(stream) => return Ok(Some(stream)),
                Answer::Busy if Instant::now() < deadline => sleep(POLL),
                Answer::Busy | Answer::Nobody => return Ok(None),
            }
        }
    }

    pub fn lock(&self) -> Result<Lock, NoLock> {
        loop {
            if let Some(lock) = self.lock_while(|| true)? {
                return Ok(lock);
            }
        }
    }

    /// Waits for the lock for as long as `wanted` holds. Uninstall removes the lock file with its directory, so a lock on
    /// a file that is no longer the one at the path is worth nothing and is taken again.
    fn lock_while(&self, wanted: impl Fn() -> bool) -> Result<Option<Lock>, NoLock> {
        let (dir, path) = (self.socket_dir(), self.lock_file());
        let failed = |e: io::Error| NoLock::Unusable(format!("{}: {e}", path.display()));
        let started = Instant::now();
        while wanted() {
            if !self.socket_dir_is_private().map_err(NoLock::Unusable)? {
                match DirBuilder::new().mode(0o700).create(&dir) {
                    Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(NoLock::Unusable(format!("{}: {e}", dir.display()))),
                    _ => continue,
                }
            }
            let no_link = OFlag::O_NOFOLLOW.bits();
            let file = match OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(no_link).open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(failed(e)),
            };
            let lock = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(lock) => Lock(lock),
                Err((_, Errno::EWOULDBLOCK)) if started.elapsed() < LOCK_DEADLINE => {
                    sleep(POLL);
                    continue;
                }
                Err((_, Errno::EWOULDBLOCK)) => return Err(NoLock::Busy(format!("another start, install or uninstall still holds {}", path.display()))),
                Err((_, e)) => return Err(failed(e.into())),
            };
            let held = lock.0.metadata().map_err(failed)?;
            if !fs::symlink_metadata(&path).is_ok_and(|m| (m.dev(), m.ino()) == (held.dev(), held.ino())) {
                continue;
            }
            if wanted() {
                return Ok(Some(lock));
            }
            self.leave(&lock);
        }
        Ok(None)
    }

    /// Empties the socket directory and gives up the lock. The lock file goes last: from then on another may work here.
    pub fn clear(&self, lock: &Lock) -> io::Result<()> {
        for entry in fs::read_dir(self.socket_dir())?.flatten().filter(|e| e.path() != self.lock_file()) {
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?;
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        self.leave(lock);
        Ok(())
    }

    /// Takes the lock file away, and the socket directory when nothing else is in it.
    pub fn leave(&self, _lock: &Lock) {
        let _ = fs::remove_file(self.lock_file());
        let _ = fs::remove_dir(self.socket_dir());
    }

    /// The process `background.pid` names, if that very process is still alive.
    fn recorded(&self) -> Option<Process> {
        fs::symlink_metadata(self.pid_file()).ok().filter(fs::Metadata::is_file)?; // reading a pipe could block
        let text = fs::read_to_string(self.pid_file()).ok()?;
        let (pid, start) = text.trim().split_once(' ')?;
        let process = Process { pid: pid.parse().ok().filter(|p| *p > 1)?, start: start.parse().ok()? };
        (process.is_alive(self.uid) && self.role(&process) != Role::Other).then_some(process)
    }

    /// What the process does, by its command line and the file it runs. Neither its name nor its arguments are proof alone.
    fn role(&self, process: &Process) -> Role {
        let line = fs::read(format!("/proc/{}/cmdline", process.pid)).unwrap_or_default();
        let ours = [b"\0run\0--socket\0", self.socket().as_os_str().as_bytes(), b"\0"].concat();
        let Ok(exe) = fs::read_link(format!("/proc/{}/exe", process.pid)) else { return Role::Ending };
        let named = |path: &Path| {
            let name = path.file_name().unwrap_or_default().as_bytes();
            name.strip_suffix(b" (deleted)").unwrap_or(name) == PROCESS_NAME.as_bytes() // an upgrade removes the old file
        };
        let mut args = line.split(|b| *b == 0).map(|a| Path::new(OsStr::from_bytes(a)));
        // Under user emulation the file is the emulator, and it puts itself in front of the command line.
        let emulated = args.next() == Some(&exe) && args.next().is_some_and(named);
        if line.is_empty() {
            Role::Ending
        } else if line.ends_with(&ours) && (named(&exe) || emulated) {
            Role::Helper
        } else {
            Role::Other
        }
    }

    pub fn has_record(&self) -> bool {
        self.pid_file().exists()
    }

    /// TERM, then KILL. The identity is checked again before each signal.
    fn stop(&self, process: &Process) -> Result<(), String> {
        for (signal, grace) in [(Signal::SIGTERM, STOP_GRACE), (Signal::SIGKILL, KILL_GRACE)] {
            if !process.is_alive(self.uid) {
                return Ok(());
            }
            if self.role(process) == Role::Helper {
                let _ = kill(Pid::from_raw(process.pid), signal);
            }
            let sent = Instant::now();
            while process.is_alive(self.uid) && sent.elapsed() < grace {
                sleep(POLL);
            }
        }
        if process.is_alive(self.uid) {
            return Err(format!("the helper (pid {}) did not stop", process.pid));
        }
        Ok(())
    }

    /// Stops the recorded helper. An error when one that is not recorded still answers: it is not ours to signal.
    pub fn stop_helper(&self, _lock: Option<&Lock>) -> Result<(), String> {
        if let Some(process) = self.recorded() {
            self.stop(&process)?;
        }
        let _ = fs::remove_file(self.pid_file());
        match self.knock() {
            Ok(Answer::Open(_) | Answer::Busy) => Err(format!("a helper that {} does not name still answers on {}", self.pid_file().display(), self.socket().display())),
            _ => Ok(()),
        }
    }

    /// The bridge's connection: to the running helper, else to one it starts. `None`: this host is not in background mode
    /// (any more), and nothing was started.
    pub fn stream(&self) -> Result<Option<UnixStream>, String> {
        if !self.is_background() {
            return Ok(None);
        }
        let deadline = Instant::now() + START_DEADLINE;
        if let Some(stream) = self.connect(deadline)? {
            return Ok(Some(stream));
        }
        let Some(lock) = self.lock_while(|| self.is_background()).map_err(NoLock::why)? else { return Ok(None) };
        if let Some(stream) = self.connect(deadline)? {
            return Ok(Some(stream)); // another bridge started it while this one waited for the lock
        }
        if let Some(process) = self.recorded() {
            // Its bridge may have been killed while it was starting. Past the deadline it has lost its socket.
            let waited = Instant::now();
            while process.is_alive(self.uid) && process.age().max(waited.elapsed()) < START_DEADLINE {
                if let Some(stream) = self.connect(Instant::now())? {
                    return Ok(Some(stream));
                }
                sleep(POLL);
            }
            self.stop(&process)?;
        }
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        match self.start(&exe, &lock) {
            Ok(stream) => Ok(Some(stream)),
            Err(why) => self.connect(Instant::now()).ok().flatten().map(Some).ok_or(why),
        }
    }

    /// Starts `bin` as this host's helper and waits until it answers.
    pub fn start(&self, bin: &Path, _lock: &Lock) -> Result<UnixStream, String> {
        let socket = self.socket();
        host::check_socket_len(&socket)?;
        let log_path = self.state_dir.join("log/background.log");
        let (log, from) = self.open_log(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?;
        let failed = |what: String| format!("{what}; {}: {}", log_path.display(), last_line(&log_path, from));

        keep_open_files_here();
        let mut cmd = Command::new(bin);
        cmd.args(["run", "--socket"]).arg(&socket).current_dir(&self.home).stdin(Stdio::null()).stdout(Stdio::null()).stderr(log);
        let _ = fs::remove_file(self.pid_file()); // the helper creates its own
        let record = CString::new(self.pid_file().as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        let mut child = detach(&mut cmd, record).spawn().map_err(|e| failed(format!("cannot start {}: {e}", bin.display())))?;
        let started = Instant::now();
        let what = loop {
            match self.knock() {
                Ok(Answer::Open(stream)) => return Ok(stream),
                Ok(Answer::Busy | Answer::Nobody) => {}
                Err(why) => {
                    self.end(&mut child);
                    break why;
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                break format!("the helper ended before it answered ({status})");
            }
            if started.elapsed() > START_DEADLINE {
                self.end(&mut child);
                break format!("the helper did not answer within {}s", START_DEADLINE.as_secs());
            }
            sleep(POLL);
        };
        let _ = fs::remove_file(self.pid_file());
        Err(failed(what))
    }

    fn end(&self, child: &mut Child) {
        if let Some(process) = self.recorded() {
            let _ = self.stop(&process);
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// The helper's stderr, and where this start's part of it begins.
    fn open_log(&self, path: &Path) -> io::Result<(File, u64)> {
        host::private_dir(&self.state_dir.join("log"), self.uid)?;
        let log = OpenOptions::new().append(true).create(true).mode(0o600).open(path)?;
        log.set_permissions(Permissions::from_mode(0o600))?;
        if log.metadata()?.len() > LOG_MAX {
            log.set_len(0)?;
        }
        let from = log.metadata()?.len();
        Ok((log, from))
    }
}

fn last_line(log: &Path, from: u64) -> String {
    let mut bytes = Vec::new();
    let read = File::open(log).and_then(|mut f| f.seek(SeekFrom::Start(from)).and_then(|_| f.read_to_end(&mut bytes)));
    let text = String::from_utf8_lossy(&bytes);
    match text.lines().map(str::trim).rfind(|l| !l.is_empty()) {
        Some(line) => line.chars().take(QUOTE_MAX).collect(),
        None => read.map_or_else(|e| e.to_string(), |_| "it wrote nothing".into()),
    }
}

/// Descriptors this process inherited must not reach the helper: it would hold the ssh channel open. They are marked in
/// the parent, because closing them in the child would also close the pipe that reports a failed exec.
fn keep_open_files_here() {
    let fds: Vec<RawFd> = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in fds {
        // SAFETY: borrowed for this one call; a descriptor that was closed since is reported as EBADF and ignored.
        let _ = fcntl(unsafe { BorrowedFd::borrow_raw(fd) }, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
    }
}

/// A session of its own, so the end of the ssh session does not reach the helper, and private files. The helper writes its
/// own record before it runs: until then it shares the bridge's lock, so even when the bridge is killed at this moment,
/// whoever gets the lock next finds the record.
fn detach(cmd: &mut Command, record: CString) -> &mut Command {
    // SAFETY: only async-signal-safe calls and no allocation, so this may run between fork and exec.
    unsafe {
        runner::unblock_signals(cmd).pre_exec(move || {
            setsid()?;
            umask(Mode::from_bits_truncate(0o077));
            record_self(&record)
        })
    }
}

fn record_self(path: &CStr) -> io::Result<()> {
    let mut buf = [0u8; 1024];
    // Not /proc/self/stat: qemu's user emulation makes that one up, with a start time that is a little off.
    let mut stat = [0u8; 64];
    write!(&mut stat[..], "/proc/self/task/{}/stat\0", getpid())?;
    let stat = CStr::from_bytes_until_nul(&stat).map_err(|_| ErrorKind::InvalidData)?;
    let len = read(open(stat, OFlag::O_RDONLY | OFlag::O_CLOEXEC, Mode::empty())?, &mut buf)?;
    let (pid, start) = pid_and_start(&buf[..len]).ok_or(ErrorKind::InvalidData)?;
    let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC;
    let file = open(path, flags, Mode::from_bits_truncate(0o600))?;
    for part in [pid, b" ", start, b"\n"] {
        if write(&file, part)? != part.len() {
            return Err(ErrorKind::WriteZero.into());
        }
    }
    Ok(())
}

/// The first and the 22nd field of /proc/<pid>/stat. The program's name, in parentheses, may hold spaces.
fn pid_and_start(stat: &[u8]) -> Option<(&[u8], &[u8])> {
    let after_name = &stat[stat.iter().rposition(|b| *b == b')')? + 1..];
    let start = after_name.split(|b| *b == b' ').filter(|f| !f.is_empty()).nth(19)?;
    Some((stat.split(|b| *b == b' ').next()?, start))
}
