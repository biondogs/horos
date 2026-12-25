//! `bridge`: the stdio <-> Unix socket relay that ssh runs. It parses nothing; frames pass through as bytes.
//! stdout carries the protocol, so messages go to stderr.

use crate::background::Site;
use crate::host;
use crate::service::UnitKind;
use nix::unistd::getuid;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;

fn relay(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&buf[..n])?;
        to.flush()?;
    }
}

/// To this host's daemon. In background mode a helper that is not running is started first.
pub fn run_default() -> i32 {
    let site = Site::here().ok();
    loop {
        match site.as_ref().map_or(Ok(None), Site::stream) {
            Ok(Some(stream)) => return serve(stream),
            Ok(None) => match site.as_ref().and_then(Site::mode) {
                Some(UnitKind::Background) => continue, // an install switched to it just now
                mode => return run(&host::socket_path(mode, getuid().as_raw())),
            },
            Err(why) => {
                eprintln!("horos-agentd bridge: {why}");
                return 2;
            }
        }
    }
}

pub fn run(socket: &Path) -> i32 {
    match UnixStream::connect(socket) {
        Ok(stream) => serve(stream),
        Err(e) => {
            eprintln!("horos-agentd bridge: cannot connect to {}: {e}", socket.display());
            2
        }
    }
}

fn serve(stream: UnixStream) -> i32 {
    let upstream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("horos-agentd bridge: {e}");
            return 2;
        }
    };
    thread::spawn(move || {
        if let Err(e) = relay(io::stdin().lock(), &upstream) {
            eprintln!("horos-agentd bridge: stdin relay ended: {e}");
        }
        let _ = upstream.shutdown(Shutdown::Write);
    });
    match relay(&stream, io::stdout().lock()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("horos-agentd bridge: socket relay ended: {e}");
            1
        }
    }
}
