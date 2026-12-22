//! `bridge`: the stdio <-> Unix socket relay that ssh runs. It parses nothing; frames pass through as bytes.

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

pub fn run(socket: &Path) -> i32 {
    let stream = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("horos-agentd bridge: cannot connect to {}: {e}", socket.display());
            return 2;
        }
    };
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
