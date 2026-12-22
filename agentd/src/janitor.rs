//! Background housekeeping: the PTY idle timeout every second, proc and exec spool retention every minute.

use crate::spool;
use crate::state::Daemon;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};

const TICK: Duration = Duration::from_secs(1);
const SWEEP_EVERY: u64 = 60;

pub fn start(daemon: Arc<Daemon>) {
    thread::spawn(move || {
        let mut tick: u64 = 0;
        loop {
            thread::sleep(TICK);
            daemon.ptys.sweep_idle(&daemon);
            if tick.is_multiple_of(SWEEP_EVERY) {
                let now = SystemTime::now();
                daemon.procs.sweep(now);
                spool::sweep_exec(&daemon, now);
            }
            tick = tick.wrapping_add(1);
        }
    });
}
