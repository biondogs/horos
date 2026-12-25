use horos_agentd::state::{Daemon, Options, VERSION};
use horos_agentd::background::Site;
use horos_agentd::service::{UnitChoice, UnitKind};
use horos_agentd::{bridge, install, selftest, server};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "horos-agentd", version, about = "Horos remote agent daemon (R2-01)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon in the foreground (systemd runs this).
    Run {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, default_value_t = 15)]
        stats_interval_s: u64,
        #[arg(long, default_value_t = 10.0)]
        login_env_deadline_s: f64,
    },
    /// Relay stdin/stdout to the daemon socket (ssh runs this). Without --socket, starts a background helper that is down.
    Bridge {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Hash this binary and report the facts install needs, as JSON.
    SelfTest {
        #[arg(long)]
        expect_sha256: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Rename .part into place, write the host state, set up the unit or background mode, start it (spec 7.1 step 5).
    Install {
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum, default_value_t = UnitChoice::Auto)]
        unit: UnitChoice,
    },
    /// Stop the daemon and remove its unit, this host's state and an unreferenced binary (spec 7.3).
    Uninstall {
        #[arg(long)]
        json: bool,
    },
    /// Print the version.
    Version,
}

/// Prints the lifecycle result as one JSON object: `{ok:false, error}` and exit 1 on failure.
fn emit(result: Result<serde_json::Value, String>) -> ExitCode {
    match result {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{}", serde_json::json!({"ok": false, "error": error}));
            eprintln!("horos-agentd: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run_daemon(socket: Option<PathBuf>, stats_interval_s: u64, deadline_s: f64) -> ExitCode {
    let started = server::block_signals().and_then(|signals| {
        let login_env_deadline = Duration::try_from_secs_f64(deadline_s)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let daemon = Daemon::start(Options { socket, stats_interval_s, login_env_deadline })?;
        server::run(daemon, signals)
    });
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("horos-agentd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    match Cli::parse().cmd {
        // A unit file shared through the home may outlive this host's switch to background mode. Exit 0, so that
        // Restart=on-failure leaves the unit stopped.
        Cmd::Run { socket: None, .. } if Site::here().is_ok_and(|s| s.mode() == Some(UnitKind::Background)) => {
            eprintln!("horos-agentd: this host runs in background mode, where the bridge starts the helper; nothing to do");
            ExitCode::SUCCESS
        }
        Cmd::Run { socket, stats_interval_s, login_env_deadline_s } => {
            run_daemon(socket, stats_interval_s, login_env_deadline_s)
        }
        Cmd::Bridge { socket } => {
            ExitCode::from(socket.map_or_else(bridge::run_default, |s| bridge::run(&s)) as u8)
        }
        Cmd::SelfTest { expect_sha256, json: _ } => ExitCode::from(selftest::run(expect_sha256.as_deref()) as u8),
        Cmd::Install { json: _, unit } => emit(install::install(unit)),
        Cmd::Uninstall { json: _ } => emit(install::uninstall()),
        Cmd::Version => {
            println!("horos-agentd {VERSION} ({}/{})", std::env::consts::OS, std::env::consts::ARCH);
            ExitCode::SUCCESS
        }
    }
}
