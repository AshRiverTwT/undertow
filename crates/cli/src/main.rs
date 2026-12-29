mod analyze;
mod eve;
mod setup;

use clap::{Parser, Subcommand};
use std::process::ExitCode;

/// Undertow finds intrusions in network traffic.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Examine a capture file and print what was found
    Analyze(analyze::Args),
    /// Check rule files and explain every rule that cannot be used
    Rules(setup::RulesArgs),
}

fn main() -> ExitCode {
    let r = match Cli::parse().command {
        Command::Analyze(a) => analyze::run(&a),
        Command::Rules(a) => setup::check_rules(&a),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("undertow: {e}");
            ExitCode::FAILURE
        }
    }
}
