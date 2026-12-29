mod analyze;
mod lab;
mod serve;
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
    /// Plant attacks in a simulated office network and measure what is detected
    Lab(lab::Args),
    /// Capture live or replay a file, keep the results and serve the web console
    Serve(serve::Args),
}

fn main() -> ExitCode {
    let r = match Cli::parse().command {
        Command::Analyze(a) => analyze::run(&a),
        Command::Rules(a) => setup::check_rules(&a),
        Command::Lab(a) => lab::run(&a),
        Command::Serve(a) => serve::run(&a),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("undertow: {e}");
            ExitCode::FAILURE
        }
    }
}
