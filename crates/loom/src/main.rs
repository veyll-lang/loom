mod audit;
mod cli;
mod commands;
mod toolchain;
mod tree;

use clap::Parser;

fn main() {
    let cli = cli::Cli::parse();
    if let Err(err) = commands::run(cli) {
        eprintln!("✕ {}", err);
        std::process::exit(1);
    }
}
