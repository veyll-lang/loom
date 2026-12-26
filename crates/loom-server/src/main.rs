use clap::Parser;
use loom_server::{start_server, ServerConfig};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "loom-server",
    about = "Self-hostable sparse index & registry server for Veyll Loom"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:7420")]
    bind: String,

    #[arg(long, default_value = "./loom-data")]
    data_dir: PathBuf,

    #[arg(long)]
    require_auth: bool,

    #[arg(long, env = "LOOM_BOOTSTRAP_TOKEN")]
    bootstrap_token: Option<String>,

    #[arg(long, default_value_t = 600)]
    rate_limit_per_min: u32,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let handle = start_server(ServerConfig {
        bind: args.bind,
        data_dir: args.data_dir,
        require_auth: args.require_auth,
        bootstrap_token: args.bootstrap_token,
        rate_limit_per_min: args.rate_limit_per_min,
    })?;
    println!(
        "● Loom registry server listening on {} (Ctrl+C to stop)",
        handle.base_url()
    );
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
