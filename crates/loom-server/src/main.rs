use clap::{Args, Parser, Subcommand, ValueEnum};
use loom_server::{start_server, AuthMode, ServerConfig};
use loom_storage::{
    backup_sqlite, derive_aead_key, migrate_down, migrate_up, migration_status, open_sqlite_wal,
    render_schema_sql, restore_sqlite, BlobStoreConfig, SqlDialect,
};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "loom-server",
    about = "Self-hostable sparse index, SQLite/Postgres registry server & migration CLI for Veyll Loom"
)]
struct Cli {
    #[arg(long, env = "LOOM_BIND", default_value = "127.0.0.1:7420")]
    bind: String,

    #[arg(long, env = "LOOM_DATA_DIR", default_value = "./loom-data")]
    data_dir: PathBuf,

    #[arg(long, env = "LOOM_CORS_ORIGIN")]
    cors_origin: Option<String>,

    #[arg(long)]
    require_auth: bool,

    #[arg(long, env = "LOOM_BOOTSTRAP_TOKEN")]
    bootstrap_token: Option<String>,

    #[arg(long, default_value_t = 600)]
    rate_limit_per_min: u32,

    #[arg(long, default_value_t = 120)]
    write_rate_limit: u32,

    #[arg(long, default_value_t = 60)]
    auth_rate_limit: u32,

    #[arg(long, default_value_t = 50 * 1024 * 1024)]
    max_archive_bytes: usize,

    #[arg(long, default_value_t = loom_core::MAX_UNPACKED_ARCHIVE_BYTES)]
    max_unpacked_bytes: u64,

    #[arg(long)]
    audit_log: Option<PathBuf>,

    #[arg(long)]
    s3_endpoint: Option<String>,

    #[arg(long)]
    s3_bucket: Option<String>,

    #[arg(long, default_value = "")]
    s3_prefix: String,

    #[arg(long, env = "LOOM_S3_TOKEN")]
    s3_token: Option<String>,

    #[arg(long, env = "LOOM_AUTH_MODE")]
    auth_mode: Option<String>,

    #[arg(long, env = "LOOM_GITHUB_CLIENT_ID")]
    github_client_id: Option<String>,

    #[arg(long, env = "LOOM_GITHUB_CLIENT_SECRET")]
    github_client_secret: Option<String>,

    #[arg(long, env = "LOOM_ENCRYPTION_KEY")]
    encryption_key: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage SQLite/PostgreSQL schema migrations, backups, and restores
    Migrate(MigrateArgs),
}

#[derive(Debug, Args)]
struct MigrateArgs {
    #[arg(long, default_value = "./loom-data")]
    data_dir: PathBuf,
    #[command(subcommand)]
    action: MigrateAction,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DialectArg {
    Sqlite,
    Postgres,
}

#[derive(Debug, Subcommand)]
enum MigrateAction {
    /// Show applied and pending schema migrations
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Apply pending migrations up to --target (or latest)
    Up {
        #[arg(long)]
        target: Option<i64>,
        #[arg(long)]
        json: bool,
    },
    /// Roll back the most recent --steps applied migrations
    Down {
        #[arg(long, default_value_t = 1)]
        steps: usize,
        #[arg(long)]
        json: bool,
    },
    /// Create a consistent SQLite WAL backup snapshot
    Backup {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Restore loom.db from a verified SQLite backup file
    Restore {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Print full DDL SQL for SQLite or PostgreSQL
    Sql {
        #[arg(long, value_enum, default_value = "postgres")]
        dialect: DialectArg,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(Command::Migrate(m)) = cli.command {
        return run_migrate(m);
    }

    let blob_store = match (cli.s3_endpoint, cli.s3_bucket) {
        (Some(endpoint), Some(bucket)) => Some(BlobStoreConfig::S3 {
            endpoint,
            bucket,
            prefix: cli.s3_prefix,
            bearer_token: cli.s3_token,
        }),
        _ => None,
    };

    let defaults = ServerConfig::default();
    let bind = if cli.bind == "127.0.0.1:7420" {
        std::env::var("PORT")
            .ok()
            .filter(|p| !p.trim().is_empty())
            .map(|p| format!("0.0.0.0:{}", p.trim()))
            .unwrap_or(cli.bind)
    } else {
        cli.bind
    };

    let handle = start_server(ServerConfig {
        bind,
        data_dir: cli.data_dir,
        require_auth: cli.require_auth,
        bootstrap_token: cli.bootstrap_token,
        rate_limit_per_min: cli.rate_limit_per_min,
        write_rate_limit_per_min: cli.write_rate_limit,
        auth_rate_limit_per_min: cli.auth_rate_limit,
        max_archive_bytes: cli.max_archive_bytes,
        max_unpacked_bytes: cli.max_unpacked_bytes,
        audit_log_path: cli.audit_log,
        blob_store,
        auth_mode: cli
            .auth_mode
            .as_deref()
            .map(AuthMode::parse)
            .unwrap_or(defaults.auth_mode),
        github_client_id: cli.github_client_id.or(defaults.github_client_id),
        github_client_secret: cli.github_client_secret.or(defaults.github_client_secret),
        encryption_key: cli
            .encryption_key
            .map(|s| derive_aead_key(&s))
            .or(defaults.encryption_key),
        cors_origin: cli.cors_origin.or(defaults.cors_origin),
        ..defaults
    })?;
    println!(
        "● Loom registry server listening on {} (Ctrl+C to stop)",
        handle.base_url()
    );
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn run_migrate(args: MigrateArgs) -> anyhow::Result<()> {
    match args.action {
        MigrateAction::Status { json } => {
            let conn = open_sqlite_wal(&args.data_dir.join("loom.db"))?;
            let rep = migration_status(&conn)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Schema version: v{} / v{}",
                    rep.current_version, rep.latest_version
                );
                for m in &rep.migrations {
                    let marker = if m.applied { "●" } else { "▲" };
                    println!("  {} v{}: {}", marker, m.version, m.name);
                }
            }
        }
        MigrateAction::Up { target, json } => {
            let conn = open_sqlite_wal(&args.data_dir.join("loom.db"))?;
            let rep = migrate_up(&conn, target)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Migrated schema to v{} (applied: {:?})",
                    rep.current_version, rep.applied_now
                );
            }
        }
        MigrateAction::Down { steps, json } => {
            let conn = open_sqlite_wal(&args.data_dir.join("loom.db"))?;
            let rep = migrate_down(&conn, steps)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "▲ Rolled back {:?}; schema now at v{}",
                    rep.rolled_back, rep.current_version
                );
            }
        }
        MigrateAction::Backup { out, json } => {
            let rep = backup_sqlite(&args.data_dir, &out)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Backed up {} -> {} ({} bytes, {})",
                    rep.source, rep.dest, rep.bytes, rep.checksum
                );
            }
        }
        MigrateAction::Restore { from, json } => {
            let rep = restore_sqlite(&args.data_dir, &from)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Restored {} -> {} ({} bytes, {})",
                    rep.source, rep.dest, rep.bytes, rep.checksum
                );
            }
        }
        MigrateAction::Sql { dialect } => {
            let d = match dialect {
                DialectArg::Sqlite => SqlDialect::Sqlite,
                DialectArg::Postgres => SqlDialect::Postgres,
            };
            print!("{}", render_schema_sql(d));
        }
    }
    Ok(())
}
