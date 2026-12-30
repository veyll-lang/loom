use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "loom",
    version,
    about = "Package registry and constraint-aware dependency manager for Veyll.",
    long_about = "Official package registry, constraint-aware dependency resolver, and temporal module manager for Veyll."
)]
pub struct Cli {
    /// Working directory of the Veyll project (defaults to current directory)
    #[arg(long, global = true, default_value = ".")]
    pub manifest_dir: PathBuf,

    /// Default registry URL
    #[arg(long, global = true, env = "LOOM_REGISTRY")]
    pub registry: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scaffold a new Veyll package (veyl.toml + src/lib.vyl or src/main.vyl)
    Init(InitArgs),
    /// Add a dependency and resolve SemVer + temporal constraints
    Add(AddArgs),
    /// Remove a dependency from veyl.toml and prune veyl.lock
    Remove(RemoveArgs),
    /// Materialize locked dependencies from veyl.lock into .loom/deps
    Install(InstallArgs),
    /// Deterministically resolve veyl.toml -> veyl.lock
    Lock(LockArgs),
    /// Update dependencies within SemVer and constraint bounds
    Update(UpdateArgs),
    /// Verify that all required_constraints are satisfied and no cycles exist
    Check(CheckArgs),
    /// Recompute BLAKE3 checksums for root package and all locked dependencies
    Verify(VerifyArgs),
    /// Render the deterministic dependency DAG
    Tree(TreeArgs),
    /// Explain why a package or temporal constraint is in veyl.lock
    Why(WhyArgs),
    /// Compare temporal contract compatibility between two versions or directories
    Compat(CompatArgs),
    /// Build a reproducible canonical .vylpkg archive
    Pack(PackArgs),
    /// Verify, pack, and publish a .vylpkg archive to a Loom registry
    Publish(PublishArgs),
    /// Mark or unmark a published version as yanked
    Yank(YankArgs),
    /// Search registry packages by name or exported temporal constraint
    Search(SearchArgs),
    /// Show detailed package metadata, versions, and exported constraints
    Info(InfoArgs),
    /// Audit veyl.lock against registry advisories, yanked versions, and checksums
    Audit(AuditArgs),
    /// Generate a CycloneDX 1.5 or SPDX 2.3 Software Bill of Materials (SBOM)
    Sbom(SbomArgs),
    /// Manage maintainer Ed25519 signing keys (register, rotate, revoke, list)
    Key(KeyArgs),
    /// Query and verify the BLAKE3 Merkle transparency log (`loom-tlog`)
    Tlog(TlogArgs),
    /// Vendor all locked .vylpkg archives for air-gapped builds
    Vendor(VendorArgs),
    /// Inspect, clean, or verify the local ~/.loom cache
    Cache(CacheArgs),
    /// Store a registry authentication token in ~/.loom/credentials.toml
    Login(LoginArgs),
    /// Remove stored credentials for a registry
    Logout(LogoutArgs),
    /// Manage package or @org namespace ownership and transfers
    Owner(OwnerArgs),
    /// Sync or serve an incremental local registry mirror
    Mirror(MirrorArgs),
    /// Create or import single-file air-gapped .vylbundle archives
    Bundle(BundleArgs),
    /// Create, list, or revoke scoped registry API tokens
    Token(TokenArgs),
    /// Manage OIDC trusted-publisher policies and exchange CI JWTs
    Oidc(OidcArgs),
    /// Generate shell completion scripts for bash, zsh, fish, powershell, or elvish
    Completions(CompletionsArgs),
    /// Generate a roff manpage (`loom.1`) for the CLI
    Manpage(ManpageArgs),
    /// Launch a self-hosted Loom registry + offline web portal
    Serve(ServeArgs),
    /// Check Loom toolchain, companion tools (veyl, veyl-trace, loom-server), and LOOM_HOME health
    Doctor(DoctorArgs),
    /// Update Loom CLI & loom-server via loomup (or check for updates)
    SelfUpdate(SelfUpdateArgs),
    /// Uninstall Loom CLI, loom-server, and optional cache from LOOM_HOME
    Uninstall(UninstallArgs),
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SelfUpdateArgs {
    /// Target version tag (e.g. v1.0.1)
    #[arg(long)]
    pub version: Option<String>,
    /// Check for available updates without downloading
    #[arg(long)]
    pub check: bool,
    /// Reinstall even if already at target version
    #[arg(long)]
    pub force: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Custom installation prefix (defaults to LOOM_PREFIX or LOOM_HOME)
    #[arg(long)]
    pub prefix: Option<PathBuf>,
    /// Preserve ~/.loom/cache when uninstalling binaries
    #[arg(long)]
    pub keep_cache: bool,
    /// Skip interactive confirmation prompt
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Print planned removals without modifying files
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct JsonArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long, default_value = "weave")]
    pub class: loom_core::PackageClass,
    #[arg(long, conflicts_with = "bin")]
    pub lib: bool,
    #[arg(long, conflicts_with = "lib")]
    pub bin: bool,
}

#[derive(Debug, Args)]
pub struct AddArgs {
    /// Package spec: <name> or <name>@<version-req>
    pub spec: String,
    #[arg(long)]
    pub path: Option<String>,
    #[arg(long = "require-constraint")]
    pub required_constraints: Vec<String>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RemoveArgs {
    pub name: String,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    #[arg(long)]
    pub locked: bool,
    #[arg(long)]
    pub frozen: bool,
    #[arg(long)]
    pub offline: bool,
    #[arg(short = 'j', long)]
    pub jobs: Option<usize>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LockArgs {
    #[arg(long)]
    pub check: bool,
    #[arg(long)]
    pub repair: bool,
    #[arg(long)]
    pub offline: bool,
    #[arg(long)]
    pub workspace: bool,
    #[arg(long)]
    pub strict_classes: bool,
    #[arg(short = 'p', long = "package")]
    pub package: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    pub package: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
    /// Update the Loom CLI toolchain itself via loomup
    #[arg(long = "self", alias = "self-update")]
    pub self_update: bool,
    /// Check for available Loom CLI updates without installing
    #[arg(long)]
    pub check: bool,
    /// Reinstall even if already at target version
    #[arg(long)]
    pub force: bool,
    /// Target Loom CLI version tag for --self update
    #[arg(long)]
    pub version: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    #[arg(long)]
    pub workspace: bool,
    #[arg(long)]
    pub strict_classes: bool,
    #[arg(short = 'p', long = "package")]
    pub package: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    #[arg(long)]
    pub strict: bool,
    #[arg(long)]
    pub proofs: bool,
    #[arg(long)]
    pub allow_unproven: bool,
    #[arg(long)]
    pub tlog: bool,
    #[arg(long)]
    pub offline: bool,
    #[arg(long)]
    pub workspace: bool,
    #[arg(short = 'p', long = "package")]
    pub package: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TreeFormat {
    #[value(alias = "ascii")]
    Text,
    Dot,
    Mermaid,
    Json,
}

#[derive(Debug, Args)]
pub struct TreeArgs {
    #[arg(long)]
    pub duplicates: bool,
    #[arg(long)]
    pub constraints: bool,
    #[arg(long)]
    pub workspace: bool,
    #[arg(long)]
    pub class: Option<loom_core::PackageClass>,
    #[arg(long, value_enum, default_value_t = TreeFormat::Text)]
    pub format: TreeFormat,
}

#[derive(Debug, Args)]
pub struct WhyArgs {
    /// Package name to trace in veyl.lock
    pub target: Option<String>,
    /// Temporal constraint name to trace (exports & requirements)
    #[arg(long)]
    pub constraint: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CompatArgs {
    /// Baseline version (<pkg>@<ver> or local path)
    pub old: String,
    /// Candidate version (<pkg>@<ver> or local path)
    pub new: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PackArgs {
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub with_proofs: bool,
    #[arg(long)]
    pub workspace: bool,
    #[arg(short = 'p', long = "package")]
    pub package: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PublishArgs {
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub skip_verify: bool,
    #[arg(long)]
    pub check_semver: bool,
    #[arg(long)]
    pub allow_unproven: bool,
    #[arg(long)]
    pub strict_classes: bool,
    /// Exchange a GitHub Actions OIDC JWT for a short-lived publish token
    #[arg(long)]
    pub oidc: bool,
    /// Scaffold `.github/workflows/loom-publish.yml` for keyless GitHub Actions publishing
    #[arg(long)]
    pub init_workflow: bool,
    #[arg(long)]
    pub workspace: bool,
    #[arg(short = 'p', long = "package")]
    pub package: Option<String>,
    /// Optional 32-byte Ed25519 hex secret key for provenance attestation
    #[arg(long, env = "LOOM_SIGN_KEY")]
    pub sign_key: Option<String>,
    /// Submit via the public registry's GitHub importer (`/api/v1/packages/github/submit`)
    #[arg(long)]
    pub github: bool,
    /// GitHub repository (`owner/repo` or URL) for GitHub-backed publishing
    #[arg(long)]
    pub repo: Option<String>,
    /// Git release tag/ref to publish from (defaults to exact git tag or `v<version>`)
    #[arg(long)]
    pub tag: Option<String>,
    /// Monorepo subdirectory path relative to repo root (auto-detected via git)
    #[arg(long)]
    pub subdir: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct YankArgs {
    /// Package version: <pkg>@<ver>
    pub target: String,
    #[arg(long)]
    pub undo: bool,
    #[arg(long)]
    pub reason: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    pub query: String,
    #[arg(long, default_value_t = 25)]
    pub limit: usize,
    #[arg(long)]
    pub constraint: Option<String>,
    #[arg(long)]
    pub class: Option<loom_core::PackageClass>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// Package name or <name>@<ver>
    pub target: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AuditFormat {
    Text,
    Json,
    Sarif,
    Junit,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FailOnSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[arg(long, value_enum, default_value_t = AuditFormat::Text)]
    pub format: AuditFormat,
    #[arg(long)]
    pub offline: bool,
    #[arg(long)]
    pub deny_yanked: bool,
    #[arg(long)]
    pub deny_unverified: bool,
    #[arg(long, value_enum)]
    pub fail_on: Option<FailOnSeverity>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SbomFormatArg {
    Cyclonedx,
    Spdx,
}

#[derive(Debug, Args)]
pub struct SbomArgs {
    #[arg(long, value_enum, default_value_t = SbomFormatArg::Cyclonedx)]
    pub format: SbomFormatArg,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub deterministic: bool,
}

#[derive(Debug, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub action: KeyCmd,
}

#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    Register {
        key_id: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        pubkey_hex: String,
        #[arg(long)]
        json: bool,
    },
    Rotate {
        old_key_id: String,
        #[arg(long)]
        new_key_id: String,
        #[arg(long)]
        new_pubkey_hex: String,
        #[arg(long)]
        json: bool,
    },
    Revoke {
        key_id: String,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct TlogArgs {
    #[command(subcommand)]
    pub action: TlogCmd,
}

#[derive(Debug, Subcommand)]
pub enum TlogCmd {
    Checkpoint {
        #[arg(long)]
        json: bool,
    },
    Entries {
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    VerifyInclusion {
        index: u64,
        #[arg(long)]
        json: bool,
    },
    VerifyConsistency {
        first: u64,
        second: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct VendorArgs {
    #[arg(long, default_value = "vendor")]
    pub out: PathBuf,
    #[arg(long)]
    pub offline: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum CacheCmd {
    Stats(JsonArgs),
    Clean(JsonArgs),
    Verify(JsonArgs),
}

#[derive(Debug, Args)]
pub struct CacheArgs {
    #[command(subcommand)]
    pub action: CacheCmd,
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Re-authenticate via browser even if already logged in
    #[arg(long)]
    pub force: bool,
    /// Optional session or token override for headless environments
    #[arg(long, hide = true)]
    pub token: Option<String>,
}

#[derive(Debug, Args)]
pub struct LogoutArgs {}

#[derive(Debug, Subcommand)]
pub enum OwnerCmd {
    List {
        target: String,
        #[arg(long)]
        json: bool,
    },
    Add {
        target: String,
        owner: String,
        #[arg(long)]
        json: bool,
    },
    Remove {
        target: String,
        owner: String,
        #[arg(long)]
        json: bool,
    },
    Transfer {
        target: String,
        from: String,
        to: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct OwnerArgs {
    #[command(subcommand)]
    pub action: OwnerCmd,
}

#[derive(Debug, Subcommand)]
pub enum MirrorCmd {
    Sync {
        #[arg(long)]
        upstream: Option<String>,
        #[arg(long, default_value = "./loom-mirror")]
        out: PathBuf,
        #[arg(long = "allow")]
        allowlist: Vec<String>,
        #[arg(long = "deny")]
        denylist: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    Serve {
        #[arg(long, default_value = "127.0.0.1:7420")]
        bind: String,
        #[arg(long, default_value = "./loom-mirror")]
        data_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct MirrorArgs {
    #[command(subcommand)]
    pub action: MirrorCmd,
}

#[derive(Debug, Subcommand)]
pub enum BundleCmd {
    Create {
        #[arg(long, default_value = "loom-airgap.vylbundle")]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Import {
        bundle: PathBuf,
        #[arg(long, default_value = "./loom-mirror")]
        data_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Verify {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct BundleArgs {
    #[command(subcommand)]
    pub action: BundleCmd,
}

#[derive(Debug, Args)]
pub struct TokenArgs {
    #[command(subcommand)]
    pub action: TokenCmd,
}

#[derive(Debug, Subcommand)]
pub enum TokenCmd {
    /// Save a scoped API access token for publishing
    Save {
        #[arg(long)]
        token: Option<String>,
    },
    /// Create a new scoped API token
    Create {
        name: String,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// List active and revoked API tokens
    List {
        #[arg(long)]
        json: bool,
    },
    /// Revoke an API token by ID
    Revoke {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Inspect structured registry audit logs
    AuditLogs {
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct OidcArgs {
    #[command(subcommand)]
    pub action: OidcCmd,
}

#[derive(Debug, Subcommand)]
pub enum OidcCmd {
    /// Manage OIDC trust policies
    Trust {
        #[command(subcommand)]
        action: OidcTrustCmd,
    },
    /// Exchange a short-lived OIDC JWT for a scoped Loom bearer token
    Exchange {
        #[arg(long, env = "LOOM_OIDC_JWT")]
        jwt: String,
        #[arg(long)]
        audience: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum OidcTrustCmd {
    Add {
        #[arg(long)]
        issuer: String,
        #[arg(long = "subject")]
        subject_pattern: String,
        #[arg(long, default_value = "https://veyll-lang.github.io/loom")]
        audience: String,
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Remove {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Elvish,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    #[arg(value_enum)]
    pub shell: ShellArg,
}

#[derive(Debug, Args)]
pub struct ManpageArgs {
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1:7420")]
    pub bind: String,
    #[arg(long, default_value = "./loom-data")]
    pub data_dir: PathBuf,
    #[arg(long)]
    pub require_auth: bool,
    #[arg(long, env = "LOOM_BOOTSTRAP_TOKEN")]
    pub bootstrap_token: Option<String>,
    #[arg(long)]
    pub audit_log: Option<PathBuf>,
    #[arg(long, default_value_t = 50 * 1024 * 1024)]
    pub max_archive_bytes: usize,
    #[arg(long, default_value_t = 120)]
    pub write_rate_limit: u32,
    #[arg(long)]
    pub open: bool,
}
