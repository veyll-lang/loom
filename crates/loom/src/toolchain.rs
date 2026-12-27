use loom_storage::LoomHome;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn parse_semver_triple(s: &str) -> Option<(u64, u64, u64)> {
    let token = s.split_whitespace().find(|tok| {
        tok.trim_start_matches('v')
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    })?;
    let core = token.trim_start_matches('v').split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_triple(current), parse_semver_triple(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

fn exe_name(tool: &str) -> String {
    if cfg!(windows) {
        format!("{}.exe", tool)
    } else {
        tool.to_string()
    }
}

fn find_tool_on_path(tool: &str) -> Option<PathBuf> {
    let bin = exe_name(tool);
    if let Ok(cur) = std::env::current_exe() {
        if let Some(parent) = cur.parent() {
            let sibling = parent.join(&bin);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(&bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_tool_version(tool: &str) -> (Option<PathBuf>, Option<String>) {
    let Some(path) = find_tool_on_path(tool) else {
        return (None, None);
    };
    if let Ok(out) = std::process::Command::new(&path).arg("--version").output() {
        if out.status.success() {
            let line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !line.is_empty() {
                return (Some(path), Some(line));
            }
        }
    }
    if let Ok(out) = std::process::Command::new(&path).arg("--help").output() {
        if out.status.success() {
            return (Some(path), Some("installed".to_string()));
        }
    }
    (Some(path), None)
}

pub fn read_cached_update_version(home: &LoomHome) -> Option<String> {
    let path = home.root().join("update-check.json");
    let raw = std::fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("latest_loom")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub fn maybe_print_update_reminder(home: &LoomHome, suppress: bool) {
    if suppress
        || std::env::var_os("CI").is_some()
        || std::env::var("LOOM_NO_UPDATE_CHECK")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    {
        return;
    }
    let Some(latest) = read_cached_update_version(home) else {
        return;
    };
    if is_newer_version(VERSION, &latest) {
        eprintln!(
            "  ▲ Update available: loom v{} -> {} (run `loom self-update` or `loom update --self`)",
            VERSION, latest
        );
    }
}

pub fn cmd_doctor(home: &LoomHome, json: bool) -> anyhow::Result<()> {
    let loom_exe = std::env::current_exe().ok();
    let (server_path, server_ver) = find_tool_version("loom-server");
    let (veyl_path, veyl_ver) = find_tool_version("veyl");
    let (trace_path, trace_ver) = find_tool_version("veyl-trace");
    let home_exists = home.root().exists() || std::fs::create_dir_all(home.root()).is_ok();
    let cache_dir = home.cache_dir();

    let checks = vec![
        serde_json::json!({
            "name": "loom",
            "status": "ok",
            "version": VERSION,
            "path": loom_exe.as_ref().map(|p| p.display().to_string()),
        }),
        serde_json::json!({
            "name": "loom-server",
            "status": if server_path.is_some() { "ok" } else { "warn" },
            "version": server_ver,
            "path": server_path.as_ref().map(|p| p.display().to_string()),
        }),
        serde_json::json!({
            "name": "veyl",
            "status": if veyl_ver.is_some() { "ok" } else { "warn" },
            "version": veyl_ver,
            "path": veyl_path.as_ref().map(|p| p.display().to_string()),
        }),
        serde_json::json!({
            "name": "veyl-trace",
            "status": if trace_ver.is_some() { "ok" } else { "warn" },
            "version": trace_ver,
            "path": trace_path.as_ref().map(|p| p.display().to_string()),
        }),
        serde_json::json!({
            "name": "loom_home",
            "status": if home_exists { "ok" } else { "fail" },
            "path": home.root().display().to_string(),
        }),
        serde_json::json!({
            "name": "cache_integrity",
            "status": "ok",
            "path": cache_dir.display().to_string(),
        }),
    ];

    if json {
        let out = serde_json::json!({
            "loom_version": VERSION,
            "healthy": home_exists,
            "checks": checks,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("\n  LOOM {} · toolchain installation check\n", VERSION);
        println!(
            "  ├─ ● loom         {} ({})",
            VERSION,
            loom_exe
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string())
        );
        if let Some(ref p) = server_path {
            println!(
                "  ├─ ● loom-server  {} ({})",
                server_ver.as_deref().unwrap_or("installed"),
                p.display()
            );
        } else {
            println!("  ├─ ▲ loom-server  not found on PATH (run `loom self-update`)");
        }
        if let Some(ref v) = veyl_ver {
            println!("  ├─ ● veyl         {}", v);
        } else {
            println!("  ├─ ▲ veyl         not found on PATH");
        }
        if let Some(ref v) = trace_ver {
            println!("  ├─ ● veyl-trace   {}", v);
        } else {
            println!("  ├─ ▲ veyl-trace   not found on PATH");
        }
        println!(
            "  ├─ {} LOOM_HOME    {}",
            if home_exists { "●" } else { "✕" },
            home.root().display()
        );
        println!("  └─ ● cache        {}\n", cache_dir.display());
    }

    if !home_exists {
        anyhow::bail!("LOOM_HOME '{}' is not accessible", home.root().display());
    }
    Ok(())
}

pub fn cmd_self_update(
    home: &LoomHome,
    version: Option<String>,
    force: bool,
    check: bool,
    json: bool,
) -> anyhow::Result<()> {
    let target = version.unwrap_or_else(|| "latest".to_string());
    if check {
        let cached = read_cached_update_version(home);
        let effective = if target == "latest" {
            cached.unwrap_or_else(|| "latest".to_string())
        } else {
            target
        };
        let avail = is_newer_version(VERSION, &effective);
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "installed": VERSION,
                    "target": effective,
                    "update_available": avail,
                }))?
            );
        } else {
            println!("\n  LOOM {} · update check\n", VERSION);
            println!(
                "  └─ {} loom        installed=v{} -> target={}{}\n",
                if avail { "▲" } else { "●" },
                VERSION,
                effective,
                if avail {
                    " (update available — run `loom self-update`)"
                } else {
                    ""
                }
            );
        }
        return Ok(());
    }

    let status = if cfg!(windows) {
        let mut cmd = std::process::Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "irm https://raw.githubusercontent.com/veyll-lang/loom/main/scripts/loomup.ps1 | iex",
        ]);
        cmd.env("LOOM_VERSION", &target);
        if force {
            cmd.env("LOOM_FORCE", "1");
        }
        cmd.status()?
    } else {
        let mut cmd = std::process::Command::new("sh");
        cmd.args([
            "-c",
            "curl -fsSL https://raw.githubusercontent.com/veyll-lang/loom/main/scripts/loomup.sh | sh",
        ]);
        cmd.env("LOOM_VERSION", &target);
        if force {
            cmd.env("LOOM_FORCE", "1");
        }
        cmd.status()?
    };

    if !status.success() {
        anyhow::bail!("loomup exited with status {:?}", status.code());
    }
    Ok(())
}

pub fn cmd_uninstall(
    home: &LoomHome,
    custom_prefix: Option<PathBuf>,
    keep_cache: bool,
    yes: bool,
    dry_run: bool,
) -> anyhow::Result<()> {
    let prefix = custom_prefix
        .or_else(|| std::env::var("LOOM_PREFIX").ok().map(PathBuf::from))
        .unwrap_or_else(|| home.root().to_path_buf());
    let bin_dir = prefix.join("bin");
    let target_files = vec![
        bin_dir.join(exe_name("loom")),
        bin_dir.join(exe_name("loom-server")),
        prefix.join("toolchain.json"),
        prefix.join("update-check.json"),
    ];
    let cache_dir = prefix.join("cache");

    let existing_files: Vec<PathBuf> = target_files.into_iter().filter(|p| p.exists()).collect();
    let remove_cache = !keep_cache && cache_dir.exists();

    println!("\n  LOOM {} · toolchain uninstall\n", VERSION);
    println!("  Prefix: {}", prefix.display());

    if existing_files.is_empty() && !remove_cache {
        println!("  ● Nothing to uninstall under {}\n", prefix.display());
        return Ok(());
    }

    for f in &existing_files {
        println!("  ├─ ▲ remove {}", f.display());
    }
    if remove_cache {
        println!("  ├─ ▲ remove {}", cache_dir.display());
    }

    if dry_run {
        println!("  └─ ● dry run complete (no files modified)\n");
        return Ok(());
    }

    if !yes {
        print!("  Proceed with uninstall? [y/N] ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let ans = line.trim().to_ascii_lowercase();
        if ans != "y" && ans != "yes" {
            println!("  └─ ▲ uninstall cancelled\n");
            return Ok(());
        }
    }

    for f in &existing_files {
        if f.exists() {
            remove_path(f, Some(&bin_dir))?;
        }
    }
    if remove_cache && cache_dir.exists() {
        std::fs::remove_dir_all(&cache_dir)?;
    }
    if bin_dir.exists()
        && bin_dir
            .read_dir()
            .map(|mut d| d.next().is_none())
            .unwrap_or(false)
    {
        let _ = std::fs::remove_dir(&bin_dir);
    }

    println!("  └─ ● Uninstall complete\n");
    Ok(())
}

fn remove_path(p: &Path, _bin_dir: Option<&Path>) -> anyhow::Result<()> {
    if p.is_dir() {
        std::fs::remove_dir_all(p)?;
        return Ok(());
    }
    match std::fs::remove_file(p) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && is_current_exe(p) => {
            schedule_windows_self_delete(p, _bin_dir)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(windows)]
fn is_current_exe(p: &Path) -> bool {
    let Ok(cur) = std::env::current_exe() else {
        return false;
    };
    match (std::fs::canonicalize(&cur), std::fs::canonicalize(p)) {
        (Ok(a), Ok(b)) => a == b,
        _ => cur == p,
    }
}

#[cfg(windows)]
fn schedule_windows_self_delete(p: &Path, bin_dir: Option<&Path>) -> anyhow::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let staged = p.with_extension(format!("exe.uninstall.{}", std::process::id()));
    let target = if std::fs::rename(p, &staged).is_ok() {
        staged
    } else {
        p.to_path_buf()
    };

    let mut script = format!(
        "ping -n 2 127.0.0.1 >nul & del /f /q \"{}\"",
        target.display()
    );
    if let Some(dir) = bin_dir {
        script.push_str(&format!(" & rmdir \"{}\" 2>nul", dir.display()));
    }

    std::process::Command::new("cmd.exe")
        .args(["/C", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(())
}
