use crate::audit::{format_audit, run_audit};
use crate::cli::{
    AddArgs, AuditArgs, CacheArgs, CacheCmd, CheckArgs, Cli, Command, InfoArgs, InitArgs,
    InstallArgs, LockArgs, LoginArgs, PackArgs, PublishArgs, RemoveArgs, SearchArgs, ServeArgs,
    TreeArgs, UpdateArgs, VendorArgs, VerifyArgs, WhyArgs, YankArgs,
};
use crate::tree::render_tree;
use loom_core::{
    compute_package_checksum, detect_lockfile_conflicts, extract_conflict_hints, load_lockfile,
    load_manifest, load_workspace, pack_package, sign_attestation, validate_package_name,
    verify_archive_checksum, write_lockfile, write_manifest, DependencySpec, DetailedDependency,
    LockedPackage, PackageMeta, SigningKeyPair, VeylLockfile, VeylManifest, Workspace,
    DEFAULT_REGISTRY_URL,
};
use loom_resolver::{
    diff_lockfiles, explain_why_constraint, explain_why_package, resolve_project,
    resolve_workspace, PackageChange, ResolveOptions, ResolveResult,
};
use loom_server::{start_server, ServerConfig};
use loom_storage::{
    remove_token, resolve_token, save_token, vendor_packages, LocalCache, LoomHome, RegistryClient,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub fn run(cli: Cli) -> anyhow::Result<()> {
    let dir = &cli.manifest_dir;
    let reg_url = cli
        .registry
        .clone()
        .unwrap_or_else(|| DEFAULT_REGISTRY_URL.to_string());
    let home = LoomHome::resolve()?;
    let cache = LocalCache::new(home.clone());

    match cli.command {
        Command::Init(args) => cmd_init(dir, args),
        Command::Add(args) => cmd_add(dir, &reg_url, &home, cache, args),
        Command::Remove(args) => cmd_remove(dir, &reg_url, &home, cache, args),
        Command::Install(args) => cmd_install(dir, &reg_url, &home, cache, args),
        Command::Lock(args) => cmd_lock(dir, &reg_url, &home, cache, args),
        Command::Update(args) => cmd_update(dir, &reg_url, &home, cache, args),
        Command::Check(args) => cmd_check(dir, &reg_url, &home, cache, args),
        Command::Verify(args) => cmd_verify(dir, &reg_url, &home, cache, args),
        Command::Tree(args) => cmd_tree(dir, args),
        Command::Why(args) => cmd_why(dir, args),
        Command::Pack(args) => cmd_pack(dir, args),
        Command::Publish(args) => cmd_publish(dir, &reg_url, &home, cache, args),
        Command::Yank(args) => cmd_yank(&reg_url, &home, cache, args),
        Command::Search(args) => cmd_search(&reg_url, &home, cache, args),
        Command::Info(args) => cmd_info(&reg_url, &home, cache, args),
        Command::Audit(args) => cmd_audit(dir, &reg_url, &home, cache, args),
        Command::Vendor(args) => cmd_vendor(dir, &reg_url, &home, cache, args),
        Command::Cache(args) => cmd_cache(cache, args),
        Command::Login(args) => cmd_login(&reg_url, &home, args),
        Command::Logout(_) => cmd_logout(&reg_url, &home),
        Command::Serve(args) => cmd_serve(args),
    }
}

fn make_client(reg_url: &str, home: &LoomHome, cache: LocalCache, offline: bool) -> RegistryClient {
    let token = resolve_token(home, reg_url);
    RegistryClient::new(reg_url, cache, offline, token)
}

fn resolve_target(
    dir: &Path,
    client: &RegistryClient,
    options: &ResolveOptions,
    workspace_flag: bool,
    package_filter: Option<&str>,
) -> anyhow::Result<ResolveResult> {
    if let Some(ws) = load_workspace(dir)? {
        if let Some(pkg_name) = package_filter {
            let member = ws
                .members
                .get(pkg_name)
                .ok_or_else(|| anyhow::anyhow!("workspace member '{}' not found", pkg_name))?;
            return Ok(resolve_project(&member.abs_path, client, options)?);
        }
        let _ = workspace_flag;
        return Ok(resolve_workspace(&ws, client, options)?);
    }
    if workspace_flag {
        anyhow::bail!("--workspace passed, but no [workspace] found in veyl.toml");
    }
    if let Some(pkg_name) = package_filter {
        let m = load_manifest(dir)?;
        if m.package.name != pkg_name {
            anyhow::bail!("package '{}' not found in {}", pkg_name, dir.display());
        }
    }
    Ok(resolve_project(dir, client, options)?)
}

fn resolve_member_dirs(
    dir: &Path,
    workspace_flag: bool,
    package_filter: Option<&str>,
) -> anyhow::Result<(Option<Workspace>, Vec<std::path::PathBuf>)> {
    if let Some(ws) = load_workspace(dir)? {
        if let Some(pkg_name) = package_filter {
            let member = ws
                .members
                .get(pkg_name)
                .ok_or_else(|| anyhow::anyhow!("workspace member '{}' not found", pkg_name))?;
            return Ok((Some(ws.clone()), vec![member.abs_path.clone()]));
        }
        if workspace_flag || ws.root_package.is_none() {
            let dirs = ws
                .topological_member_order()?
                .into_iter()
                .map(|m| m.abs_path.clone())
                .collect();
            return Ok((Some(ws), dirs));
        }
        return Ok((Some(ws), vec![dir.to_path_buf()]));
    }
    if workspace_flag {
        anyhow::bail!("--workspace passed, but no [workspace] found in veyl.toml");
    }
    Ok((None, vec![dir.to_path_buf()]))
}

fn cmd_init(dir: &Path, args: InitArgs) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir.join("src"))?;
    let name = match args.name {
        Some(n) => n,
        None => dir
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "veyll-pkg".to_string())
            .to_ascii_lowercase()
            .replace(' ', "-"),
    };
    validate_package_name(&name)?;

    let mut constraints = BTreeMap::new();
    constraints.insert("NonNeg".to_string(), "forall t: State(t) >= 0".to_string());

    let manifest = VeylManifest {
        package: PackageMeta {
            name: name.clone(),
            version: "0.1.0".to_string(),
            edition: "2026".to_string(),
            description: format!("Veyll temporal module '{}'", name),
            license: Some("MIT OR Apache-2.0".to_string()),
            repository: None,
            authors: Vec::new(),
            keywords: Vec::new(),
        },
        dependencies: BTreeMap::new(),
        constraints,
        patch: BTreeMap::new(),
    };
    write_manifest(dir, &manifest)?;

    let src_file = if args.lib && !args.bin {
        dir.join("src/lib.vyl")
    } else {
        dir.join("src/main.vyl")
    };
    if !src_file.exists() {
        std::fs::write(
            &src_file,
            "state State(t) : Int = 0\n\nconstraint NonNeg {\n  forall t: State(t) >= 0\n}\n",
        )?;
    }

    println!(
        "● Initialized Veyll package '{}' in {}",
        name,
        dir.display()
    );
    Ok(())
}

fn cmd_add(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: AddArgs,
) -> anyhow::Result<()> {
    let raw_backup = std::fs::read_to_string(dir.join("veyl.toml"))?;
    let mut manifest = load_manifest(dir)?;
    let (pkg_name, ver_req) = match args.spec.split_once('@') {
        Some((n, v)) => (n.to_string(), v.to_string()),
        None => (args.spec.clone(), "^0.1.0".to_string()),
    };
    validate_package_name(&pkg_name)?;

    let spec = if args.path.is_none() && args.required_constraints.is_empty() {
        DependencySpec::Version(ver_req)
    } else {
        DependencySpec::Detailed(DetailedDependency {
            version: ver_req,
            path: args.path,
            required_constraints: args.required_constraints,
            registry: None,
            workspace: false,
        })
    };
    manifest.dependencies.insert(pkg_name.clone(), spec);
    write_manifest(dir, &manifest)?;

    let client = make_client(reg_url, home, cache, false);
    let existing = load_lockfile(dir).ok();
    let res = resolve_project(
        dir,
        &client,
        &ResolveOptions {
            existing_lock: existing.clone(),
            upgrade_targets: None,
            allow_yanked_from_lock: true,
            ..Default::default()
        },
    );

    if args.dry_run {
        let _ = std::fs::write(dir.join("veyl.toml"), &raw_backup);
    }
    let res = res?;

    if args.dry_run {
        let diff = diff_lockfiles(existing.as_ref(), &res.lockfile);
        if args.json {
            println!("{}", serde_json::to_string_pretty(&diff)?);
        } else {
            println!(
                "● [dry-run] Would add '{}': {}",
                pkg_name,
                diff.summary_line()
            );
        }
        return Ok(());
    }

    // Download/cache newly added registry package
    if let Some(locked) = res.lockfile.packages.get(&pkg_name) {
        if !locked.source.starts_with("path+") && !locked.source.starts_with("patch+path+") {
            client.download_archive(&locked.name, &locked.version, &locked.checksum)?;
        }
    }
    write_lockfile(&dir.join("veyl.lock"), &res.lockfile)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&res.lockfile)?);
    } else {
        for w in &res.warnings {
            println!("{}", w);
        }
        if let Some(locked) = res.lockfile.packages.get(&pkg_name) {
            println!(
                "● Added {}@{} (constraints: [{}])",
                locked.name,
                locked.version,
                locked.exported_constraints.join(", ")
            );
        }
    }
    Ok(())
}

fn cmd_remove(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: RemoveArgs,
) -> anyhow::Result<()> {
    let raw_backup = std::fs::read_to_string(dir.join("veyl.toml"))?;
    let mut manifest = load_manifest(dir)?;
    if manifest.dependencies.remove(&args.name).is_none() {
        anyhow::bail!("dependency '{}' not found in veyl.toml", args.name);
    }
    write_manifest(dir, &manifest)?;

    let client = make_client(reg_url, home, cache, false);
    let existing = load_lockfile(dir).ok();
    let res = resolve_project(dir, &client, &ResolveOptions::default())?;

    if args.dry_run {
        let _ = std::fs::write(dir.join("veyl.toml"), &raw_backup);
        let diff = diff_lockfiles(existing.as_ref(), &res.lockfile);
        if args.json {
            println!("{}", serde_json::to_string_pretty(&diff)?);
        } else {
            println!(
                "● [dry-run] Would remove '{}': {}",
                args.name,
                diff.summary_line()
            );
        }
        return Ok(());
    }

    write_lockfile(&dir.join("veyl.lock"), &res.lockfile)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&res.lockfile)?);
    } else {
        println!("● Removed '{}' and pruned veyl.lock", args.name);
    }
    Ok(())
}

fn cmd_install(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: InstallArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache.clone(), args.offline);
    let lock = if args.locked || args.frozen {
        let existing = load_lockfile(dir)?;
        if args.frozen {
            let fresh = resolve_target(
                dir,
                &client,
                &ResolveOptions {
                    existing_lock: Some(existing.clone()),
                    upgrade_targets: None,
                    allow_yanked_from_lock: true,
                    ..Default::default()
                },
                false,
                None,
            )?;
            if fresh.lockfile != existing {
                anyhow::bail!("veyl.lock is out of date (--frozen)");
            }
        }
        existing
    } else {
        let existing = load_lockfile(dir).ok();
        let res = resolve_target(
            dir,
            &client,
            &ResolveOptions {
                existing_lock: existing,
                upgrade_targets: None,
                allow_yanked_from_lock: true,
                ..Default::default()
            },
            false,
            None,
        )?;
        write_lockfile(&dir.join("veyl.lock"), &res.lockfile)?;
        res.lockfile
    };

    let deps_dir = dir.join(".loom").join("deps");
    std::fs::create_dir_all(&deps_dir)?;
    let mut materialized = Vec::new();

    for pkg in lock.packages.values() {
        if pkg.source.starts_with("path+")
            || pkg.source.starts_with("workspace+")
            || pkg.source.starts_with("patch+path+")
        {
            continue;
        }
        let bytes = client.download_archive(&pkg.name, &pkg.version, &pkg.checksum)?;
        verify_archive_checksum(&bytes, &pkg.checksum)?;
        let target = deps_dir.join(format!("{}-{}", pkg.name, pkg.version));
        cache.materialize_to(&pkg.checksum, &target)?;
        materialized.push(format!("{}@{}", pkg.name, pkg.version));
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "installed": materialized,
                "deps_dir": deps_dir.display().to_string(),
            }))?
        );
    } else {
        println!(
            "● Installed {} package(s) into {}",
            materialized.len(),
            deps_dir.display()
        );
    }
    Ok(())
}

fn cmd_lock(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: LockArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, args.offline);
    let lock_path = dir.join("veyl.lock");
    let mut repaired_from_conflict = false;

    let existing = if args.repair && lock_path.exists() {
        let raw = std::fs::read_to_string(&lock_path)?;
        if detect_lockfile_conflicts(&raw) || toml::from_str::<VeylLockfile>(&raw).is_err() {
            repaired_from_conflict = true;
            let hints = extract_conflict_hints(&raw);
            if !args.json {
                println!(
                    "▲ Repairing conflicted/corrupted veyl.lock ({} non-conflicting pin hint(s) preserved)...",
                    hints.len()
                );
            }
            let hint_pkgs: BTreeMap<String, LockedPackage> = hints
                .into_iter()
                .map(|(name, version)| {
                    (
                        name.clone(),
                        LockedPackage {
                            name,
                            version,
                            source: String::new(),
                            checksum: String::new(),
                            exported_constraints: Vec::new(),
                            dependencies: Vec::new(),
                        },
                    )
                })
                .collect();
            Some(VeylLockfile {
                version: 1,
                root_package: String::new(),
                root_checksum: String::new(),
                packages: hint_pkgs,
            })
        } else {
            load_lockfile(dir).ok()
        }
    } else {
        load_lockfile(dir).ok()
    };

    let res = resolve_target(
        dir,
        &client,
        &ResolveOptions {
            existing_lock: existing.clone(),
            upgrade_targets: None,
            allow_yanked_from_lock: true,
            ..Default::default()
        },
        args.workspace,
        args.package.as_deref(),
    )?;

    if args.check {
        let Some(prev) = existing else {
            anyhow::bail!("veyl.lock does not exist (run `loom lock` first)");
        };
        if prev != res.lockfile {
            anyhow::bail!("veyl.lock drift detected: lockfile does not match veyl.toml");
        }
        if args.json {
            println!("{}", serde_json::to_string_pretty(&res.lockfile)?);
        } else {
            println!("● veyl.lock is up to date ({})", res.lockfile.root_checksum);
        }
        return Ok(());
    }

    write_lockfile(&lock_path, &res.lockfile)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res.lockfile)?);
    } else {
        for w in &res.warnings {
            println!("{}", w);
        }
        let prefix = if repaired_from_conflict {
            "● Repaired and locked"
        } else {
            "● Locked"
        };
        println!(
            "{} {} ({} dependencies)",
            prefix,
            res.lockfile.root_package,
            res.lockfile.packages.len()
        );
    }
    Ok(())
}

fn cmd_update(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: UpdateArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    let existing = load_lockfile(dir).ok();
    let mut targets = BTreeSet::new();
    if let Some(p) = &args.package {
        targets.insert(p.clone());
    }
    let res = resolve_target(
        dir,
        &client,
        &ResolveOptions {
            existing_lock: existing.clone(),
            upgrade_targets: Some(targets),
            allow_yanked_from_lock: false,
            ..Default::default()
        },
        false,
        None,
    )?;
    let diff = diff_lockfiles(existing.as_ref(), &res.lockfile);
    if !args.dry_run {
        write_lockfile(&dir.join("veyl.lock"), &res.lockfile)?;
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else if diff.is_empty() {
        println!("● All dependencies are already up to date.");
    } else {
        for change in &diff.changes {
            match change {
                PackageChange::Added { name, version, .. } => {
                    println!("● Added {}@{}", name, version)
                }
                PackageChange::Removed { name, version } => {
                    println!("▲ Removed {}@{}", name, version)
                }
                PackageChange::Updated {
                    name,
                    old_version,
                    new_version,
                    ..
                } => println!("● Updated {}: {} -> {}", name, old_version, new_version),
            }
        }
        println!("{}", diff.summary_line());
    }
    Ok(())
}

fn cmd_check(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: CheckArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    let existing = load_lockfile(dir).ok();
    let res = resolve_target(
        dir,
        &client,
        &ResolveOptions {
            existing_lock: existing,
            upgrade_targets: None,
            allow_yanked_from_lock: true,
            ..Default::default()
        },
        args.workspace,
        args.package.as_deref(),
    )?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "ok",
                "checks": res.constraint_checks,
                "warnings": res.warnings,
            }))?
        );
    } else {
        for w in &res.warnings {
            println!("{}", w);
        }
        for c in &res.constraint_checks {
            println!(
                "● {} -> {}@{} (required: [{}], exported: [{}])",
                c.parent,
                c.dependency,
                c.resolved_version,
                c.required_constraints.join(", "),
                c.exported_constraints.join(", ")
            );
        }
        println!(
            "● All {} temporal constraint edges verified.",
            res.constraint_checks.len()
        );
    }
    Ok(())
}

fn cmd_verify(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: VerifyArgs,
) -> anyhow::Result<()> {
    let lock = load_lockfile(dir)?;
    let canon_root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let actual_root = if let Some(ws) = load_workspace(dir)? {
        ws.compute_root_checksum()?
    } else {
        compute_package_checksum(&canon_root)?
    };
    if actual_root != lock.root_checksum {
        anyhow::bail!(
            "root checksum mismatch: expected {}, got {}",
            lock.root_checksum,
            actual_root
        );
    }

    let client = make_client(reg_url, home, cache.clone(), args.offline);
    let mut verified_pkgs = 0usize;

    for pkg in lock.packages.values() {
        if let Some(filter) = &args.package {
            if &pkg.name != filter {
                continue;
            }
        }
        if let Some(rel) = pkg
            .source
            .strip_prefix("patch+path+")
            .or_else(|| pkg.source.strip_prefix("workspace+"))
            .or_else(|| pkg.source.strip_prefix("path+"))
        {
            let dep_dir = canon_root.join(rel);
            let actual = compute_package_checksum(&dep_dir)?;
            if actual != pkg.checksum {
                anyhow::bail!(
                    "package '{}' checksum mismatch: expected {}, got {}",
                    pkg.name,
                    pkg.checksum,
                    actual
                );
            }
            verified_pkgs += 1;
        } else {
            let bytes = if let Some(cached) = cache.get_archive(&pkg.checksum)? {
                cached
            } else if args.strict {
                anyhow::bail!(
                    "strict verification failed: {}@{} ({}) is not in local cache",
                    pkg.name,
                    pkg.version,
                    pkg.checksum
                );
            } else {
                client.download_archive(&pkg.name, &pkg.version, &pkg.checksum)?
            };
            verify_archive_checksum(&bytes, &pkg.checksum)?;
            verified_pkgs += 1;
        }
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "verified",
                "root_checksum": actual_root,
                "verified_packages": verified_pkgs,
            }))?
        );
    } else {
        println!(
            "● Verified root ({}) and {} locked package(s) via BLAKE3.",
            actual_root, verified_pkgs
        );
    }
    Ok(())
}

fn cmd_tree(dir: &Path, args: TreeArgs) -> anyhow::Result<()> {
    let lock = load_lockfile(dir)?;
    let ws_mode = args.workspace
        || lock
            .packages
            .values()
            .any(|p| p.source.starts_with("workspace+"));
    let rendered = render_tree(
        &lock,
        args.format,
        args.constraints,
        args.duplicates,
        ws_mode,
    )?;
    print!("{}", rendered);
    Ok(())
}

fn cmd_why(dir: &Path, args: WhyArgs) -> anyhow::Result<()> {
    let lock = load_lockfile(dir)?;
    if let Some(constraint) = &args.constraint {
        let rep = explain_why_constraint(dir, &lock, constraint)?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else if rep.exporters.is_empty() && rep.requirers.is_empty() {
            println!(
                "▲ No package in veyl.lock exports or requires '{}'.",
                constraint
            );
        } else {
            println!("● Constraint '{}':", rep.constraint);
            for exp in &rep.exporters {
                println!("  ● exported by {}", exp);
            }
            for (parent, dep) in &rep.requirers {
                println!("  ▲ required by {} -> {}", parent, dep);
            }
        }
        return Ok(());
    }

    let Some(target) = &args.target else {
        anyhow::bail!("provide a <pkg> name or --constraint <Name>");
    };
    let rep = explain_why_package(&lock, target);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else if let Some(ver) = &rep.resolved_version {
        println!(
            "● {}@{} ({})",
            rep.target,
            ver,
            rep.source.as_deref().unwrap_or("unknown")
        );
        if !rep.exported_constraints.is_empty() {
            println!("  constraints: [{}]", rep.exported_constraints.join(", "));
        }
        for path in &rep.paths {
            println!("  ● {}", path.join(" -> "));
        }
    } else {
        println!("✕ Package '{}' is not present in veyl.lock.", target);
    }
    Ok(())
}

fn cmd_pack(dir: &Path, args: PackArgs) -> anyhow::Result<()> {
    let (_, member_dirs) = resolve_member_dirs(dir, args.workspace, args.package.as_deref())?;
    let mut packed_items = Vec::new();

    for mdir in &member_dirs {
        let packed = pack_package(mdir)?;
        let out_path = if member_dirs.len() == 1 {
            args.out.clone().unwrap_or_else(|| {
                mdir.join(format!(
                    "{}-{}.vylpkg",
                    packed.manifest.package.name, packed.manifest.package.version
                ))
            })
        } else {
            mdir.join(format!(
                "{}-{}.vylpkg",
                packed.manifest.package.name, packed.manifest.package.version
            ))
        };
        std::fs::write(&out_path, &packed.bytes)?;
        if args.json {
            packed_items.push(serde_json::json!({
                "file": out_path.display().to_string(),
                "checksum": packed.checksum,
                "bytes": packed.bytes.len(),
                "file_count": packed.file_count,
                "exported_constraints": packed.exported_constraints,
            }));
        } else {
            println!(
                "● Packed {} ({} files, {} bytes, {})",
                out_path.display(),
                packed.file_count,
                packed.bytes.len(),
                packed.checksum
            );
        }
    }

    if args.json {
        if packed_items.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&packed_items[0])?);
        } else {
            println!("{}", serde_json::to_string_pretty(&packed_items)?);
        }
    }
    Ok(())
}

fn cmd_publish(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: PublishArgs,
) -> anyhow::Result<()> {
    let (_, member_dirs) = resolve_member_dirs(dir, args.workspace, args.package.as_deref())?;
    let client = make_client(reg_url, home, cache, false);
    let mut results = Vec::new();

    for mdir in &member_dirs {
        let mut veyl_verified = false;
        if !args.skip_verify {
            if let Ok(output) = std::process::Command::new("veyl")
                .args(["check", "--timeline=all"])
                .current_dir(mdir)
                .output()
            {
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    anyhow::bail!(
                        "`veyl check --timeline=all` failed before publish:\n{}",
                        stderr
                    );
                }
                veyl_verified = true;
            }
        }

        let packed = pack_package(mdir)?;
        let att_json = if let Some(key_hex) = &args.sign_key {
            let kp = SigningKeyPair::from_hex(key_hex)?;
            let att = sign_attestation(
                &kp,
                &packed.manifest.package.name,
                &packed.manifest.package.version,
                &packed.checksum,
                veyl_verified,
            );
            Some(serde_json::to_string(&att)?)
        } else {
            None
        };

        if args.dry_run {
            if args.json {
                results.push(serde_json::json!({
                    "dry_run": true,
                    "package": packed.manifest.package.name,
                    "version": packed.manifest.package.version,
                    "checksum": packed.checksum,
                    "veyl_verified": veyl_verified,
                }));
            } else {
                println!(
                    "● [dry-run] Ready to publish {}@{} ({})",
                    packed.manifest.package.name, packed.manifest.package.version, packed.checksum
                );
            }
            continue;
        }

        let entry = client.publish_archive(&packed.bytes, att_json.as_deref())?;
        if args.json {
            results.push(serde_json::to_value(&entry)?);
        } else {
            println!(
                "● Published {}@{} to {} ({})",
                entry.name, entry.vers, reg_url, entry.cksum
            );
        }
    }

    if args.json {
        if results.len() == 1 {
            println!("{}", serde_json::to_string_pretty(&results[0])?);
        } else {
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
    }
    Ok(())
}

fn cmd_yank(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: YankArgs,
) -> anyhow::Result<()> {
    let Some((name, version)) = args.target.split_once('@') else {
        anyhow::bail!("expected <pkg>@<ver>, got '{}'", args.target);
    };
    let client = make_client(reg_url, home, cache, false);
    let entry = client.yank_version(name, version, args.undo, args.reason.as_deref())?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&entry)?);
    } else if entry.yanked {
        println!("▲ Yanked {}@{}", entry.name, entry.vers);
    } else {
        println!("● Unyanked {}@{}", entry.name, entry.vers);
    }
    Ok(())
}

fn cmd_search(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: SearchArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    let res = client.search(&args.query, args.constraint.as_deref(), args.limit)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else if res.packages.is_empty() {
        println!("▲ No packages matched '{}'.", args.query);
    } else {
        for p in &res.packages {
            let marker = if p.yanked { "▲" } else { "●" };
            println!(
                "{} {}@{} [{}] — {}",
                marker,
                p.name,
                p.latest_version,
                p.exported_constraints.join(", "),
                p.description
            );
        }
    }
    Ok(())
}

fn cmd_info(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: InfoArgs,
) -> anyhow::Result<()> {
    let (name, ver) = match args.target.split_once('@') {
        Some((n, v)) => (n, Some(v)),
        None => (args.target.as_str(), None),
    };
    let client = make_client(reg_url, home, cache, false);
    let detail = client.package_info(name)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&detail)?);
    } else {
        println!("● {} — {}", detail.name, detail.description);
        for v in &detail.versions {
            if ver.is_some_and(|want| want != v.vers) {
                continue;
            }
            let marker = if v.yanked { "▲ YANKED" } else { "●" };
            println!(
                "  {} v{} ({}) [{}]",
                marker,
                v.vers,
                v.cksum,
                v.exported_constraints.join(", ")
            );
        }
    }
    Ok(())
}

fn cmd_audit(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: AuditArgs,
) -> anyhow::Result<()> {
    let lock = load_lockfile(dir)?;
    let client = make_client(reg_url, home, cache, args.offline);
    let report = run_audit(&lock, &client, args.offline)?;
    let formatted = format_audit(&report, args.format)?;
    println!("{}", formatted);
    if !report.passed {
        std::process::exit(2);
    }
    Ok(())
}

fn cmd_vendor(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: VendorArgs,
) -> anyhow::Result<()> {
    let lock = load_lockfile(dir)?;
    let client = make_client(reg_url, home, cache, args.offline);
    let out_dir = if args.out.is_absolute() {
        args.out
    } else {
        dir.join(args.out)
    };
    let report = vendor_packages(&lock, &client, &out_dir)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "● Vendored {} archive(s) to {}",
            report.vendored_count, report.out_dir
        );
    }
    Ok(())
}

fn cmd_cache(cache: LocalCache, args: CacheArgs) -> anyhow::Result<()> {
    match args.action {
        CacheCmd::Stats(j) => {
            let stats = cache.stats()?;
            if j.json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "● Cache ({}): {} blobs ({} bytes), {} unpacked, {} index files",
                    stats.root,
                    stats.blob_count,
                    stats.blob_bytes,
                    stats.unpacked_count,
                    stats.index_entries
                );
            }
        }
        CacheCmd::Clean(j) => {
            cache.clean()?;
            if j.json {
                println!("{}", serde_json::json!({ "status": "cleaned" }));
            } else {
                println!("● Cleaned cache at {}", cache.home().cache_dir().display());
            }
        }
        CacheCmd::Verify(j) => {
            let report = cache.verify_all()?;
            if j.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.corrupted.is_empty() {
                println!("● Verified {} cached .vylpkg blob(s).", report.verified);
            } else {
                for c in &report.corrupted {
                    eprintln!("✕ Corrupted cache blob: {}", c);
                }
                anyhow::bail!("{} corrupted blob(s) detected", report.corrupted.len());
            }
        }
    }
    Ok(())
}

fn cmd_login(reg_url: &str, home: &LoomHome, args: LoginArgs) -> anyhow::Result<()> {
    let token = match args.token {
        Some(t) => t,
        None => std::env::var("LOOM_TOKEN")
            .map_err(|_| anyhow::anyhow!("pass --token <TOKEN> or set LOOM_TOKEN"))?,
    };
    save_token(home, reg_url, &token)?;
    println!("● Saved credentials for {}", reg_url);
    Ok(())
}

fn cmd_logout(reg_url: &str, home: &LoomHome) -> anyhow::Result<()> {
    if remove_token(home, reg_url)? {
        println!("● Removed credentials for {}", reg_url);
    } else {
        println!("▲ No stored credentials found for {}", reg_url);
    }
    Ok(())
}

fn cmd_serve(args: ServeArgs) -> anyhow::Result<()> {
    let handle = start_server(ServerConfig {
        bind: args.bind,
        data_dir: args.data_dir,
        require_auth: args.require_auth,
        bootstrap_token: args.bootstrap_token,
        rate_limit_per_min: 600,
    })?;
    println!(
        "● Loom registry & web portal running at {}",
        handle.base_url()
    );
    if args.open {
        let _ = open_browser(&handle.base_url());
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", url])
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(url).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(url).spawn()?;
    }
    Ok(())
}
