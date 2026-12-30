use crate::audit::{format_audit, run_audit, AuditPolicy};
use crate::cli::{
    AddArgs, AuditArgs, BundleArgs, BundleCmd, CacheArgs, CacheCmd, CheckArgs, Cli, Command,
    CompatArgs, CompletionsArgs, FailOnSeverity, InfoArgs, InitArgs, InstallArgs, KeyArgs, KeyCmd,
    LockArgs, LoginArgs, ManpageArgs, MirrorArgs, MirrorCmd, OidcArgs, OidcCmd, OidcTrustCmd,
    OwnerArgs, OwnerCmd, PackArgs, PublishArgs, RemoveArgs, SbomArgs, SbomFormatArg, SearchArgs,
    ServeArgs, ShellArg, TlogArgs, TlogCmd, TokenArgs, TokenCmd, TreeArgs, UpdateArgs, VendorArgs,
    VerifyArgs, WhyArgs, YankArgs,
};
use crate::tree::render_tree;
use loom_core::{
    compare_contracts, compute_contract_bundle_hash, compute_package_checksum,
    detect_lockfile_conflicts, extract_conflict_hints, inspect_archive, load_lockfile,
    load_manifest, load_workspace, pack_package_with_proofs, parse_constraint_signature,
    sign_attestation, validate_package_class_rules, validate_package_name,
    validate_vyl_constraint_syntax, verify_archive_checksum, write_lockfile, write_manifest,
    CompatLevel, ConstraintProofRecord, ConstraintSignature, DependencySpec, DetailedDependency,
    LockedPackage, PackageClass, PackageMeta, ProofBundle, ProofStatus, SemverBump, SigningKeyPair,
    VeylLockfile, VeylManifest, Workspace,
};
use loom_resolver::{
    diff_lockfiles, explain_why_constraint, explain_why_package, resolve_project,
    resolve_workspace, PackageChange, PackageIndex, ResolveOptions, ResolveResult,
};
use loom_server::{start_server, ServerConfig};
use loom_storage::{
    create_airgap_bundle, import_airgap_bundle, load_config, remove_token, resolve_access_token,
    resolve_session_token, resolve_token, save_login_session, save_token, sync_mirror,
    vendor_packages, FederatedClient, LocalCache, LoomConfig, LoomHome, MirrorOptions,
    RegistryClient, StorageError,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

pub fn run(cli: Cli) -> anyhow::Result<()> {
    let dir = &cli.manifest_dir;
    let home = LoomHome::resolve()?;
    let cache = LocalCache::new(home.clone());
    let config = load_config(&home, Some(dir)).unwrap_or_default();
    let manifest_regs = load_manifest(dir).map(|m| m.registries).unwrap_or_default();
    let reg_url = config.resolve_registry_url(None, &manifest_regs, cli.registry.as_deref());

    let suppress_reminder = matches!(
        &cli.command,
        Command::Completions(_)
            | Command::Manpage(_)
            | Command::Doctor(_)
            | Command::SelfUpdate(_)
            | Command::Uninstall(_)
            | Command::Serve(_)
    ) || match &cli.command {
        Command::Add(a) => a.json,
        Command::Remove(a) => a.json,
        Command::Install(a) => a.json,
        Command::Lock(a) => a.json,
        Command::Update(a) => a.json,
        Command::Check(a) => a.json,
        Command::Verify(a) => a.json,
        Command::Tree(a) => matches!(a.format, crate::cli::TreeFormat::Json),
        Command::Why(a) => a.json,
        Command::Compat(a) => a.json,
        Command::Pack(a) => a.json,
        Command::Publish(a) => a.json,
        Command::Yank(a) => a.json,
        Command::Search(a) => a.json,
        Command::Info(a) => a.json,
        Command::Audit(a) => !matches!(a.format, crate::cli::AuditFormat::Text),
        _ => false,
    };

    let res = match cli.command {
        Command::Init(args) => cmd_init(dir, args),
        Command::Add(args) => cmd_add(dir, &reg_url, &home, cache, args),
        Command::Remove(args) => cmd_remove(dir, &reg_url, &home, cache, args),
        Command::Install(args) => cmd_install(dir, &reg_url, &home, cache, args),
        Command::Lock(args) => cmd_lock(dir, &reg_url, &home, cache, &config, args),
        Command::Update(args) => cmd_update(dir, &reg_url, &home, cache, args),
        Command::Check(args) => cmd_check(dir, &reg_url, &home, cache, &config, args),
        Command::Verify(args) => cmd_verify(dir, &reg_url, &home, cache, args),
        Command::Tree(args) => cmd_tree(dir, args),
        Command::Why(args) => cmd_why(dir, args),
        Command::Compat(args) => cmd_compat(&reg_url, &home, cache, args),
        Command::Pack(args) => cmd_pack(dir, cache, args),
        Command::Publish(args) => cmd_publish(dir, &reg_url, &home, cache, args),
        Command::Yank(args) => cmd_yank(&reg_url, &home, cache, args),
        Command::Search(args) => cmd_search(&reg_url, &home, cache, args),
        Command::Info(args) => cmd_info(&reg_url, &home, cache, args),
        Command::Audit(args) => cmd_audit(dir, &reg_url, &home, cache, args),
        Command::Sbom(args) => cmd_sbom(dir, args),
        Command::Key(args) => cmd_key(&reg_url, &home, cache, args),
        Command::Tlog(args) => cmd_tlog(&reg_url, &home, cache, args),
        Command::Vendor(args) => cmd_vendor(dir, &reg_url, &home, cache, args),
        Command::Cache(args) => cmd_cache(cache, args),
        Command::Login(args) => cmd_login(&reg_url, &home, cache, args),
        Command::Logout(_) => cmd_logout(&reg_url, &home),
        Command::Owner(args) => cmd_owner(&reg_url, &home, cache, args),
        Command::Mirror(args) => cmd_mirror(&reg_url, cache, args),
        Command::Bundle(args) => cmd_bundle(&reg_url, dir, &home, cache, args),
        Command::Token(args) => cmd_token(&reg_url, &home, cache, args),
        Command::Oidc(args) => cmd_oidc(&reg_url, &home, cache, args),
        Command::Completions(args) => cmd_completions(args),
        Command::Manpage(args) => cmd_manpage(dir, args),
        Command::Serve(args) => cmd_serve(args),
        Command::Doctor(args) => crate::toolchain::cmd_doctor(&home, args.json),
        Command::SelfUpdate(args) => crate::toolchain::cmd_self_update(
            &home,
            args.version,
            args.force,
            args.check,
            args.json,
        ),
        Command::Uninstall(args) => crate::toolchain::cmd_uninstall(
            &home,
            args.prefix,
            args.keep_cache,
            args.yes,
            args.dry_run,
        ),
    };
    if res.is_ok() {
        crate::toolchain::maybe_print_update_reminder(&home, suppress_reminder);
    }
    res
}

fn make_client(reg_url: &str, home: &LoomHome, cache: LocalCache, offline: bool) -> RegistryClient {
    let token = resolve_token(home, reg_url);
    RegistryClient::new(reg_url, cache, offline, token)
}

fn make_federated_client(
    dir: &Path,
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    offline: bool,
    config: &LoomConfig,
) -> loom_resolver::MemoizedPackageIndex<FederatedClient> {
    let token = resolve_token(home, reg_url);
    let manifest_regs = load_workspace(dir)
        .ok()
        .flatten()
        .map(|w| w.config.registries)
        .or_else(|| load_manifest(dir).ok().map(|m| m.registries))
        .unwrap_or_default();
    loom_resolver::MemoizedPackageIndex::new(FederatedClient::new(
        reg_url,
        cache,
        offline,
        token,
        config.clone(),
        manifest_regs,
    ))
}

fn resolve_target(
    dir: &Path,
    client: &dyn PackageIndex,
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
    match args.class {
        PackageClass::Knot => {
            constraints.insert("NonNeg".to_string(), "forall t: Value(t) >= 0".to_string());
        }
        PackageClass::Strand => {
            constraints.insert("Bounded".to_string(), "forall t: Steps(t) >= 0".to_string());
        }
        PackageClass::Weave => {
            constraints.insert("NonNeg".to_string(), "forall t: State(t) >= 0".to_string());
        }
    }

    let manifest = VeylManifest {
        package: PackageMeta {
            name: name.clone(),
            version: "0.1.0".to_string(),
            edition: "2026".to_string(),
            class: args.class,
            description: format!("Veyll {} module '{}'", args.class, name),
            license: Some("MIT OR Apache-2.0".to_string()),
            repository: None,
            authors: Vec::new(),
            keywords: Vec::new(),
        },
        dependencies: BTreeMap::new(),
        constraints,
        patch: BTreeMap::new(),
        registries: BTreeMap::new(),
    };
    write_manifest(dir, &manifest)?;

    let src_file = if (args.lib && !args.bin) || args.class == PackageClass::Knot {
        dir.join("src/lib.vyl")
    } else {
        dir.join("src/main.vyl")
    };
    if !src_file.exists() {
        let starter = match args.class {
            PackageClass::Knot => {
                "// Pure constraint & invariant pack (knot)\nconstraint NonNeg {\n  forall t: Value(t) >= 0\n}\n"
            }
            PackageClass::Strand => {
                "// Temporal state & reversible transition primitive (strand)\nstate Steps(t) : Int = 0\n\nconstraint Bounded {\n  forall t: Steps(t) >= 0\n}\n\nSteps(t) ~> Steps(t) + 1\n"
            }
            PackageClass::Weave => {
                "// Verified domain module, math kernel, or tooling (weave)\nstate State(t) : Int = 0\n\nconstraint NonNeg {\n  forall t: State(t) >= 0\n}\n"
            }
        };
        std::fs::write(&src_file, starter)?;
    }

    println!(
        "● Initialized Veyll {} package '{}' in {}",
        args.class,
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
    let toml_path = dir.join("veyl.toml");
    if !toml_path.exists() {
        anyhow::bail!(
            "No veyl.toml found in {}. Run `loom init` first to create a Veyll project.",
            dir.display()
        );
    }
    let raw_backup = std::fs::read_to_string(&toml_path)?;
    let mut manifest = load_manifest(dir)?;
    let (pkg_name, explicit_ver) = if let Some(rest) = args.spec.strip_prefix('@') {
        match rest.split_once('@') {
            Some((n, v)) => (format!("@{}", n), Some(v.to_string())),
            None => (args.spec.clone(), None),
        }
    } else {
        match args.spec.split_once('@') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (args.spec.clone(), None),
        }
    };
    validate_package_name(&pkg_name)?;

    let client = make_client(reg_url, home, cache, false);
    let ver_req = match explicit_ver {
        Some(v) => v,
        None => client
            .fetch_index(&pkg_name)
            .ok()
            .and_then(|entries| {
                entries
                    .into_iter()
                    .filter(|e| !e.yanked)
                    .filter_map(|e| semver::Version::parse(&e.vers).ok().map(|sv| (sv, e.vers)))
                    .max_by(|a, b| a.0.cmp(&b.0))
                    .map(|(_, v)| format!("^{}", v))
            })
            .unwrap_or_else(|| "^0.1.0".to_string()),
    };

    let spec = if args.path.is_none() && args.required_constraints.is_empty() {
        DependencySpec::Version(ver_req)
    } else {
        DependencySpec::Detailed(DetailedDependency {
            version: ver_req,
            path: args.path,
            required_constraints: args.required_constraints,
            required_constraint_sigs: BTreeMap::new(),
            registry: None,
            workspace: false,
        })
    };
    manifest.dependencies.insert(pkg_name.clone(), spec);
    write_manifest(dir, &manifest)?;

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
    let mut client = make_client(reg_url, home, cache.clone(), args.offline);
    let vendor_dir = dir.join("vendor");
    if vendor_dir.is_dir() {
        client = client.with_vendor_dir(vendor_dir);
    }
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
    let jobs = args.jobs.unwrap_or(4);
    let materialized =
        loom_storage::materialize_lockfile_parallel(&lock, &client, &cache, &deps_dir, jobs)?;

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
    config: &LoomConfig,
    args: LockArgs,
) -> anyhow::Result<()> {
    let client = make_federated_client(dir, reg_url, home, cache, args.offline, config);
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
                            class: PackageClass::default(),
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
            strict_classes: args.strict_classes,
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
    if args.self_update || args.check || args.version.is_some() {
        return crate::toolchain::cmd_self_update(
            home,
            args.version,
            args.force,
            args.check,
            args.json,
        );
    }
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
    config: &LoomConfig,
    args: CheckArgs,
) -> anyhow::Result<()> {
    let client = make_federated_client(dir, reg_url, home, cache, false, config);
    let existing = load_lockfile(dir).ok();
    let (_, member_dirs) = resolve_member_dirs(dir, args.workspace, args.package.as_deref())?;
    let mut class_warnings = Vec::new();
    for mdir in &member_dirs {
        let m = load_manifest(mdir)?;
        let cw = validate_package_class_rules(mdir, &m)?;
        if args.strict_classes && !cw.is_empty() {
            anyhow::bail!("✕ knot purity violation: {}", cw.join("; "));
        }
        class_warnings.extend(cw);
    }

    let res = resolve_target(
        dir,
        &client,
        &ResolveOptions {
            existing_lock: existing,
            upgrade_targets: None,
            allow_yanked_from_lock: true,
            strict_classes: args.strict_classes,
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
                "class_warnings": class_warnings,
            }))?
        );
    } else {
        for cw in &class_warnings {
            println!("▲ {}", cw);
        }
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
            if args.proofs {
                let inspection = inspect_archive(&bytes)?;
                match inspection.proof_bundle {
                    Some(bundle) => {
                        bundle.verify_integrity()?;
                        if bundle.status != ProofStatus::Verified && !args.allow_unproven {
                            anyhow::bail!(
                                "package {}@{} has {:?} proof status (pass --allow-unproven to allow)",
                                pkg.name,
                                pkg.version,
                                bundle.status
                            );
                        }
                    }
                    None => {
                        if args.allow_unproven {
                            eprintln!(
                                "▲ {}@{} has no META/proofs.json bundle (allowed via --allow-unproven)",
                                pkg.name, pkg.version
                            );
                        } else {
                            anyhow::bail!(
                                "proof verification failed: {}@{} has no META/proofs.json bundle",
                                pkg.name,
                                pkg.version
                            );
                        }
                    }
                }
            }
            if args.tlog {
                let entries = client.fetch_index(&pkg.name)?;
                let Some(entry) = entries.iter().find(|e| e.vers == pkg.version) else {
                    anyhow::bail!(
                        "tlog verification failed: {}@{} not found in registry index",
                        pkg.name,
                        pkg.version
                    );
                };
                let Some(tlog_idx) = entry.tlog_index else {
                    anyhow::bail!(
                        "tlog verification failed: {}@{} has no transparency log index",
                        pkg.name,
                        pkg.version
                    );
                };
                let proof = client.tlog_inclusion_proof(tlog_idx)?;
                loom_core::verify_inclusion_proof(&proof)?;
                let cp = client.tlog_checkpoint()?;
                if proof.root_hash != cp.root_hash || proof.tree_size != cp.tree_size {
                    anyhow::bail!(
                        "tlog checkpoint mismatch for {}@{}: proof root={} (size={}) != checkpoint root={} (size={})",
                        pkg.name,
                        pkg.version,
                        proof.root_hash,
                        proof.tree_size,
                        cp.root_hash,
                        cp.tree_size
                    );
                }
            }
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
        args.class,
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

fn cmd_compat(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: CompatArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    let old_sigs = load_target_contracts(&args.old, &client)?;
    let new_sigs = load_target_contracts(&args.new, &client)?;
    let report = compare_contracts(&old_sigs, &new_sigs);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{} ({} -> {})", report.summary_line(), args.old, args.new);
        for item in &report.items {
            println!("  {} {}: {}", item.level, item.constraint, item.detail);
        }
    }
    Ok(())
}

fn load_target_contracts(
    target: &str,
    client: &RegistryClient,
) -> anyhow::Result<BTreeMap<String, ConstraintSignature>> {
    let path = Path::new(target);
    if path.exists() && path.is_dir() {
        return Ok(validate_vyl_constraint_syntax(path)?);
    }
    let Some((name, ver)) = target.split_once('@') else {
        anyhow::bail!(
            "target '{}' must be an existing directory or <pkg>@<version>",
            target
        );
    };
    let entries = client.fetch_index(name)?;
    let Some(entry) = entries.iter().find(|e| e.vers == ver) else {
        anyhow::bail!("version '{}@{}' not found in registry", name, ver);
    };
    let mut sigs = BTreeMap::new();
    for (c_name, expr) in &entry.constraint_defs {
        if let Ok(sig) = parse_constraint_signature(c_name, expr) {
            sigs.insert(c_name.clone(), sig);
        }
    }
    Ok(sigs)
}

fn find_veyl_binary() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("VEYL_BIN") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let exe = if cfg!(windows) { "veyl.exe" } else { "veyl" };
        let candidate = std::path::PathBuf::from(home)
            .join(".veyll")
            .join("bin")
            .join(exe);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    Some(std::path::PathBuf::from("veyl"))
}

fn collect_vyl_file_hashes(dir: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let src_dir = dir.join("src");
    if src_dir.exists() {
        for entry in std::fs::read_dir(&src_dir).into_iter().flatten().flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("vyl") {
                if let (Ok(rel), Ok(bytes)) = (p.strip_prefix(dir), std::fs::read(&p)) {
                    files.insert(
                        rel.to_string_lossy().replace('\\', "/"),
                        format!("blake3:{}", hex::encode(blake3::hash(&bytes).as_bytes())),
                    );
                }
            }
        }
    }
    files
}

fn build_or_load_proof_bundle(
    dir: &Path,
    cache: &LocalCache,
    skip_verify: bool,
    allow_unproven: bool,
) -> anyhow::Result<(ProofBundle, bool)> {
    let manifest = load_manifest(dir)?;
    let sigs = validate_vyl_constraint_syntax(dir)?;
    let bundle_hash = compute_contract_bundle_hash(&sigs);
    let checked_files = collect_vyl_file_hashes(dir);

    if let Ok(Some(cached)) = cache.get_proof_bundle(&bundle_hash) {
        if cached.checked_files == checked_files
            && (cached.status == ProofStatus::Verified || allow_unproven)
        {
            return Ok((cached, true));
        }
    }

    let mut status = ProofStatus::Unproven;
    let mut veyl_version = None;

    if !skip_verify {
        if let Some(veyl_bin) = find_veyl_binary() {
            let entry_file = if dir.join("src/lib.vyl").is_file() {
                Some("src/lib.vyl".to_string())
            } else if dir.join("src/main.vyl").is_file() {
                Some("src/main.vyl".to_string())
            } else {
                checked_files.keys().next().cloned()
            };
            if let Some(file_arg) = entry_file {
                if let Ok(output) = std::process::Command::new(&veyl_bin)
                    .args(["check", "--timeline=all", &file_arg])
                    .current_dir(dir)
                    .output()
                {
                    if !output.status.success() {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        anyhow::bail!("`veyl check --timeline=all` failed:\n{}", stderr);
                    }
                    status = ProofStatus::Verified;
                    veyl_version = std::process::Command::new(&veyl_bin)
                        .arg("--version")
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
                }
            }
        }
    }

    if status != ProofStatus::Verified && !allow_unproven && !skip_verify {
        // If veyl binary was not found, treat as Partial unless allow_unproven is false
        status = ProofStatus::Partial;
    }

    let mut constraints = BTreeMap::new();
    for (name, sig) in &sigs {
        constraints.insert(
            name.clone(),
            ConstraintProofRecord {
                contract_hash: sig.contract_hash.clone(),
                status,
                summary: sig.canonical_expr.clone(),
            },
        );
    }

    let bundle = ProofBundle::new(
        &manifest.package.name,
        &manifest.package.version,
        bundle_hash,
        veyl_version,
        status,
        checked_files,
        constraints,
        None,
    );
    let _ = cache.put_proof_bundle(&bundle);
    Ok((bundle, false))
}

fn cmd_pack(dir: &Path, cache: LocalCache, args: PackArgs) -> anyhow::Result<()> {
    let (_, member_dirs) = resolve_member_dirs(dir, args.workspace, args.package.as_deref())?;
    let mut packed_items = Vec::new();

    for mdir in &member_dirs {
        let m = load_manifest(mdir)?;
        let class_warnings = validate_package_class_rules(mdir, &m)?;
        if !args.json {
            for cw in &class_warnings {
                println!("▲ {}", cw);
            }
        }
        let proof_opt = if args.with_proofs {
            let (bundle, cache_hit) = build_or_load_proof_bundle(mdir, &cache, false, true)?;
            if !args.json && cache_hit {
                println!(
                    "● Reused cached proof receipt ({}) for {}",
                    bundle.contract_bundle_hash, bundle.package
                );
            }
            Some(bundle)
        } else {
            None
        };
        let packed = pack_package_with_proofs(mdir, proof_opt.as_ref())?;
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
                "proof_receipt": packed.proof_bundle.as_ref().map(|b| &b.receipt_hash),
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
    if args.init_workflow {
        let wf_dir = dir.join(".github").join("workflows");
        std::fs::create_dir_all(&wf_dir)?;
        let wf_path = wf_dir.join("loom-publish.yml");
        let wf_content = format!(
            "name: Publish to Loom\n\non:\n  push:\n    tags:\n      - \"v*\"\n\npermissions:\n  contents: read\n  id-token: write\n\njobs:\n  publish:\n    uses: veyll-lang/loom/.github/workflows/publish-package.yml@main\n    with:\n      registry-url: \"{}\"\n      strict-classes: true\n      check-semver: true\n      with-proofs: true\n",
            reg_url
        );
        std::fs::write(&wf_path, wf_content)?;
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "workflow": wf_path.display().to_string(),
                    "registry": reg_url,
                }))?
            );
        } else {
            println!("● Wrote {}", wf_path.display());
        }
        return Ok(());
    }

    let (_, member_dirs) = resolve_member_dirs(dir, args.workspace, args.package.as_deref())?;
    let mut client = make_client(reg_url, home, cache.clone(), false);
    if args.oidc {
        if let (Ok(req_url), Ok(req_tok)) = (
            std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL"),
            std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
        ) {
            let trimmed = reg_url.trim_end_matches('/');
            let oidc_aud = if trimmed.contains("loom-ahzk.onrender.com")
                || trimmed.contains("veyll-lang.github.io")
            {
                "https://veyll-lang.github.io/loom"
            } else {
                trimmed
            };
            let jwt = RegistryClient::fetch_github_oidc_jwt(&req_url, &req_tok, oidc_aud)?;
            let exch = client.exchange_oidc_jwt(&jwt, Some(oidc_aud), Some(300))?;
            client = RegistryClient::new(reg_url, cache.clone(), false, Some(exch.token));
        } else {
            anyhow::bail!("--oidc requires GitHub Actions OIDC environment (ACTIONS_ID_TOKEN_REQUEST_URL / TOKEN)");
        }
    }
    if !args.dry_run && !args.oidc {
        let reg_display = display_registry_name(reg_url);
        let probe_tok =
            resolve_session_token(home, reg_url).or_else(|| resolve_access_token(home, reg_url));
        let probe_client = RegistryClient::new(reg_url, cache.clone(), false, probe_tok);
        match probe_client.verify_authenticated_session() {
            Ok(Some(_handle)) => {
                let Some(access_tok) = resolve_access_token(home, reg_url) else {
                    anyhow::bail!(
                        "Missing publish access token for {}. You are logged in, but publishing requires a saved access token. Run `loom token save` and then re-run `loom publish`.",
                        reg_display
                    );
                };
                client = RegistryClient::new(reg_url, cache.clone(), false, Some(access_tok));
            }
            Ok(None) => {
                // Local/unauthenticated registry without `/api/v1/me`.
            }
            Err(StorageError::Unauthorized(_)) => {
                anyhow::bail!("Not logged in to {}. Run `loom login` first.", reg_display);
            }
            Err(other) => return Err(other.into()),
        }
    }
    let mut results = Vec::new();

    for mdir in &member_dirs {
        let manifest = load_manifest(mdir)?;
        let class_warnings = validate_package_class_rules(mdir, &manifest)?;
        if args.strict_classes && !class_warnings.is_empty() {
            anyhow::bail!("✕ knot purity violation: {}", class_warnings.join("; "));
        }
        if !args.json {
            for cw in &class_warnings {
                println!("▲ {}", cw);
            }
        }
        let new_sigs = validate_vyl_constraint_syntax(mdir)?;

        if args.check_semver {
            if let Ok(entries) = client.fetch_index(&manifest.package.name) {
                if let Some(latest) = entries.last() {
                    let mut old_sigs = BTreeMap::new();
                    for (c_name, expr) in &latest.constraint_defs {
                        if let Ok(sig) = parse_constraint_signature(c_name, expr) {
                            old_sigs.insert(c_name.clone(), sig);
                        }
                    }
                    let report = compare_contracts(&old_sigs, &new_sigs);
                    let old_v = semver::Version::parse(&latest.vers)?;
                    let new_v = semver::Version::parse(&manifest.package.version)?;
                    if report.overall == CompatLevel::Breaking {
                        let ok = if old_v.major == 0 {
                            new_v.major > old_v.major || new_v.minor > old_v.minor
                        } else {
                            new_v.major > old_v.major
                        };
                        if !ok {
                            anyhow::bail!(
                                "SemVer check failed ({} -> {}): {} contract change requires a {} bump",
                                latest.vers,
                                manifest.package.version,
                                report.overall,
                                report.required_bump
                            );
                        }
                    } else if report.required_bump == SemverBump::Minor
                        && new_v.major == old_v.major
                        && new_v.minor == old_v.minor
                    {
                        anyhow::bail!(
                            "SemVer check failed ({} -> {}): {} contract change requires at least a minor bump",
                            latest.vers,
                            manifest.package.version,
                            report.overall
                        );
                    }
                }
            }
        }

        let (bundle, _) =
            build_or_load_proof_bundle(mdir, &cache, args.skip_verify, args.allow_unproven)?;
        let veyl_verified = bundle.status == ProofStatus::Verified;
        let proof_opt = if args.skip_verify && !args.allow_unproven {
            None
        } else {
            Some(bundle)
        };

        let packed = pack_package_with_proofs(mdir, proof_opt.as_ref())?;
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
            let preflight = client
                .preflight(&packed.bytes, &packed.checksum, packed.inferred_class)
                .ok();
            if args.json {
                results.push(serde_json::json!({
                    "dry_run": true,
                    "package": packed.manifest.package.name,
                    "version": packed.manifest.package.version,
                    "class": packed.inferred_class,
                    "checksum": packed.checksum,
                    "veyl_verified": veyl_verified,
                    "preflight": preflight,
                }));
            } else {
                println!(
                    "● [dry-run] Ready to publish {}@{} [{}] ({})",
                    packed.manifest.package.name,
                    packed.manifest.package.version,
                    packed.inferred_class,
                    packed.checksum
                );
            }
            continue;
        }

        let publish_res = if args.github {
            Err(StorageError::Unauthorized(
                "Direct package uploads are disabled".to_string(),
            ))
        } else {
            client.publish_archive(&packed.bytes, att_json.as_deref())
        };

        match publish_res {
            Ok(entry) => {
                let tlog_verified = if let Some(idx) = entry.tlog_index {
                    client.tlog_inclusion_proof(idx).is_ok()
                } else {
                    false
                };
                if args.json {
                    let mut v = serde_json::to_value(&entry)?;
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert(
                            "tlog_verified".to_string(),
                            serde_json::json!(tlog_verified),
                        );
                    }
                    results.push(v);
                } else {
                    println!(
                        "● Published {}@{} to {} ({})",
                        entry.name,
                        entry.vers,
                        display_registry_name(reg_url),
                        entry.cksum
                    );
                }
            }
            Err(StorageError::Unauthorized(msg))
                if args.github
                    || msg.contains("Direct package uploads are disabled")
                    || msg.contains("Add from GitHub") =>
            {
                let (repo_url, release_tag, subdir) =
                    resolve_github_publish_target(mdir, &manifest, &args)?;
                let sub = match client.submit_github_package(
                    &repo_url,
                    &release_tag,
                    subdir.as_deref(),
                ) {
                    Ok(v) => v,
                    Err(StorageError::Unauthorized(_)) => {
                        anyhow::bail!(
                            "Publish rejected for {}: access token is missing, invalid, or expired. Run `loom token save` and retry.",
                            display_registry_name(reg_url)
                        );
                    }
                    Err(e) => return Err(e.into()),
                };
                if args.json {
                    results.push(sub);
                } else {
                    let loc = match subdir.as_deref() {
                        Some(s) => format!("{}@{}/{}", repo_url, release_tag, s),
                        None => format!("{}@{}", repo_url, release_tag),
                    };
                    println!(
                        "● Published {}@{} from GitHub ({}) to {}",
                        packed.manifest.package.name,
                        packed.manifest.package.version,
                        loc,
                        display_registry_name(reg_url)
                    );
                }
            }
            Err(e) => return Err(e.into()),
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

fn normalize_git_remote_to_github_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(".git");
    if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        return format!("https://github.com/{}", rest.trim_start_matches('/'));
    }
    if let Some(rest) = trimmed.strip_prefix("ssh://git@github.com/") {
        return format!("https://github.com/{}", rest.trim_start_matches('/'));
    }
    trimmed.to_string()
}

fn git_stdout(dir: &Path, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn resolve_github_publish_target(
    mdir: &Path,
    manifest: &VeylManifest,
    args: &PublishArgs,
) -> anyhow::Result<(String, String, Option<String>)> {
    let repo_url = if let Some(r) = &args.repo {
        normalize_git_remote_to_github_url(r)
    } else if let Some(origin) = git_stdout(mdir, &["remote", "get-url", "origin"]) {
        normalize_git_remote_to_github_url(&origin)
    } else if let Ok(gh_repo) = std::env::var("GITHUB_REPOSITORY") {
        let gh_repo = gh_repo.trim();
        if gh_repo.is_empty() {
            anyhow::bail!("Could not determine GitHub repository URL");
        }
        format!("https://github.com/{}", gh_repo)
    } else if let Some(repo) = &manifest.package.repository {
        normalize_git_remote_to_github_url(repo)
    } else {
        anyhow::bail!(
            "Could not determine GitHub repository URL; pass `--repo <owner/repo>` or set `package.repository` in veyl.toml"
        );
    };

    let release_tag = if let Some(t) = &args.tag {
        t.trim().to_string()
    } else if let Some(exact) = git_stdout(mdir, &["describe", "--tags", "--exact-match", "HEAD"]) {
        exact
    } else if let Ok(ref_name) = std::env::var("GITHUB_REF_NAME") {
        let ref_name = ref_name.trim();
        if ref_name.is_empty() {
            format!("v{}", manifest.package.version)
        } else {
            ref_name.to_string()
        }
    } else {
        format!("v{}", manifest.package.version)
    };

    let subdir = if let Some(s) = &args.subdir {
        let clean = s.trim().replace('\\', "/").trim_matches('/').to_string();
        if clean.is_empty() {
            None
        } else {
            Some(clean)
        }
    } else if let Some(top) = git_stdout(mdir, &["rev-parse", "--show-toplevel"]) {
        let top_canon = std::fs::canonicalize(&top).unwrap_or_else(|_| PathBuf::from(&top));
        let mdir_canon = std::fs::canonicalize(mdir).unwrap_or_else(|_| mdir.to_path_buf());
        match mdir_canon.strip_prefix(&top_canon) {
            Ok(rel) => {
                let s = rel
                    .to_string_lossy()
                    .replace('\\', "/")
                    .trim_matches('/')
                    .to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(s)
                }
            }
            Err(_) => None,
        }
    } else {
        None
    };

    Ok((repo_url, release_tag, subdir))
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
    let res = client.search(
        &args.query,
        args.constraint.as_deref(),
        args.class,
        args.limit,
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else if res.packages.is_empty() {
        println!("▲ No packages matched '{}'.", args.query);
    } else {
        for p in &res.packages {
            let marker = if p.yanked { "▲" } else { "●" };
            println!(
                "{} {}@{} [{}] [{}] — {}",
                marker,
                p.name,
                p.latest_version,
                p.class,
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
        println!("  Class: {}", detail.class);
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
    let fail_on = args.fail_on.map(|s| match s {
        FailOnSeverity::Low => loom_core::AdvisorySeverity::Low,
        FailOnSeverity::Medium => loom_core::AdvisorySeverity::Medium,
        FailOnSeverity::High => loom_core::AdvisorySeverity::High,
        FailOnSeverity::Critical => loom_core::AdvisorySeverity::Critical,
    });
    let policy = AuditPolicy {
        deny_yanked: args.deny_yanked,
        deny_unverified: args.deny_unverified,
        fail_on,
    };
    let report = run_audit(&lock, &client, args.offline, &policy)?;
    let formatted = format_audit(&report, args.format)?;
    println!("{}", formatted);
    if !report.passed {
        std::process::exit(2);
    }
    Ok(())
}

fn cmd_sbom(dir: &Path, args: SbomArgs) -> anyhow::Result<()> {
    let lock = load_lockfile(dir)?;
    let manifest = load_manifest(dir).ok();
    let ts = args.deterministic.then_some("1970-01-01T00:00:00Z");
    let doc = match args.format {
        SbomFormatArg::Cyclonedx => {
            loom_core::generate_cyclonedx_1_5_with_timestamp(manifest.as_ref(), &lock, ts)
        }
        SbomFormatArg::Spdx => {
            loom_core::generate_spdx_2_3_with_timestamp(manifest.as_ref(), &lock, ts)
        }
    };
    let json = serde_json::to_string_pretty(&doc)?;
    if let Some(out) = args.out {
        let dest = if out.is_absolute() {
            out
        } else {
            dir.join(out)
        };
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, format!("{}\n", json))?;
        println!("● Wrote SBOM to {}", dest.display());
    } else {
        println!("{}", json);
    }
    Ok(())
}

fn cmd_key(reg_url: &str, home: &LoomHome, cache: LocalCache, args: KeyArgs) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    match args.action {
        KeyCmd::Register {
            key_id,
            owner,
            pubkey_hex,
            json,
        } => {
            let rec = client.register_maintainer_key(&key_id, &owner, &pubkey_hex)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("● Registered key '{}' for '{}'", rec.key_id, rec.owner);
            }
        }
        KeyCmd::Rotate {
            old_key_id,
            new_key_id,
            new_pubkey_hex,
            json,
        } => {
            let rec = client.rotate_maintainer_key(&old_key_id, &new_key_id, &new_pubkey_hex)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "● Rotated key '{}' -> '{}' (owner: '{}')",
                    old_key_id, rec.key_id, rec.owner
                );
            }
        }
        KeyCmd::Revoke { key_id, json } => {
            let rec = client.revoke_maintainer_key(&key_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("▲ Revoked key '{}' (owner: '{}')", rec.key_id, rec.owner);
            }
        }
        KeyCmd::List { json } => {
            let keys = client.list_maintainer_keys()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&keys)?);
            } else {
                for k in &keys {
                    let marker = if k.revoked_at.is_some() { "✕" } else { "●" };
                    println!(
                        "{} {} owner={} pubkey={}",
                        marker, k.key_id, k.owner, k.pubkey_hex
                    );
                }
            }
        }
    }
    Ok(())
}

fn cmd_tlog(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: TlogArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    match args.action {
        TlogCmd::Checkpoint { json } => {
            let cp = client.tlog_checkpoint()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&cp)?);
            } else {
                println!(
                    "● Tlog checkpoint: tree_size={} root={}",
                    cp.tree_size, cp.root_hash
                );
            }
        }
        TlogCmd::Entries { limit, json } => {
            let entries = client.tlog_entries(limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                for e in &entries {
                    println!(
                        "● #{} [{}] {} {} ({})",
                        e.index, e.timestamp_utc, e.event, e.subject, e.leaf_hash
                    );
                }
            }
        }
        TlogCmd::VerifyInclusion { index, json } => {
            let proof = client.tlog_inclusion_proof(index)?;
            loom_core::verify_inclusion_proof(&proof)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&proof)?);
            } else {
                println!(
                    "● Verified Merkle inclusion for leaf #{} (tree_size={}, root={})",
                    proof.leaf_index, proof.tree_size, proof.root_hash
                );
            }
        }
        TlogCmd::VerifyConsistency {
            first,
            second,
            json,
        } => {
            let proof = client.tlog_consistency_proof(first, second)?;
            loom_core::verify_consistency_proof(&proof)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&proof)?);
            } else {
                println!(
                    "● Verified Merkle consistency from tree_size={} to tree_size={}",
                    proof.first_size, proof.second_size
                );
            }
        }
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
                    "● Cache ({}): {} blobs ({} bytes), {} unpacked, {} index files, {} proof receipts",
                    stats.root,
                    stats.blob_count,
                    stats.blob_bytes,
                    stats.unpacked_count,
                    stats.index_entries,
                    stats.proof_count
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

const PUBLIC_PORTAL_URL: &str = "https://veyll-lang.github.io/loom";

fn is_public_registry_url(reg_url: &str) -> bool {
    let trimmed = reg_url.trim().trim_end_matches('/');
    trimmed == loom_core::DEFAULT_REGISTRY_URL
        || trimmed == PUBLIC_PORTAL_URL
        || trimmed.ends_with(".onrender.com")
        || trimmed.ends_with("loom.veyll.org")
}

fn display_registry_name(reg_url: &str) -> String {
    if is_public_registry_url(reg_url) {
        "Loom Public Registry".to_string()
    } else {
        reg_url.trim().trim_end_matches('/').to_string()
    }
}

fn portal_origin_for_registry(reg_url: &str) -> String {
    let trimmed = reg_url.trim().trim_end_matches('/');
    if is_public_registry_url(trimmed) {
        PUBLIC_PORTAL_URL.to_string()
    } else {
        trimmed.to_string()
    }
}

fn browser_token_portal_url(reg_url: &str) -> String {
    let trimmed = reg_url.trim().trim_end_matches('/');
    if is_public_registry_url(trimmed) {
        format!("{}/#/settings/tokens/new", PUBLIC_PORTAL_URL)
    } else if trimmed.contains("github.io") {
        format!("{}/#/settings/tokens/new", trimmed)
    } else {
        format!("{}/settings/tokens/new", trimmed)
    }
}

fn url_decode_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex_s = &raw[i + 1..i + 3];
            if let Ok(b) = u8::from_str_radix(hex_s, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn browser_oauth_login(reg_url: &str) -> anyhow::Result<(String, Option<String>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let nonce_seed = format!("{}:{}", now_ns, std::process::id());
    let cli_state = hex::encode(&blake3::hash(nonce_seed.as_bytes()).as_bytes()[..16]);

    let origin = portal_origin_for_registry(reg_url);
    let callback_url = format!("http://127.0.0.1:{}/callback", port);
    let login_url = format!(
        "{}/?cli_callback={}&cli_state={}#/login",
        origin, callback_url, cli_state
    );

    println!(
        "● Opening {} in your browser to sign in (Google, GitHub, or Email)...",
        origin
    );
    println!("  Waiting for sign-in to complete...");
    let _ = open_browser(&login_url);

    let (mut stream, _) = listener.accept()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr)?;
        if hdr.trim().is_empty() {
            break;
        }
    }

    let req_path = request_line.split_whitespace().nth(1).unwrap_or("");
    let query = req_path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut session = String::new();
    let mut handle: Option<String> = None;
    let mut state = String::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let val = url_decode_component(v);
            match k {
                "session" => session = val,
                "handle" if !val.trim().is_empty() => handle = Some(val),
                "state" => state = val,
                _ => {}
            }
        }
    }

    if state != cli_state || session.trim().is_empty() {
        let body = "<!doctype html><html><body style=\"font-family:system-ui;padding:2rem\"><h2>Sign-in verification failed</h2><p>State mismatch or missing session. Return to your terminal and retry <code>loom login</code>.</p></body></html>";
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        anyhow::bail!("Browser sign-in failed state verification or returned no session.");
    }

    let body = "<!doctype html><html><body style=\"font-family:system-ui;padding:2rem\"><h2>● Signed in to Loom CLI</h2><p>You can close this tab and return to your terminal.</p></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    Ok((session, handle))
}

fn cmd_login(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: LoginArgs,
) -> anyhow::Result<()> {
    let reg_display = display_registry_name(reg_url);
    if let Some(t) = args.token {
        let clean = t.trim();
        if clean.is_empty() {
            anyhow::bail!("No session token provided.");
        }
        save_login_session(home, reg_url, clean, None)?;
        println!("● Logged in to {}", reg_display);
        return Ok(());
    }

    if !args.force {
        if let Some(sess) = resolve_session_token(home, reg_url) {
            let probe = RegistryClient::new(reg_url, cache, false, Some(sess));
            if let Ok(Some(handle)) = probe.verify_authenticated_session() {
                println!("● Already logged in as @{} ({})", handle, reg_display);
                if resolve_access_token(home, reg_url).is_some() {
                    println!("  ● Access token configured");
                } else {
                    println!(
                        "  ▲ No access token saved yet — run `loom token save` before publishing"
                    );
                }
                return Ok(());
            }
        }
    }

    let (session, handle) = browser_oauth_login(reg_url)?;
    save_login_session(home, reg_url, &session, handle.as_deref())?;
    match handle {
        Some(h) => println!("● Logged in as @{} ({})", h, reg_display),
        None => println!("● Logged in to {}", reg_display),
    }
    if resolve_access_token(home, reg_url).is_none() {
        println!("  ▲ No access token saved yet — run `loom token save` before publishing");
    }
    Ok(())
}

fn cmd_logout(reg_url: &str, home: &LoomHome) -> anyhow::Result<()> {
    let reg_display = display_registry_name(reg_url);
    if remove_token(home, reg_url)? {
        println!("● Logged out and removed credentials for {}", reg_display);
    } else {
        println!("▲ No stored credentials found for {}", reg_display);
    }
    Ok(())
}

fn cmd_owner(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: OwnerArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    match args.action {
        OwnerCmd::List { target, json } => {
            loom_core::validate_scope_or_package(&target)?;
            let owners = client.owner_list(&target)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&owners)?);
            } else {
                println!("● Owners for '{}': [{}]", target, owners.join(", "));
            }
        }
        OwnerCmd::Add {
            target,
            owner,
            json,
        } => {
            loom_core::validate_scope_or_package(&target)?;
            let owners = client.owner_add(&target, &owner)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&owners)?);
            } else {
                println!(
                    "● Added '{}' to '{}' (owners: [{}])",
                    owner,
                    target,
                    owners.join(", ")
                );
            }
        }
        OwnerCmd::Remove {
            target,
            owner,
            json,
        } => {
            loom_core::validate_scope_or_package(&target)?;
            let owners = client.owner_remove(&target, &owner)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&owners)?);
            } else {
                println!(
                    "▲ Removed '{}' from '{}' (owners: [{}])",
                    owner,
                    target,
                    owners.join(", ")
                );
            }
        }
        OwnerCmd::Transfer {
            target,
            from,
            to,
            json,
        } => {
            loom_core::validate_scope_or_package(&target)?;
            let owners = client.owner_transfer(&target, &from, &to)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&owners)?);
            } else {
                println!(
                    "● Transferred '{}' from '{}' to '{}' (owners: [{}])",
                    target,
                    from,
                    to,
                    owners.join(", ")
                );
            }
        }
    }
    Ok(())
}

fn cmd_mirror(reg_url: &str, cache: LocalCache, args: MirrorArgs) -> anyhow::Result<()> {
    match args.action {
        MirrorCmd::Sync {
            upstream,
            out,
            allowlist,
            denylist,
            json,
        } => {
            let up = upstream.unwrap_or_else(|| reg_url.to_string());
            let rep = sync_mirror(
                &MirrorOptions {
                    upstream: up,
                    out_dir: out,
                    allowlist: allowlist.into_iter().collect(),
                    denylist: denylist.into_iter().collect(),
                    class_allowlist: BTreeSet::new(),
                },
                &cache,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{}", rep.summary_line());
            }
        }
        MirrorCmd::Serve { bind, data_dir } => {
            let handle = start_server(ServerConfig {
                bind,
                data_dir,
                require_auth: false,
                bootstrap_token: None,
                rate_limit_per_min: 600,
                ..Default::default()
            })?;
            println!("● Loom mirror server listening at {}", handle.base_url());
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }
    Ok(())
}

fn cmd_bundle(
    reg_url: &str,
    dir: &Path,
    home: &LoomHome,
    cache: LocalCache,
    args: BundleArgs,
) -> anyhow::Result<()> {
    match args.action {
        BundleCmd::Create { out, json } => {
            let lock = load_lockfile(dir)?;
            let client = make_client(reg_url, home, cache, false);
            let out_path = if out.is_absolute() {
                out
            } else {
                dir.join(out)
            };
            let rep = create_airgap_bundle(&lock, &client, &out_path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Created air-gap bundle {} ({} package(s), {})",
                    rep.file, rep.package_count, rep.checksum
                );
            }
        }
        BundleCmd::Import {
            bundle,
            data_dir,
            json,
        } => {
            let rep = import_airgap_bundle(&bundle, &data_dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Imported {} package(s) from {} into {}",
                    rep.package_count,
                    rep.file,
                    data_dir.display()
                );
            }
        }
        BundleCmd::Verify { bundle, json } => {
            let rep = loom_storage::verify_airgap_bundle(&bundle)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "● Verified air-gap bundle {} ({} package(s), {})",
                    rep.file, rep.package_count, rep.checksum
                );
            }
        }
    }
    Ok(())
}

fn cmd_token(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: TokenArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    match args.action {
        TokenCmd::Save { token } => {
            let reg_display = display_registry_name(reg_url);
            let raw = match token {
                Some(t) => t,
                None => {
                    let portal = browser_token_portal_url(reg_url);
                    println!("● Create an access token at {}", portal);
                    print!("  Access token: ");
                    std::io::Write::flush(&mut std::io::stdout())?;
                    let mut input = String::new();
                    std::io::stdin().read_line(&mut input)?;
                    input
                }
            };
            let clean = raw.trim();
            if clean.is_empty() {
                anyhow::bail!("No access token provided.");
            }
            save_token(home, reg_url, clean)?;
            println!("● Saved access token for {}", reg_display);
        }
        TokenCmd::Create {
            name,
            scopes,
            subject,
            ttl_secs,
            json,
        } => {
            let created = client.create_token(&name, &scopes, subject.as_deref(), ttl_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&created)?);
            } else {
                println!(
                    "● Created token {} (name: '{}', scopes: [{}])",
                    created.info.id,
                    created.info.name,
                    created.info.scopes.join(", ")
                );
                println!("  token: {}", created.token);
            }
        }
        TokenCmd::List { json } => {
            let tokens = client.list_tokens()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tokens)?);
            } else {
                for t in &tokens {
                    let marker = if t.revoked_at.is_some() { "✕" } else { "●" };
                    println!(
                        "{} {} ({}) scopes=[{}] subject={}",
                        marker,
                        t.id,
                        t.name,
                        t.scopes.join(","),
                        t.subject
                    );
                }
            }
        }
        TokenCmd::Revoke { id, json } => {
            let info = client.revoke_token(&id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("▲ Revoked token {} ('{}')", info.id, info.name);
            }
        }
        TokenCmd::AuditLogs { limit, json } => {
            let logs = client.list_audit_logs(limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&logs)?);
            } else {
                for entry in &logs {
                    let marker = if entry.outcome == "ok" { "●" } else { "✕" };
                    println!(
                        "{} [{}] {} {} -> {} ({})",
                        marker,
                        entry.timestamp,
                        entry.actor,
                        entry.action,
                        entry.target,
                        entry.outcome
                    );
                }
            }
        }
    }
    Ok(())
}

fn cmd_oidc(
    reg_url: &str,
    home: &LoomHome,
    cache: LocalCache,
    args: OidcArgs,
) -> anyhow::Result<()> {
    let client = make_client(reg_url, home, cache, false);
    match args.action {
        OidcCmd::Trust { action } => match action {
            OidcTrustCmd::Add {
                issuer,
                subject_pattern,
                audience,
                scopes,
                json,
            } => {
                let pol = client.add_oidc_policy(&issuer, &subject_pattern, &audience, &scopes)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&pol)?);
                } else {
                    println!(
                        "● Added OIDC policy {} (issuer={}, subject={})",
                        pol.id, pol.issuer, pol.subject_pattern
                    );
                }
            }
            OidcTrustCmd::List { json } => {
                let list = client.list_oidc_policies()?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    for p in &list {
                        println!(
                            "● {} issuer={} subject={} aud={} scopes=[{}]",
                            p.id,
                            p.issuer,
                            p.subject_pattern,
                            p.audience,
                            p.scopes.join(",")
                        );
                    }
                }
            }
            OidcTrustCmd::Remove { id, json } => {
                client.remove_oidc_policy(&id)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({ "deleted": id }))?
                    );
                } else {
                    println!("▲ Removed OIDC policy {}", id);
                }
            }
        },
        OidcCmd::Exchange {
            jwt,
            audience,
            ttl_secs,
            json,
        } => {
            let res = client.exchange_oidc_jwt(&jwt, audience.as_deref(), ttl_secs)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "● Exchanged OIDC JWT for token {} (expires: {}, scopes: [{}])",
                    res.token_id,
                    res.expires_at,
                    res.scopes.join(", ")
                );
                println!("  token: {}", res.token);
            }
        }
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
        write_rate_limit_per_min: args.write_rate_limit,
        max_archive_bytes: args.max_archive_bytes,
        audit_log_path: args.audit_log,
        ..Default::default()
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

fn cmd_completions(args: CompletionsArgs) -> anyhow::Result<()> {
    use clap::CommandFactory;
    use clap_complete::{generate, Shell};

    let shell = match args.shell {
        ShellArg::Bash => Shell::Bash,
        ShellArg::Zsh => Shell::Zsh,
        ShellArg::Fish => Shell::Fish,
        ShellArg::Powershell => Shell::PowerShell,
        ShellArg::Elvish => Shell::Elvish,
    };
    let mut cmd = Cli::command();
    generate(shell, &mut cmd, "loom", &mut std::io::stdout());
    Ok(())
}

fn cmd_manpage(dir: &Path, args: ManpageArgs) -> anyhow::Result<()> {
    use clap::CommandFactory;

    let cmd = Cli::command();
    let man = clap_mangen::Man::new(cmd);
    let mut buf = Vec::new();
    man.render(&mut buf)?;
    if let Some(out_dir) = args.out {
        let dest_dir = if out_dir.is_absolute() {
            out_dir
        } else {
            dir.join(out_dir)
        };
        std::fs::create_dir_all(&dest_dir)?;
        let out_file = dest_dir.join("loom.1");
        std::fs::write(&out_file, &buf)?;
        println!("● Wrote manpage to {}", out_file.display());
    } else {
        std::io::Write::write_all(&mut std::io::stdout(), &buf)?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::{browser_token_portal_url, display_registry_name};
    use loom_storage::{
        resolve_access_token, resolve_session_token, save_login_session, save_token, LoomHome,
    };

    #[test]
    fn test_browser_token_portal_url_resolves_public_and_local() {
        assert_eq!(
            browser_token_portal_url("https://veyll-lang.github.io/loom/"),
            "https://veyll-lang.github.io/loom/#/settings/tokens/new"
        );
        assert_eq!(
            browser_token_portal_url(loom_core::DEFAULT_REGISTRY_URL),
            "https://veyll-lang.github.io/loom/#/settings/tokens/new"
        );
        assert_eq!(
            browser_token_portal_url("http://127.0.0.1:7420"),
            "http://127.0.0.1:7420/settings/tokens/new"
        );
        assert_eq!(
            display_registry_name(loom_core::DEFAULT_REGISTRY_URL),
            "Loom Public Registry"
        );
        assert_eq!(
            display_registry_name("http://127.0.0.1:7420"),
            "http://127.0.0.1:7420"
        );
    }

    #[test]
    fn test_session_and_access_token_coexist_in_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let home = LoomHome::from_path(tmp.path().to_path_buf());
        let reg = "http://127.0.0.1:7420";
        save_login_session(&home, reg, "sess_abc", Some("alice")).unwrap();
        assert_eq!(
            resolve_session_token(&home, reg).as_deref(),
            Some("sess_abc")
        );
        assert_eq!(resolve_access_token(&home, reg), None);

        save_token(&home, reg, "loom_tok_123").unwrap();
        assert_eq!(
            resolve_session_token(&home, reg).as_deref(),
            Some("sess_abc")
        );
        assert_eq!(
            resolve_access_token(&home, reg).as_deref(),
            Some("loom_tok_123")
        );
    }
}
