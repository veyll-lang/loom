use crate::cli::TreeFormat;
use loom_core::{PackageClass, VeylLockfile};
use std::collections::{BTreeMap, BTreeSet};

pub fn render_tree(
    lock: &VeylLockfile,
    format: TreeFormat,
    show_constraints: bool,
    duplicates_only: bool,
    workspace_mode: bool,
    class_filter: Option<PackageClass>,
) -> anyhow::Result<String> {
    match format {
        TreeFormat::Json => Ok(serde_json::to_string_pretty(lock)?),
        TreeFormat::Dot => Ok(render_dot(lock, show_constraints, class_filter)),
        TreeFormat::Mermaid => Ok(render_mermaid(lock, show_constraints, class_filter)),
        TreeFormat::Text => Ok(render_text(
            lock,
            show_constraints,
            duplicates_only,
            workspace_mode,
            class_filter,
        )),
    }
}

fn render_text(
    lock: &VeylLockfile,
    show_constraints: bool,
    duplicates_only: bool,
    workspace_mode: bool,
    class_filter: Option<PackageClass>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("● {}\n", lock.root_package));

    // Identify packages referenced by multiple parents
    let mut parents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (pname, pkg) in &lock.packages {
        for dep in &pkg.dependencies {
            parents
                .entry(dep.as_str())
                .or_default()
                .insert(pname.as_str());
        }
    }

    // Roots are workspace members (when workspace_mode) or packages not referenced by another locked package
    let mut roots: Vec<&str> = if workspace_mode {
        lock.packages
            .iter()
            .filter(|(_, p)| p.source.starts_with("workspace+"))
            .map(|(k, _)| k.as_str())
            .collect()
    } else {
        lock.packages
            .keys()
            .map(String::as_str)
            .filter(|n| !parents.contains_key(*n))
            .collect()
    };
    if roots.is_empty() {
        roots = lock.packages.keys().map(String::as_str).collect();
    }

    let mut visited = BTreeSet::new();
    for (idx, root) in roots.iter().enumerate() {
        let is_last = idx + 1 == roots.len();
        print_node(
            root,
            "",
            is_last,
            lock,
            &parents,
            show_constraints,
            duplicates_only,
            class_filter,
            &mut visited,
            &mut out,
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn print_node<'a>(
    name: &'a str,
    prefix: &str,
    is_last: bool,
    lock: &'a VeylLockfile,
    parents: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    show_constraints: bool,
    duplicates_only: bool,
    class_filter: Option<PackageClass>,
    visited: &mut BTreeSet<&'a str>,
    out: &mut String,
) {
    let Some(pkg) = lock.packages.get(name) else {
        return;
    };
    let is_diamond = parents.get(name).is_some_and(|p| p.len() > 1);
    let class_mismatch = class_filter.is_some_and(|cf| pkg.class != cf);
    if (duplicates_only && !is_diamond) || class_mismatch {
        for dep in &pkg.dependencies {
            print_node(
                dep,
                prefix,
                true,
                lock,
                parents,
                show_constraints,
                duplicates_only,
                class_filter,
                visited,
                out,
            );
        }
        return;
    }

    let branch = if is_last { "└── " } else { "├── " };
    let marker = if is_diamond { "▲" } else { "●" };
    let constraint_suffix = if show_constraints && !pkg.exported_constraints.is_empty() {
        format!(" [{}]", pkg.exported_constraints.join(", "))
    } else {
        String::new()
    };
    let dedup_suffix = if !visited.insert(name) { " (*)" } else { "" };

    out.push_str(&format!(
        "{}{}{} {}@{} [{}]{}{}\n",
        prefix, branch, marker, pkg.name, pkg.version, pkg.class, constraint_suffix, dedup_suffix
    ));

    if dedup_suffix.is_empty() {
        let next_prefix = format!("{}{}", prefix, if is_last { "    " } else { "│   " });
        for (idx, dep) in pkg.dependencies.iter().enumerate() {
            let last_dep = idx + 1 == pkg.dependencies.len();
            print_node(
                dep,
                &next_prefix,
                last_dep,
                lock,
                parents,
                show_constraints,
                duplicates_only,
                class_filter,
                visited,
                out,
            );
        }
    }
}

fn render_dot(
    lock: &VeylLockfile,
    show_constraints: bool,
    class_filter: Option<PackageClass>,
) -> String {
    let mut out = String::from(
        "digraph loom {\n  rankdir=LR;\n  node [shape=box, fontname=\"JetBrains Mono\"];\n",
    );
    let root_id = sanitize_id(&lock.root_package);
    out.push_str(&format!(
        "  \"{}\" [label=\"{}\", color=\"#34D399\"];\n",
        root_id, lock.root_package
    ));

    let mut referenced = BTreeSet::new();
    for pkg in lock.packages.values() {
        for dep in &pkg.dependencies {
            referenced.insert(dep.as_str());
        }
    }

    for (name, pkg) in &lock.packages {
        if class_filter.is_some_and(|cf| pkg.class != cf) {
            continue;
        }
        let label = if show_constraints && !pkg.exported_constraints.is_empty() {
            format!(
                "{}@{} [{}]\\n[{}]",
                pkg.name,
                pkg.version,
                pkg.class,
                pkg.exported_constraints.join(", ")
            )
        } else {
            format!("{}@{} [{}]", pkg.name, pkg.version, pkg.class)
        };
        out.push_str(&format!(
            "  \"{}\" [label=\"{}\"];\n",
            sanitize_id(name),
            label
        ));
        if !referenced.contains(name.as_str()) {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\";\n",
                root_id,
                sanitize_id(name)
            ));
        }
        for dep in &pkg.dependencies {
            out.push_str(&format!(
                "  \"{}\" -> \"{}\";\n",
                sanitize_id(name),
                sanitize_id(dep)
            ));
        }
    }
    out.push_str("}\n");
    out
}

fn render_mermaid(
    lock: &VeylLockfile,
    show_constraints: bool,
    class_filter: Option<PackageClass>,
) -> String {
    let mut out = String::from("flowchart LR\n");
    let root_id = sanitize_id(&lock.root_package);
    out.push_str(&format!("  {}[\"{}\"]\n", root_id, lock.root_package));

    let mut referenced = BTreeSet::new();
    for pkg in lock.packages.values() {
        for dep in &pkg.dependencies {
            referenced.insert(dep.as_str());
        }
    }

    for (name, pkg) in &lock.packages {
        if class_filter.is_some_and(|cf| pkg.class != cf) {
            continue;
        }
        let nid = sanitize_id(name);
        let label = if show_constraints && !pkg.exported_constraints.is_empty() {
            format!(
                "{}@{} [{}] [{}]",
                pkg.name,
                pkg.version,
                pkg.class,
                pkg.exported_constraints.join(", ")
            )
        } else {
            format!("{}@{} [{}]", pkg.name, pkg.version, pkg.class)
        };
        out.push_str(&format!("  {}[\"{}\"]\n", nid, label));
        if !referenced.contains(name.as_str()) {
            out.push_str(&format!("  {} --> {}\n", root_id, nid));
        }
        for dep in &pkg.dependencies {
            out.push_str(&format!("  {} --> {}\n", nid, sanitize_id(dep)));
        }
    }
    out
}

fn sanitize_id(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}
