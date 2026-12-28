use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::*;
use crate::span::Span;

/// Lift real-world repository files (systemd units, NFS exports, K8s/Compose YAML, Rust source)
/// into a canonical SysIR `Module` ready for `verify_module` or `analyze_impact`.
pub fn lift_directory(root: &Path) -> Result<Module, String> {
    let mut files = Vec::new();
    collect_files(root, &mut files)?;
    files.sort();

    let mut profiles: BTreeSet<&'static str> = BTreeSet::new();
    profiles.insert("core");

    let mut ops: Vec<Op> = Vec::new();
    let mut lifted_vols: BTreeSet<String> = BTreeSet::new();
    let mut has_sealed_vpc = false;
    let mut sealed_region_ops: Vec<Op> = Vec::new();

    // Pass 1: *.mount files -> tier.vol + net.nfs_mount
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("mount") {
            let content = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            profiles.insert("storage-net");
            lift_systemd_mount(path, &content, &mut ops, &mut lifted_vols);
        }
    }

    // Pass 2: *.service files -> deploy.unit
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("service") {
            let content = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            profiles.insert("storage-net");
            lift_systemd_service(path, &content, &lifted_vols, &mut ops);
        }
    }

    // Pass 3: NFS exports files -> net.nfs_export
    for path in &files {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if fname == "exports" || fname.ends_with(".exports") {
            let content = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            profiles.insert("storage-net");
            lift_nfs_exports(&content, &mut ops);
        }
    }

    // Pass 4: Kubernetes / Compose YAML -> cap.region (NetworkPolicy egress: []), raw hostPath
    for path in &files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "yaml" || ext == "yml" {
            let content = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            if content.contains("kind: NetworkPolicy") && content.contains("egress: []") {
                has_sealed_vpc = true;
            }
            lift_yaml_workloads(path, &content, &mut sealed_region_ops);
        }
    }

    // Pass 5: Rust source (*.rs) -> tool.def, work.agent, cap.closed_set
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            let before = sealed_region_ops.len();
            lift_rust_source(path, &content, &mut sealed_region_ops, &mut profiles);
            let _ = before;
        }
    }

    if has_sealed_vpc {
        ops.push(Op {
            results: vec![],
            dialect: "cap".into(),
            name: "region".into(),
            symbol: Some("lifted_vpc".into()),
            operands: vec![],
            attrs: vec![attr_ident("egress", "none")],
            type_sig: None,
            region: sealed_region_ops,
            span: Span::default(),
        });
    } else {
        ops.extend(sealed_region_ops);
    }

    let mod_name = sanitize_ident(
        root.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("lifted_repo"),
    );

    let profile_list = profiles
        .into_iter()
        .map(|p| AttrValue::Str(p.to_string()))
        .collect();

    Ok(Module {
        name: mod_name,
        attrs: vec![Attr {
            key: "profiles".into(),
            value: AttrValue::List(profile_list),
            span: Span::default(),
        }],
        ops,
        span: Span::default(),
    })
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("failed to read '{}': {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" || name_str == "node_modules" {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn lift_systemd_mount(
    path: &Path,
    content: &str,
    ops: &mut Vec<Op>,
    lifted_vols: &mut BTreeSet<String>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("vol");
    let sym = sanitize_ident(stem);
    let mut where_path = String::new();
    let mut fs_type = String::new();
    let mut options = String::new();

    for line in content.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Where=") {
            where_path = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("Type=") {
            fs_type = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("Options=") {
            options = v.trim().to_string();
        }
    }

    if fs_type.starts_with("nfs") {
        let ver = if options.contains("vers=3") || options.contains("nfsvers=3") {
            3
        } else if options.contains("vers=4") || options.contains("nfsvers=4") {
            4
        } else {
            4
        };
        ops.push(Op {
            results: vec![],
            dialect: "net".into(),
            name: "nfs_mount".into(),
            symbol: Some(sym),
            operands: vec![],
            attrs: vec![
                attr_int("version", ver),
                attr_str("mount_point", &where_path),
            ],
            type_sig: None,
            region: vec![],
            span: Span::default(),
        });
        return;
    }

    let removable = options.contains("nofail")
        || where_path.contains("usb")
        || where_path.contains("archive")
        || where_path.contains("cold");
    let tier = if where_path.contains("state") {
        "state"
    } else if where_path.contains("stage") {
        "stage"
    } else if removable {
        "cold"
    } else {
        "stage"
    };

    lifted_vols.insert(sym.clone());
    let mut attrs = vec![
        attr_ident("tier", tier),
        attr_bool("removable", removable),
    ];
    if !where_path.is_empty() {
        attrs.push(attr_str("mount_root", &where_path));
    }

    ops.push(Op {
        results: vec![sym.clone()],
        dialect: "tier".into(),
        name: "vol".into(),
        symbol: Some(sym),
        operands: vec![],
        attrs,
        type_sig: Some(TypeSig {
            input: TypeExpr::Named {
                dialect: "tier".into(),
                name: "vol".into(),
                args: vec![TypeArg::Ident(tier.into())],
            },
            output: None,
        }),
        region: vec![],
        span: Span::default(),
    });
}

fn lift_systemd_service(
    path: &Path,
    content: &str,
    lifted_vols: &BTreeSet<String>,
    ops: &mut Vec<Op>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("unit");
    let sym = sanitize_ident(stem);
    let mut reqs = Vec::new();
    let mut wants = Vec::new();

    for line in content.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Requires=").or_else(|| t.strip_prefix("BindsTo=")) {
            for dep in rest.split_whitespace() {
                let d = sanitize_ident(dep.trim_end_matches(".mount").trim_end_matches(".service"));
                if lifted_vols.contains(&d) {
                    reqs.push(AttrValue::Value(d));
                }
            }
        } else if let Some(rest) = t.strip_prefix("Wants=") {
            for dep in rest.split_whitespace() {
                let d = sanitize_ident(dep.trim_end_matches(".mount").trim_end_matches(".service"));
                if lifted_vols.contains(&d) {
                    wants.push(AttrValue::Value(d));
                }
            }
        }
    }

    let mut attrs = Vec::new();
    if !reqs.is_empty() {
        attrs.push(Attr {
            key: "requires".into(),
            value: AttrValue::List(reqs),
            span: Span::default(),
        });
    }
    if !wants.is_empty() {
        attrs.push(Attr {
            key: "wants".into(),
            value: AttrValue::List(wants),
            span: Span::default(),
        });
    }

    ops.push(Op {
        results: vec![],
        dialect: "deploy".into(),
        name: "unit".into(),
        symbol: Some(sym),
        operands: vec![],
        attrs,
        type_sig: None,
        region: vec![],
        span: Span::default(),
    });
}

fn lift_nfs_exports(content: &str, ops: &mut Vec<Op>) {
    let mut idx = 0usize;
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        idx += 1;
        let export_path = t.split_whitespace().next().unwrap_or("");
        let mut attrs = vec![attr_str("path", export_path)];
        if let Some(pos) = t.find("fsid=") {
            let after = &t[pos + 5..];
            let fsid_val: String = after
                .chars()
                .take_while(|c| *c != ',' && *c != ')' && !c.is_whitespace())
                .collect();
            if let Ok(n) = fsid_val.parse::<i64>() {
                attrs.push(attr_int("fsid", n));
            } else if !fsid_val.is_empty() {
                attrs.push(attr_str("fsid", &fsid_val));
            }
        }
        ops.push(Op {
            results: vec![],
            dialect: "net".into(),
            name: "nfs_export".into(),
            symbol: Some(format!("nfs_export_{}", idx)),
            operands: vec![],
            attrs,
            type_sig: None,
            region: vec![],
            span: Span::default(),
        });
    }
}

fn lift_yaml_workloads(path: &Path, content: &str, ops: &mut Vec<Op>) {
    let stem = sanitize_ident(path.file_stem().and_then(|s| s.to_str()).unwrap_or("workload"));
    let mut raw_paths = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("path:") {
            let p = rest.trim().trim_matches('"').trim_matches('\'');
            if p.starts_with('/') {
                raw_paths.push(p.to_string());
            }
        }
    }
    if !raw_paths.is_empty() {
        ops.push(Op {
            results: vec![],
            dialect: "deploy".into(),
            name: "unit".into(),
            symbol: Some(format!("yaml_{}", stem)),
            operands: vec![],
            attrs: vec![Attr {
                key: "mounts".into(),
                value: AttrValue::List(raw_paths.into_iter().map(AttrValue::Str).collect()),
                span: Span::default(),
            }],
            type_sig: None,
            region: vec![],
            span: Span::default(),
        });
    }
}

fn lift_rust_source(
    path: &Path,
    content: &str,
    ops: &mut Vec<Op>,
    profiles: &mut BTreeSet<&'static str>,
) {
    let stem = sanitize_ident(path.file_stem().and_then(|s| s.to_str()).unwrap_or("mod"));

    // 1. Lift closed capability enums: `pub enum AdminOp { ... }` / `RootOp`
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if (t.starts_with("pub enum ") || t.starts_with("enum "))
            && (t.contains("RootOp") || t.contains("AdminOp") || t.contains("CapOp"))
        {
            let name = t
                .split_whitespace()
                .nth(if t.starts_with("pub ") { 2 } else { 1 })
                .unwrap_or("ops")
                .trim_end_matches('{')
                .to_string();
            let mut variants = Vec::new();
            i += 1;
            while i < lines.len() && !lines[i].trim().starts_with('}') {
                let v = lines[i].trim().trim_end_matches(',').split('(').next().unwrap_or("").trim();
                if !v.is_empty() && !v.starts_with("//") && !v.starts_with('#') {
                    variants.push(AttrValue::Ident(sanitize_ident(v)));
                }
                i += 1;
            }
            if !variants.is_empty() {
                let sym = sanitize_ident(&name);
                ops.push(Op {
                    results: vec![sym.clone()],
                    dialect: "cap".into(),
                    name: "closed_set".into(),
                    symbol: Some(sym),
                    operands: vec![],
                    attrs: vec![Attr {
                        key: "ops".into(),
                        value: AttrValue::List(variants),
                        span: Span::default(),
                    }],
                    type_sig: None,
                    region: vec![],
                    span: Span::default(),
                });
            }
        }
        i += 1;
    }

    // Strip `//` line comments so doc/TODO comments mentioning `openat2` or `Command::new`
    // do not create false positives or false negatives.
    let code_only: String = lines
        .iter()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    // 2. Lift path-taking tool handlers in Rust (`fn ...(...path: &Path...)`)
    let has_openat2 = code_only.contains("RESOLVE_NO_SYMLINKS") || code_only.contains("openat2");
    for line in &lines {
        let t = line.trim();
        if (t.starts_with("pub fn ") || t.starts_with("fn "))
            && (t.contains("file_path") || t.contains("image_path") || t.contains("artifact_path"))
        {
            profiles.insert("ai-agents");
            let fn_name = t
                .split_whitespace()
                .nth(if t.starts_with("pub ") { 2 } else { 1 })
                .unwrap_or("tool")
                .split('(')
                .next()
                .unwrap_or("tool");
            let mut attrs = vec![
                attr_ident("access", "read_only"),
                attr_ident("error_contract", "actionable_hint"),
                attr_bool("accepts_path", true),
                Attr {
                    key: "path_allowlist".into(),
                    value: AttrValue::List(vec![AttrValue::Str("scratch:work/<job>".into())]),
                    span: Span::default(),
                },
                attr_bool("blocks_restricted", true),
            ];
            if has_openat2 {
                attrs.push(attr_bool("kernel_openat2_no_symlinks", true));
            }
            ops.push(Op {
                results: vec![],
                dialect: "tool".into(),
                name: "def".into(),
                symbol: Some(sanitize_ident(fn_name)),
                operands: vec![],
                attrs,
                type_sig: None,
                region: vec![],
                span: Span::default(),
            });
        }
    }

    // 3. Lift untrusted agent files that shell out (`Command::new("sh"|"bash")`)
    let is_agent_file = stem.contains("agent")
        || stem.contains("bot")
        || content.contains("sysir:trust=untrusted");
    let shells_out = code_only.contains("Command::new(\"sh\")")
        || code_only.contains("Command::new(\"bash\")")
        || code_only.contains("Command::new(\"/bin/sh\")");
    if is_agent_file {
        let mut attrs = vec![attr_ident("trust", "untrusted")];
        if shells_out {
            attrs.push(Attr {
                key: "effects".into(),
                value: AttrValue::List(vec![AttrValue::Type(TypeExpr::Named {
                    dialect: "eff".into(),
                    name: "shell".into(),
                    args: vec![],
                })]),
                span: Span::default(),
            });
        }
        ops.push(Op {
            results: vec![],
            dialect: "work".into(),
            name: "agent".into(),
            symbol: Some(stem),
            operands: vec![],
            attrs,
            type_sig: None,
            region: vec![],
            span: Span::default(),
        });
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

fn attr_str(k: &str, v: &str) -> Attr {
    Attr {
        key: k.into(),
        value: AttrValue::Str(v.into()),
        span: Span::default(),
    }
}

fn attr_ident(k: &str, v: &str) -> Attr {
    Attr {
        key: k.into(),
        value: AttrValue::Ident(v.into()),
        span: Span::default(),
    }
}

fn attr_bool(k: &str, v: bool) -> Attr {
    Attr {
        key: k.into(),
        value: AttrValue::Bool(v),
        span: Span::default(),
    }
}

fn attr_int(k: &str, v: i64) -> Attr {
    Attr {
        key: k.into(),
        value: AttrValue::Int(v),
        span: Span::default(),
    }
}
