use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::*;
use crate::span::Span;

/// Experimental heuristic repository lifter.
///
/// Scans systemd units (`*.mount`, `*.service`), NFS `exports`, Kubernetes/Compose YAML
/// (`hostPath` mounts), and Rust source (`*.rs`) to emit a canonical SysIR `Module` without
/// modifying application code. Only emits attributes directly observed in source — never
/// fabricates unverified security guarantees.
pub fn lift_directory(root: &Path) -> Result<Module, String> {
    lift_directory_with_excludes(root, &[])
}

/// Lift a directory into canonical SysIR while skipping `.sysirignore` entries and explicit `excludes`.
pub fn lift_directory_with_excludes(root: &Path, excludes: &[String]) -> Result<Module, String> {
    let mut ignore_patterns: Vec<String> = excludes
        .iter()
        .map(|s| s.trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let ignore_file = root.join(".sysirignore");
    if let Ok(raw) = fs::read_to_string(&ignore_file) {
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                ignore_patterns.push(t.trim_matches('/').to_string());
            }
        }
    }

    let mut files = Vec::new();
    collect_files(root, root, &ignore_patterns, &mut files)?;
    files.sort();

    let mut profiles: BTreeSet<&'static str> = BTreeSet::new();
    profiles.insert("core");

    let mut ops: Vec<Op> = Vec::new();
    let mut used_syms: BTreeSet<String> = BTreeSet::new();
    let mut lifted_vols: BTreeSet<String> = BTreeSet::new();
    let mut export_idx: usize = 0;

    // Pass 1: *.mount files -> tier.vol + net.nfs_mount
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("mount") {
            let content =
                fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            profiles.insert("storage-net");
            lift_systemd_mount(path, &content, &mut ops, &mut used_syms, &mut lifted_vols);
        }
    }

    // Pass 2: *.service files -> deploy.unit
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("service") {
            let content =
                fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            profiles.insert("storage-net");
            lift_systemd_service(path, &content, &lifted_vols, &mut ops, &mut used_syms);
        }
    }

    // Pass 3: NFS exports files -> net.nfs_export
    for path in &files {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if fname == "exports" || fname.ends_with(".exports") {
            let content =
                fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            profiles.insert("storage-net");
            lift_nfs_exports(&content, &mut export_idx, &mut ops, &mut used_syms);
        }
    }

    // Pass 4: Kubernetes / Docker Compose YAML -> hostPath / bind mounts / privileged
    for path in &files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "yaml" || ext == "yml" {
            let content =
                fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname.contains("compose") {
                lift_docker_compose(path, &content, &mut ops, &mut used_syms);
            } else {
                lift_yaml_workloads(path, &content, &mut ops, &mut used_syms);
            }
        }
    }

    // Pass 4b: Terraform HCL (*.tf) -> aws_security_group egress, aws_s3_bucket / aws_ebs_volume
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("tf") {
            let content =
                fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            lift_terraform_hcl(&content, &mut ops, &mut used_syms, &mut profiles);
        }
    }

    // Pass 5: Rust source (*.rs) -> cap.closed_set, tool.def, work.agent
    for path in &files {
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content =
                fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
            lift_rust_source(path, &content, &mut ops, &mut used_syms, &mut profiles);
        }
    }

    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mod_name = sanitize_ident(
        canon
            .file_name()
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

fn collect_files(
    root: &Path,
    dir: &Path,
    ignores: &[String],
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read '{}': {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" || name_str == "node_modules" {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if ignores
            .iter()
            .any(|ig| rel == *ig || rel.starts_with(&format!("{}/", ig)) || name_str == *ig)
        {
            continue;
        }
        if path.is_dir() {
            collect_files(root, &path, ignores, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn unique_sym(used: &mut BTreeSet<String>, base: &str) -> String {
    let clean = sanitize_ident(base);
    if used.insert(clean.clone()) {
        return clean;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{}_{}", clean, n);
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn lift_systemd_mount(
    path: &Path,
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
    lifted_vols: &mut BTreeSet<String>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("vol");
    let sym = unique_sym(used_syms, stem);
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
        } else {
            4
        };
        ops.push(Op {
            results: vec![],
            dialect: "net".into(),
            name: "nfs_mount".into(),
            symbol: Some(sym),
            operands: vec![],
            attrs: vec![attr_int("version", ver), attr_str("mount_point", &where_path)],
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
    let mut attrs = vec![attr_ident("tier", tier), attr_bool("removable", removable)];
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
    used_syms: &mut BTreeSet<String>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("unit");
    let sym = unique_sym(used_syms, stem);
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

fn lift_nfs_exports(
    content: &str,
    export_idx: &mut usize,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
) {
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        *export_idx += 1;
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
        let sym = unique_sym(used_syms, &format!("nfs_export_{}", *export_idx));
        ops.push(Op {
            results: vec![],
            dialect: "net".into(),
            name: "nfs_export".into(),
            symbol: Some(sym),
            operands: vec![],
            attrs,
            type_sig: None,
            region: vec![],
            span: Span::default(),
        });
    }
}

fn lift_yaml_workloads(
    path: &Path,
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("workload");
    let mut host_paths = Vec::new();
    let mut in_host_path_indent: Option<usize> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if let Some(hp_indent) = in_host_path_indent {
            if indent <= hp_indent {
                in_host_path_indent = None;
            } else if let Some(rest) = trimmed.strip_prefix("path:") {
                let p = rest.trim().trim_matches('"').trim_matches('\'');
                if p.starts_with('/') {
                    host_paths.push(p.to_string());
                }
            }
        }
        if trimmed == "hostPath:" || trimmed.ends_with(" hostPath:") {
            in_host_path_indent = Some(indent);
        }
    }

    if !host_paths.is_empty() {
        let sym = unique_sym(used_syms, &format!("yaml_{}", stem));
        ops.push(Op {
            results: vec![],
            dialect: "deploy".into(),
            name: "unit".into(),
            symbol: Some(sym),
            operands: vec![],
            attrs: vec![Attr {
                key: "mounts".into(),
                value: AttrValue::List(host_paths.into_iter().map(AttrValue::Str).collect()),
                span: Span::default(),
            }],
            type_sig: None,
            region: vec![],
            span: Span::default(),
        });
    }
}

fn lift_docker_compose(
    _path: &Path,
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
) {
    let mut in_services = false;
    let mut services_indent: usize = 0;
    let mut current_svc: Option<(String, usize, Vec<String>, bool)> = None;
    let mut in_volumes = false;

    let flush_svc = |svc: Option<(String, usize, Vec<String>, bool)>,
                     ops: &mut Vec<Op>,
                     used_syms: &mut BTreeSet<String>| {
        if let Some((name, _, mounts, privileged)) = svc {
            let mut attrs = Vec::new();
            if !mounts.is_empty() {
                attrs.push(Attr {
                    key: "mounts".into(),
                    value: AttrValue::List(mounts.into_iter().map(AttrValue::Str).collect()),
                    span: Span::default(),
                });
            }
            if privileged {
                attrs.push(Attr {
                    key: "effects".into(),
                    value: AttrValue::List(vec![AttrValue::Type(TypeExpr::Named {
                        dialect: "eff".into(),
                        name: "root_op".into(),
                        args: vec![],
                    })]),
                    span: Span::default(),
                });
            }
            let sym = unique_sym(used_syms, &format!("compose_{}", name));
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
    };

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if trimmed == "services:" {
            in_services = true;
            services_indent = indent;
            continue;
        }
        if !in_services {
            continue;
        }
        if indent <= services_indent && trimmed.ends_with(':') {
            flush_svc(current_svc.take(), ops, used_syms);
            in_services = false;
            continue;
        }
        // Service header (direct child of `services:`)
        let is_new_svc = match &current_svc {
            None => trimmed.ends_with(':') && !trimmed.starts_with('-'),
            Some((_, svc_indent, _, _)) => {
                indent == *svc_indent && trimmed.ends_with(':') && !trimmed.starts_with('-')
            }
        };
        if is_new_svc {
            flush_svc(current_svc.take(), ops, used_syms);
            let svc_name = trimmed.trim_end_matches(':').trim().to_string();
            current_svc = Some((svc_name, indent, Vec::new(), false));
            in_volumes = false;
            continue;
        }
        if let Some((_, _, ref mut mounts, ref mut privileged)) = current_svc {
            if trimmed == "volumes:" {
                in_volumes = true;
            } else if trimmed == "privileged: true" {
                *privileged = true;
                in_volumes = false;
            } else if in_volumes && trimmed.starts_with('-') {
                let spec = trimmed.trim_start_matches('-').trim().trim_matches('"').trim_matches('\'');
                let host = spec.split(':').next().unwrap_or("");
                if host.starts_with('/') {
                    mounts.push(host.to_string());
                }
            } else if trimmed.ends_with(':') {
                in_volumes = false;
            }
        }
    }
    flush_svc(current_svc.take(), ops, used_syms);
}

fn lift_terraform_hcl(
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
    profiles: &mut BTreeSet<&'static str>,
) {
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if let Some(rest) = t.strip_prefix("resource ") {
            let quoted: Vec<&str> = rest
                .split('"')
                .enumerate()
                .filter_map(|(idx, part)| if idx % 2 == 1 { Some(part) } else { None })
                .collect();
            if quoted.len() >= 2 {
                let res_type = quoted[0];
                let res_name = quoted[1];
                // Collect brace-balanced block body
                let mut depth: i32 = t.matches('{').count() as i32 - t.matches('}').count() as i32;
                let mut body = String::new();
                i += 1;
                while i < lines.len() && depth > 0 {
                    let l = lines[i];
                    let stripped = l.split('#').next().unwrap_or("").split("//").next().unwrap_or("");
                    depth += stripped.matches('{').count() as i32 - stripped.matches('}').count() as i32;
                    body.push_str(stripped);
                    body.push('\n');
                    i += 1;
                }

                match res_type {
                    "aws_security_group" | "google_compute_firewall" => {
                        let open_egress = body.contains("egress")
                            && (body.contains("0.0.0.0/0") || body.contains("::/0"));
                        if open_egress {
                            let sym = unique_sym(used_syms, &format!("tf_{}", res_name));
                            ops.push(Op {
                                results: vec![],
                                dialect: "deploy".into(),
                                name: "unit".into(),
                                symbol: Some(sym),
                                operands: vec![],
                                attrs: vec![Attr {
                                    key: "effects".into(),
                                    value: AttrValue::List(vec![AttrValue::Type(TypeExpr::Named {
                                        dialect: "eff".into(),
                                        name: "net_egress".into(),
                                        args: vec![],
                                    })]),
                                    span: Span::default(),
                                }],
                                type_sig: None,
                                region: vec![],
                                span: Span::default(),
                            });
                        }
                    }
                    "aws_s3_bucket" | "aws_ebs_volume" | "google_storage_bucket" => {
                        profiles.insert("storage-net");
                        let is_cold = body.contains("GLACIER")
                            || body.contains("ARCHIVE")
                            || res_name.contains("archive")
                            || res_name.contains("cold");
                        let tier = if is_cold { "cold" } else { "stage" };
                        let sym = unique_sym(used_syms, &format!("tf_{}", res_name));
                        ops.push(Op {
                            results: vec![sym.clone()],
                            dialect: "tier".into(),
                            name: "vol".into(),
                            symbol: Some(sym),
                            operands: vec![],
                            attrs: vec![attr_ident("tier", tier), attr_bool("removable", is_cold)],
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
                    _ => {}
                }
                continue;
            }
        }
        i += 1;
    }
}

/// Strip Rust `//` and `/* ... */` (nested) comments. When `strip_strings` is true,
/// string literals (`"..."` and `r#"..."#`) are also replaced with spaces so string
/// contents like `"openat2"` or `"sysir:trust=untrusted"` cannot fool static checks.
fn strip_rust_lexical(src: &str, strip_strings: bool) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        // Line comment
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if b[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r#"..."# or r"..."
        if b[i] == b'r' && (i == 0 || !is_ident_byte(b[i - 1])) {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < n && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && b[j] == b'"' {
                let start = i;
                j += 1;
                while j < n {
                    if b[j] == b'"' {
                        let mut k = 0;
                        while k < hashes && j + 1 + k < n && b[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            j = j + 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                if strip_strings {
                    for &ch in &b[start..j] {
                        out.push(if ch == b'\n' { '\n' } else { ' ' });
                    }
                } else {
                    out.push_str(&src[start..j]);
                }
                i = j;
                continue;
            }
        }
        // Normal string literal
        if b[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            if strip_strings {
                for &ch in &b[start..i] {
                    out.push(if ch == b'\n' { '\n' } else { ' ' });
                }
            } else {
                out.push_str(&src[start..i]);
            }
            continue;
        }
        // Normal char
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extract `(fn_name, signature, body)` for Rust `fn` items from comment-and-string-stripped code.
fn extract_rust_functions(code_no_strings: &str) -> Vec<(String, String, String)> {
    let mut funcs = Vec::new();
    let bytes = code_no_strings.as_bytes();
    let n = bytes.len();
    let mut i = 0;

    while i + 3 < n {
        if &bytes[i..i + 2] == b"fn"
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && bytes[i + 2].is_ascii_whitespace()
        {
            let mut j = i + 3;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let name_start = j;
            while j < n && is_ident_byte(bytes[j]) {
                j += 1;
            }
            let fn_name = code_no_strings[name_start..j].to_string();
            if fn_name.is_empty() {
                i += 2;
                continue;
            }
            // Advance to opening `{` of function body (skipping generics/params/where)
            let sig_start = j;
            let mut paren_depth = 0usize;
            while j < n {
                match bytes[j] {
                    b'(' => paren_depth += 1,
                    b')' => paren_depth = paren_depth.saturating_sub(1),
                    b'{' if paren_depth == 0 => break,
                    b';' if paren_depth == 0 => break,
                    _ => {}
                }
                j += 1;
            }
            if j >= n || bytes[j] != b'{' {
                i = j + 1;
                continue;
            }
            let sig = code_no_strings[sig_start..j].to_string();
            let body_start = j + 1;
            let mut brace_depth = 1usize;
            j += 1;
            while j < n && brace_depth > 0 {
                match bytes[j] {
                    b'{' => brace_depth += 1,
                    b'}' => brace_depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            let body_end = j.saturating_sub(1);
            let body = code_no_strings[body_start..body_end].to_string();
            funcs.push((fn_name, sig, body));
            i = j;
            continue;
        }
        i += 1;
    }
    funcs
}

fn lift_rust_source(
    path: &Path,
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
    profiles: &mut BTreeSet<&'static str>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("mod");
    let code_no_comments = strip_rust_lexical(content, false);
    let code_no_strings = strip_rust_lexical(content, true);

    // 1. Lift closed capability enums: `pub enum AdminOp { ... }` / `RootOp` / `CapOp`
    let lines: Vec<&str> = code_no_strings.lines().collect();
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
                let v = lines[i]
                    .trim()
                    .trim_end_matches(',')
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !v.is_empty() && !v.starts_with('#') {
                    variants.push(AttrValue::Ident(sanitize_ident(v)));
                }
                i += 1;
            }
            if !variants.is_empty() {
                let sym = unique_sym(used_syms, &name);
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

    // 2. Lift path-taking tool handlers in Rust — per-function body check, zero fabricated guarantees.
    for (fn_name, sig, body) in extract_rust_functions(&code_no_strings) {
        if sig.contains("file_path") || sig.contains("image_path") || sig.contains("artifact_path") {
            profiles.insert("ai-agents");
            let sym = unique_sym(used_syms, &fn_name);
            let has_openat2 = body.contains("RESOLVE_NO_SYMLINKS") || body.contains("openat2");
            let mut attrs = vec![attr_bool("accepts_path", true)];
            if has_openat2 {
                attrs.push(attr_bool("kernel_openat2_no_symlinks", true));
            }
            ops.push(Op {
                results: vec![],
                dialect: "tool".into(),
                name: "def".into(),
                symbol: Some(sym),
                operands: vec![],
                attrs,
                type_sig: None,
                region: vec![],
                span: Span::default(),
            });
        }
    }

    // 3. Lift untrusted agent files (matched by filename or standalone directive comment)
    let has_trust_comment = content.lines().any(|l| l.trim() == "// sysir:trust=untrusted");
    let stem_lower = stem.to_ascii_lowercase();
    let is_agent_file =
        stem_lower.contains("agent") || stem_lower.contains("bot") || has_trust_comment;
    let shells_out = ["\"sh\"", "\"bash\"", "\"/bin/sh\"", "\"/bin/bash\"", "\"dash\""]
        .iter()
        .any(|sh| {
            code_no_comments.contains(&format!("Command::new({})", sh))
                || code_no_comments.contains(&format!("Command::new( {}", sh))
        });

    if is_agent_file {
        let sym = unique_sym(used_syms, stem);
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
            symbol: Some(sym),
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
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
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
