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

fn normalize_ignore(s: &str) -> String {
    let mut t = s.trim().replace('\\', "/");
    while let Some(stripped) = t.strip_prefix("./") {
        t = stripped.to_string();
    }
    t.trim_matches('/').to_string()
}

/// Lift a directory into canonical SysIR while skipping `.sysirignore` entries and explicit `excludes`.
pub fn lift_directory_with_excludes(root: &Path, excludes: &[String]) -> Result<Module, String> {
    let mut ignore_patterns: Vec<String> = excludes
        .iter()
        .map(|s| normalize_ignore(s))
        .filter(|s| !s.is_empty())
        .collect();
    let ignore_file = root.join(".sysirignore");
    if let Ok(raw) = fs::read_to_string(&ignore_file) {
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') {
                let norm = normalize_ignore(t);
                if !norm.is_empty() {
                    ignore_patterns.push(norm);
                }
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

    // Pass 6: JVM source (*.java, *.scala, *.clj, *.cljc) -> deploy.unit (endpoints + observed !eff.shell / !eff.fileless_exec)
    for path in &files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(ext, "java" | "scala" | "clj" | "cljc") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.contains("/test/") || rel.starts_with("test/") || rel.contains("/tests/") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(path) {
                lift_jvm_source(path, ext, &content, &mut ops, &mut used_syms);
            }
        }
    }

    // Pass 7: App skeleton manifests (pom.xml, Dockerfile)
    for path in &files {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if fname == "pom.xml" {
            if let Ok(content) = fs::read_to_string(path) {
                lift_maven_pom(&content, &mut ops, &mut used_syms);
            }
        } else if fname == "Dockerfile" || fname.starts_with("Dockerfile.") {
            if let Ok(content) = fs::read_to_string(path) {
                lift_dockerfile(path, &content, &mut ops, &mut used_syms);
            }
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
        // Never follow symlinks (prevents symlink cycle DoS and workspace escape)
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() {
            collect_files(root, &path, ignores, out)?;
        } else if ft.is_file() {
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

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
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
    let mut volumes_indent: Option<usize> = None;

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

    for raw_line in content.lines() {
        let line = strip_yaml_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() {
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
            volumes_indent = None;
            continue;
        }
        if let Some((_, _, ref mut mounts, ref mut privileged)) = current_svc {
            if let Some(vi) = volumes_indent {
                if indent <= vi && !trimmed.starts_with('-') {
                    volumes_indent = None;
                }
            }
            if let Some(rest) = trimmed.strip_prefix("volumes:") {
                let rest = rest.trim();
                if rest.starts_with('[') && rest.ends_with(']') {
                    for item in rest[1..rest.len() - 1].split(',') {
                        let spec = item.trim().trim_matches('"').trim_matches('\'');
                        let host = spec.split(':').next().unwrap_or("");
                        if host.starts_with('/') {
                            mounts.push(host.to_string());
                        }
                    }
                    volumes_indent = None;
                } else {
                    volumes_indent = Some(indent);
                }
            } else if let Some(rest) = trimmed.strip_prefix("privileged:") {
                let val = rest.trim().trim_matches('"').trim_matches('\'').to_ascii_lowercase();
                if val == "true" {
                    *privileged = true;
                }
                volumes_indent = None;
            } else if volumes_indent.is_some() {
                let item = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
                if let Some(src) = item.strip_prefix("source:") {
                    let host = src.trim().trim_matches('"').trim_matches('\'');
                    if host.starts_with('/') {
                        mounts.push(host.to_string());
                    }
                } else if trimmed.starts_with('-') && !item.contains("type:") {
                    let spec = item.trim_matches('"').trim_matches('\'');
                    let host = spec.split(':').next().unwrap_or("");
                    if host.starts_with('/') {
                        mounts.push(host.to_string());
                    }
                }
            }
        }
    }
    flush_svc(current_svc.take(), ops, used_syms);
}

/// Strip HCL comments (`#`, `//`, `/* ... */`) while preserving `"..."` string literals intact.
fn strip_hcl_comments(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;

    while i < n {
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
            out.push_str(&src[start..i]);
            continue;
        }
        if b[i] == b'#' || (i + 1 < n && b[i] == b'/' && b[i + 1] == b'/') {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(' ');
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Extract brace-balanced bodies of inner HCL sub-blocks named `block_name` (e.g. `egress { ... }`).
fn extract_hcl_subblocks(body: &str, block_name: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let bytes = body.as_bytes();
    let n = bytes.len();
    let nb = block_name.as_bytes();
    let mut i = 0;
    let mut in_str = false;

    while i < n {
        if bytes[i] == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if in_str {
            if bytes[i] == b'\\' && i + 1 < n {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if i + nb.len() < n
            && &bytes[i..i + nb.len()] == nb
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && !is_ident_byte(bytes[i + nb.len()])
        {
            let mut j = i + nb.len();
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < n && bytes[j] == b'{' {
                let start = j + 1;
                let mut depth = 1usize;
                j += 1;
                let mut s_in_str = false;
                while j < n && depth > 0 {
                    if bytes[j] == b'"' {
                        s_in_str = !s_in_str;
                    } else if s_in_str && bytes[j] == b'\\' && j + 1 < n {
                        j += 1;
                    } else if !s_in_str {
                        if bytes[j] == b'{' {
                            depth += 1;
                        } else if bytes[j] == b'}' {
                            depth -= 1;
                        }
                    }
                    j += 1;
                }
                blocks.push(body[start..j.saturating_sub(1)].to_string());
                i = j;
                continue;
            }
        }
        i += 1;
    }
    blocks
}

fn lift_terraform_hcl(
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
    profiles: &mut BTreeSet<&'static str>,
) {
    let clean = strip_hcl_comments(content);
    let bytes = clean.as_bytes();
    let n = bytes.len();
    let mut i = 0;

    while i + 9 < n {
        if &bytes[i..i + 8] == b"resource"
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && bytes[i + 8].is_ascii_whitespace()
        {
            // Find the opening `{` of the resource block (even if on the next line)
            let header_start = i;
            let mut j = i + 8;
            let mut in_str = false;
            while j < n {
                if bytes[j] == b'"' {
                    in_str = !in_str;
                } else if in_str && bytes[j] == b'\\' && j + 1 < n {
                    j += 1;
                } else if !in_str && bytes[j] == b'{' {
                    break;
                }
                j += 1;
            }
            if j >= n || bytes[j] != b'{' {
                i += 8;
                continue;
            }
            let header = &clean[header_start..j];
            let quoted: Vec<&str> = header
                .split('"')
                .enumerate()
                .filter_map(|(idx, part)| if idx % 2 == 1 { Some(part) } else { None })
                .collect();
            let body_start = j + 1;
            let mut depth = 1usize;
            j += 1;
            let mut b_in_str = false;
            while j < n && depth > 0 {
                if bytes[j] == b'"' {
                    b_in_str = !b_in_str;
                } else if b_in_str && bytes[j] == b'\\' && j + 1 < n {
                    j += 1;
                } else if !b_in_str {
                    if bytes[j] == b'{' {
                        depth += 1;
                    } else if bytes[j] == b'}' {
                        depth -= 1;
                    }
                }
                j += 1;
            }
            let body = &clean[body_start..j.saturating_sub(1)];
            i = j;

            if quoted.len() < 2 {
                continue;
            }
            let res_type = quoted[0];
            let res_name = quoted[1];

            let open_egress = match res_type {
                "aws_security_group" => extract_hcl_subblocks(body, "egress")
                    .iter()
                    .any(|eg| eg.contains("0.0.0.0/0") || eg.contains("::/0")),
                "aws_security_group_rule" => {
                    let low = body.to_ascii_lowercase();
                    low.contains("\"egress\"") && (low.contains("0.0.0.0/0") || low.contains("::/0"))
                }
                "aws_vpc_security_group_egress_rule" => {
                    body.contains("0.0.0.0/0") || body.contains("::/0")
                }
                "google_compute_firewall" => {
                    let low = body.to_ascii_lowercase();
                    low.contains("direction")
                        && low.contains("egress")
                        && (low.contains("0.0.0.0/0") || low.contains("::/0"))
                }
                _ => false,
            };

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
            } else if matches!(
                res_type,
                "aws_s3_bucket" | "aws_ebs_volume" | "google_storage_bucket"
            ) {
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
            continue;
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

fn strip_clojure_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_str = false;
    let mut escaped = false;
    let mut in_comment = false;
    for ch in src.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
                out.push('\n');
            }
            continue;
        }
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == ';' {
            in_comment = true;
            continue;
        }
        if ch == '"' {
            in_str = true;
        }
        out.push(ch);
    }
    out
}

fn lift_jvm_source(
    path: &Path,
    ext: &str,
    content: &str,
    ops: &mut Vec<Op>,
    used_syms: &mut BTreeSet<String>,
) {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("jvm");
    let mut effects: Vec<AttrValue> = Vec::new();

    let mut is_endpoint = false;
    match ext {
        "java" | "scala" => {
            let code_no_comments = strip_rust_lexical(content, false);
            let code_no_strings = strip_rust_lexical(content, true);

            is_endpoint = code_no_strings.contains("@RestController")
                || code_no_strings.contains("@Controller")
                || code_no_strings.contains("@WebServlet");

            let has_shell = code_no_strings.contains("Runtime.getRuntime().exec(")
                || code_no_strings.contains("getRuntime().exec(")
                || (ext == "scala"
                    && code_no_strings.contains("scala.sys.process")
                    && (code_no_strings.contains("Process(")
                        || code_no_strings.contains(".!!")
                        || code_no_strings.contains(".!")))
                || ["\"sh\"", "\"bash\"", "\"/bin/sh\"", "\"/bin/bash\""]
                    .iter()
                    .any(|sh| code_no_comments.contains(&format!("ProcessBuilder({}", sh)));

            let has_fileless = (code_no_strings.contains("ObjectInputStream")
                && code_no_strings.contains("readObject("))
                || code_no_strings.contains("ScriptEngineManager");

            if has_shell {
                effects.push(AttrValue::Type(TypeExpr::Named {
                    dialect: "eff".into(),
                    name: "shell".into(),
                    args: vec![],
                }));
            }
            if has_fileless {
                effects.push(AttrValue::Type(TypeExpr::Named {
                    dialect: "eff".into(),
                    name: "fileless_exec".into(),
                    args: vec![],
                }));
            }
        }
        "clj" | "cljc" => {
            let clean = strip_clojure_comments(content);
            let has_shell = (clean.contains("clojure.java.shell")
                && (clean.contains("(sh ") || clean.contains("shell/sh")))
                || clean.contains("clojure.java.shell/sh");
            let has_fileless = clean.contains("(load-string ")
                || (clean.contains("(eval ") && clean.contains("read-string"));

            if has_shell {
                effects.push(AttrValue::Type(TypeExpr::Named {
                    dialect: "eff".into(),
                    name: "shell".into(),
                    args: vec![],
                }));
            }
            if has_fileless {
                effects.push(AttrValue::Type(TypeExpr::Named {
                    dialect: "eff".into(),
                    name: "fileless_exec".into(),
                    args: vec![],
                }));
            }
        }
        _ => {}
    }

    if !effects.is_empty() || is_endpoint {
        let sym = unique_sym(used_syms, &format!("{}_{}", ext, stem));
        let mut attrs = Vec::new();
        if is_endpoint {
            attrs.push(attr_str("role", "http_endpoint"));
        }
        if !effects.is_empty() {
            attrs.push(Attr {
                key: "effects".into(),
                value: AttrValue::List(effects),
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
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    if val.is_empty() || val.contains('$') {
        None
    } else {
        Some(val)
    }
}

fn lift_maven_pom(content: &str, ops: &mut Vec<Op>, used_syms: &mut BTreeSet<String>) {
    // Strip <parent>...</parent> so we get the project's own artifactId
    let without_parent = if let (Some(ps), Some(pe)) = (content.find("<parent>"), content.find("</parent>")) {
        format!("{}{}", &content[..ps], &content[pe + 9..])
    } else {
        content.to_string()
    };
    let artifact = extract_xml_tag(&without_parent, "artifactId").unwrap_or("maven_app");
    let java_ver = extract_xml_tag(content, "java.version")
        .or_else(|| extract_xml_tag(content, "maven.compiler.release"))
        .or_else(|| extract_xml_tag(content, "maven.compiler.source"));

    let has_legacy_javax = content.contains("<groupId>javax.servlet</groupId>")
        || content.contains("<groupId>javax.persistence</groupId>")
        || content.contains("<artifactId>javax.servlet-api</artifactId>");

    let mut attrs = Vec::new();
    if let Some(v) = java_ver {
        attrs.push(attr_str("runtime_version", &format!("java-{}", v)));
    }
    if has_legacy_javax {
        attrs.push(attr_str("legacy_namespace", "javax"));
    }

    let sym = unique_sym(used_syms, &format!("maven_{}", artifact));
    ops.push(Op {
        results: vec![],
        dialect: "work".into(),
        name: "runtime".into(),
        symbol: Some(sym),
        operands: vec![],
        attrs,
        type_sig: None,
        region: vec![],
        span: Span::default(),
    });
}

fn lift_dockerfile(path: &Path, content: &str, ops: &mut Vec<Op>, used_syms: &mut BTreeSet<String>) {
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("dockerfile");
    let mut base_image: Option<String> = None;
    let mut final_user: Option<String> = None;

    for raw in content.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.split_whitespace();
        let kw = parts.next().unwrap_or("").to_ascii_uppercase();
        if kw == "FROM" {
            for tok in parts {
                if !tok.starts_with("--") {
                    base_image = Some(tok.to_string());
                    break;
                }
            }
        } else if kw == "USER" {
            if let Some(u) = parts.next() {
                final_user = Some(u.to_ascii_lowercase());
            }
        }
    }

    let Some(img) = base_image else {
        return;
    };
    let mut attrs = vec![attr_str("base_image", &img)];
    if matches!(final_user.as_deref(), Some("root") | Some("0") | Some("0:0")) {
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
    let sym = unique_sym(used_syms, fname);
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
