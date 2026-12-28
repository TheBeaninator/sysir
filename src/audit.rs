use std::collections::{HashMap, HashSet};

use crate::ast::{Module, Op};
use crate::json::{parse_json, Json};

#[derive(Debug, Clone)]
pub struct AuditFinding {
    pub severity: &'static str, // "ERROR" | "WARN" | "OK"
    pub check: &'static str,
    pub message: String,
}

pub fn audit_live(
    module: &Module,
    probe_json: Option<&str>,
    layout_json: Option<&str>,
) -> Result<Vec<AuditFinding>, String> {
    let mut findings = Vec::new();

    if let Some(raw) = probe_json {
        // Probe command may emit a leading non-JSON warning line on stdout; find first line starting with '{'
        let json_start = find_json_object_start(raw)
            .ok_or("no JSON object found in probe output")?;
        let probe = parse_json(&raw[json_start..])?;
        audit_probe(module, &probe, &mut findings);
    }

    if let Some(raw) = layout_json {
        let layout = parse_json(raw)?;
        audit_layout(module, &layout, &mut findings);
    }

    Ok(findings)
}

fn find_json_object_start(raw: &str) -> Option<usize> {
    let mut offset = 0;
    for line in raw.split_inclusive('\n') {
        if line.trim_start().starts_with('{') {
            return Some(offset + line.find('{').unwrap());
        }
        offset += line.len();
    }
    raw.find('{')
}

fn collect_ops<'a>(ops: &'a [Op], out: &mut Vec<&'a Op>) {
    for op in ops {
        out.push(op);
        if !op.region.is_empty() {
            collect_ops(&op.region, out);
        }
    }
}

fn audit_probe(module: &Module, probe: &Json, findings: &mut Vec<AuditFinding>) {
    let mut ops = Vec::new();
    collect_ops(&module.ops, &mut ops);

    // 1. Greedy 1-to-1 distinct UP NIC matching (a 100G NIC cannot mask a dead 2.5G LAN!)
    let nics = probe.get("nics").and_then(|v| v.as_arr()).unwrap_or(&[]);
    let mut available_nics: Vec<(String, i64)> = nics
        .iter()
        .filter(|n| n.get("state").and_then(|s| s.as_str()) == Some("up"))
        .filter_map(|n| {
            let name = n.get("name")?.as_str()?.to_string();
            let mbps = n.get("speed_mbps")?.as_f64()? as i64;
            Some((name, mbps))
        })
        .collect();
    // Sort available NICs ascending so we allocate the tightest-fit NIC first
    available_nics.sort_by_key(|(_, s)| *s);

    let mut fabric_reqs: Vec<(&str, &str, i64)> = Vec::new();
    for op in &ops {
        if op.dialect == "net" && op.name == "fabric" {
            if let Some(speed) = op.attr("speed").and_then(|v| v.as_str()) {
                if let Some(req) = parse_speed_mbps(speed) {
                    fabric_reqs.push((op.symbol.as_deref().unwrap_or("?"), speed, req));
                }
            }
        }
    }
    // Match highest-speed fabrics first
    fabric_reqs.sort_by(|a, b| b.2.cmp(&a.2));

    for (sym, speed, req) in fabric_reqs {
        if let Some(pos) = available_nics.iter().position(|(_, s)| *s >= req) {
            let (nic, actual) = available_nics.remove(pos);
            findings.push(AuditFinding {
                severity: "OK",
                check: "probe-fabric",
                message: format!(
                    "fabric @{} ({}) satisfied by distinct UP NIC {} ({} Mbps)",
                    sym, speed, nic, actual
                ),
            });
        } else {
            findings.push(AuditFinding {
                severity: "ERROR",
                check: "probe-fabric",
                message: format!(
                    "fabric @{} requires {} ({} Mbps) but no remaining distinct UP NIC satisfies it",
                    sym, speed, req
                ),
            });
        }
    }

    // 2. Verify storage tiers mounted in probe.json (multi-hop pkname resolution for dm/LUKS over USB)
    let disks = probe.get("disks").and_then(|v| v.as_arr()).unwrap_or(&[]);
    let mut disk_tran: HashMap<String, String> = HashMap::new();
    let mut disk_parent: HashMap<String, String> = HashMap::new();
    for d in disks {
        if let Some(name) = d.get("name").and_then(|v| v.as_str()) {
            if let Some(tran) = d.get("tran").and_then(|v| v.as_str()) {
                disk_tran.insert(name.to_string(), tran.to_string());
            }
            if let Some(pk) = d.get("pkname").and_then(|v| v.as_str()) {
                disk_parent.insert(name.to_string(), pk.to_string());
            }
        }
    }

    let resolve_tran = |start: &str| -> String {
        let mut cur = start;
        let mut seen = HashSet::new();
        while seen.insert(cur) {
            if let Some(t) = disk_tran.get(cur) {
                return t.clone();
            }
            match disk_parent.get(cur) {
                Some(p) => cur = p.as_str(),
                None => break,
            }
        }
        String::new()
    };

    let mut mounted_roles: HashSet<String> = HashSet::new();
    let mut usb_mounts: Vec<String> = Vec::new();
    for d in disks {
        let name = d.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let tran = resolve_tran(name);
        let mps = d.get("mountpoints").and_then(|v| v.as_arr()).unwrap_or(&[]);
        for mp in mps {
            if let Some(p) = mp.as_str() {
                if is_role_mount(p, "state") {
                    mounted_roles.insert("state".into());
                } else if is_role_mount(p, "stage") {
                    mounted_roles.insert("stage".into());
                } else if is_role_mount(p, "cold") || is_role_mount(p, "archive") || is_role_mount(p, "backup") {
                    mounted_roles.insert("cold".into());
                }
                if tran == "usb" {
                    usb_mounts.push(p.to_string());
                }
            }
        }
    }

    for tier in ["state", "stage", "cold"] {
        let declared = ops.iter().any(|op| {
            op.dialect == "tier"
                && op.name == "vol"
                && op.attr("tier").and_then(|v| v.as_str()) == Some(tier)
        });
        if declared {
            if mounted_roles.contains(tier) {
                findings.push(AuditFinding {
                    severity: "OK",
                    check: "probe-tier-vol",
                    message: format!("declared tier '{}' has active mounted volume in probe", tier),
                });
            } else {
                findings.push(AuditFinding {
                    severity: "ERROR",
                    check: "probe-tier-vol",
                    message: format!("declared tier '{}' has NO mounted volume in probe", tier),
                });
            }
        }
    }

    // 3. Report USB-backed mounts vs non-cold roles
    for mp in &usb_mounts {
        if is_role_mount(mp, "state") || is_role_mount(mp, "stage") {
            findings.push(AuditFinding {
                severity: "ERROR",
                check: "probe-usb-hot-tier",
                message: format!("hot tier mount '{}' is backed by USB transport", mp),
            });
        }
    }

    // 4. Report accelerators present in hardware probe
    let gpus = probe.get("gpus").and_then(|v| v.as_arr()).unwrap_or(&[]);
    let accel_list: Vec<String> = gpus
        .iter()
        .filter_map(|g| {
            let name = g.get("name").and_then(|n| n.as_str())?;
            let mem = g
                .get("vram_gib")
                .or_else(|| g.get("memory_gib"))
                .and_then(|m| m.as_f64())
                .unwrap_or(0.0);
            Some(format!("{} ({:.1} GiB)", name, mem))
        })
        .collect();
    if !accel_list.is_empty() {
        findings.push(AuditFinding {
            severity: "OK",
            check: "probe-gpu",
            message: format!("detected accelerator(s): {}", accel_list.join(", ")),
        });
    }
}

fn is_role_mount(path: &str, role: &str) -> bool {
    let seg_exact = format!("/{}", role);
    let seg_dash = format!("/{}-", role);
    path.ends_with(&seg_exact)
        || path.contains(&format!("/{}/", role))
        || path.contains(&seg_dash)
}

fn audit_layout(module: &Module, layout: &Json, findings: &mut Vec<AuditFinding>) {
    if layout.as_obj().is_none() {
        findings.push(AuditFinding {
            severity: "ERROR",
            check: "layout-format",
            message: "layout.json root is not a JSON object".into(),
        });
        return;
    }

    let forbid_prefixes: Vec<String> = module
        .attrs
        .iter()
        .find(|a| a.key == "forbid_mount_prefixes")
        .and_then(|a| a.value.as_list())
        .map(|l| l.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["/mnt/raw/".to_string(), "/vol/raw/".to_string()]);

    let mut vol_literals = Vec::new();
    let mut state_weight_dirs = Vec::new();
    let mut cold_refs = Vec::new();

    // Recursively walk any depth (handles flat maps and nested volumes[] + components.*.paths)
    walk_layout_json(
        layout,
        "",
        &forbid_prefixes,
        &mut vol_literals,
        &mut state_weight_dirs,
        &mut cold_refs,
    );

    if vol_literals.is_empty() {
        findings.push(AuditFinding {
            severity: "OK",
            check: "layout-vol-literal",
            message: "zero forbidden raw mount literals in layout.json".into(),
        });
    } else {
        for r in vol_literals {
            findings.push(AuditFinding {
                severity: "WARN",
                check: "layout-vol-literal",
                message: format!("forbidden raw mount literal in layout.json: {}", r),
            });
        }
    }

    if cold_refs.is_empty() {
        findings.push(AuditFinding {
            severity: "OK",
            check: "layout-no-cold-ref",
            message: "zero cold/archive references in layout.json".into(),
        });
    } else {
        for r in cold_refs {
            findings.push(AuditFinding {
                severity: "ERROR",
                check: "layout-no-cold-ref",
                message: format!("control layout references cold path: {}", r),
            });
        }
    }

    if state_weight_dirs.is_empty() {
        findings.push(AuditFinding {
            severity: "OK",
            check: "layout-state-clean",
            message: "no bulk engine/model directories placed under state tier".into(),
        });
    } else {
        for r in state_weight_dirs {
            findings.push(AuditFinding {
                severity: "WARN",
                check: "layout-state-clean",
                message: format!("model/engine path under state tier: {}", r),
            });
        }
    }
}

fn walk_layout_json(
    node: &Json,
    path: &str,
    forbid_prefixes: &[String],
    vol_literals: &mut Vec<String>,
    state_weight_dirs: &mut Vec<String>,
    cold_refs: &mut Vec<String>,
) {
    match node {
        Json::Obj(map) => {
            for (k, v) in map {
                let next = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", path, k)
                };
                walk_layout_json(v, &next, forbid_prefixes, vol_literals, state_weight_dirs, cold_refs);
            }
        }
        Json::Arr(items) => {
            for (i, item) in items.iter().enumerate() {
                let next = format!("{}[{}]", path, i);
                walk_layout_json(item, &next, forbid_prefixes, vol_literals, state_weight_dirs, cold_refs);
            }
        }
        Json::Str(val) => {
            let is_vol_registry_mount = path.starts_with("volumes[") && path.ends_with(".mount");
            if !is_vol_registry_mount && forbid_prefixes.iter().any(|p| val.contains(p)) {
                vol_literals.push(format!("{} = '{}'", path, val));
            }
            if !is_vol_registry_mount
                && (is_role_mount(val, "cold") || is_role_mount(val, "archive") || is_role_mount(val, "backup"))
            {
                cold_refs.push(format!("{} = '{}'", path, val));
            }
            let last_key = path.rsplit('.').next().unwrap_or("");
            if (last_key.contains("engine") || last_key.contains("model"))
                && is_role_mount(val, "state")
                && !val.ends_with(".json")
            {
                state_weight_dirs.push(format!("{} = '{}'", path, val));
            }
        }
        _ => {}
    }
}

fn parse_speed_mbps(s: &str) -> Option<i64> {
    let lower = s.to_ascii_lowercase();
    if let Some(num) = lower.strip_suffix("gbps") {
        let g: f64 = num.parse().ok()?;
        Some((g * 1000.0).round() as i64)
    } else if let Some(num) = lower.strip_suffix("mbps") {
        let m: f64 = num.parse().ok()?;
        Some(m.round() as i64)
    } else {
        None
    }
}
