use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ast::*;
use crate::span::{Diagnostic, Severity, Span};

pub struct PassInfo {
    pub code: &'static str,
    pub profile: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SorryEntry {
    pub code: String,
    pub op_label: String,
    pub reason: String,
    pub ticket: Option<String>,
    pub span: Span,
}

pub struct VerifyReport {
    pub diags: Vec<Diagnostic>,
    /// Active `sorry` entries that discharged a real violation on their op
    pub sorrys: Vec<SorryEntry>,
    /// Active profile names evaluated for this module
    pub active_profiles: Vec<String>,
    /// Pass code -> number of ops exercised by that pass
    pub exercised: BTreeMap<&'static str, usize>,
}

impl VerifyReport {
    pub fn errors(&self) -> Vec<&Diagnostic> {
        self.diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect()
    }

    pub fn active_passes(&self) -> Vec<&'static PassInfo> {
        PASSES
            .iter()
            .filter(|p| self.active_profiles.iter().any(|ap| ap == p.profile))
            .collect()
    }

    pub fn vacuous_passes(&self) -> Vec<&'static str> {
        self.active_passes()
            .into_iter()
            .filter(|p| self.exercised.get(p.code).copied().unwrap_or(0) == 0)
            .map(|p| p.code)
            .collect()
    }
}

pub const ALL_PROFILES: &[&str] = &[
    "core",
    "storage-net",
    "hpc-rdma",
    "ops-resilience",
    "ai-agents",
];

pub const PASSES: &[PassInfo] = &[
    // --- core (always active) ---
    PassInfo {
        code: "E009",
        profile: "core",
        name: "linear-window-debt",
        summary: "Linear !lin<!ctrl.hold> and !lin<!tier.restore_debt> tracked across regions; protected placements immutable",
    },
    PassInfo {
        code: "E010",
        profile: "core",
        name: "egress-region-seal",
        summary: "Inside cap.region { egress = none }, no op emits or grants !eff.net_egress",
    },
    PassInfo {
        code: "E011",
        profile: "core",
        name: "cap-isolation",
        summary: "Agents cannot grant forbidden effects; trust=untrusted forbids shell/root; daemon root ops must be in cap.closed_set",
    },
    PassInfo {
        code: "E014",
        profile: "core",
        name: "no-raw-mount-literal",
        summary: "No forbidden raw mount literals in module attrs, op attrs, or type args (resolve via role:subpath)",
    },
    PassInfo {
        code: "E018",
        profile: "core",
        name: "phantom-node-reference",
        summary: "Every node referenced in engines, windows, lease pools, or adapter pools must exist in declared hardware",
    },
    PassInfo {
        code: "E022",
        profile: "core",
        name: "runtime-enforcement-safety",
        summary: "Mechanism-agnostic cap.enforce validates target/mode, requires active anti_lockout + rollback, and enforces forbids",
    },
    // --- storage-net ---
    PassInfo {
        code: "E001",
        profile: "storage-net",
        name: "no-cold-serve",
        summary: "No ctrl.engine serves directly from !tier.bytes<cold> (direct, aliased, or @symbol)",
    },
    PassInfo {
        code: "E002",
        profile: "storage-net",
        name: "no-cold-sync",
        summary: "No ctrl.*, work.*, or deploy.* op emits !eff.io_sync<cold>",
    },
    PassInfo {
        code: "E003",
        profile: "storage-net",
        name: "state-bulk-free",
        summary: "No bulk/artifact volume or payload targets the metadata/WAL state tier",
    },
    PassInfo {
        code: "E004",
        profile: "storage-net",
        name: "removable-soft-dep",
        summary: "No deploy.unit has a hard requires on a removable volume",
    },
    PassInfo {
        code: "E005",
        profile: "storage-net",
        name: "unique-fsid",
        summary: "Every net.nfs_export has a unique deterministic fsid",
    },
    PassInfo {
        code: "E007",
        profile: "storage-net",
        name: "nfs-inode-safe",
        summary: "Every NFS-executed deploy.publish forbids rename (new_name or copy_in_place only)",
    },
    PassInfo {
        code: "E019",
        profile: "storage-net",
        name: "fs-reserved-blocks",
        summary: "State volumes must retain root reserved blocks (forbids -m 0 / -m0)",
    },
    // --- hpc-rdma ---
    PassInfo {
        code: "E006",
        profile: "hpc-rdma",
        name: "nfs-v3-rdma",
        summary: "Every NFS export/mount on an RDMA fabric pins version = 3",
    },
    PassInfo {
        code: "E008",
        profile: "hpc-rdma",
        name: "rdma-nic-lock",
        summary: "net.mutate_nic on an RDMA fabric requires an active-RDMA exclusion guard",
    },
    PassInfo {
        code: "E015",
        profile: "hpc-rdma",
        name: "placement-and-lease-quorum",
        summary: "Exclusive placement_model forbids co-residency; lease pools forbid always_on preemption & 0-quorum starvation",
    },
    PassInfo {
        code: "E023",
        profile: "hpc-rdma",
        name: "swap-window-contract",
        summary: "Scheduled swap windows require a declared restore_engine and non-privileged park_wake_via",
    },
    // --- ops-resilience ---
    PassInfo {
        code: "E012",
        profile: "ops-resilience",
        name: "bounded-repair",
        summary: "Capped ctrl.detector must escalate; work.warning must close via fresh_probe + incident_id",
    },
    PassInfo {
        code: "E013",
        profile: "ops-resilience",
        name: "quarantine-evidence",
        summary: "ctrl.quarantine requires hw_fault or persistent_3x evidence and checks planned announcements",
    },
    // --- ai-agents ---
    PassInfo {
        code: "E016",
        profile: "ai-agents",
        name: "tool-sandbox-path-guard",
        summary: "Path-taking tool.def ops require safe path_allowlist, blocks_restricted = true, and kernel_openat2_no_symlinks = true",
    },
    PassInfo {
        code: "E017",
        profile: "ai-agents",
        name: "cross-family-hard-exclusion",
        summary: "Cache-aware routing with cross-family review must set hard_exclude_author_family = true via thread_metadata",
    },
    PassInfo {
        code: "E020",
        profile: "ai-agents",
        name: "tool-single-source-hoist",
        summary: "tool.def requires access tier and actionable error_contract; tool.hoist forbids hardcoded_tools and checks typed from",
    },
    PassInfo {
        code: "E021",
        profile: "ai-agents",
        name: "tool-sampler-and-refusal-bound",
        summary: "tool.hoist requires filter_at = sampler (eliminate 403s structurally) and refusal_breaker in 1..=5",
    },
];

/// Closed schema of recognized SysIR dialect.op pairs.
fn is_known_op(dialect: &str, name: &str) -> bool {
    matches!(
        (dialect, name),
        ("core", "alias" | "region")
            | ("hw", "node" | "fleet" | "switch" | "relay" | "lease_pool")
            | ("net", "fabric" | "nfs_export" | "nfs_mount" | "mutate_nic")
            | ("tier", "vol" | "pack" | "stage" | "place" | "store" | "stream" | "placement" | "displace" | "restore")
            | ("cap", "airlock" | "region" | "closed_set" | "enforce")
            | ("deploy", "factory" | "unit" | "publish" | "netboot")
            | ("ctrl", "engine" | "daemon" | "detector" | "quarantine" | "router" | "window_open" | "window_release" | "window_swap")
            | ("work", "tracker" | "runtime" | "agent" | "warning" | "review" | "adapter_pool")
            | ("tool", "provider" | "def" | "hoist")
            | ("policy", "rule")
    )
}

/// Closed per-op attribute schema so 1-char typos (e.g. `egres`, `accept_path`, `cap`)
/// fail E000 instead of silently disabling security passes.
fn is_known_attr(dialect: &str, name: &str, key: &str) -> bool {
    if key == "sorry" || key == "effects" || key == "effect" || key == "caps" {
        return true;
    }
    match (dialect, name) {
        ("core", "alias" | "region") => false,
        ("hw", "node") => matches!(key, "role" | "cpu" | "gpu" | "ram" | "storage"),
        ("hw", "fleet") => matches!(key, "members" | "placement_model" | "role"),
        ("hw", "switch") => matches!(key, "pfc_prio" | "ecn_tc" | "speed" | "ports"),
        ("hw", "relay") => matches!(key, "protocol" | "node_id" | "host"),
        ("hw", "lease_pool") => matches!(key, "nodes" | "min_serving_quorum"),
        ("net", "fabric") => matches!(key, "speed" | "cidr" | "rdma" | "mtu" | "switch"),
        ("net", "nfs_export") => matches!(key, "fabric" | "fsid" | "version" | "path" | "vol"),
        ("net", "nfs_mount") => matches!(key, "fabric" | "version" | "read_only" | "mount_point" | "path"),
        ("net", "mutate_nic") => matches!(key, "fabric" | "requires_no_active_rdma"),
        ("tier", "vol") => matches!(
            key,
            "tier" | "media" | "mount_root" | "removable" | "reserved_blocks" | "bulk_data" | "mkfs"
        ),
        ("tier", "pack") => matches!(key, "tier" | "kind" | "path"),
        ("tier", "stage") => matches!(key, "dest" | "kind" | "path" | "src"),
        ("tier", "place") => matches!(key, "dest" | "fabric" | "verify" | "kind"),
        ("tier", "store") => matches!(key, "dest" | "kind" | "path"),
        ("tier", "stream") => matches!(key, "dest" | "fabric"),
        ("tier", "placement") => matches!(key, "protected" | "tier"),
        ("tier", "displace") => matches!(key, "victim" | "target" | "hold"),
        ("tier", "restore") => matches!(key, "debt"),
        ("cap", "airlock") => matches!(key, "ingress" | "egress" | "control_channel" | "archive_sync"),
        ("cap", "region") => matches!(key, "egress" | "threat_model"),
        ("cap", "closed_set") => matches!(key, "ops"),
        ("cap", "enforce") => matches!(key, "target" | "mode" | "anti_lockout" | "rollback" | "forbids"),
        ("deploy", "factory") => matches!(key, "path" | "source" | "offline"),
        ("deploy", "unit") => matches!(
            key,
            "requires" | "wants" | "mounts" | "after" | "base_image" | "role"
        ),
        ("deploy", "publish") => matches!(key, "mode" | "nfs_executed" | "dest"),
        ("deploy", "netboot") => matches!(key, "fabric" | "image"),
        ("ctrl", "engine") => matches!(
            key,
            "nodes" | "fabric" | "data" | "weights" | "steady_state" | "on_demand" | "always_on"
        ),
        ("ctrl", "daemon") => matches!(key, "root_set" | "root_ops_used"),
        ("ctrl", "detector") => matches!(key, "retry_cap" | "on_cap_hit"),
        ("ctrl", "quarantine") => matches!(key, "evidence" | "check_announcements"),
        ("ctrl", "router") => matches!(
            key,
            "cache_aware" | "hard_exclude_author_family" | "exclusion_carrier"
        ),
        ("ctrl", "window_open") => matches!(key, "nodes"),
        ("ctrl", "window_release") => matches!(key, "hold"),
        ("ctrl", "window_swap") => matches!(
            key,
            "nodes" | "target_engine" | "restore_engine" | "park_wake_via"
        ),
        ("work", "tracker") => matches!(key, "db" | "path"),
        ("work", "runtime") => matches!(key, "tools" | "nodes" | "runtime_version" | "legacy_namespace"),
        ("work", "agent") => matches!(key, "trust" | "tools" | "forbids"),
        ("work", "warning") => matches!(key, "close_on" | "lookup"),
        ("work", "review") => matches!(key, "cross_family" | "groundedness_check"),
        ("work", "adapter_pool") => matches!(key, "nodes" | "members"),
        ("tool", "provider") => matches!(key, "listen" | "endpoint"),
        ("tool", "def") => matches!(
            key,
            "provider"
                | "access"
                | "error_contract"
                | "accepts_path"
                | "path_allowlist"
                | "blocks_restricted"
                | "kernel_openat2_no_symlinks"
        ),
        ("tool", "hoist") => matches!(key, "from" | "filter_at" | "refusal_breaker" | "hardcoded_tools"),
        ("policy", "rule") => matches!(
            key,
            "code"
                | "match_op"
                | "forbid_effect"
                | "forbid_effects"
                | "require_attr"
                | "require_attrs"
                | "forbid_attr"
                | "forbid_attr_contains"
                | "message"
                | "help"
        ),
        _ => true,
    }
}

struct Index {
    declared_syms: HashSet<String>,
    declared_engines: HashSet<String>,
    declared_tool_providers: HashSet<String>,
    declared_tools: HashSet<String>,
    declared_services: HashSet<String>,
    declared_enforce_targets: HashSet<String>,
    enforced_region_forbids: HashMap<String, Vec<TypeExpr>>,
    cold_bytes: HashSet<String>,
    removable_vols: HashSet<String>,
    state_vols: HashSet<String>,
    nfs_exported_vols: HashSet<String>,
    rdma_fabrics: HashSet<String>,
    protected_placements: HashSet<String>,
    closed_sets: HashMap<String, HashSet<String>>,
    declared_nodes: HashSet<String>,
    exclusive_workers: HashSet<String>,
    dynamic_lease_workers: HashSet<String>,
    lease_pools: Vec<(String, HashSet<String>, Option<i64>, Span)>,
    has_cross_family_review: bool,
    worker_engines: HashMap<String, Vec<(String, bool, Span)>>,
    engine_pools: Vec<(String, HashSet<String>, bool, Span)>,
    forbid_mount_prefixes: Vec<String>,
    restricted_paths: Vec<String>,
    active_profiles: HashSet<String>,
}

impl Index {
    fn build(m: &Module, diags: &mut Vec<Diagnostic>) -> Self {
        let forbid_mount_prefixes: Vec<String> = m
            .attrs
            .iter()
            .find(|a| a.key == "forbid_mount_prefixes")
            .and_then(|a| a.value.as_list())
            .map(|l| l.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["/mnt/raw/".to_string(), "/vol/raw/".to_string()]);

        let restricted_paths: Vec<String> = m
            .attrs
            .iter()
            .find(|a| a.key == "restricted_paths")
            .and_then(|a| a.value.as_list())
            .map(|l| l.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["secrets".to_string(), "state:".to_string(), "restricted".to_string()]);

        let mut active_profiles: HashSet<String> = HashSet::new();
        active_profiles.insert("core".to_string());
        if let Some(list) = m
            .attrs
            .iter()
            .find(|a| a.key == "profiles")
            .and_then(|a| a.value.as_list())
        {
            for item in list {
                if let Some(p) = item.as_str() {
                    if ALL_PROFILES.contains(&p) {
                        active_profiles.insert(p.to_string());
                    } else {
                        diags.push(
                            Diagnostic::error(
                                "E000",
                                "well-formed",
                                format!("unknown profile '{}' (expected one of {:?})", p, ALL_PROFILES),
                                m.span,
                            ),
                        );
                    }
                }
            }
        } else {
            // Default: all profiles active if module omits `profiles = [...]`
            for p in ALL_PROFILES {
                active_profiles.insert((*p).to_string());
            }
        }

        let mut idx = Self {
            declared_syms: HashSet::new(),
            declared_engines: HashSet::new(),
            declared_tool_providers: HashSet::new(),
            declared_tools: HashSet::new(),
            declared_services: HashSet::new(),
            declared_enforce_targets: HashSet::new(),
            enforced_region_forbids: HashMap::new(),
            cold_bytes: HashSet::new(),
            removable_vols: HashSet::new(),
            state_vols: HashSet::new(),
            nfs_exported_vols: HashSet::new(),
            rdma_fabrics: HashSet::new(),
            protected_placements: HashSet::new(),
            closed_sets: HashMap::new(),
            declared_nodes: HashSet::new(),
            exclusive_workers: HashSet::new(),
            dynamic_lease_workers: HashSet::new(),
            lease_pools: Vec::new(),
            has_cross_family_review: false,
            worker_engines: HashMap::new(),
            engine_pools: Vec::new(),
            forbid_mount_prefixes,
            restricted_paths,
            active_profiles,
        };

        let mut ssa_scope: HashSet<String> = HashSet::new();
        let mut seen_syms: HashMap<String, Span> = HashMap::new();
        check_well_formed_region(&m.ops, &mut ssa_scope, &mut seen_syms, diags);

        let mut alias_edges: Vec<(String, String)> = Vec::new();
        for op in &m.ops {
            idx.visit(op, &mut alias_edges);
        }

        let mut changed = true;
        while changed {
            changed = false;
            for (src, dst) in &alias_edges {
                if idx.cold_bytes.contains(src) && idx.cold_bytes.insert(dst.clone()) {
                    changed = true;
                }
                if idx.protected_placements.contains(src) && idx.protected_placements.insert(dst.clone()) {
                    changed = true;
                }
            }
        }

        idx
    }

    fn profile_on(&self, profile: &str) -> bool {
        self.active_profiles.contains(profile)
    }

    fn visit(&mut self, op: &Op, alias_edges: &mut Vec<(String, String)>) {
        if let Some(sym) = &op.symbol {
            self.declared_syms.insert(sym.clone());
            match (op.dialect.as_str(), op.name.as_str()) {
                ("tool", "provider") => {
                    self.declared_tool_providers.insert(sym.clone());
                }
                ("tool", "def") => {
                    self.declared_tools.insert(sym.clone());
                }
                ("deploy", "unit") | ("ctrl", "daemon") => {
                    self.declared_services.insert(sym.clone());
                }
                ("cap", "region") | ("hw", "node") | ("hw", "fleet") => {
                    self.declared_enforce_targets.insert(sym.clone());
                }
                _ => {}
            }
        }
        if op.dialect == "cap" && op.name == "enforce" {
            if let Some(target) = op.attr("target").and_then(attr_ref_name) {
                if let Some(list) = op.attr("forbids").and_then(|v| v.as_list()) {
                    let entry = self
                        .enforced_region_forbids
                        .entry(target.to_string())
                        .or_default();
                    for item in list {
                        if let Some(t) = item.as_type() {
                            entry.push(t.clone());
                        }
                    }
                }
            }
        }

        if op.dialect == "core" && op.name == "alias" {
            for arg in &op.operands {
                for dst in op_names(op) {
                    alias_edges.push((arg.name().to_string(), dst));
                }
            }
        }

        let produces_cold = op_result_has_tier(op, "cold")
            || ((op.dialect == "tier" && op.name == "pack")
                && op.attr("tier").and_then(|v| v.as_str()) == Some("cold"));
        if produces_cold {
            for name in op_names(op) {
                self.cold_bytes.insert(name);
            }
        }

        if op.dialect == "tier" && op.name == "vol" {
            let is_rem = op.attr("removable").and_then(|v| v.as_bool()).unwrap_or(false);
            let is_state = op.attr("tier").and_then(|v| v.as_str()) == Some("state")
                || op_result_has_tier(op, "state");
            for name in op_names(op) {
                if is_rem {
                    self.removable_vols.insert(name.clone());
                }
                if is_state {
                    self.state_vols.insert(name);
                }
            }
        }

        if op.dialect == "net" && op.name == "nfs_export" {
            for arg in &op.operands {
                self.nfs_exported_vols.insert(arg.name().to_string());
            }
            if let Some(v) = op.attr("vol").and_then(attr_ref_name) {
                self.nfs_exported_vols.insert(v.to_string());
            }
        }

        if op.dialect == "net" && op.name == "fabric" {
            let rdma_on = match op.attr("rdma") {
                Some(AttrValue::Bool(b)) => *b,
                Some(AttrValue::Map(_)) => true,
                _ => false,
            } || op.attr("transport").and_then(|v| v.as_str()) == Some("rdma");
            if rdma_on {
                for name in op_names(op) {
                    self.rdma_fabrics.insert(name);
                }
            }
        }

        if op.dialect == "tier" && op.name == "placement" {
            let prot = op.attr("protected").and_then(|v| v.as_bool()).unwrap_or(false)
                || op_result_type_has_arg(op, "placement", "protected");
            if prot {
                for name in op_names(op) {
                    self.protected_placements.insert(name);
                }
            }
        }

        if op.dialect == "cap" && op.name == "closed_set" {
            let mut set = HashSet::new();
            if let Some(items) = op.attr("ops").and_then(|v| v.as_list()) {
                for item in items {
                    if let Some(s) = item.as_str() {
                        set.insert(s.to_string());
                    }
                }
            }
            for name in op_names(op) {
                self.closed_sets.insert(name, set.clone());
            }
        }

        if op.dialect == "hw" && op.name == "node" {
            if let Some(sym) = &op.symbol {
                self.declared_nodes.insert(sym.clone());
            }
        }
        if op.dialect == "hw" && op.name == "fleet" {
            let exclusive = op.attr("placement_model").and_then(|v| v.as_str()) == Some("exclusive");
            if let Some(members) = op.attr("members").and_then(|v| v.as_list()) {
                for m in members {
                    if let AttrValue::Symbol(s) = m {
                        self.declared_nodes.insert(s.clone());
                        self.declared_syms.insert(s.clone());
                        if exclusive {
                            self.exclusive_workers.insert(s.clone());
                        }
                    }
                }
            }
        }
        if op.dialect == "hw" && op.name == "lease_pool" {
            let mut pool_nodes = HashSet::new();
            if let Some(nodes) = op.attr("nodes").and_then(|v| v.as_list()) {
                for n in nodes {
                    if let AttrValue::Symbol(s) = n {
                        self.dynamic_lease_workers.insert(s.clone());
                        pool_nodes.insert(s.clone());
                    }
                }
            }
            let min_q = op.attr("min_serving_quorum").and_then(|v| v.as_int());
            self.lease_pools.push((
                op.symbol.clone().unwrap_or_else(|| "lease_pool".into()),
                pool_nodes,
                min_q,
                op.span,
            ));
        }
        if op.dialect == "work" && op.name == "review" {
            if op.attr("cross_family").and_then(|v| v.as_bool()) == Some(true) {
                self.has_cross_family_review = true;
            }
        }
        if op.dialect == "ctrl" && op.name == "engine" {
            let eng_name = op.symbol.clone().unwrap_or_else(|| "unnamed".into());
            self.declared_engines.insert(eng_name.clone());
            let always_on = op.attr("always_on").and_then(|v| v.as_bool()).unwrap_or(false)
                || op.attr("steady_state").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut pool_nodes = HashSet::new();
            if let Some(nodes) = op.attr("nodes").and_then(|v| v.as_list()) {
                for n in nodes {
                    if let AttrValue::Symbol(s) = n {
                        pool_nodes.insert(s.clone());
                        self.worker_engines
                            .entry(s.clone())
                            .or_default()
                            .push((eng_name.clone(), always_on, op.span));
                    }
                }
            }
            if !pool_nodes.is_empty() {
                self.engine_pools.push((eng_name, pool_nodes, always_on, op.span));
            }
        }

        for child in &op.region {
            self.visit(child, alias_edges);
        }
    }

    fn is_rdma_ref(&self, val: &AttrValue) -> bool {
        match val {
            AttrValue::Value(v) | AttrValue::Symbol(v) | AttrValue::Ident(v) | AttrValue::Str(v) => {
                self.rdma_fabrics.contains(v)
            }
            _ => false,
        }
    }
}

fn check_well_formed_region(
    ops: &[Op],
    parent_ssa: &HashSet<String>,
    seen_syms: &mut HashMap<String, Span>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut local_ssa = parent_ssa.clone();

    for op in ops {
        if !is_known_op(&op.dialect, &op.name) {
            diags.push(
                Diagnostic::error(
                    "E000",
                    "well-formed",
                    format!("unknown dialect/op '{}'", op.full_name()),
                    op.span,
                )
                .with_help("check op spelling or register the op in SysIR's dialect schema"),
            );
        }

        let mut seen_keys: HashSet<&str> = HashSet::new();
        for a in &op.attrs {
            if !seen_keys.insert(a.key.as_str()) {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("duplicate attribute key '{}' on {}", a.key, op.full_name()),
                        a.span,
                    )
                    .with_help("remove the duplicate attribute key"),
                );
            }
            if is_known_op(&op.dialect, &op.name) && !is_known_attr(&op.dialect, &op.name, &a.key) {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("unknown attribute '{}' on {}", a.key, op.full_name()),
                        a.span,
                    )
                    .with_help("check spelling; SysIR rejects unknown attributes so typos cannot silently disable passes"),
                );
            }
            if matches!(a.key.as_str(), "caps" | "effects" | "forbids")
                && !matches!(a.value, AttrValue::List(_))
            {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("attribute '{}' on {} must be a list of types ([...])", a.key, op.full_name()),
                        a.span,
                    ),
                );
            }
            if a.key == "effect" && !matches!(a.value, AttrValue::Type(_)) {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("attribute 'effect' on {} must be a single type (use 'effects = [...]' for a list)", op.full_name()),
                        a.span,
                    ),
                );
            }
            if op.dialect == "policy" && op.name == "rule" {
                match a.key.as_str() {
                    "forbid_effect" if !matches!(a.value, AttrValue::Type(_)) => {
                        diags.push(Diagnostic::error(
                            "E000",
                            "well-formed",
                            "policy.rule attribute 'forbid_effect' must be a single type (use 'forbid_effects = [...]' for a list)",
                            a.span,
                        ));
                    }
                    "forbid_effects" => match &a.value {
                        AttrValue::List(items) if items.iter().all(|i| i.as_type().is_some()) => {}
                        _ => diags.push(Diagnostic::error(
                            "E000",
                            "well-formed",
                            "policy.rule attribute 'forbid_effects' must be a list of types ([...])",
                            a.span,
                        )),
                    },
                    "require_attrs" => match &a.value {
                        AttrValue::List(items) if items.iter().all(|i| i.as_str().is_some()) => {}
                        _ => diags.push(Diagnostic::error(
                            "E000",
                            "well-formed",
                            "policy.rule attribute 'require_attrs' must be a list of attribute names",
                            a.span,
                        )),
                    },
                    "require_attr" | "forbid_attr" | "code" | "match_op"
                        if a.value.as_str().is_none() =>
                    {
                        diags.push(Diagnostic::error(
                            "E000",
                            "well-formed",
                            format!("policy.rule attribute '{}' must be a string or identifier", a.key),
                            a.span,
                        ));
                    }
                    "forbid_attr_contains" | "message" | "help"
                        if !matches!(a.value, AttrValue::Str(_)) =>
                    {
                        diags.push(Diagnostic::error(
                            "E000",
                            "well-formed",
                            format!("policy.rule attribute '{}' must be a string literal", a.key),
                            a.span,
                        ));
                    }
                    _ => {}
                }
                if a.key == "code" && a.value.as_str() == Some("E000") {
                    diags.push(Diagnostic::error(
                        "E000",
                        "well-formed",
                        "policy.rule cannot use reserved code 'E000'",
                        a.span,
                    ));
                }
            }
        }

        if op.dialect == "policy" && op.name == "rule" {
            let has_pred = op.attr("forbid_effect").is_some()
                || op.attr("forbid_effects").is_some()
                || op.attr("require_attr").is_some()
                || op.attr("require_attrs").is_some()
                || op.attr("forbid_attr").is_some()
                || op.attr("forbid_attr_contains").is_some();
            if !has_pred {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!(
                            "policy.rule @{} has no predicate (forbid_effect(s), require_attr(s), forbid_attr, or forbid_attr_contains)",
                            op.symbol.as_deref().unwrap_or("unnamed")
                        ),
                        op.span,
                    )
                    .with_help("add at least one predicate so the rule cannot silently be a no-op"),
                );
            }
        }

        if let Some(sym) = &op.symbol {
            if seen_syms.contains_key(sym) {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("duplicate symbol definition '@{}'", sym),
                        op.span,
                    )
                    .with_help("each @symbol must be defined once per module"),
                );
            } else {
                seen_syms.insert(sym.clone(), op.span);
            }
        }

        for arg in &op.operands {
            if let Operand::Value(v, sp) = arg {
                if !local_ssa.contains(v) {
                    diags.push(
                        Diagnostic::error(
                            "E000",
                            "well-formed",
                            format!("use of undeclared or out-of-scope SSA value '%{}'", v),
                            *sp,
                        )
                        .with_help("define the SSA value before using it in this scope"),
                    );
                }
            }
        }
        for a in &op.attrs {
            check_attr_ssa_refs(&a.value, &local_ssa, a.span, diags);
        }

        for r in &op.results {
            if !local_ssa.insert(r.clone()) {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("duplicate SSA definition '%{}' in scope", r),
                        op.span,
                    )
                    .with_help("SSA values are single-assignment; choose a distinct name"),
                );
            }
        }

        if !op.region.is_empty() {
            check_well_formed_region(&op.region, &local_ssa, seen_syms, diags);
        }
    }
}

fn check_attr_ssa_refs(
    val: &AttrValue,
    defined: &HashSet<String>,
    span: Span,
    diags: &mut Vec<Diagnostic>,
) {
    match val {
        AttrValue::Value(v) => {
            if !defined.contains(v) {
                diags.push(
                    Diagnostic::error(
                        "E000",
                        "well-formed",
                        format!("use of undeclared or out-of-scope SSA value '%{}'", v),
                        span,
                    )
                    .with_help("define the SSA value before referencing it"),
                );
            }
        }
        AttrValue::List(items) => {
            for i in items {
                check_attr_ssa_refs(i, defined, span, diags);
            }
        }
        AttrValue::Map(attrs) => {
            for a in attrs {
                check_attr_ssa_refs(&a.value, defined, a.span, diags);
            }
        }
        _ => {}
    }
}

fn attr_ref_name(v: &AttrValue) -> Option<&str> {
    match v {
        AttrValue::Value(s) | AttrValue::Symbol(s) | AttrValue::Ident(s) => Some(s.as_str()),
        _ => None,
    }
}

fn op_names(op: &Op) -> Vec<String> {
    let mut out = op.results.clone();
    if let Some(s) = &op.symbol {
        out.push(s.clone());
    }
    out
}

fn op_result_has_tier(op: &Op, tier_name: &str) -> bool {
    if let Some(ts) = &op.type_sig {
        let out_ty = ts.output.as_ref().unwrap_or(&ts.input);
        return type_has_tier(out_ty, tier_name);
    }
    false
}

fn type_has_tier(ty: &TypeExpr, tier_name: &str) -> bool {
    match ty {
        TypeExpr::Named { dialect, name, args } => {
            if dialect == "tier" && (name == "bytes" || name == "vol") {
                if args.iter().any(|a| matches!(a, TypeArg::Ident(id) if id == tier_name)) {
                    return true;
                }
            }
            args.iter().any(|a| match a {
                TypeArg::Type(inner) => type_has_tier(inner, tier_name),
                _ => false,
            })
        }
        TypeExpr::Tuple(items) => items.iter().any(|t| type_has_tier(t, tier_name)),
    }
}

fn op_result_type_has_arg(op: &Op, type_name: &str, arg_name: &str) -> bool {
    if let Some(ts) = &op.type_sig {
        let out_ty = ts.output.as_ref().unwrap_or(&ts.input);
        return type_has_named_arg(out_ty, type_name, arg_name);
    }
    false
}

fn type_has_named_arg(ty: &TypeExpr, type_name: &str, arg_name: &str) -> bool {
    match ty {
        TypeExpr::Named { name, args, .. } => {
            if name == type_name
                && args.iter().any(|a| matches!(a, TypeArg::Ident(id) if id == arg_name))
            {
                return true;
            }
            args.iter().any(|a| match a {
                TypeArg::Type(inner) => type_has_named_arg(inner, type_name, arg_name),
                _ => false,
            })
        }
        TypeExpr::Tuple(items) => items.iter().any(|t| type_has_named_arg(t, type_name, arg_name)),
    }
}

fn extract_effects_and_caps(op: &Op) -> (Vec<&TypeExpr>, Vec<&TypeExpr>) {
    let mut effs = Vec::new();
    let mut caps = Vec::new();
    if let Some(list) = op.attr("effects").and_then(|v| v.as_list()) {
        for item in list {
            if let Some(t) = item.as_type() {
                effs.push(t);
            }
        }
    }
    if let Some(t) = op.attr("effect").and_then(|v| v.as_type()) {
        effs.push(t);
    }
    if let Some(list) = op.attr("caps").and_then(|v| v.as_list()) {
        for item in list {
            if let Some(t) = item.as_type() {
                caps.push(t);
            }
        }
    }
    (effs, caps)
}

fn effect_matches(ty: &TypeExpr, eff_name: &str, required_arg: Option<&str>) -> bool {
    if let TypeExpr::Named { dialect, name, args } = ty {
        if (dialect == "eff" || dialect == "cap") && name == eff_name {
            return match required_arg {
                None => true,
                Some(req) => args.iter().any(|a| matches!(a, TypeArg::Ident(id) if id == req)),
            };
        }
    }
    false
}

pub fn verify_module(m: &Module) -> Vec<Diagnostic> {
    verify_module_with_coverage(m)
        .diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect()
}

pub fn verify_module_with_coverage(m: &Module) -> VerifyReport {
    verify_module_with_rules(m, &[])
}

/// Validate an external `--rules` module with Pass 0 (`E000`) so typos or invalid
/// `policy.rule` attributes never silently disable rules.
pub fn verify_rules_module(m: &Module) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let mut seen_syms: HashMap<String, Span> = HashMap::new();
    let empty_ssa: HashSet<String> = HashSet::new();
    check_well_formed_region(&m.ops, &empty_ssa, &mut seen_syms, &mut diags);
    diags
}

/// Verify `m` against all active built-in passes plus any user-defined `policy.rule` ops
/// declared inside `m` or in external `rule_modules` (`sysir check --rules <file.sysir>`).
pub fn verify_module_with_rules(m: &Module, rule_modules: &[Module]) -> VerifyReport {
    let mut diags = Vec::new();
    let mut exercised: BTreeMap<&'static str, usize> = BTreeMap::new();
    for p in PASSES {
        exercised.insert(p.code, 0);
    }

    let idx = Index::build(m, &mut diags);

    // E014 on Module.attrs (skip policy declarations themselves)
    for a in &m.attrs {
        if matches!(
            a.key.as_str(),
            "forbid_mount_prefixes" | "restricted_paths" | "profiles"
        ) {
            continue;
        }
        *exercised.entry("E014").or_default() += 1;
        if attr_contains_prefix(&a.value, &idx.forbid_mount_prefixes) {
            diags.push(
                Diagnostic::error(
                    "E014",
                    "no-raw-mount-literal",
                    format!("module attribute '{}' contains forbidden raw mount path", a.key),
                    a.span,
                )
                .with_help("resolve storage paths via role:subpath in layout.json"),
            );
        }
    }

    let mut seen_fsids: HashMap<String, Span> = HashMap::new();
    let empty_forbids: Vec<TypeExpr> = Vec::new();
    for op in &m.ops {
        check_op(op, &idx, false, &empty_forbids, &mut seen_fsids, &mut exercised, &mut diags);
    }

    // E009: True recursive linear resource tracker across regions (core)
    let mut linear = LinearState::default();
    check_linear_region(&m.ops, &idx, &mut linear, &mut exercised, &mut diags);
    linear.check_leaks(&mut diags);

    // E015: placement model & lease quorum (hpc-rdma)
    if idx.profile_on("hpc-rdma") {
        for (worker, engines) in &idx.worker_engines {
            *exercised.entry("E015").or_default() += 1;
            if engines.len() > 1 && idx.exclusive_workers.contains(worker) {
                let names: Vec<&str> = engines.iter().map(|(n, _, _)| n.as_str()).collect();
                diags.push(
                    Diagnostic::error(
                        "E015",
                        "placement-and-lease-quorum",
                        format!(
                            "worker @{} has placement_model = exclusive but {} concurrent engines target it: [{}]",
                            worker,
                            engines.len(),
                            names.join(", ")
                        ),
                        engines[1].2,
                    )
                    .with_help("set placement_model = shared on co-resident fleets or move extra engines to another node"),
                );
            }
            if idx.dynamic_lease_workers.contains(worker) {
                for (eng, always_on, sp) in engines {
                    if *always_on {
                        diags.push(
                            Diagnostic::error(
                                "E015",
                                "placement-and-lease-quorum",
                                format!(
                                    "worker @{} is in hw.lease_pool (mutually exclusive with serving) yet hosts always_on engine @{}",
                                    worker, eng
                                ),
                                *sp,
                            )
                            .with_help("remove the worker from dynamic hw.lease_pool or mark the engine tolerant of lease preemption"),
                        );
                    }
                }
            }
        }
        for (pool_name, lease_nodes, min_q, pool_span) in &idx.lease_pools {
            *exercised.entry("E015").or_default() += 1;
            for (eng_name, eng_nodes, _always_on, _) in &idx.engine_pools {
                if !eng_nodes.is_empty() && eng_nodes.is_subset(lease_nodes) && min_q.unwrap_or(0) < 1 {
                    diags.push(
                        Diagnostic::error(
                            "E015",
                            "placement-and-lease-quorum",
                            format!(
                                "hw.lease_pool @{} covers all nodes of engine @{} without min_serving_quorum >= 1 (can starve pool to 0 nodes)",
                                pool_name, eng_name
                            ),
                            *pool_span,
                        )
                        .with_help("set min_serving_quorum = 1 on hw.lease_pool so at least one node stays serving"),
                    );
                }
            }
        }
    }

    // User-defined declarative `policy.rule` passes (from `m` and any `--rules` modules)
    let mut rules: Vec<PolicyRule> = Vec::new();
    collect_policy_rules(&m.ops, &mut rules);
    for rm in rule_modules {
        collect_policy_rules(&rm.ops, &mut rules);
    }
    if !rules.is_empty() {
        check_policy_rules(&m.ops, &rules, &mut diags);
    }

    // Apply Lean-style op-scoped `sorry` declarations
    let mut declared_sorrys = Vec::new();
    collect_declared_sorrys(&m.ops, &mut declared_sorrys);
    let mut used_sorry_idx: HashSet<usize> = HashSet::new();
    let mut active_sorrys: Vec<SorryEntry> = Vec::new();

    for d in &mut diags {
        if d.severity != Severity::Error || d.code == "E000" {
            continue;
        }
        if let Some((i, decl)) = declared_sorrys.iter().enumerate().find(|(_, s)| {
            s.code == d.code
                && d.span.start >= s.op_span.start
                && d.span.end <= s.op_span.end
                && !s
                    .child_spans
                    .iter()
                    .any(|c| d.span.start >= c.start && d.span.end <= c.end)
        }) {
            d.severity = Severity::Sorry;
            let suffix = match &decl.ticket {
                Some(t) => format!("sorry: {} [fix: {}]", decl.reason, t),
                None => format!("sorry: {}", decl.reason),
            };
            d.help = Some(suffix);
            if used_sorry_idx.insert(i) {
                active_sorrys.push(SorryEntry {
                    code: decl.code.clone(),
                    op_label: decl.op_label.clone(),
                    reason: decl.reason.clone(),
                    ticket: decl.ticket.clone(),
                    span: decl.span,
                });
            }
        }
    }

    for (i, decl) in declared_sorrys.into_iter().enumerate() {
        if !used_sorry_idx.contains(&i) {
            diags.push(Diagnostic {
                code: decl.code,
                pass: "sorry-stale".into(),
                severity: Severity::Warning,
                message: format!(
                    "unused sorry on {} — invariant now passes cleanly; remove this sorry",
                    decl.op_label
                ),
                span: decl.span,
                help: Some("delete the sorry attribute now that the underlying break is fixed".into()),
            });
        }
    }

    let mut active_profiles: Vec<String> = idx.active_profiles.into_iter().collect();
    active_profiles.sort();

    VerifyReport {
        diags,
        sorrys: active_sorrys,
        active_profiles,
        exercised,
    }
}

/// Automatically stamp op-scoped `sorry` debt onto every non-E000 failing op in `m`,
/// turning a broken legacy IR into a passing Day-1 baseline for incremental burn-down.
pub fn stamp_baseline(
    m: &mut Module,
    rule_modules: &[Module],
    reason: &str,
    ticket: Option<&str>,
) -> usize {
    let rep = verify_module_with_rules(m, rule_modules);
    let mut stamped = 0usize;
    for d in rep.errors() {
        if d.code == "E000" {
            continue;
        }
        if attach_sorry_to_innermost(&mut m.ops, d.span, &d.code, reason, ticket) {
            stamped += 1;
        }
    }
    stamped
}

fn make_sorry_map(code: &str, reason: &str, ticket: Option<&str>) -> AttrValue {
    let mut fields = vec![
        Attr {
            key: "code".into(),
            value: AttrValue::Str(code.into()),
            span: Span::default(),
        },
        Attr {
            key: "reason".into(),
            value: AttrValue::Str(reason.into()),
            span: Span::default(),
        },
    ];
    if let Some(t) = ticket {
        fields.push(Attr {
            key: "ticket".into(),
            value: AttrValue::Str(t.into()),
            span: Span::default(),
        });
    }
    AttrValue::Map(fields)
}

fn sorry_map_has_code(val: &AttrValue, code: &str) -> bool {
    match val {
        AttrValue::Map(attrs) => attrs
            .iter()
            .any(|a| a.key == "code" && a.value.as_str() == Some(code)),
        AttrValue::List(items) => items.iter().any(|i| sorry_map_has_code(i, code)),
        _ => false,
    }
}

fn attach_sorry_to_innermost(
    ops: &mut [Op],
    target_span: Span,
    code: &str,
    reason: &str,
    ticket: Option<&str>,
) -> bool {
    for op in ops.iter_mut() {
        if target_span.start >= op.span.start && target_span.end <= op.span.end {
            // Recurse into children first so we attach to the innermost op
            if !op.region.is_empty()
                && attach_sorry_to_innermost(&mut op.region, target_span, code, reason, ticket)
            {
                return true;
            }
            let entry = make_sorry_map(code, reason, ticket);
            if let Some(existing) = op.attrs.iter_mut().find(|a| a.key == "sorry") {
                if sorry_map_has_code(&existing.value, code) {
                    return false;
                }
                match &mut existing.value {
                    AttrValue::List(items) => items.push(entry),
                    prev => {
                        let old = std::mem::replace(prev, AttrValue::List(Vec::new()));
                        if let AttrValue::List(items) = prev {
                            items.push(old);
                            items.push(entry);
                        }
                    }
                }
            } else {
                op.attrs.push(Attr {
                    key: "sorry".into(),
                    value: entry,
                    span: Span::default(),
                });
            }
            return true;
        }
    }
    false
}

struct DeclaredSorry {
    code: String,
    op_label: String,
    reason: String,
    ticket: Option<String>,
    op_span: Span,
    child_spans: Vec<Span>,
    span: Span,
}

fn collect_declared_sorrys(ops: &[Op], out: &mut Vec<DeclaredSorry>) {
    for op in ops {
        if let Some(val) = op.attr("sorry") {
            let label = match &op.symbol {
                Some(s) => format!("{} @{}", op.full_name(), s),
                None => op.full_name(),
            };
            let attr_sp = op.attr_span("sorry").unwrap_or(op.span);
            let child_spans: Vec<Span> = op.region.iter().map(|c| c.span).collect();
            let push_map = |attrs: &[Attr], out: &mut Vec<DeclaredSorry>| {
                let code = attrs
                    .iter()
                    .find(|a| a.key == "code")
                    .and_then(|a| a.value.as_str())
                    .unwrap_or("")
                    .to_string();
                let reason = attrs
                    .iter()
                    .find(|a| a.key == "reason")
                    .and_then(|a| a.value.as_str())
                    .unwrap_or("known break")
                    .to_string();
                let ticket = attrs
                    .iter()
                    .find(|a| a.key == "ticket")
                    .and_then(|a| a.value.as_str())
                    .map(String::from);
                if !code.is_empty() {
                    out.push(DeclaredSorry {
                        code,
                        op_label: label.clone(),
                        reason,
                        ticket,
                        op_span: op.span,
                        child_spans: child_spans.clone(),
                        span: attr_sp,
                    });
                }
            };
            match val {
                AttrValue::Map(attrs) => push_map(attrs, out),
                AttrValue::List(items) => {
                    for item in items {
                        if let AttrValue::Map(attrs) = item {
                            push_map(attrs, out);
                        }
                    }
                }
                _ => {}
            }
        }
        if !op.region.is_empty() {
            collect_declared_sorrys(&op.region, out);
        }
    }
}

fn check_op(
    op: &Op,
    idx: &Index,
    in_egress_sealed: bool,
    enforced_forbids: &[TypeExpr],
    seen_fsids: &mut HashMap<String, Span>,
    exercised: &mut BTreeMap<&'static str, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    let (effs, caps) = extract_effects_and_caps(op);

    // E001: no-cold-serve (storage-net)
    if idx.profile_on("storage-net") && op.dialect == "ctrl" && op.name == "engine" {
        *exercised.entry("E001").or_default() += 1;
        if let Some(w) = op.attr("data").or_else(|| op.attr("weights")) {
            let cold = match w {
                AttrValue::Type(t) => type_has_tier(t, "cold"),
                AttrValue::Value(v) | AttrValue::Symbol(v) => idx.cold_bytes.contains(v),
                AttrValue::Ident(s) | AttrValue::Str(s) => s == "cold",
                _ => false,
            };
            if cold {
                diags.push(
                    Diagnostic::error(
                        "E001",
                        "no-cold-serve",
                        "ctrl.engine cannot serve directly from cold storage",
                        op.attr_span("data").or_else(|| op.attr_span("weights")).unwrap_or(op.span),
                    )
                    .with_help("stage data via tier.stage (!tier.bytes<cold> -> !tier.bytes<stage>) or place to !tier.bytes<cache> first"),
                );
            }
        }
        for arg in &op.operands {
            if idx.cold_bytes.contains(arg.name()) {
                diags.push(
                    Diagnostic::error(
                        "E001",
                        "no-cold-serve",
                        format!("ctrl.engine operand '{}' carries cold-storage tier !tier.bytes<cold>", arg.name()),
                        arg.span(),
                    )
                    .with_help("stage to NVMe (!tier.bytes<stage>) or node cache (!tier.bytes<cache>) before serving"),
                );
            }
        }
    }

    // E002: no-cold-sync (storage-net)
    if idx.profile_on("storage-net") && matches!(op.dialect.as_str(), "ctrl" | "work" | "deploy") {
        *exercised.entry("E002").or_default() += 1;
        if effs.iter().any(|e| effect_matches(e, "io_sync", Some("cold"))) {
            diags.push(
                Diagnostic::error(
                    "E002",
                    "no-cold-sync",
                    format!("{} cannot perform synchronous I/O on cold storage (!eff.io_sync<cold>)", op.full_name()),
                    op.attr_span("effects").or_else(|| op.attr_span("effect")).unwrap_or(op.span),
                )
                .with_help("reference cold artifacts by !tier.vol_id and probe asynchronously with a timeout"),
            );
        }
    }

    // E003: state-bulk-free (storage-net)
    if idx.profile_on("storage-net") && op.dialect == "tier" && op.name == "vol" {
        *exercised.entry("E003").or_default() += 1;
        let is_state = op.attr("tier").and_then(|v| v.as_str()) == Some("state")
            || op_result_has_tier(op, "state");
        let bulk_attr = op.attr("bulk_data").or_else(|| op.attr("weights"));
        let allows_bulk = bulk_attr.and_then(|v| v.as_str()) == Some("allowed")
            || bulk_attr.and_then(|v| v.as_bool()) == Some(true);
        if is_state && allows_bulk {
            diags.push(
                Diagnostic::error(
                    "E003",
                    "state-bulk-free",
                    "state volume must not allow bulk immutable blobs/artifacts",
                    op.attr_span("bulk_data").or_else(|| op.attr_span("weights")).unwrap_or(op.span),
                )
                .with_help("keep bulk artifacts on stage or node cache volumes, away from metadata/WAL state"),
            );
        }
    }
    if idx.profile_on("storage-net")
        && op.dialect == "tier"
        && (op.name == "stage" || op.name == "place" || op.name == "store")
    {
        *exercised.entry("E003").or_default() += 1;
        let dest_is_state = op
            .attr("dest")
            .and_then(attr_ref_name)
            .map(|s| s == "state" || idx.state_vols.contains(s))
            .unwrap_or(false)
            || op.operands.iter().any(|o| idx.state_vols.contains(o.name()))
            || op_result_has_tier(op, "state");
        let is_bulk = matches!(
            op.attr("kind").and_then(|v| v.as_str()),
            Some("bulk") | Some("weight") | Some("artifact")
        ) || op.name == "stage"
            || op.name == "place"
            || op.operands.iter().any(|o| idx.cold_bytes.contains(o.name()));
        if dest_is_state && is_bulk {
            diags.push(
                Diagnostic::error(
                    "E003",
                    "state-bulk-free",
                    format!("{} places bulk data onto a state volume", op.full_name()),
                    op.attr_span("dest").unwrap_or(op.span),
                )
                .with_help("target a !tier.vol<stage> or !tier.vol<cache> volume instead of state"),
            );
        }
    }

    // E004: removable-soft-dep (storage-net)
    if idx.profile_on("storage-net") && op.dialect == "deploy" && op.name == "unit" {
        *exercised.entry("E004").or_default() += 1;
        if let Some(reqs) = op.attr("requires").and_then(|v| v.as_list()) {
            for r in reqs {
                if let Some(t) = attr_ref_name(r) {
                    if idx.removable_vols.contains(t) {
                        diags.push(
                            Diagnostic::error(
                                "E004",
                                "removable-soft-dep",
                                format!("deploy.unit has hard 'requires' on removable volume '{}'", t),
                                op.attr_span("requires").unwrap_or(op.span),
                            )
                            .with_help("use soft dependency ('wants') so detaching a removable disk degrades only direct consumers"),
                        );
                    }
                }
            }
        }
    }

    // E005: unique-fsid (storage-net)
    if idx.profile_on("storage-net") && op.dialect == "net" && op.name == "nfs_export" {
        *exercised.entry("E005").or_default() += 1;
        match op.attr("fsid") {
            Some(v) => {
                let key = match v {
                    AttrValue::Int(n) => n.to_string(),
                    AttrValue::Str(s) | AttrValue::Ident(s) => s.clone(),
                    _ => format!("{:?}", v),
                };
                let sp = op.attr_span("fsid").unwrap_or(op.span);
                if seen_fsids.contains_key(&key) {
                    diags.push(
                        Diagnostic::error(
                            "E005",
                            "unique-fsid",
                            format!("duplicate NFS export fsid '{}'", key),
                            sp,
                        )
                        .with_help("derive a unique deterministic fsid per volume id"),
                    );
                } else {
                    seen_fsids.insert(key, sp);
                }
            }
            None => {
                diags.push(
                    Diagnostic::error(
                        "E005",
                        "unique-fsid",
                        "net.nfs_export is missing a deterministic 'fsid' attribute",
                        op.span,
                    )
                    .with_help("assign a unique fsid derived from the volume id"),
                );
            }
        }
    }

    // E006: nfs-v3-rdma (hpc-rdma)
    if idx.profile_on("hpc-rdma")
        && op.dialect == "net"
        && (op.name == "nfs_mount" || op.name == "nfs_export")
    {
        *exercised.entry("E006").or_default() += 1;
        let on_rdma = op.attr("fabric").map(|f| idx.is_rdma_ref(f)).unwrap_or(false)
            || op.operands.iter().any(|o| idx.rdma_fabrics.contains(o.name()));
        if on_rdma {
            let ver = op.attr("version").and_then(|v| v.as_int());
            if ver != Some(3) {
                diags.push(
                    Diagnostic::error(
                        "E006",
                        "nfs-v3-rdma",
                        format!("{} over RDMA fabric must pin NFS version = 3 (found {:?})", op.full_name(), ver),
                        op.attr_span("version").unwrap_or(op.span),
                    )
                    .with_help("NFSv4 session trunking can fall back to the management interface; pin version = 3 on RDMA mounts"),
                );
            }
        }
    }

    // E007: nfs-inode-safe (storage-net)
    if idx.profile_on("storage-net") && op.dialect == "deploy" && op.name == "publish" {
        *exercised.entry("E007").or_default() += 1;
        let targets_exported = op
            .attr("dest")
            .and_then(attr_ref_name)
            .map(|d| idx.nfs_exported_vols.contains(d))
            .unwrap_or(false)
            || op.operands.iter().any(|o| idx.nfs_exported_vols.contains(o.name()));
        let over_nfs = op.attr("nfs_executed").and_then(|v| v.as_bool()).unwrap_or(false)
            || targets_exported;
        if over_nfs {
            let mode = op.attr("mode").and_then(|v| v.as_str()).unwrap_or("");
            if mode != "new_name" && mode != "copy_in_place" {
                diags.push(
                    Diagnostic::error(
                        "E007",
                        "nfs-inode-safe",
                        format!("deploy.publish for NFS-executed artifacts forbids mode '{}' (causes ESTALE)", mode),
                        op.attr_span("mode").unwrap_or(op.span),
                    )
                    .with_help("set mode = new_name or mode = copy_in_place"),
                );
            }
        }
    }

    // E008: rdma-nic-lock (hpc-rdma)
    if idx.profile_on("hpc-rdma") && op.dialect == "net" && op.name == "mutate_nic" {
        *exercised.entry("E008").or_default() += 1;
        let on_rdma = op.attr("fabric").map(|f| idx.is_rdma_ref(f)).unwrap_or(false)
            || op.operands.iter().any(|o| idx.rdma_fabrics.contains(o.name()));
        if on_rdma {
            let guarded = op
                .attr("requires_no_active_rdma")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !guarded {
                diags.push(
                    Diagnostic::error(
                        "E008",
                        "rdma-nic-lock",
                        "net.mutate_nic on an RDMA fabric requires requires_no_active_rdma = true",
                        op.span,
                    )
                    .with_help("mutating NIC pause/PFC/MTU/DCB while RDMA queue pairs are active drops live jobs"),
                );
            }
        }
    }

    // E010: egress-region-seal (core)
    let entering_sealed = (op.dialect == "cap"
        && op.name == "region"
        && matches!(
            op.attr("egress"),
            Some(AttrValue::Ident(s) | AttrValue::Str(s)) if s == "none" || s == "blocked"
        ))
        || (op.dialect == "cap"
            && op.name == "region"
            && op.attr("egress").and_then(|v| v.as_bool()) == Some(false));
    let now_sealed = in_egress_sealed || entering_sealed;
    if now_sealed {
        *exercised.entry("E010").or_default() += 1;
        if effs.iter().any(|e| effect_matches(e, "net_egress", None))
            || caps.iter().any(|c| effect_matches(c, "net_egress", None))
        {
            diags.push(
                Diagnostic::error(
                    "E010",
                    "egress-region-seal",
                    format!("{} emits or grants !eff.net_egress inside an egress-sealed region", op.full_name()),
                    op.attr_span("effects")
                        .or_else(|| op.attr_span("caps"))
                        .unwrap_or(op.span),
                )
                .with_help("route external traffic strictly through an explicit cap.airlock outside the sealed region"),
            );
        }
    }

    // E011: cap-isolation (core)
    if op.dialect == "work" && op.name == "agent" {
        *exercised.entry("E011").or_default() += 1;
        let forbids: Vec<&TypeExpr> = op
            .attr("forbids")
            .and_then(|v| v.as_list())
            .map(|l| l.iter().filter_map(|i| i.as_type()).collect())
            .unwrap_or_default();

        for f in &forbids {
            if caps.iter().any(|c| type_matches_forbidden(c, f))
                || effs.iter().any(|e| type_matches_forbidden(e, f))
            {
                diags.push(
                    Diagnostic::error(
                        "E011",
                        "cap-isolation",
                        format!(
                            "work.agent grants or emits forbidden capability/effect {}",
                            crate::printer::format_type_expr(f)
                        ),
                        op.attr_span("caps").unwrap_or(op.span),
                    )
                    .with_help("remove the forbidden capability from caps/effects"),
                );
            }
        }
        let is_untrusted = op.attr("trust").and_then(|v| v.as_str()) == Some("untrusted");
        if is_untrusted {
            let has_shell = caps.iter().chain(effs.iter()).any(|t| effect_matches(t, "shell", None));
            let has_root = caps.iter().chain(effs.iter()).any(|t| effect_matches(t, "root_op", None));
            if has_shell || has_root {
                diags.push(
                    Diagnostic::error(
                        "E011",
                        "cap-isolation",
                        format!(
                            "work.agent @{} (trust = untrusted) is unconditionally forbidden from holding !eff.shell or !eff.root_op",
                            op.symbol.as_deref().unwrap_or("?")
                        ),
                        op.span,
                    )
                    .with_help("restrict untrusted user-facing agents to opt-in RPC tools with no shell/root"),
                );
            }
        }
    }
    if op.dialect == "ctrl" && op.name == "daemon" {
        *exercised.entry("E011").or_default() += 1;
        if let Some(root_ref) = op.attr("root_set").and_then(attr_ref_name) {
            match idx.closed_sets.get(root_ref) {
                Some(allowed) => {
                    if let Some(used) = op.attr("root_ops_used").and_then(|v| v.as_list()) {
                        for u in used {
                            if let Some(name) = u.as_str() {
                                if !allowed.contains(name) {
                                    diags.push(
                                        Diagnostic::error(
                                            "E011",
                                            "cap-isolation",
                                            format!("ctrl.daemon invokes root op '{}' not in closed set '{}'", name, root_ref),
                                            op.attr_span("root_ops_used").unwrap_or(op.span),
                                        )
                                        .with_help("add the typed op to cap.closed_set or remove it from the daemon"),
                                    );
                                }
                            }
                        }
                    }
                }
                None => {
                    diags.push(
                        Diagnostic::error(
                            "E011",
                            "cap-isolation",
                            format!("ctrl.daemon references undeclared cap.closed_set '{}'", root_ref),
                            op.attr_span("root_set").unwrap_or(op.span),
                        )
                        .with_help("declare a cap.closed_set and reference it by exact name"),
                    );
                }
            }
        }
    }

    // E012: bounded-repair (ops-resilience)
    if idx.profile_on("ops-resilience") && op.dialect == "ctrl" && op.name == "detector" {
        *exercised.entry("E012").or_default() += 1;
        if op.attr("retry_cap").is_some() {
            let esc = op.attr("on_cap_hit").and_then(|v| v.as_str());
            if !matches!(esc, Some("escalate") | Some("open_incident")) {
                diags.push(
                    Diagnostic::error(
                        "E012",
                        "bounded-repair",
                        format!(
                            "ctrl.detector with retry_cap must set on_cap_hit = escalate | open_incident (found {:?})",
                            esc
                        ),
                        op.attr_span("on_cap_hit").unwrap_or(op.span),
                    )
                    .with_help("silent deferral on retry-cap exhaustion hides recurring faults"),
                );
            }
        }
    }
    if idx.profile_on("ops-resilience") && op.dialect == "work" && op.name == "warning" {
        *exercised.entry("E012").or_default() += 1;
        let lookup = op.attr("lookup").and_then(|v| v.as_str());
        let close_on = op.attr("close_on").and_then(|v| v.as_str());
        if lookup != Some("incident_id") {
            diags.push(
                Diagnostic::error(
                    "E012",
                    "bounded-repair",
                    format!("work.warning must locate its record via lookup = incident_id (found {:?})", lookup),
                    op.attr_span("lookup").unwrap_or(op.span),
                )
                .with_help("title search breaks on tokenization and leaves stale alerts open"),
            );
        }
        if close_on != Some("fresh_probe") {
            diags.push(
                Diagnostic::error(
                    "E012",
                    "bounded-repair",
                    format!("work.warning must close via close_on = fresh_probe (found {:?})", close_on),
                    op.attr_span("close_on").unwrap_or(op.span),
                )
                .with_help("never trust cached state to auto-close a self-closing alert"),
            );
        }
    }

    // E013: quarantine-evidence (ops-resilience)
    if idx.profile_on("ops-resilience") && op.dialect == "ctrl" && op.name == "quarantine" {
        *exercised.entry("E013").or_default() += 1;
        let ev = op.attr("evidence").and_then(|v| v.as_str());
        let valid_ev = matches!(ev, Some("hw_fault") | Some("persistent_3x"));
        let checks_ann = op
            .attr("check_announcements")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !valid_ev {
            diags.push(
                Diagnostic::error(
                    "E013",
                    "quarantine-evidence",
                    format!("ctrl.quarantine requires evidence = hw_fault or persistent_3x (found {:?})", ev),
                    op.attr_span("evidence").unwrap_or(op.span),
                )
                .with_help("never quarantine a healthy node on a transient error burst"),
            );
        }
        if !checks_ann {
            diags.push(
                Diagnostic::error(
                    "E013",
                    "quarantine-evidence",
                    "ctrl.quarantine must set check_announcements = true",
                    op.attr_span("check_announcements").unwrap_or(op.span),
                )
                .with_help("attribute bursts during announced deployments or cache writes as observations, not faults"),
            );
        }
    }

    // E014: no-raw-mount-literal (core)
    for a in &op.attrs {
        if a.key == "sorry" {
            continue;
        }
        *exercised.entry("E014").or_default() += 1;
        if attr_contains_prefix(&a.value, &idx.forbid_mount_prefixes) {
            diags.push(
                Diagnostic::error(
                    "E014",
                    "no-raw-mount-literal",
                    format!("attribute '{}' contains forbidden raw mount path", a.key),
                    a.span,
                )
                .with_help("resolve storage paths via role:subpath in layout.json"),
            );
        }
    }
    if let Some(ts) = &op.type_sig {
        if type_contains_prefix(&ts.input, &idx.forbid_mount_prefixes)
            || ts
                .output
                .as_ref()
                .map(|o| type_contains_prefix(o, &idx.forbid_mount_prefixes))
                .unwrap_or(false)
        {
            diags.push(
                Diagnostic::error(
                    "E014",
                    "no-raw-mount-literal",
                    "type signature contains forbidden raw mount path",
                    op.span,
                )
                .with_help("use role:subpath instead of literal raw mount paths"),
            );
        }
    }

    // E016: tool-sandbox-path-guard (ai-agents)
    if idx.profile_on("ai-agents") && op.dialect == "tool" && op.name == "def" {
        if op.attr("accepts_path").and_then(|v| v.as_bool()) == Some(true) {
            *exercised.entry("E016").or_default() += 1;
            let blocks_restricted = op
                .attr("blocks_restricted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let openat2 = op
                .attr("kernel_openat2_no_symlinks")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let allowlist = op.attr("path_allowlist").and_then(|v| v.as_list());
            let valid_allowlist = match allowlist {
                Some(items) if !items.is_empty() => items.iter().all(|item| {
                    item.as_str()
                        .map(|p| {
                            p != "/"
                                && p != "*"
                                && !idx.restricted_paths.iter().any(|r| p.contains(r))
                        })
                        .unwrap_or(false)
                }),
                _ => false,
            };
            if !blocks_restricted || !valid_allowlist || !openat2 {
                diags.push(
                    Diagnostic::error(
                        "E016",
                        "tool-sandbox-path-guard",
                        format!(
                            "tool.def @{} with accepts_path = true requires safe path_allowlist (no '/' or restricted paths), blocks_restricted = true, and kernel_openat2_no_symlinks = true",
                            op.symbol.as_deref().unwrap_or("?")
                        ),
                        op.span,
                    )
                    .with_help("use openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS) anchored strictly to sandboxed work directories"),
                );
            }
        }
    }

    // E017: cross-family-hard-exclusion (ai-agents)
    if idx.profile_on("ai-agents") && op.dialect == "ctrl" && op.name == "router" {
        *exercised.entry("E017").or_default() += 1;
        let cache_aware = op.attr("cache_aware").and_then(|v| v.as_bool()).unwrap_or(false);
        let hard_excl = op
            .attr("hard_exclude_author_family")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let carrier = op.attr("exclusion_carrier").and_then(|v| v.as_str());
        if cache_aware && idx.has_cross_family_review {
            if !hard_excl {
                diags.push(
                    Diagnostic::error(
                        "E017",
                        "cross-family-hard-exclusion",
                        "cache-aware ctrl.router lacks hard_exclude_author_family = true while cross-family work.review is enabled",
                        op.span,
                    )
                    .with_help("set hard_exclude_author_family = true so warm-KV cost scoring cannot route review back onto the author model"),
                );
            } else if carrier == Some("outbound_cap_token") {
                diags.push(
                    Diagnostic::error(
                        "E017",
                        "cross-family-hard-exclusion",
                        "hard_exclude_author_family must ride on thread_metadata, not an outbound tool capability token",
                        op.attr_span("exclusion_carrier").unwrap_or(op.span),
                    )
                    .with_help("set exclusion_carrier = thread_metadata on runtime threads spawned for cross-family review"),
                );
            }
        }
    }

    // E018: phantom-node-reference (core)
    if (op.dialect == "ctrl"
        && (op.name == "engine" || op.name == "window_open" || op.name == "window_swap"))
        || (op.dialect == "hw" && op.name == "lease_pool")
        || (op.dialect == "work" && op.name == "adapter_pool")
    {
        *exercised.entry("E018").or_default() += 1;
        if let Some(nodes) = op.attr("nodes").and_then(|v| v.as_list()) {
            for n in nodes {
                if let AttrValue::Symbol(s) = n {
                    if !idx.declared_nodes.contains(s) {
                        diags.push(
                            Diagnostic::error(
                                "E018",
                                "phantom-node-reference",
                                format!("{} references undeclared worker/node @{}", op.full_name(), s),
                                op.attr_span("nodes").unwrap_or(op.span),
                            )
                            .with_help("declare the node in hw.fleet/hw.node or remove the phantom node reference"),
                        );
                    }
                }
            }
        }
    }

    // E019: fs-reserved-blocks (storage-net)
    if idx.profile_on("storage-net") && op.dialect == "tier" && op.name == "vol" {
        let is_state = op.attr("tier").and_then(|v| v.as_str()) == Some("state")
            || op_result_has_tier(op, "state");
        if is_state {
            *exercised.entry("E019").or_default() += 1;
            let bad_mkfs = op
                .attr("mkfs")
                .and_then(|v| v.as_str())
                .map(|s| s.contains("-m 0") || s.contains("-m0"))
                .unwrap_or(false);
            let bad_res = op.attr("reserved_blocks").and_then(|v| v.as_bool()) == Some(false);
            if bad_mkfs || bad_res {
                diags.push(
                    Diagnostic::error(
                        "E019",
                        "fs-reserved-blocks",
                        "state volume must retain ext4 root reserved blocks (forbids -m 0 / -m0)",
                        op.span,
                    )
                    .with_help("omit -m 0 on state so root recovery and WAL checkpoints survive ENOSPC"),
                );
            }
        }
    }

    // E023: swap-window-contract (hpc-rdma)
    if idx.profile_on("hpc-rdma") && op.dialect == "ctrl" && op.name == "window_swap" {
        *exercised.entry("E023").or_default() += 1;
        let restore_ref = op.attr("restore_engine").and_then(attr_ref_name);
        let restore_valid = restore_ref
            .map(|r| idx.declared_engines.contains(r))
            .unwrap_or(false);
        let park_via = op.attr("park_wake_via").and_then(attr_ref_name);
        let valid_park = matches!(park_via, Some("async_relay") | Some("scoped_token"))
            || park_via.map(|s| idx.declared_syms.contains(s)).unwrap_or(false);
        if !restore_valid || !valid_park {
            diags.push(
                Diagnostic::error(
                    "E023",
                    "swap-window-contract",
                    format!(
                        "ctrl.window_swap @{} must declare a valid restore_engine and non-privileged park_wake_via (async_relay | scoped_token | declared relay)",
                        op.symbol.as_deref().unwrap_or("?")
                    ),
                    op.span,
                )
                .with_help("route window park/wake via an async relay or scoped token without granting full operator privilege, and pin restore_engine to a declared ctrl.engine"),
            );
        }
    }

    // E020 & E021: tool ergonomics (ai-agents)
    if idx.profile_on("ai-agents") && op.dialect == "tool" && op.name == "def" {
        *exercised.entry("E020").or_default() += 1;
        if let Some(prov) = op.attr("provider").and_then(attr_ref_name) {
            if !idx.declared_tool_providers.contains(prov) {
                diags.push(
                    Diagnostic::error(
                        "E020",
                        "tool-single-source-hoist",
                        format!(
                            "tool.def @{} references undeclared tool.provider '{}'",
                            op.symbol.as_deref().unwrap_or("?"),
                            prov
                        ),
                        op.attr_span("provider").unwrap_or(op.span),
                    ),
                );
            }
        }
        let access = op.attr("access").and_then(|v| v.as_str());
        if !matches!(access, Some("read_only") | Some("write") | Some("admin")) {
            diags.push(
                Diagnostic::error(
                    "E020",
                    "tool-single-source-hoist",
                    format!(
                        "tool.def @{} must declare access = read_only | write | admin (found {:?})",
                        op.symbol.as_deref().unwrap_or("?"),
                        access
                    ),
                    op.attr_span("access").unwrap_or(op.span),
                )
                .with_help("describe access tier once at registration so consumers can hoist without duplicating lists"),
            );
        }
        let err_contract = op.attr("error_contract").and_then(|v| v.as_str());
        if err_contract != Some("actionable_hint") {
            diags.push(
                Diagnostic::error(
                    "E020",
                    "tool-single-source-hoist",
                    format!(
                        "tool.def @{} must set error_contract = actionable_hint (found {:?})",
                        op.symbol.as_deref().unwrap_or("?"),
                        err_contract
                    ),
                    op.attr_span("error_contract").unwrap_or(op.span),
                )
                .with_help("errors are instructions: every refusal must name a valid alternative or allowed scope"),
            );
        }
    }
    if idx.profile_on("ai-agents") && op.dialect == "tool" && op.name == "hoist" {
        *exercised.entry("E020").or_default() += 1;
        *exercised.entry("E021").or_default() += 1;

        if op.attr("hardcoded_tools").is_some() {
            diags.push(
                Diagnostic::error(
                    "E020",
                    "tool-single-source-hoist",
                    format!(
                        "tool.hoist @{} forbids hardcoded_tools (violates describe-once, hoist-forever)",
                        op.symbol.as_deref().unwrap_or("?")
                    ),
                    op.attr_span("hardcoded_tools").unwrap_or(op.span),
                )
                .with_help("hoist toolsets dynamically via 'from = [@provider_or_tool_def]' instead of duplicating lists"),
            );
        }

        let from_ok = match op.attr("from").and_then(|v| v.as_list()) {
            Some(items) if !items.is_empty() => items.iter().all(|item| {
                attr_ref_name(item)
                    .map(|s| {
                        idx.declared_tool_providers.contains(s) || idx.declared_tools.contains(s)
                    })
                    .unwrap_or(false)
            }),
            _ => false,
        };
        if !from_ok {
            diags.push(
                Diagnostic::error(
                    "E020",
                    "tool-single-source-hoist",
                    format!(
                        "tool.hoist @{} 'from' must reference only declared tool.provider or tool.def symbols",
                        op.symbol.as_deref().unwrap_or("?")
                    ),
                    op.attr_span("from").unwrap_or(op.span),
                ),
            );
        }

        let filter_at = op.attr("filter_at").and_then(|v| v.as_str());
        if filter_at != Some("sampler") {
            diags.push(
                Diagnostic::error(
                    "E021",
                    "tool-sampler-and-refusal-bound",
                    format!(
                        "tool.hoist @{} must set filter_at = sampler (found {:?})",
                        op.symbol.as_deref().unwrap_or("?"),
                        filter_at
                    ),
                    op.attr_span("filter_at").unwrap_or(op.span),
                )
                .with_help("filter forbidden tools before the sampler sees them instead of rejecting at invoke time with 403"),
            );
        }

        let breaker = op.attr("refusal_breaker").and_then(|v| v.as_int());
        if !matches!(breaker, Some(1..=5)) {
            diags.push(
                Diagnostic::error(
                    "E021",
                    "tool-sampler-and-refusal-bound",
                    format!(
                        "tool.hoist @{} must set refusal_breaker in 1..=5 (found {:?})",
                        op.symbol.as_deref().unwrap_or("?"),
                        breaker
                    ),
                    op.attr_span("refusal_breaker").unwrap_or(op.span),
                )
                .with_help("bound consecutive tool refusals (e.g. refusal_breaker = 3) so retry loops halt with allowed alternatives"),
            );
        }
    }

    // E022: runtime-enforcement-safety (core)
    if op.dialect == "cap" && op.name == "enforce" {
        *exercised.entry("E022").or_default() += 1;
        let target_ok = op
            .attr("target")
            .and_then(attr_ref_name)
            .map(|t| idx.declared_enforce_targets.contains(t))
            .unwrap_or(false);
        if !target_ok {
            diags.push(
                Diagnostic::error(
                    "E022",
                    "runtime-enforcement-safety",
                    format!(
                        "cap.enforce @{} must target a declared cap.region, hw.node, or hw.fleet symbol",
                        op.symbol.as_deref().unwrap_or("?")
                    ),
                    op.attr_span("target").unwrap_or(op.span),
                ),
            );
        }

        let mode = op.attr("mode").and_then(|v| v.as_str());
        if !matches!(mode, Some("audit") | Some("enforce") | Some("enforce_freeze")) {
            diags.push(
                Diagnostic::error(
                    "E022",
                    "runtime-enforcement-safety",
                    format!(
                        "cap.enforce @{} must declare mode = audit | enforce | enforce_freeze (found {:?})",
                        op.symbol.as_deref().unwrap_or("?"),
                        mode
                    ),
                    op.attr_span("mode").unwrap_or(op.span),
                ),
            );
        }

        if matches!(mode, Some("enforce") | Some("enforce_freeze")) {
            let valid_anti_lockout = match op.attr("anti_lockout").and_then(|v| v.as_list()) {
                Some(items) if !items.is_empty() => items.iter().all(|item| match item {
                    AttrValue::Str(s) => !s.trim().is_empty(),
                    AttrValue::Symbol(s) => idx.declared_services.contains(s),
                    _ => false,
                }),
                _ => false,
            };
            if !valid_anti_lockout {
                diags.push(
                    Diagnostic::error(
                        "E022",
                        "runtime-enforcement-safety",
                        format!(
                            "cap.enforce @{} in active mode requires non-empty anti_lockout list of non-empty unit names or declared deploy.unit/ctrl.daemon symbols",
                            op.symbol.as_deref().unwrap_or("?")
                        ),
                        op.attr_span("anti_lockout").unwrap_or(op.span),
                    )
                    .with_help("protect critical host/SSH/control units in anti_lockout so automated intervention cannot brick the host"),
                );
            }

            let rollback = op.attr("rollback").and_then(|v| v.as_str());
            if !matches!(rollback, Some("resume_or_kill") | Some("revert")) {
                diags.push(
                    Diagnostic::error(
                        "E022",
                        "runtime-enforcement-safety",
                        format!(
                            "cap.enforce @{} in active mode requires rollback = resume_or_kill | revert (found {:?})",
                            op.symbol.as_deref().unwrap_or("?"),
                            rollback
                        ),
                        op.attr_span("rollback").unwrap_or(op.span),
                    ),
                );
            }
        }
    }

    if !enforced_forbids.is_empty() && !(op.dialect == "cap" && op.name == "enforce") {
        for forbidden in enforced_forbids {
            if effs.iter().any(|e| type_matches_forbidden(e, forbidden))
                || caps.iter().any(|c| type_matches_forbidden(c, forbidden))
            {
                diags.push(
                    Diagnostic::error(
                        "E022",
                        "runtime-enforcement-safety",
                        format!(
                            "{} emits or grants {}, which is forbidden by cap.enforce on enclosing region",
                            op.full_name(),
                            crate::printer::format_type_expr(forbidden)
                        ),
                        op.attr_span("effects")
                            .or_else(|| op.attr_span("caps"))
                            .unwrap_or(op.span),
                    ),
                );
            }
        }
    }

    if !op.region.is_empty() {
        let mut child_forbids = enforced_forbids.to_vec();
        if let Some(sym) = &op.symbol {
            if let Some(extra) = idx.enforced_region_forbids.get(sym) {
                child_forbids.extend(extra.iter().cloned());
            }
        }
        for child in &op.region {
            check_op(child, idx, now_sealed, &child_forbids, seen_fsids, exercised, diags);
        }
    }
}

fn attr_contains_prefix(val: &AttrValue, prefixes: &[String]) -> bool {
    match val {
        AttrValue::Str(s) => prefixes.iter().any(|p| s.contains(p)),
        AttrValue::List(items) => items.iter().any(|i| attr_contains_prefix(i, prefixes)),
        AttrValue::Map(attrs) => attrs.iter().any(|a| attr_contains_prefix(&a.value, prefixes)),
        _ => false,
    }
}

fn type_contains_prefix(ty: &TypeExpr, prefixes: &[String]) -> bool {
    match ty {
        TypeExpr::Named { args, .. } => args.iter().any(|a| match a {
            TypeArg::Str(s) => prefixes.iter().any(|p| s.contains(p)),
            TypeArg::Type(inner) => type_contains_prefix(inner, prefixes),
            _ => false,
        }),
        TypeExpr::Tuple(items) => items.iter().any(|i| type_contains_prefix(i, prefixes)),
    }
}

/// True if `candidate` matches a forbidden type pattern (exact match, or `forbidden`
/// omits type arguments so `!eff.net_egress` matches `!eff.net_egress<external>`).
fn type_matches_forbidden(candidate: &TypeExpr, forbidden: &TypeExpr) -> bool {
    if candidate == forbidden {
        return true;
    }
    match (candidate, forbidden) {
        (
            TypeExpr::Named { dialect: cd, name: cn, .. },
            TypeExpr::Named { dialect: fd, name: fnm, args: fargs },
        ) => cd == fd && cn == fnm && fargs.is_empty(),
        _ => false,
    }
}

#[derive(Default)]
struct LinearState {
    open_holds: HashMap<String, Span>,
    consumed_holds: HashSet<String>,
    /// Maps debt SSA name -> (owning_hold_name, span)
    open_debts: HashMap<String, (Option<String>, Span)>,
    consumed_debts: HashSet<String>,
}

impl LinearState {
    fn check_leaks(&self, diags: &mut Vec<Diagnostic>) {
        for (debt, (_, sp)) in &self.open_debts {
            diags.push(
                Diagnostic::error(
                    "E009",
                    "linear-window-debt",
                    format!("linear restore debt '%{}' leaked without tier.restore", debt),
                    *sp,
                )
                .with_help(format!("consume '%{}' with tier.restore before leaving the window", debt)),
            );
        }
        for (hold, sp) in &self.open_holds {
            diags.push(
                Diagnostic::error(
                    "E009",
                    "linear-window-debt",
                    format!("linear window hold '%{}' leaked without ctrl.window_release", hold),
                    *sp,
                )
                .with_help(format!("consume '%{}' with ctrl.window_release", hold)),
            );
        }
    }
}

fn check_linear_region(
    ops: &[Op],
    idx: &Index,
    st: &mut LinearState,
    exercised: &mut BTreeMap<&'static str, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut local_holds: Vec<String> = Vec::new();
    let mut local_debts: Vec<String> = Vec::new();

    for op in ops {
        if op.dialect == "ctrl" && op.name == "window_open" {
            *exercised.entry("E009").or_default() += 1;
            match op.results.first() {
                Some(h) => {
                    st.open_holds.insert(h.clone(), op.span);
                    local_holds.push(h.clone());
                }
                None => {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            "ctrl.window_open must bind its linear !lin<!ctrl.hold> result to an SSA value",
                            op.span,
                        )
                        .with_help("bind '%hold = ctrl.window_open ...' and consume it with ctrl.window_release"),
                    );
                }
            }
        }

        if op.dialect == "tier" && op.name == "displace" {
            *exercised.entry("E009").or_default() += 1;
            let mut owning_hold: Option<String> = None;
            for arg in &op.operands {
                if st.open_holds.contains_key(arg.name()) {
                    owning_hold = Some(arg.name().to_string());
                }
                if idx.protected_placements.contains(arg.name()) {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            format!("tier.displace cannot evict protected placement '{}'", arg.name()),
                            arg.span(),
                        )
                        .with_help("protected placements may only be ended by their owner"),
                    );
                }
            }
            if owning_hold.is_none() {
                if let Some(h) = op.attr("hold").and_then(attr_ref_name) {
                    if st.open_holds.contains_key(h) {
                        owning_hold = Some(h.to_string());
                    }
                }
            }
            if owning_hold.is_none() {
                diags.push(
                    Diagnostic::error(
                        "E009",
                        "linear-window-debt",
                        "tier.displace requires an active !lin<!ctrl.hold> operand from ctrl.window_open",
                        op.span,
                    )
                    .with_help("pass an open '%hold' from ctrl.window_open as an operand to tier.displace"),
                );
            }
            for attr_key in ["victim", "target"] {
                if let Some(v) = op.attr(attr_key).and_then(attr_ref_name) {
                    if idx.protected_placements.contains(v) {
                        diags.push(
                            Diagnostic::error(
                                "E009",
                                "linear-window-debt",
                                format!("tier.displace cannot evict protected placement '{}'", v),
                                op.attr_span(attr_key).unwrap_or(op.span),
                            )
                            .with_help("protected placements may only be ended by their owner"),
                        );
                    }
                }
            }

            match op.results.last() {
                Some(debt) => {
                    st.open_debts.insert(debt.clone(), (owning_hold, op.span));
                    local_debts.push(debt.clone());
                }
                None => {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            "tier.displace must bind its linear !lin<!tier.restore_debt> result",
                            op.span,
                        )
                        .with_help("bind '%debt = tier.displace(...)' and pass '%debt' to tier.restore"),
                    );
                }
            }
        }

        if op.dialect == "tier" && op.name == "restore" {
            *exercised.entry("E009").or_default() += 1;
            let mut targets: Vec<String> = op.operands.iter().map(|a| a.name().to_string()).collect();
            if let Some(d) = op.attr("debt").and_then(attr_ref_name) {
                targets.push(d.to_string());
            }
            for t in targets {
                if st.open_debts.remove(&t).is_some() {
                    st.consumed_debts.insert(t);
                } else if st.consumed_debts.contains(&t) {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            format!("tier.restore double-consumed linear restore debt '%{}'", t),
                            op.span,
                        )
                        .with_help("each linear restore debt may be consumed exactly once"),
                    );
                } else {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            format!("tier.restore called on non-debt value '%{}'", t),
                            op.span,
                        ),
                    );
                }
            }
        }

        if op.dialect == "ctrl" && op.name == "window_release" {
            *exercised.entry("E009").or_default() += 1;
            let released: Vec<String> = op.operands.iter().map(|a| a.name().to_string()).collect();
            for h in &released {
                for (debt, (owner, _)) in &st.open_debts {
                    if owner.as_deref() == Some(h.as_str()) || owner.is_none() {
                        diags.push(
                            Diagnostic::error(
                                "E009",
                                "linear-window-debt",
                                format!(
                                    "ctrl.window_release(%{} ) called while restore debt '%{}' is still unconsumed",
                                    h, debt
                                )
                                .replace(" )", ")"),
                                op.span,
                            )
                            .with_help(format!("call tier.restore(%{}) before releasing '%{}'", debt, h)),
                        );
                    }
                }
            }
            for arg in &op.operands {
                let h = arg.name();
                if st.open_holds.remove(h).is_some() {
                    st.consumed_holds.insert(h.to_string());
                } else if st.consumed_holds.contains(h) {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            format!("ctrl.window_release double-released linear hold '%{}'", h),
                            arg.span(),
                        ),
                    );
                } else {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            format!("ctrl.window_release called on unopened hold '%{}'", h),
                            arg.span(),
                        ),
                    );
                }
            }
        }

        if !op.region.is_empty() {
            check_linear_region(&op.region, idx, st, exercised, diags);
        }
    }

    // Check leaks for linear values opened inside this region and clear them so sibling
    // regions that reuse the same SSA name (e.g. `%hold`) cannot collide.
    for debt in local_debts {
        if let Some((_, sp)) = st.open_debts.remove(&debt) {
            diags.push(
                Diagnostic::error(
                    "E009",
                    "linear-window-debt",
                    format!("linear restore debt '%{}' leaked without tier.restore", debt),
                    sp,
                )
                .with_help(format!("consume '%{}' with tier.restore before leaving the window", debt)),
            );
        }
        st.consumed_debts.remove(&debt);
    }
    for hold in local_holds {
        if let Some(sp) = st.open_holds.remove(&hold) {
            diags.push(
                Diagnostic::error(
                    "E009",
                    "linear-window-debt",
                    format!("linear window hold '%{}' leaked without ctrl.window_release", hold),
                    sp,
                )
                .with_help(format!("consume '%{}' with ctrl.window_release", hold)),
            );
        }
        st.consumed_holds.remove(&hold);
    }
}

struct PolicyRule {
    name: String,
    code: String,
    match_op: String,
    forbid_effects: Vec<TypeExpr>,
    require_attrs: Vec<String>,
    forbid_attr: Option<String>,
    forbid_attr_contains: Option<String>,
    message: String,
    help: Option<String>,
}

fn collect_policy_rules(ops: &[Op], out: &mut Vec<PolicyRule>) {
    for op in ops {
        if op.dialect == "policy" && op.name == "rule" {
            let name = op.symbol.clone().unwrap_or_else(|| "custom-rule".into());
            let code = op
                .attr("code")
                .and_then(|v| v.as_str())
                .unwrap_or("POL001")
                .to_string();
            let match_op = op
                .attr("match_op")
                .and_then(|v| v.as_str())
                .unwrap_or("*")
                .to_string();
            let mut forbid_effects = Vec::new();
            if let Some(t) = op.attr("forbid_effect").and_then(|v| v.as_type()) {
                forbid_effects.push(t.clone());
            }
            if let Some(list) = op.attr("forbid_effects").and_then(|v| v.as_list()) {
                for item in list {
                    if let Some(t) = item.as_type() {
                        forbid_effects.push(t.clone());
                    }
                }
            }
            let mut require_attrs = Vec::new();
            if let Some(a) = op.attr("require_attr").and_then(|v| v.as_str()) {
                require_attrs.push(a.to_string());
            }
            if let Some(list) = op.attr("require_attrs").and_then(|v| v.as_list()) {
                for item in list {
                    if let Some(a) = item.as_str() {
                        require_attrs.push(a.to_string());
                    }
                }
            }
            let forbid_attr = op.attr("forbid_attr").and_then(|v| v.as_str()).map(String::from);
            let forbid_attr_contains = op
                .attr("forbid_attr_contains")
                .and_then(|v| v.as_str())
                .map(String::from);
            let message = op
                .attr("message")
                .and_then(|v| v.as_str())
                .unwrap_or("custom policy.rule violation")
                .to_string();
            let help = op.attr("help").and_then(|v| v.as_str()).map(String::from);

            out.push(PolicyRule {
                name,
                code,
                match_op,
                forbid_effects,
                require_attrs,
                forbid_attr,
                forbid_attr_contains,
                message,
                help,
            });
        }
        if !op.region.is_empty() {
            collect_policy_rules(&op.region, out);
        }
    }
}

fn rule_matches_op(pattern: &str, op: &Op) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(dial) = pattern.strip_suffix(".*") {
        return op.dialect == dial;
    }
    op.full_name() == pattern
}

fn attr_value_contains_any(val: &AttrValue, needle: &str) -> bool {
    match val {
        AttrValue::Str(s)
        | AttrValue::Ident(s)
        | AttrValue::Symbol(s)
        | AttrValue::Value(s)
        | AttrValue::Quantity(s) => s.contains(needle),
        AttrValue::List(items) => items.iter().any(|i| attr_value_contains_any(i, needle)),
        AttrValue::Map(attrs) => attrs.iter().any(|a| attr_value_contains_any(&a.value, needle)),
        _ => false,
    }
}

fn check_policy_rules(ops: &[Op], rules: &[PolicyRule], diags: &mut Vec<Diagnostic>) {
    for op in ops {
        if !(op.dialect == "policy" && op.name == "rule") {
            let (effs, caps) = extract_effects_and_caps(op);
            for rule in rules {
                if !rule_matches_op(&rule.match_op, op) {
                    continue;
                }
                let mut triggers: Vec<String> = Vec::new();
                for forbidden in &rule.forbid_effects {
                    if effs.iter().any(|e| type_matches_forbidden(e, forbidden))
                        || caps.iter().any(|c| type_matches_forbidden(c, forbidden))
                    {
                        triggers.push(format!(
                            "forbid_effect {}",
                            crate::printer::format_type_expr(forbidden)
                        ));
                    }
                }
                for req in &rule.require_attrs {
                    if op.attr(req).is_none() {
                        triggers.push(format!("missing require_attr '{}'", req));
                    }
                }
                if let Some(fa) = &rule.forbid_attr {
                    if op.attr(fa).is_some() {
                        triggers.push(format!("forbid_attr '{}'", fa));
                    }
                }
                if let Some(substr) = &rule.forbid_attr_contains {
                    if op.attrs.iter().any(|a| {
                        a.key != "sorry" && attr_value_contains_any(&a.value, substr)
                    }) {
                        triggers.push(format!("forbid_attr_contains \"{}\"", substr));
                    }
                }
                if !triggers.is_empty() {
                    let mut d = Diagnostic::error(
                        rule.code.clone(),
                        format!("policy:{}", rule.name),
                        format!(
                            "{} ({}): {} [{}]",
                            op.full_name(),
                            op.symbol.as_deref().unwrap_or("unnamed"),
                            rule.message,
                            triggers.join("; ")
                        ),
                        op.span,
                    );
                    if let Some(h) = &rule.help {
                        d = d.with_help(h.clone());
                    }
                    diags.push(d);
                }
            }
        }
        if !op.region.is_empty() {
            check_policy_rules(&op.region, rules, diags);
        }
    }
}
