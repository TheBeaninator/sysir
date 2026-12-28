use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ast::*;
use crate::span::{Diagnostic, Severity, Span};

pub struct PassInfo {
    pub code: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SorryEntry {
    pub code: String,
    pub op_label: String,
    pub reason: String,
    pub fix_card: Option<String>,
    pub span: Span,
}

pub struct VerifyReport {
    pub diags: Vec<Diagnostic>,
    /// Active `sorry` entries that discharged a real violation on their op
    pub sorrys: Vec<SorryEntry>,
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

    pub fn vacuous_passes(&self) -> Vec<&'static str> {
        PASSES
            .iter()
            .filter(|p| self.exercised.get(p.code).copied().unwrap_or(0) == 0)
            .map(|p| p.code)
            .collect()
    }
}

pub const PASSES: &[PassInfo] = &[
    PassInfo {
        code: "E001",
        name: "no-cold-serve",
        summary: "No ctrl.engine accepts !tier.bytes<cold> (direct, aliased, or @symbol)",
    },
    PassInfo {
        code: "E002",
        name: "no-cold-sync",
        summary: "No ctrl.*, work.*, or deploy.* op emits !eff.io_sync<cold>",
    },
    PassInfo {
        code: "E003",
        name: "state-weight-free",
        summary: "No weight volume or weight payload targets the state tier",
    },
    PassInfo {
        code: "E004",
        name: "removable-soft-dep",
        summary: "No deploy.unit has a hard requires on a removable volume",
    },
    PassInfo {
        code: "E005",
        name: "unique-fsid",
        summary: "Every net.nfs_export has a unique fsid",
    },
    PassInfo {
        code: "E006",
        name: "nfs-v3-rail",
        summary: "Every NFS export/mount on a RoCE/100Gbps rail uses version = 3",
    },
    PassInfo {
        code: "E007",
        name: "nfs-inode-safe",
        summary: "Every NFS-executed deploy.publish forbids rename (new_name or copy_in_place only)",
    },
    PassInfo {
        code: "E008",
        name: "rdma-lock",
        summary: "net.mutate_nic on a RoCE fabric requires active-RDMA exclusion guard",
    },
    PassInfo {
        code: "E009",
        name: "linear-window-debt",
        summary: "Linear !lin<!ctrl.hold> and !lin<!tier.restore_debt> tracked across regions; protected placements immutable",
    },
    PassInfo {
        code: "E010",
        name: "airgap-seal",
        summary: "Inside cap.region @airgap { egress = none }, no op emits or grants !eff.net_egress",
    },
    PassInfo {
        code: "E011",
        name: "cap-isolation",
        summary: "Agents cannot grant forbidden effects; role=operator_voice forbids shell/root; daemon root ops must be in declared cap.closed_set",
    },
    PassInfo {
        code: "E012",
        name: "bounded-repair",
        summary: "Capped ctrl.detector escalates to open_diagnosis_card; work.warning closes via fresh probe + card_id",
    },
    PassInfo {
        code: "E013",
        name: "quarantine-evidence",
        summary: "ctrl.quarantine requires hw_fault or persistent_3x evidence and checks announcements",
    },
    PassInfo {
        code: "E014",
        name: "no-raw-mount-literal",
        summary: "No literal raw volume mount paths in module attrs, op attrs, or type args (resolve via role:subpath)",
    },
    PassInfo {
        code: "E015",
        name: "worker-serve-model",
        summary: "Single-engine DesiredState forbids co-residency; lease pools forbid always_on preemption & 0-quorum starvation",
    },
    PassInfo {
        code: "E016",
        name: "tool-sandbox-path-guard",
        summary: "Path-taking tool.def ops require safe path_allowlist (no root/state/restricted), blocks_restricted/blocks_holdouts = true, and kernel_openat2_no_symlinks = true",
    },
    PassInfo {
        code: "E017",
        name: "cross-family-hard-exclusion",
        summary: "Cache-aware routing with cross-family review must set hard_exclude_author_family = true via thread_metadata",
    },
    PassInfo {
        code: "E018",
        name: "phantom-node-reference",
        summary: "Every node referenced in engines, windows, lease pools, or adapter pools must exist in declared hardware",
    },
    PassInfo {
        code: "E019",
        name: "state-and-window-contract",
        summary: "State volumes forbid -m 0 / -m0; scheduled swap windows require declared restore_engine and non-privileged park_wake_via",
    },
    PassInfo {
        code: "E020",
        name: "tool-single-source-hoist",
        summary: "tool.def requires access tier and actionable error_contract; tool.hoist forbids duplicated hardcoded_tools lists",
    },
    PassInfo {
        code: "E021",
        name: "tool-sampler-and-refusal-bound",
        summary: "tool.hoist requires filter_at = sampler (eliminate 403s structurally) and bounded refusal_breaker (1..=5)",
    },
    PassInfo {
        code: "E022",
        name: "runtime-enforcement-safety",
        summary: "Mechanism-agnostic cap.enforce requires valid target/mode, active anti_lockout + rollback, and enforces its forbids set across the target region",
    },
];

/// Closed schema of recognized SysIR dialect.op pairs.
fn is_known_op(dialect: &str, name: &str) -> bool {
    matches!(
        (dialect, name),
        ("core", "alias" | "region")
            | ("hw", "node" | "fleet" | "switch" | "relay" | "thermal_authority" | "lease_pool")
            | ("net", "fabric" | "nfs_export" | "nfs_mount" | "mutate_nic")
            | ("tier", "vol" | "pack" | "stage" | "place" | "store" | "stream" | "placement" | "displace" | "restore")
            | ("cap", "airlock" | "region" | "closed_set" | "enforce")
            | ("deploy", "factory" | "unit" | "publish" | "netboot")
            | ("ctrl", "engine" | "daemon" | "detector" | "quarantine" | "router" | "window_open" | "window_release" | "window_swap")
            | ("work", "kanban" | "runtime" | "agent" | "warning" | "review" | "rap_provider" | "adapter_pool")
            | ("tool", "def" | "hoist")
    )
}

struct Index {
    /// All declared @symbol names (ops + hw.fleet members)
    declared_syms: HashSet<String>,
    /// Declared engine symbols (ctrl.engine)
    declared_engines: HashSet<String>,
    /// Declared RAP provider symbols (work.rap_provider)
    declared_rap_providers: HashSet<String>,
    /// Declared tool symbols (tool.def)
    declared_tools: HashSet<String>,
    /// Declared deploy.unit / ctrl.daemon symbols (valid anti_lockout targets)
    declared_services: HashSet<String>,
    /// Declared cap.region / hw.node / hw.fleet symbols (valid cap.enforce targets)
    declared_enforce_targets: HashSet<String>,
    /// Region symbol -> forbidden effects from cap.enforce targeting that region
    enforced_region_forbids: HashMap<String, Vec<TypeExpr>>,
    /// Values/symbols that carry cold-tier bytes (transitively computed)
    cold_bytes: HashSet<String>,
    /// Volume names/values that are removable = true
    removable_vols: HashSet<String>,
    /// Volume names/values that are state tier
    state_vols: HashSet<String>,
    /// Volume names/values exported over NFS
    nfs_exported_vols: HashSet<String>,
    /// Fabric names/values that are RoCE / 100Gbps rail
    rail_fabrics: HashSet<String>,
    /// Protected placement names/values (transitively computed)
    protected_placements: HashSet<String>,
    /// Closed root-op sets: symbol/value -> allowed op names
    closed_sets: HashMap<String, HashSet<String>>,
    /// Declared hardware node symbols (from hw.node and hw.fleet members)
    declared_nodes: HashSet<String>,
    /// Workers whose DesiredState is single_engine
    single_engine_workers: HashSet<String>,
    /// Workers belonging to a dynamic GPU lease pool
    dynamic_lease_workers: HashSet<String>,
    /// Lease pools: pool_name -> (nodes, min_serving_quorum, span)
    lease_pools: Vec<(String, HashSet<String>, Option<i64>, Span)>,
    /// Whether any work.review op requires cross_family = true
    has_cross_family_review: bool,
    /// Active engine count per worker node: worker -> Vec<(engine_name, always_on, span)>
    worker_engines: HashMap<String, Vec<(String, bool, Span)>>,
    /// Engine node sets: engine_name -> (nodes, always_on, span)
    engine_pools: Vec<(String, HashSet<String>, bool, Span)>,
    /// Forbidden raw mount path prefixes (configurable via module attr `forbid_mount_prefixes`)
    forbid_mount_prefixes: Vec<String>,
    /// Restricted path substrings blocked from sandbox tool allowlists (configurable via module attr `restricted_paths`)
    restricted_paths: Vec<String>,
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
            .unwrap_or_else(|| vec!["holdouts".to_string(), "state:".to_string(), "secrets".to_string()]);

        let mut idx = Self {
            declared_syms: HashSet::new(),
            declared_engines: HashSet::new(),
            declared_rap_providers: HashSet::new(),
            declared_tools: HashSet::new(),
            declared_services: HashSet::new(),
            declared_enforce_targets: HashSet::new(),
            enforced_region_forbids: HashMap::new(),
            cold_bytes: HashSet::new(),
            removable_vols: HashSet::new(),
            state_vols: HashSet::new(),
            nfs_exported_vols: HashSet::new(),
            rail_fabrics: HashSet::new(),
            protected_placements: HashSet::new(),
            closed_sets: HashMap::new(),
            declared_nodes: HashSet::new(),
            single_engine_workers: HashSet::new(),
            dynamic_lease_workers: HashSet::new(),
            lease_pools: Vec::new(),
            has_cross_family_review: false,
            worker_engines: HashMap::new(),
            engine_pools: Vec::new(),
            forbid_mount_prefixes,
            restricted_paths,
        };

        // Pass 0a: Core well-formedness (known ops, duplicate attrs, SSA scope & def-use, unique @symbols)
        let mut ssa_scope: HashSet<String> = HashSet::new();
        let mut seen_syms: HashMap<String, Span> = HashMap::new();
        check_well_formed_region(&m.ops, &mut ssa_scope, &mut seen_syms, diags);

        // Pass 0b: Index declarations and build alias edges for transitive taint
        let mut alias_edges: Vec<(String, String)> = Vec::new(); // (src, dst)
        for op in &m.ops {
            idx.visit(op, &mut alias_edges);
        }

        // Fixed-point transitive propagation for cold_bytes and protected_placements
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

    fn visit(&mut self, op: &Op, alias_edges: &mut Vec<(String, String)>) {
        if let Some(sym) = &op.symbol {
            self.declared_syms.insert(sym.clone());
            match (op.dialect.as_str(), op.name.as_str()) {
                ("work", "rap_provider") => {
                    self.declared_rap_providers.insert(sym.clone());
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

        // Record alias edges for core.alias or pass-through ops
        if op.dialect == "core" && op.name == "alias" {
            for arg in &op.operands {
                for dst in op_names(op) {
                    alias_edges.push((arg.name().to_string(), dst));
                }
            }
        }

        // Cold bytes sources
        let produces_cold = op_result_has_tier(op, "cold")
            || ((op.dialect == "tier" && op.name == "pack")
                && op.attr("tier").and_then(|v| v.as_str()) == Some("cold"));
        if produces_cold {
            for name in op_names(op) {
                self.cold_bytes.insert(name);
            }
        }

        // Index volumes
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

        // Index NFS exported volumes
        if op.dialect == "net" && op.name == "nfs_export" {
            for arg in &op.operands {
                self.nfs_exported_vols.insert(arg.name().to_string());
            }
            if let Some(v) = op.attr("vol").and_then(attr_ref_name) {
                self.nfs_exported_vols.insert(v.to_string());
            }
        }

        // Index fabrics (roce = false is NOT a RoCE rail!)
        if op.dialect == "net" && op.name == "fabric" {
            let roce_enabled = match op.attr("roce") {
                Some(AttrValue::Bool(b)) => *b,
                Some(AttrValue::Map(_)) => true,
                _ => false,
            };
            let is_100g = op
                .attr("speed")
                .and_then(|v| v.as_str())
                .map(|s| s.eq_ignore_ascii_case("100Gbps"))
                .unwrap_or(false);
            if roce_enabled || is_100g {
                for name in op_names(op) {
                    self.rail_fabrics.insert(name);
                }
            }
        }

        // Index protected placements
        if op.dialect == "tier" && op.name == "placement" {
            let prot = op.attr("protected").and_then(|v| v.as_bool()).unwrap_or(false)
                || op_result_type_has_arg(op, "placement", "protected");
            if prot {
                for name in op_names(op) {
                    self.protected_placements.insert(name);
                }
            }
        }

        // Index closed root-op sets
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

        // Index declared hardware nodes & fleet DesiredState model
        if op.dialect == "hw" && op.name == "node" {
            if let Some(sym) = &op.symbol {
                self.declared_nodes.insert(sym.clone());
            }
        }
        if op.dialect == "hw" && op.name == "fleet" {
            let single = op.attr("desired_state_model").and_then(|v| v.as_str()) == Some("single_engine");
            if let Some(members) = op.attr("members").and_then(|v| v.as_list()) {
                for m in members {
                    if let AttrValue::Symbol(s) = m {
                        self.declared_nodes.insert(s.clone());
                        self.declared_syms.insert(s.clone());
                        if single {
                            self.single_engine_workers.insert(s.clone());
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

    fn is_rail_ref(&self, val: &AttrValue) -> bool {
        match val {
            AttrValue::Value(v) | AttrValue::Symbol(v) | AttrValue::Ident(v) | AttrValue::Str(v) => {
                self.rail_fabrics.contains(v)
            }
            _ => false,
        }
    }
}

/// Pass 0: Core IR well-formedness (known ops, duplicate attrs, SSA def-use & uniqueness, unique @symbols).
fn check_well_formed_region(
    ops: &[Op],
    parent_ssa: &HashSet<String>,
    seen_syms: &mut HashMap<String, Span>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut local_ssa = parent_ssa.clone();

    for op in ops {
        // 1. Closed dialect/op schema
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

        // 2. Duplicate attribute keys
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
        }

        // 3. Unique @symbol definitions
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

        // 4. Check SSA %val operands and attr references are already defined (dominance / no use-before-def)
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

        // 5. Define SSA results (forbid shadowing/redefinition in scope)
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

        // 6. Recurse into child region with dominating SSA values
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
    let mut diags = Vec::new();
    let mut exercised: BTreeMap<&'static str, usize> = BTreeMap::new();
    for p in PASSES {
        exercised.insert(p.code, 0);
    }

    let idx = Index::build(m, &mut diags);

    // E014 on Module.attrs (skip the policy declarations themselves)
    for a in &m.attrs {
        if a.key == "forbid_mount_prefixes" || a.key == "restricted_paths" {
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

    // E009: True recursive linear resource tracker across regions
    let mut linear = LinearState::default();
    check_linear_region(&m.ops, &idx, &mut linear, &mut exercised, &mut diags);
    linear.check_leaks(&mut diags);

    // E015: module-wide multi-engine, dynamic-lease preemption, and 0-quorum starvation checks
    for (worker, engines) in &idx.worker_engines {
        *exercised.entry("E015").or_default() += 1;
        if engines.len() > 1 && idx.single_engine_workers.contains(worker) {
            let names: Vec<&str> = engines.iter().map(|(n, _, _)| n.as_str()).collect();
            diags.push(
                Diagnostic::error(
                    "E015",
                    "worker-serve-model",
                    format!(
                        "worker @{} has desired_state_model = single_engine but {} concurrent engines target it: [{}]",
                        worker,
                        engines.len(),
                        names.join(", ")
                    ),
                    engines[1].2,
                )
                .with_help("upgrade DesiredState::Serve to multi-slot Vec<EngineSlot> or move co-resident engines off single_engine workers"),
            );
        }
        if idx.dynamic_lease_workers.contains(worker) {
            for (eng, always_on, sp) in engines {
                if *always_on {
                    diags.push(
                        Diagnostic::error(
                            "E015",
                            "worker-serve-model",
                            format!(
                                "worker @{} is in hw.lease_pool (mutually exclusive with Serve) yet hosts always_on engine @{}",
                                worker, eng
                            ),
                            *sp,
                        )
                        .with_help("remove @worker from dynamic hw.lease_pool or mark the engine tolerant of lease preemption"),
                    );
                }
            }
        }
    }
    // Check 0-quorum starvation: if every node of an engine pool is in a lease_pool, require min_serving_quorum >= 1
    for (pool_name, lease_nodes, min_q, pool_span) in &idx.lease_pools {
        *exercised.entry("E015").or_default() += 1;
        for (eng_name, eng_nodes, _always_on, _) in &idx.engine_pools {
            if !eng_nodes.is_empty() && eng_nodes.is_subset(lease_nodes) {
                if min_q.unwrap_or(0) < 1 {
                    diags.push(
                        Diagnostic::error(
                            "E015",
                            "worker-serve-model",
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

    // Apply Lean-style op-scoped `sorry` declarations:
    // Each `sorry = { code = "E0XX", reason = "...", fix_card = "..." }` discharges ONLY matching
    // errors whose span falls within that op, downgrading them to Severity::Sorry.
    // Unused `sorry` declarations emit a Warning so stale debt is cleaned up as fixes land.
    let mut declared_sorrys = Vec::new();
    collect_declared_sorrys(&m.ops, &mut declared_sorrys);
    let mut used_sorry_idx: HashSet<usize> = HashSet::new();
    let mut active_sorrys: Vec<SorryEntry> = Vec::new();

    for d in &mut diags {
        if d.severity != Severity::Error || d.code == "E000" {
            continue;
        }
        if let Some((i, decl)) = declared_sorrys.iter().enumerate().find(|(_, s)| {
            s.code == d.code && d.span.start >= s.op_span.start && d.span.end <= s.op_span.end
        }) {
            d.severity = Severity::Sorry;
            let suffix = match &decl.fix_card {
                Some(card) => format!("sorry: {} [fix: {}]", decl.reason, card),
                None => format!("sorry: {}", decl.reason),
            };
            d.help = Some(suffix);
            if used_sorry_idx.insert(i) {
                active_sorrys.push(SorryEntry {
                    code: decl.code.clone(),
                    op_label: decl.op_label.clone(),
                    reason: decl.reason.clone(),
                    fix_card: decl.fix_card.clone(),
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

    VerifyReport {
        diags,
        sorrys: active_sorrys,
        exercised,
    }
}

struct DeclaredSorry {
    code: String,
    op_label: String,
    reason: String,
    fix_card: Option<String>,
    op_span: Span,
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
                let fix_card = attrs
                    .iter()
                    .find(|a| a.key == "fix_card")
                    .and_then(|a| a.value.as_str())
                    .map(String::from);
                if !code.is_empty() {
                    out.push(DeclaredSorry {
                        code,
                        op_label: label.clone(),
                        reason,
                        fix_card,
                        op_span: op.span,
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
    in_airgap: bool,
    enforced_forbids: &[TypeExpr],
    seen_fsids: &mut HashMap<String, Span>,
    exercised: &mut BTreeMap<&'static str, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    let (effs, caps) = extract_effects_and_caps(op);

    // E001: no-cold-serve (direct, aliased %val, or @symbol)
    if op.dialect == "ctrl" && op.name == "engine" {
        *exercised.entry("E001").or_default() += 1;
        if let Some(w) = op.attr("weights") {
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
                        "ctrl.engine cannot serve weights directly from cold storage",
                        op.attr_span("weights").unwrap_or(op.span),
                    )
                    .with_help("stage weights via tier.stage (!tier.bytes<cold> -> !tier.bytes<stage>) or place to worker !tier.bytes<cache> first"),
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
                    .with_help("stage to NVMe (!tier.bytes<stage>) or worker cache (!tier.bytes<cache>) before serving"),
                );
            }
        }
    }

    // E002: no-cold-sync (all ctrl.*, work.*, deploy.* ops)
    if matches!(op.dialect.as_str(), "ctrl" | "work" | "deploy") {
        *exercised.entry("E002").or_default() += 1;
        if effs.iter().any(|e| effect_matches(e, "io_sync", Some("cold"))) {
            diags.push(
                Diagnostic::error(
                    "E002",
                    "no-cold-sync",
                    format!("{} cannot perform synchronous I/O on cold storage (!eff.io_sync<cold>)", op.full_name()),
                    op.attr_span("effects").or_else(|| op.attr_span("effect")).unwrap_or(op.span),
                )
                .with_help("reference cold evidence by !tier.vol_id and probe asynchronously with a timeout"),
            );
        }
    }

    // E003: state-weight-free
    if op.dialect == "tier" && op.name == "vol" {
        *exercised.entry("E003").or_default() += 1;
        let is_state = op.attr("tier").and_then(|v| v.as_str()) == Some("state")
            || op_result_has_tier(op, "state");
        let allows_weights = op.attr("weights").and_then(|v| v.as_str()) == Some("allowed")
            || op.attr("weights").and_then(|v| v.as_bool()) == Some(true);
        if is_state && allows_weights {
            diags.push(
                Diagnostic::error(
                    "E003",
                    "state-weight-free",
                    "state volume must not allow model weights",
                    op.attr_span("weights").unwrap_or(op.span),
                )
                .with_help("keep model weights on stage or worker cache volumes"),
            );
        }
    }
    if op.dialect == "tier" && (op.name == "stage" || op.name == "place" || op.name == "store") {
        *exercised.entry("E003").or_default() += 1;
        let dest_is_state = op
            .attr("dest")
            .and_then(attr_ref_name)
            .map(|s| s == "state" || idx.state_vols.contains(s))
            .unwrap_or(false)
            || op.operands.iter().any(|o| idx.state_vols.contains(o.name()))
            || op_result_has_tier(op, "state");
        let is_weight = op.attr("kind").and_then(|v| v.as_str()) == Some("weight")
            || op.name == "stage"
            || op.name == "place"
            || op.operands.iter().any(|o| idx.cold_bytes.contains(o.name()));
        if dest_is_state && is_weight {
            diags.push(
                Diagnostic::error(
                    "E003",
                    "state-weight-free",
                    format!("{} places weight bytes onto a state volume", op.full_name()),
                    op.attr_span("dest").unwrap_or(op.span),
                )
                .with_help("target a !tier.vol<stage> or !tier.vol<cache> volume instead of state"),
            );
        }
    }

    // E004: removable-soft-dep
    if op.dialect == "deploy" && op.name == "unit" {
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
                            .with_help("use soft dependency ('wants') so pulling a USB/removable disk degrades only its direct consumers"),
                        );
                    }
                }
            }
        }
    }

    // E005: unique-fsid
    if op.dialect == "net" && op.name == "nfs_export" {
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

    // E006: nfs-v3-rail
    if op.dialect == "net" && (op.name == "nfs_mount" || op.name == "nfs_export") {
        *exercised.entry("E006").or_default() += 1;
        let on_rail = op.attr("fabric").map(|f| idx.is_rail_ref(f)).unwrap_or(false)
            || op.operands.iter().any(|o| idx.rail_fabrics.contains(o.name()));
        if on_rail {
            let ver = op.attr("version").and_then(|v| v.as_int());
            if ver != Some(3) {
                diags.push(
                    Diagnostic::error(
                        "E006",
                        "nfs-v3-rail",
                        format!("{} over 100Gbps rail must use NFS version = 3 (found {:?})", op.full_name(), ver),
                        op.attr_span("version").unwrap_or(op.span),
                    )
                    .with_help("NFSv4 trunks onto the 2.5Gbps LAN; pin version = 3 on rail mounts/exports"),
                );
            }
        }
    }

    // E007: nfs-inode-safe
    if op.dialect == "deploy" && op.name == "publish" {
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

    // E008: rdma-lock
    if op.dialect == "net" && op.name == "mutate_nic" {
        *exercised.entry("E008").or_default() += 1;
        let on_rail = op.attr("fabric").map(|f| idx.is_rail_ref(f)).unwrap_or(false)
            || op.operands.iter().any(|o| idx.rail_fabrics.contains(o.name()));
        if on_rail {
            let guarded = op
                .attr("requires_no_active_rdma")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !guarded {
                diags.push(
                    Diagnostic::error(
                        "E008",
                        "rdma-lock",
                        "net.mutate_nic on a RoCE rail fabric requires requires_no_active_rdma = true",
                        op.span,
                    )
                    .with_help("changing NIC pause/PFC/MTU/DCB under live RDMA crashes active TP4 decode"),
                );
            }
        }
    }

    // E010: airgap-seal (checks BOTH effects and caps!)
    let entering_airgap = op.dialect == "cap"
        && op.name == "region"
        && matches!(
            op.attr("egress"),
            Some(AttrValue::Ident(s) | AttrValue::Str(s)) if s == "none" || s == "blocked"
        )
        || (op.dialect == "cap"
            && op.name == "region"
            && op.attr("egress").and_then(|v| v.as_bool()) == Some(false));
    let now_airgap = in_airgap || entering_airgap;
    if now_airgap {
        *exercised.entry("E010").or_default() += 1;
        if effs.iter().any(|e| effect_matches(e, "net_egress", None))
            || caps.iter().any(|c| effect_matches(c, "net_egress", None))
        {
            diags.push(
                Diagnostic::error(
                    "E010",
                    "airgap-seal",
                    format!("{} emits or grants !eff.net_egress inside an air-gapped region", op.full_name()),
                    op.attr_span("effects")
                        .or_else(|| op.attr_span("caps"))
                        .unwrap_or(op.span),
                )
                .with_help("route external traffic strictly through an explicit cap.airlock outside @airgap"),
            );
        }
    }

    // E011: cap-isolation
    if op.dialect == "work" && op.name == "agent" {
        *exercised.entry("E011").or_default() += 1;
        let forbids: Vec<&TypeExpr> = op
            .attr("forbids")
            .and_then(|v| v.as_list())
            .map(|l| l.iter().filter_map(|i| i.as_type()).collect())
            .unwrap_or_default();

        for f in &forbids {
            if caps.iter().any(|c| c == f) || effs.iter().any(|e| e == f) {
                diags.push(
                    Diagnostic::error(
                        "E011",
                        "cap-isolation",
                        format!("work.agent grants or emits forbidden capability/effect {:?}", f),
                        op.attr_span("caps").unwrap_or(op.span),
                    )
                    .with_help("remove the forbidden capability from caps/effects"),
                );
            }
        }
        // General policy: any operator-facing voice agent (role = operator_voice)
        // is unconditionally forbidden from holding !eff.shell or !eff.root_op even if `forbids` is omitted.
        let is_operator_voice =
            op.attr("role").and_then(|v| v.as_str()) == Some("operator_voice");
        if is_operator_voice {
            let has_shell = caps.iter().chain(effs.iter()).any(|t| effect_matches(t, "shell", None));
            let has_root = caps.iter().chain(effs.iter()).any(|t| effect_matches(t, "root_op", None));
            if has_shell || has_root {
                diags.push(
                    Diagnostic::error(
                        "E011",
                        "cap-isolation",
                        format!(
                            "work.agent @{} (role = operator_voice) is unconditionally forbidden from holding !eff.shell or !eff.root_op",
                            op.symbol.as_deref().unwrap_or("?")
                        ),
                        op.span,
                    )
                    .with_help("keep operator-voice agents restricted to opt-in RPC tools with no shell/root"),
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
                                        .with_help("add the typed op to the cap.closed_set or remove it from the daemon"),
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

    // E012: bounded-repair
    if op.dialect == "ctrl" && op.name == "detector" {
        *exercised.entry("E012").or_default() += 1;
        if op.attr("retry_cap").is_some() {
            let esc = op.attr("on_cap_hit").and_then(|v| v.as_str());
            if esc != Some("open_diagnosis_card") {
                diags.push(
                    Diagnostic::error(
                        "E012",
                        "bounded-repair",
                        "ctrl.detector with a retry_cap must set on_cap_hit = open_diagnosis_card",
                        op.attr_span("on_cap_hit").unwrap_or(op.span),
                    )
                    .with_help("silent deferral on retry-cap exhaustion hides recurring faults"),
                );
            }
        }
    }
    if op.dialect == "work" && op.name == "warning" {
        *exercised.entry("E012").or_default() += 1;
        let lookup = op.attr("lookup").and_then(|v| v.as_str());
        let close_on = op.attr("close_on").and_then(|v| v.as_str());
        if lookup != Some("card_id") {
            diags.push(
                Diagnostic::error(
                    "E012",
                    "bounded-repair",
                    format!("work.warning must locate its card via lookup = card_id (found {:?})", lookup),
                    op.attr_span("lookup").unwrap_or(op.span),
                )
                .with_help("title search breaks on tokenization and leaves stale warnings open"),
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
                .with_help("never trust saved episode state to close a self-closing warning"),
            );
        }
    }

    // E013: quarantine-evidence
    if op.dialect == "ctrl" && op.name == "quarantine" {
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
                .with_help("attribute bursts during announced PLACE writes or restarts as observations, not faults"),
            );
        }
    }

    // E014: no-raw-mount-literal (attrs + type_sig; skip sorry prose)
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

    // E016: tool-sandbox-path-guard (unified onto tool.def — closes work.rap_tool bypass!)
    if op.dialect == "tool" && op.name == "def" {
        if op.attr("accepts_path").and_then(|v| v.as_bool()) == Some(true) {
            *exercised.entry("E016").or_default() += 1;
            let blocks_restricted = op.attr("blocks_restricted").and_then(|v| v.as_bool()).unwrap_or(false)
                || op.attr("blocks_holdouts").and_then(|v| v.as_bool()).unwrap_or(false);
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
                            "tool.def @{} with accepts_path = true requires safe path_allowlist (no '/' or restricted paths), blocks_restricted/blocks_holdouts = true, and kernel_openat2_no_symlinks = true",
                            op.symbol.as_deref().unwrap_or("?")
                        ),
                        op.span,
                    )
                    .with_help("use openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS) anchored strictly to sandboxed work/media dirs"),
                );
            }
        }
    }

    // E017: cross-family-hard-exclusion (must ride on thread_metadata, not X-Actor-Cap)
    if op.dialect == "ctrl" && op.name == "router" {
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
                    .with_help("set hard_exclude_author_family = true so warm-KV cost scoring cannot route REVIEW back onto author_model"),
                );
            } else if carrier == Some("x_actor_cap") {
                diags.push(
                    Diagnostic::error(
                        "E017",
                        "cross-family-hard-exclusion",
                        "hard_exclude_author_family cannot be carried on X-Actor-Cap (outbound RAP token); use exclusion_carrier = thread_metadata",
                        op.attr_span("exclusion_carrier").unwrap_or(op.span),
                    )
                    .with_help("set exclusion_carrier = thread_metadata on runtime threads spawned for cross-family review"),
                );
            }
        }
    }

    // E018: phantom-node-reference
    if !idx.declared_nodes.is_empty()
        && ((op.dialect == "ctrl"
            && (op.name == "engine" || op.name == "window_open" || op.name == "window_swap"))
            || (op.dialect == "hw" && op.name == "lease_pool")
            || (op.dialect == "work" && op.name == "adapter_pool"))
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

    // E019: v4-state-and-window-contract
    if op.dialect == "tier" && op.name == "vol" {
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
                        "state-and-window-contract",
                        "state volume must retain ext4 root reserved blocks (forbids -m 0 / -m0)",
                        op.span,
                    )
                    .with_help("omit -m 0 on state so root recovery and WAL checkpoints survive ENOSPC"),
                );
            }
        }
    }
    if op.dialect == "ctrl" && op.name == "window_swap" {
        *exercised.entry("E019").or_default() += 1;
        let restore_ref = op.attr("restore_engine").and_then(attr_ref_name);
        let restore_valid = restore_ref
            .map(|r| idx.declared_engines.contains(r))
            .unwrap_or(false);
        let park_via = op.attr("park_wake_via").and_then(attr_ref_name);
        let valid_park = matches!(
            park_via,
            Some("outbox_relay") | Some("scoped_token")
        ) || park_via.map(|s| idx.declared_syms.contains(s)).unwrap_or(false);
        if !restore_valid || !valid_park {
            diags.push(
                Diagnostic::error(
                    "E019",
                    "state-and-window-contract",
                    format!(
                        "ctrl.window_swap @{} must declare a valid restore_engine and non-privileged park_wake_via (outbox_relay | scoped_token | declared relay symbol)",
                        op.symbol.as_deref().unwrap_or("?")
                    ),
                    op.span,
                )
                .with_help("route window park/wake via an outbox relay or scoped token without granting full operator privilege, and pin restore_engine to a declared ctrl.engine"),
            );
        }
    }

    // E020: tool-single-source-hoist ("describe once, hoist forever" + "errors are instructions")
    if op.dialect == "tool" && op.name == "def" {
        *exercised.entry("E020").or_default() += 1;
        if let Some(prov) = op.attr("provider").and_then(attr_ref_name) {
            if !idx.declared_rap_providers.contains(prov) {
                diags.push(
                    Diagnostic::error(
                        "E020",
                        "tool-single-source-hoist",
                        format!(
                            "tool.def @{} references undeclared work.rap_provider '{}'",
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
    if op.dialect == "tool" && op.name == "hoist" {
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

        // Strict typing: `from` may ONLY reference declared work.rap_provider or tool.def symbols
        let from_ok = match op.attr("from").and_then(|v| v.as_list()) {
            Some(items) if !items.is_empty() => items.iter().all(|item| {
                attr_ref_name(item)
                    .map(|s| {
                        idx.declared_rap_providers.contains(s) || idx.declared_tools.contains(s)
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
                        "tool.hoist @{} 'from' must reference only declared work.rap_provider or tool.def symbols",
                        op.symbol.as_deref().unwrap_or("?")
                    ),
                    op.attr_span("from").unwrap_or(op.span),
                ),
            );
        }

        // E021: tool-sampler-and-refusal-bound ("eliminating errors structurally")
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
                .with_help("bound consecutive tool refusals (e.g. refusal_breaker = 3) so loops halt with allowed alternatives"),
            );
        }
    }

    // E022: runtime-enforcement-safety (mechanism-agnostic cap.enforce — lowers to eBPF/Landlock/seccomp)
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

    // E022 region enforcement: check ops inside a cap.enforce-targeted region against its forbids set
    if !enforced_forbids.is_empty() && !(op.dialect == "cap" && op.name == "enforce") {
        for forbidden in enforced_forbids {
            if effs.iter().any(|e| *e == forbidden) || caps.iter().any(|c| *c == forbidden) {
                diags.push(
                    Diagnostic::error(
                        "E022",
                        "runtime-enforcement-safety",
                        format!(
                            "{} emits or grants {:?}, which is forbidden by cap.enforce on enclosing region",
                            op.full_name(),
                            forbidden
                        ),
                        op.attr_span("effects")
                            .or_else(|| op.attr_span("caps"))
                            .unwrap_or(op.span),
                    ),
                );
            }
        }
    }

    // Recurse into child region (augmenting enforced_forbids if this op is targeted by cap.enforce)
    if !op.region.is_empty() {
        let mut child_forbids = enforced_forbids.to_vec();
        if let Some(sym) = &op.symbol {
            if let Some(extra) = idx.enforced_region_forbids.get(sym) {
                child_forbids.extend(extra.iter().cloned());
            }
        }
        for child in &op.region {
            check_op(child, idx, now_airgap, &child_forbids, seen_fsids, exercised, diags);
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

#[derive(Default)]
struct LinearState {
    open_holds: HashMap<String, Span>,
    consumed_holds: HashSet<String>,
    open_debts: HashMap<String, Span>,
    consumed_debts: HashSet<String>,
}

impl LinearState {
    fn check_leaks(&self, diags: &mut Vec<Diagnostic>) {
        for (debt, sp) in &self.open_debts {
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

/// E009: True recursive linear tracker for !lin<!ctrl.hold> and !lin<!tier.restore_debt>.
fn check_linear_region(
    ops: &[Op],
    idx: &Index,
    st: &mut LinearState,
    exercised: &mut BTreeMap<&'static str, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    for op in ops {
        if op.dialect == "ctrl" && op.name == "window_open" {
            *exercised.entry("E009").or_default() += 1;
            match op.results.first() {
                Some(h) => {
                    st.open_holds.insert(h.clone(), op.span);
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
            // Reject evicting protected placements (operands, victim, or target)
            for arg in &op.operands {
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

            // Must bind linear restore debt result
            match op.results.last() {
                Some(debt) => {
                    st.open_debts.insert(debt.clone(), op.span);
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
            if !st.open_debts.is_empty() {
                for debt in st.open_debts.keys() {
                    diags.push(
                        Diagnostic::error(
                            "E009",
                            "linear-window-debt",
                            format!("ctrl.window_release called while restore debt '%{}' is still unconsumed", debt),
                            op.span,
                        )
                        .with_help(format!("call tier.restore(%{}) before releasing the window hold", debt)),
                    );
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

        // Recurse into nested region with the SAME live linear state so nested releases/restores are tracked!
        if !op.region.is_empty() {
            check_linear_region(&op.region, idx, st, exercised, diags);
        }
    }
}
