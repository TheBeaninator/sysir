use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{AttrValue, Module, Op, Operand, TypeArg, TypeExpr};
use crate::printer;

#[derive(Debug, Clone)]
pub struct ImpactReport {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
    /// Changed symbol/value -> transitively affected downstream op labels
    pub affected_consumers: BTreeMap<String, Vec<String>>,
}

struct FlatOp<'a> {
    unique_key: String,
    label: String,
    op: &'a Op,
    canonical: String,
}

pub fn analyze_impact(old: &Module, new: &Module) -> ImpactReport {
    let old_ops = flatten_module(old);
    let new_ops = flatten_module(new);

    let old_map: BTreeMap<&str, &FlatOp> = old_ops.iter().map(|f| (f.unique_key.as_str(), f)).collect();
    let new_map: BTreeMap<&str, &FlatOp> = new_ops.iter().map(|f| (f.unique_key.as_str(), f)).collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut seed_syms: BTreeSet<String> = BTreeSet::new();

    for (k, new_f) in &new_map {
        match old_map.get(k) {
            None => {
                added.push(new_f.label.clone());
                collect_defined_names(new_f.op, &mut seed_syms);
            }
            Some(old_f) if old_f.canonical != new_f.canonical => {
                modified.push(new_f.label.clone());
                collect_defined_names(new_f.op, &mut seed_syms);
                collect_defined_names(old_f.op, &mut seed_syms);
            }
            _ => {}
        }
    }
    for (k, old_f) in &old_map {
        if !new_map.contains_key(k) {
            removed.push(old_f.label.clone());
            collect_defined_names(old_f.op, &mut seed_syms);
        }
    }

    // Build dependency graph in new module: symbol -> list of FlatOps referencing it
    let mut refs_by_op: Vec<(&FlatOp, BTreeSet<String>, BTreeSet<String>)> = new_ops
        .iter()
        .map(|f| {
            let mut defs = BTreeSet::new();
            collect_defined_names(f.op, &mut defs);
            let refs = op_references(f.op);
            (f, defs, refs)
        })
        .collect();

    // Fixed-point transitive closure per seed symbol
    let mut affected_consumers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for seed in &seed_syms {
        let mut tainted: BTreeSet<String> = BTreeSet::new();
        tainted.insert(seed.clone());
        let mut impacted_labels: BTreeSet<String> = BTreeSet::new();

        let mut progress = true;
        while progress {
            progress = false;
            for (f, defs, refs) in &mut refs_by_op {
                let uses_tainted = refs.iter().any(|r| tainted.contains(r));
                let is_self = defs.contains(seed) && refs.iter().all(|r| r == seed || !tainted.contains(r));
                if uses_tainted && !is_self {
                    if impacted_labels.insert(f.label.clone()) {
                        for d in defs.iter() {
                            if tainted.insert(d.clone()) {
                                progress = true;
                            }
                        }
                    }
                }
            }
        }

        if !impacted_labels.is_empty() {
            affected_consumers.insert(seed.clone(), impacted_labels.into_iter().collect());
        }
    }

    ImpactReport {
        added,
        removed,
        modified,
        affected_consumers,
    }
}

fn flatten_module(m: &Module) -> Vec<FlatOp<'_>> {
    let mut out = Vec::new();
    flatten_ops(&m.ops, "root", &mut out);
    out
}

fn flatten_ops<'a>(ops: &'a [Op], region_path: &str, out: &mut Vec<FlatOp<'a>>) {
    let mut ordinal_counts: BTreeMap<String, usize> = BTreeMap::new();
    for op in ops {
        let base = op_key(op);
        let ord = {
            let c = ordinal_counts.entry(base.clone()).or_insert(0);
            let cur = *c;
            *c += 1;
            cur
        };
        let unique_key = format!("{}::{}#{}", region_path, base, ord);
        let label = if region_path == "root" {
            base.clone()
        } else {
            format!("{} [in {}]", base, region_path)
        };
        let single = Module {
            name: "_".to_string(),
            attrs: vec![],
            ops: vec![Op {
                region: vec![],
                ..op.clone()
            }],
            span: op.span,
        };
        out.push(FlatOp {
            unique_key,
            label,
            op,
            canonical: printer::print_module(&single),
        });
        if !op.region.is_empty() {
            let child_path = format!("{}/{}", region_path, base);
            flatten_ops(&op.region, &child_path, out);
        }
    }
}

fn collect_defined_names(op: &Op, out: &mut BTreeSet<String>) {
    for r in &op.results {
        out.insert(r.clone());
    }
    if let Some(s) = &op.symbol {
        out.insert(s.clone());
    }
    // hw.fleet declares its member node symbols (e.g. @N1, @N2, ...)
    if op.dialect == "hw" && op.name == "fleet" {
        if let Some(members) = op.attr("members").and_then(|v| v.as_list()) {
            for m in members {
                if let AttrValue::Symbol(s) = m {
                    out.insert(s.clone());
                }
            }
        }
    }
}

fn op_key(op: &Op) -> String {
    let mut parts = Vec::new();
    if !op.results.is_empty() {
        parts.push(
            op.results
                .iter()
                .map(|r| format!("%{}", r))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    parts.push(op.full_name());
    if let Some(s) = &op.symbol {
        parts.push(format!("@{}", s));
    }
    parts.join(" ")
}

fn op_references(op: &Op) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    for arg in &op.operands {
        match arg {
            Operand::Value(v, _) | Operand::Symbol(v, _) => {
                refs.insert(v.clone());
            }
        }
    }
    for a in &op.attrs {
        // Don't treat hw.fleet's own `members` declaration as an inbound reference
        if op.dialect == "hw" && op.name == "fleet" && a.key == "members" {
            continue;
        }
        collect_attr_refs(&a.value, &mut refs);
    }
    if let Some(ts) = &op.type_sig {
        collect_type_refs(&ts.input, &mut refs);
        if let Some(o) = &ts.output {
            collect_type_refs(o, &mut refs);
        }
    }
    refs
}

fn collect_attr_refs(val: &AttrValue, out: &mut BTreeSet<String>) {
    match val {
        AttrValue::Symbol(s) | AttrValue::Value(s) => {
            out.insert(s.clone());
        }
        AttrValue::List(items) => {
            for i in items {
                collect_attr_refs(i, out);
            }
        }
        AttrValue::Map(attrs) => {
            for a in attrs {
                collect_attr_refs(&a.value, out);
            }
        }
        AttrValue::Type(t) => collect_type_refs(t, out),
        _ => {}
    }
}

fn collect_type_refs(ty: &TypeExpr, out: &mut BTreeSet<String>) {
    match ty {
        TypeExpr::Named { args, .. } => {
            for a in args {
                match a {
                    TypeArg::Symbol(s) | TypeArg::Value(s) => {
                        out.insert(s.clone());
                    }
                    TypeArg::Type(inner) => collect_type_refs(inner, out),
                    _ => {}
                }
            }
        }
        TypeExpr::Tuple(items) => {
            for i in items {
                collect_type_refs(i, out);
            }
        }
    }
}
