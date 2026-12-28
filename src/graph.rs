use std::collections::{BTreeMap, BTreeSet};

use crate::ast::*;

/// Export a SysIR module's regions, ops, and SSA/symbol dependency edges as a Mermaid flowchart.
pub fn render_mermaid(m: &Module) -> String {
    let mut out = String::new();
    out.push_str("flowchart LR\n");

    let mut sym_to_node: BTreeMap<String, String> = BTreeMap::new();
    let mut counter = 0usize;
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();

    collect_node_ids(&m.ops, &mut sym_to_node, &mut counter);
    emit_mermaid_ops(&m.ops, 1, &sym_to_node, &mut edges, &mut out);

    for (from, to) in edges {
        out.push_str(&format!("  {} --> {}\n", from, to));
    }
    out
}

/// Export a SysIR module's regions, ops, and SSA/symbol dependency edges as Graphviz DOT.
pub fn render_dot(m: &Module) -> String {
    let mut out = String::new();
    out.push_str(&format!("digraph {} {{\n", sanitize_id(&m.name)));
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [shape=box, fontname=\"monospace\"];\n");

    let mut sym_to_node: BTreeMap<String, String> = BTreeMap::new();
    let mut counter = 0usize;
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();

    collect_node_ids(&m.ops, &mut sym_to_node, &mut counter);
    emit_dot_ops(&m.ops, 1, &sym_to_node, &mut edges, &mut out);

    for (from, to) in edges {
        out.push_str(&format!("  {} -> {};\n", from, to));
    }
    out.push_str("}\n");
    out
}

fn op_node_id(op: &Op, sym_to_node: &BTreeMap<String, String>) -> Option<String> {
    if let Some(s) = &op.symbol {
        if let Some(id) = sym_to_node.get(s) {
            return Some(id.clone());
        }
    }
    for r in &op.results {
        if let Some(id) = sym_to_node.get(r) {
            return Some(id.clone());
        }
    }
    None
}

fn collect_node_ids(ops: &[Op], sym_to_node: &mut BTreeMap<String, String>, counter: &mut usize) {
    for op in ops {
        *counter += 1;
        let id = format!("n{}", *counter);
        if let Some(s) = &op.symbol {
            sym_to_node.entry(s.clone()).or_insert_with(|| id.clone());
        }
        for r in &op.results {
            sym_to_node.entry(r.clone()).or_insert_with(|| id.clone());
        }
        if !op.region.is_empty() {
            collect_node_ids(&op.region, sym_to_node, counter);
        }
    }
}

fn emit_mermaid_ops(
    ops: &[Op],
    indent: usize,
    sym_to_node: &BTreeMap<String, String>,
    edges: &mut BTreeSet<(String, String)>,
    out: &mut String,
) {
    let pad = "  ".repeat(indent);
    for op in ops {
        let label = format_op_label(op);
        if !op.region.is_empty() {
            let gid = op_node_id(op, sym_to_node).unwrap_or_else(|| sanitize_id(&label));
            out.push_str(&format!("{}subgraph {}[\"{}\"]\n", pad, gid, escape_label(&label)));
            emit_mermaid_ops(&op.region, indent + 1, sym_to_node, edges, out);
            out.push_str(&format!("{}end\n", pad));
            continue;
        }
        if let Some(id) = op_node_id(op, sym_to_node) {
            let has_sorry = op.attr("sorry").is_some();
            if has_sorry {
                out.push_str(&format!("{}  {}[\"{} [sorry]\"]\n", pad, id, escape_label(&label)));
                out.push_str(&format!(
                    "{}  style {} stroke:#d97706,stroke-dasharray: 5 5\n",
                    pad, id
                ));
            } else {
                out.push_str(&format!("{}  {}[\"{}\"]\n", pad, id, escape_label(&label)));
            }
            collect_op_edges(op, &id, sym_to_node, edges);
        }
    }
}

fn emit_dot_ops(
    ops: &[Op],
    indent: usize,
    sym_to_node: &BTreeMap<String, String>,
    edges: &mut BTreeSet<(String, String)>,
    out: &mut String,
) {
    let pad = "  ".repeat(indent);
    for op in ops {
        let label = format_op_label(op);
        if !op.region.is_empty() {
            let gid = op_node_id(op, sym_to_node).unwrap_or_else(|| sanitize_id(&label));
            out.push_str(&format!("{}subgraph cluster_{} {{\n", pad, gid));
            out.push_str(&format!("{}  label=\"{}\";\n", pad, escape_label(&label)));
            out.push_str(&format!("{}  style=dashed;\n", pad));
            emit_dot_ops(&op.region, indent + 1, sym_to_node, edges, out);
            out.push_str(&format!("{}}}\n", pad));
            continue;
        }
        if let Some(id) = op_node_id(op, sym_to_node) {
            let has_sorry = op.attr("sorry").is_some();
            if has_sorry {
                out.push_str(&format!(
                    "{}{} [label=\"{} [sorry]\", style=dashed, color=\"#d97706\"];\n",
                    pad,
                    id,
                    escape_label(&label)
                ));
            } else {
                out.push_str(&format!(
                    "{}{} [label=\"{}\"];\n",
                    pad,
                    id,
                    escape_label(&label)
                ));
            }
            collect_op_edges(op, &id, sym_to_node, edges);
        }
    }
}

fn collect_op_edges(
    op: &Op,
    to_id: &str,
    sym_to_node: &BTreeMap<String, String>,
    edges: &mut BTreeSet<(String, String)>,
) {
    let mut refs = Vec::new();
    for arg in &op.operands {
        refs.push(arg.name().to_string());
    }
    for a in &op.attrs {
        if a.key != "sorry" {
            collect_attr_refs(&a.value, &mut refs);
        }
    }
    for r in refs {
        if let Some(from_id) = sym_to_node.get(&r) {
            if from_id != to_id {
                edges.insert((from_id.clone(), to_id.to_string()));
            }
        }
    }
}

fn collect_attr_refs(val: &AttrValue, out: &mut Vec<String>) {
    match val {
        AttrValue::Symbol(s) | AttrValue::Value(s) => out.push(s.clone()),
        AttrValue::List(items) => {
            for item in items {
                collect_attr_refs(item, out);
            }
        }
        AttrValue::Map(attrs) => {
            for a in attrs {
                collect_attr_refs(&a.value, out);
            }
        }
        _ => {}
    }
}

fn format_op_label(op: &Op) -> String {
    match &op.symbol {
        Some(s) => format!("{} @{}", op.full_name(), s),
        None if !op.results.is_empty() => format!("%{} = {}", op.results[0], op.full_name()),
        None => op.full_name(),
    }
}

fn sanitize_id(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
