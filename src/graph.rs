use std::collections::{BTreeMap, BTreeSet};

use crate::ast::*;

/// Export a SysIR module's regions, ops (including unnamed ops), and SSA/symbol edges as Mermaid.
pub fn render_mermaid(m: &Module) -> String {
    let mut out = String::new();
    out.push_str("flowchart LR\n");

    let mut sym_to_node: BTreeMap<String, String> = BTreeMap::new();
    let mut op_ids: Vec<String> = Vec::new();
    let mut region_ids: BTreeSet<String> = BTreeSet::new();
    let mut counter = 0usize;
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();

    collect_node_ids(&m.ops, &mut sym_to_node, &mut op_ids, &mut region_ids, &mut counter);
    let mut cursor = 0usize;
    emit_mermaid_ops(&m.ops, 1, &op_ids, &mut cursor, &sym_to_node, &mut edges, &mut out);

    for (from, to) in edges {
        out.push_str(&format!("  {} --> {}\n", from, to));
    }
    out
}

/// Export a SysIR module's regions, ops (including unnamed ops), and SSA/symbol edges as Graphviz DOT.
pub fn render_dot(m: &Module) -> String {
    let mut out = String::new();
    out.push_str(&format!("digraph \"{}\" {{\n", escape_label(&m.name)));
    out.push_str("  rankdir=LR;\n");
    out.push_str("  compound=true;\n");
    out.push_str("  node [shape=box, fontname=\"monospace\"];\n");

    let mut sym_to_node: BTreeMap<String, String> = BTreeMap::new();
    let mut op_ids: Vec<String> = Vec::new();
    let mut region_ids: BTreeSet<String> = BTreeSet::new();
    let mut counter = 0usize;
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();

    collect_node_ids(&m.ops, &mut sym_to_node, &mut op_ids, &mut region_ids, &mut counter);
    let mut cursor = 0usize;
    emit_dot_ops(&m.ops, 1, &op_ids, &mut cursor, &sym_to_node, &mut edges, &mut out);

    for (from, to) in edges {
        let from_is_reg = region_ids.contains(&from);
        let to_is_reg = region_ids.contains(&to);
        let from_node = if from_is_reg { format!("{}_anchor", from) } else { from.clone() };
        let to_node = if to_is_reg { format!("{}_anchor", to) } else { to.clone() };
        let mut attrs = Vec::new();
        if from_is_reg {
            attrs.push(format!("ltail=cluster_{}", from));
        }
        if to_is_reg {
            attrs.push(format!("lhead=cluster_{}", to));
        }
        if attrs.is_empty() {
            out.push_str(&format!("  {} -> {};\n", from_node, to_node));
        } else {
            out.push_str(&format!("  {} -> {} [{}];\n", from_node, to_node, attrs.join(", ")));
        }
    }
    out.push_str("}\n");
    out
}

fn collect_node_ids(
    ops: &[Op],
    sym_to_node: &mut BTreeMap<String, String>,
    op_ids: &mut Vec<String>,
    region_ids: &mut BTreeSet<String>,
    counter: &mut usize,
) {
    for op in ops {
        *counter += 1;
        let id = format!("n{}", *counter);
        op_ids.push(id.clone());
        if !op.region.is_empty() {
            region_ids.insert(id.clone());
        }
        if let Some(s) = &op.symbol {
            sym_to_node.entry(s.clone()).or_insert_with(|| id.clone());
        }
        for r in &op.results {
            sym_to_node.entry(r.clone()).or_insert_with(|| id.clone());
        }
        if !op.region.is_empty() {
            collect_node_ids(&op.region, sym_to_node, op_ids, region_ids, counter);
        }
    }
}

fn emit_mermaid_ops(
    ops: &[Op],
    indent: usize,
    op_ids: &[String],
    cursor: &mut usize,
    sym_to_node: &BTreeMap<String, String>,
    edges: &mut BTreeSet<(String, String)>,
    out: &mut String,
) {
    let pad = "  ".repeat(indent);
    for op in ops {
        let id = op_ids[*cursor].clone();
        *cursor += 1;
        let label = format_op_label(op);
        if !op.region.is_empty() {
            out.push_str(&format!("{}subgraph {}[\"{}\"]\n", pad, id, escape_label(&label)));
            emit_mermaid_ops(&op.region, indent + 1, op_ids, cursor, sym_to_node, edges, out);
            out.push_str(&format!("{}end\n", pad));
            continue;
        }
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

fn emit_dot_ops(
    ops: &[Op],
    indent: usize,
    op_ids: &[String],
    cursor: &mut usize,
    sym_to_node: &BTreeMap<String, String>,
    edges: &mut BTreeSet<(String, String)>,
    out: &mut String,
) {
    let pad = "  ".repeat(indent);
    for op in ops {
        let id = op_ids[*cursor].clone();
        *cursor += 1;
        let label = format_op_label(op);
        if !op.region.is_empty() {
            out.push_str(&format!("{}subgraph cluster_{} {{\n", pad, id));
            out.push_str(&format!("{}  label=\"{}\";\n", pad, escape_label(&label)));
            out.push_str(&format!("{}  style=dashed;\n", pad));
            out.push_str(&format!(
                "{}  {}_anchor [shape=point, style=invis, width=0];\n",
                pad, id
            ));
            emit_dot_ops(&op.region, indent + 1, op_ids, cursor, sym_to_node, edges, out);
            out.push_str(&format!("{}}}\n", pad));
            continue;
        }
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

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
