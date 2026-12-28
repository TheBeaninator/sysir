use crate::ast::*;

pub fn print_module(m: &Module) -> String {
    let mut out = String::new();
    out.push_str(&format!("module @{}", m.name));
    if !m.attrs.is_empty() {
        out.push(' ');
        write_attrs(&mut out, &m.attrs);
    }
    out.push_str(" {\n");
    for op in &m.ops {
        write_op(&mut out, op, 1);
    }
    out.push_str("}\n");
    out
}

fn write_op(out: &mut String, op: &Op, indent: usize) {
    let pad = "  ".repeat(indent);
    out.push_str(&pad);
    if !op.results.is_empty() {
        for (i, r) in op.results.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push('%');
            out.push_str(r);
        }
        out.push_str(" = ");
    }
    out.push_str(&op.dialect);
    out.push('.');
    out.push_str(&op.name);
    if let Some(sym) = &op.symbol {
        out.push_str(" @");
        out.push_str(sym);
    }
    if !op.operands.is_empty() {
        out.push('(');
        for (i, arg) in op.operands.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            match arg {
                Operand::Value(v, _) => {
                    out.push('%');
                    out.push_str(v);
                }
                Operand::Symbol(s, _) => {
                    out.push('@');
                    out.push_str(s);
                }
            }
        }
        out.push(')');
    }
    if !op.attrs.is_empty() {
        out.push(' ');
        write_attrs(out, &op.attrs);
    }
    if let Some(ts) = &op.type_sig {
        out.push_str(" : ");
        write_type_sig(out, ts);
    }
    if !op.region.is_empty() {
        out.push_str(" {\n");
        for child in &op.region {
            write_op(out, child, indent + 1);
        }
        out.push_str(&pad);
        out.push('}');
    }
    out.push('\n');
}

fn write_attrs(out: &mut String, attrs: &[Attr]) {
    out.push_str("{ ");
    for (i, a) in attrs.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&a.key);
        out.push_str(" = ");
        write_attr_value(out, &a.value);
    }
    out.push_str(" }");
}

fn write_attr_value(out: &mut String, val: &AttrValue) {
    match val {
        AttrValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        AttrValue::Int(n) => out.push_str(&n.to_string()),
        AttrValue::Quantity(q) => out.push_str(q),
        AttrValue::Str(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\t' => out.push_str("\\t"),
                    other => out.push(other),
                }
            }
            out.push('"');
        }
        AttrValue::Ident(id) => out.push_str(id),
        AttrValue::Symbol(s) => {
            out.push('@');
            out.push_str(s);
        }
        AttrValue::Value(v) => {
            out.push('%');
            out.push_str(v);
        }
        AttrValue::Type(t) => write_type_expr(out, t),
        AttrValue::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_attr_value(out, item);
            }
            out.push(']');
        }
        AttrValue::Map(attrs) => write_attrs(out, attrs),
    }
}

fn write_type_sig(out: &mut String, ts: &TypeSig) {
    write_type_expr(out, &ts.input);
    if let Some(o) = &ts.output {
        out.push_str(" -> ");
        write_type_expr(out, o);
    }
}

pub fn format_type_expr(t: &TypeExpr) -> String {
    let mut out = String::new();
    write_type_expr(&mut out, t);
    out
}

fn write_type_expr(out: &mut String, t: &TypeExpr) {
    match t {
        TypeExpr::Named { dialect, name, args } => {
            out.push('!');
            if dialect != "core" {
                out.push_str(dialect);
                out.push('.');
            }
            out.push_str(name);
            if !args.is_empty() {
                out.push('<');
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    match a {
                        TypeArg::Type(inner) => write_type_expr(out, inner),
                        TypeArg::Ident(id) => out.push_str(id),
                        TypeArg::Symbol(s) => {
                            out.push('@');
                            out.push_str(s);
                        }
                        TypeArg::Value(v) => {
                            out.push('%');
                            out.push_str(v);
                        }
                        TypeArg::Int(n) => out.push_str(&n.to_string()),
                        TypeArg::Str(s) => {
                            out.push('"');
                            for c in s.chars() {
                                match c {
                                    '"' => out.push_str("\\\""),
                                    '\\' => out.push_str("\\\\"),
                                    '\n' => out.push_str("\\n"),
                                    '\t' => out.push_str("\\t"),
                                    other => out.push(other),
                                }
                            }
                            out.push('"');
                        }
                    }
                }
                out.push('>');
            }
        }
        TypeExpr::Tuple(items) => {
            out.push('(');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_type_expr(out, item);
            }
            out.push(')');
        }
    }
}
