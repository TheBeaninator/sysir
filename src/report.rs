use crate::span::{line_col, Severity};
use crate::verify::{VerifyReport, PASSES};

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render a verification report as structured JSON (zero external deps).
pub fn render_json(module_name: &str, filename: &str, src: &str, report: &VerifyReport) -> String {
    let active_total = report.active_passes().len();
    let vacuous = report.vacuous_passes();
    let exercised = active_total.saturating_sub(vacuous.len());
    let ok = report.errors().is_empty();

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"module\": {},\n", json_escape(module_name)));
    out.push_str(&format!("  \"file\": {},\n", json_escape(filename)));
    out.push_str(&format!("  \"ok\": {},\n", ok));
    out.push_str(&format!(
        "  \"profiles\": [{}],\n",
        report
            .active_profiles
            .iter()
            .map(|p| json_escape(p))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!("  \"active_passes\": {},\n", active_total));
    out.push_str(&format!("  \"exercised_passes\": {},\n", exercised));
    out.push_str(&format!(
        "  \"vacuous_passes\": [{}],\n",
        vacuous
            .iter()
            .map(|v| json_escape(v))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!("  \"sorry_count\": {},\n", report.sorrys.len()));
    out.push_str("  \"diagnostics\": [\n");
    for (idx, d) in report.diags.iter().enumerate() {
        let (line, col, _) = line_col(src, d.span.start);
        let sev = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Sorry => "sorry",
        };
        let comma = if idx + 1 < report.diags.len() { "," } else { "" };
        out.push_str("    {\n");
        out.push_str(&format!("      \"code\": {},\n", json_escape(&d.code)));
        out.push_str(&format!("      \"pass\": {},\n", json_escape(&d.pass)));
        out.push_str(&format!("      \"severity\": {},\n", json_escape(sev)));
        out.push_str(&format!("      \"message\": {},\n", json_escape(&d.message)));
        if let Some(help) = &d.help {
            out.push_str(&format!("      \"help\": {},\n", json_escape(help)));
        }
        out.push_str(&format!("      \"line\": {},\n", line));
        out.push_str(&format!("      \"column\": {}\n", col));
        out.push_str(&format!("    }}{}\n", comma));
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Render a verification report as SARIF 2.1.0 for GitHub Code Scanning / IDE inline diagnostics.
pub fn render_sarif(filename: &str, src: &str, report: &VerifyReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"sysir\",\n");
    out.push_str("          \"informationUri\": \"https://github.com/TheBeaninator/sysir\",\n");
    out.push_str("          \"rules\": [\n");
    for (idx, p) in PASSES.iter().enumerate() {
        let comma = if idx + 1 < PASSES.len() { "," } else { "" };
        out.push_str("            {\n");
        out.push_str(&format!("              \"id\": {},\n", json_escape(p.code)));
        out.push_str(&format!("              \"name\": {},\n", json_escape(p.name)));
        out.push_str(&format!(
            "              \"shortDescription\": {{ \"text\": {} }}\n",
            json_escape(p.summary)
        ));
        out.push_str(&format!("            }}{}\n", comma));
    }
    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"results\": [\n");
    for (idx, d) in report.diags.iter().enumerate() {
        let (line, col, _) = line_col(src, d.span.start);
        let level = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Sorry => "note",
        };
        let msg = match &d.help {
            Some(h) => format!("{} ({})", d.message, h),
            None => d.message.clone(),
        };
        let comma = if idx + 1 < report.diags.len() { "," } else { "" };
        out.push_str("        {\n");
        out.push_str(&format!("          \"ruleId\": {},\n", json_escape(&d.code)));
        out.push_str(&format!("          \"level\": {},\n", json_escape(level)));
        out.push_str(&format!(
            "          \"message\": {{ \"text\": {} }},\n",
            json_escape(&msg)
        ));
        out.push_str("          \"locations\": [\n");
        out.push_str("            {\n");
        out.push_str("              \"physicalLocation\": {\n");
        out.push_str(&format!(
            "                \"artifactLocation\": {{ \"uri\": {} }},\n",
            json_escape(filename)
        ));
        out.push_str("                \"region\": {\n");
        out.push_str(&format!("                  \"startLine\": {},\n", line));
        out.push_str(&format!("                  \"startColumn\": {}\n", col));
        out.push_str("                }\n");
        out.push_str("              }\n");
        out.push_str("            }\n");
        out.push_str("          ]\n");
        out.push_str(&format!("        }}{}\n", comma));
    }
    out.push_str("      ]\n");
    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}
