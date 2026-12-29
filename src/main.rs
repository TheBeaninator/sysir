use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use sysir::{audit, graph, impact, lift, parser, printer, report, sync, verify};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "passes" => {
            println!("{:<6} {:<15} {:<30} {}", "CODE", "PROFILE", "PASS", "INVARIANT");
            for p in verify::PASSES {
                println!("{:<6} {:<15} {:<30} {}", p.code, p.profile, p.name, p.summary);
            }
            ExitCode::SUCCESS
        }
        "check" => {
            let mut path_opt: Option<&str> = None;
            let mut no_sorry = false;
            let mut format = "text";
            let mut rule_paths: Vec<String> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--no-sorry" {
                    no_sorry = true;
                    i += 1;
                } else if a == "--format" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --format requires text|json|sarif");
                        return ExitCode::from(2);
                    };
                    format = val.as_str();
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--format=") {
                    format = val;
                    i += 1;
                } else if a == "--rules" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --rules requires a <rules.sysir> path");
                        return ExitCode::from(2);
                    };
                    rule_paths.push(val.clone());
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--rules=") {
                    rule_paths.push(val.to_string());
                    i += 1;
                } else if a.starts_with('-') && a != "-" {
                    eprintln!("error: unknown check flag '{}'", a);
                    return ExitCode::from(2);
                } else if path_opt.is_none() {
                    path_opt = Some(a);
                    i += 1;
                } else {
                    eprintln!("error: unexpected extra argument '{}'", a);
                    return ExitCode::from(2);
                }
            }
            if !matches!(format, "text" | "json" | "sarif") {
                eprintln!("error: unsupported --format '{}' (expected text, json, or sarif)", format);
                return ExitCode::from(2);
            }
            let Some(path) = path_opt else {
                eprintln!("error: usage: sysir check [--no-sorry] [--format=text|json|sarif] [--rules <rules.sysir>] <file.sysir|->");
                return ExitCode::from(2);
            };
            let mut rule_modules = Vec::new();
            for rp in &rule_paths {
                let rsrc = match fs::read_to_string(rp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read rules '{}': {}", rp, e);
                        return ExitCode::from(2);
                    }
                };
                match parser::parse_module(&rsrc) {
                    Ok(rm) => {
                        let rdiags = verify::verify_rules_module(&rm);
                        if !rdiags.is_empty() {
                            if format == "json" {
                                print!("{}", report::render_diag_json(rp, &rsrc, &rdiags));
                            } else if format == "sarif" {
                                print!("{}", report::render_sarif_diags(rp, &rsrc, &rdiags, no_sorry));
                            } else {
                                for d in &rdiags {
                                    eprint!("{}", d.render(rp, &rsrc));
                                }
                            }
                            return ExitCode::from(1);
                        }
                        rule_modules.push(rm);
                    }
                    Err(d) => {
                        if format == "json" {
                            print!("{}", report::render_diag_json(rp, &rsrc, &[d]));
                        } else if format == "sarif" {
                            print!("{}", report::render_sarif_diags(rp, &rsrc, &[d], no_sorry));
                        } else {
                            eprint!("{}", d.render(rp, &rsrc));
                        }
                        return ExitCode::from(1);
                    }
                }
            }
            let src = if path == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed to read stdin: {}", e);
                    return ExitCode::from(2);
                }
                buf
            } else {
                match fs::read_to_string(path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read '{}': {}", path, e);
                        return ExitCode::from(2);
                    }
                }
            };
            let module = match parser::parse_module(&src) {
                Ok(m) => m,
                Err(d) => {
                    if format == "json" {
                        print!("{}", report::render_diag_json(path, &src, &[d]));
                    } else if format == "sarif" {
                        print!("{}", report::render_sarif_diags(path, &src, &[d], no_sorry));
                    } else {
                        eprint!("{}", d.render(path, &src));
                    }
                    return ExitCode::from(1);
                }
            };
            let rep = verify::verify_module_with_rules(&module, &rule_modules);
            let errors = rep.errors();
            let failed = !errors.is_empty() || (no_sorry && !rep.sorrys.is_empty());

            if format == "json" {
                print!("{}", report::render_json(&module.name, path, &src, &rep, no_sorry));
                return if failed { ExitCode::from(1) } else { ExitCode::SUCCESS };
            }
            if format == "sarif" {
                print!("{}", report::render_sarif(path, &src, &rep, no_sorry));
                return if failed { ExitCode::from(1) } else { ExitCode::SUCCESS };
            }

            for d in &rep.diags {
                eprint!("{}", d.render(path, &src));
            }
            if !errors.is_empty() {
                eprintln!(
                    "failed: @{} emitted {} verification error(s) (and {} sorry(s))",
                    module.name,
                    errors.len(),
                    rep.sorrys.len()
                );
                ExitCode::from(1)
            } else if no_sorry && !rep.sorrys.is_empty() {
                eprintln!(
                    "failed (--no-sorry): @{} still has {} open sorry(s) to close",
                    module.name,
                    rep.sorrys.len()
                );
                ExitCode::from(1)
            } else {
                let active_total = rep.active_passes().len();
                let vacuous = rep.vacuous_passes();
                let exercised_count = active_total - vacuous.len();
                let sorry_note = if rep.sorrys.is_empty() {
                    String::new()
                } else {
                    format!("; {} open sorry(s)", rep.sorrys.len())
                };
                if vacuous.is_empty() {
                    println!(
                        "ok: @{} passed ({}/{} active passes exercised, 0 vacuous; profiles=[{}]{})",
                        module.name,
                        exercised_count,
                        active_total,
                        rep.active_profiles.join(", "),
                        sorry_note
                    );
                } else {
                    println!(
                        "ok: @{} passed ({}/{} active passes exercised; {} vacuous: {}; profiles=[{}]{})",
                        module.name,
                        exercised_count,
                        active_total,
                        vacuous.len(),
                        vacuous.join(", "),
                        rep.active_profiles.join(", "),
                        sorry_note
                    );
                }
                ExitCode::SUCCESS
            }
        }
        "audit" => {
            let Some(spec_path) = args.get(1) else {
                eprintln!("error: usage: sysir audit <spec.sysir> [--probe <probe.json>] [--layout <layout.json>]");
                return ExitCode::from(2);
            };
            let mut probe_path: Option<String> = None;
            let mut layout_path: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--probe" => {
                        probe_path = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--layout" => {
                        layout_path = args.get(i + 1).cloned();
                        i += 2;
                    }
                    other => {
                        eprintln!("error: unknown audit flag '{}'", other);
                        return ExitCode::from(2);
                    }
                }
            }
            let src = match fs::read_to_string(spec_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to read '{}': {}", spec_path, e);
                    return ExitCode::from(2);
                }
            };
            let module = match parser::parse_module(&src) {
                Ok(m) => m,
                Err(d) => {
                    eprint!("{}", d.render(spec_path, &src));
                    return ExitCode::from(1);
                }
            };
            // Always verify the IR spec itself before auditing live hardware
            let diags = verify::verify_module(&module);
            if !diags.is_empty() {
                for d in &diags {
                    eprint!("{}", d.render(spec_path, &src));
                }
                eprintln!(
                    "error: spec '{}' failed {} static verification check(s); refusing to audit",
                    spec_path,
                    diags.len()
                );
                return ExitCode::from(1);
            }
            let probe_raw = match probe_path {
                Some(ref p) => match fs::read_to_string(p) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        eprintln!("error: failed to read probe '{}': {}", p, e);
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };
            let layout_raw = match layout_path {
                Some(ref p) => match fs::read_to_string(p) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        eprintln!("error: failed to read layout '{}': {}", p, e);
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };
            match audit::audit_live(&module, probe_raw.as_deref(), layout_raw.as_deref()) {
                Ok(findings) => {
                    let mut errs = 0usize;
                    for f in &findings {
                        println!("[{:5}] {:<20} {}", f.severity, f.check, f.message);
                        if f.severity == "ERROR" {
                            errs += 1;
                        }
                    }
                    if errs > 0 {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("error: audit failed: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "baseline" => {
            let mut path_opt: Option<&str> = None;
            let mut rule_paths: Vec<String> = Vec::new();
            let mut reason = "legacy baseline".to_string();
            let mut ticket: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--rules" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --rules requires a <rules.sysir> path");
                        return ExitCode::from(2);
                    };
                    rule_paths.push(val.clone());
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--rules=") {
                    rule_paths.push(val.to_string());
                    i += 1;
                } else if a == "--reason" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --reason requires text");
                        return ExitCode::from(2);
                    };
                    reason = val.clone();
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--reason=") {
                    reason = val.to_string();
                    i += 1;
                } else if a == "--ticket" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --ticket requires an ID");
                        return ExitCode::from(2);
                    };
                    ticket = Some(val.clone());
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--ticket=") {
                    ticket = Some(val.to_string());
                    i += 1;
                } else if a.starts_with('-') && a != "-" {
                    eprintln!("error: unknown baseline flag '{}'", a);
                    return ExitCode::from(2);
                } else if path_opt.is_none() {
                    path_opt = Some(a);
                    i += 1;
                } else {
                    eprintln!("error: unexpected extra argument '{}'", a);
                    return ExitCode::from(2);
                }
            }
            let Some(path) = path_opt else {
                eprintln!("error: usage: sysir baseline [--rules <r.sysir>] [--reason <text>] [--ticket <id>] <file.sysir|->");
                return ExitCode::from(2);
            };
            let mut rule_modules = Vec::new();
            for rp in &rule_paths {
                let rsrc = match fs::read_to_string(rp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read rules '{}': {}", rp, e);
                        return ExitCode::from(2);
                    }
                };
                match parser::parse_module(&rsrc) {
                    Ok(rm) => {
                        let rdiags = verify::verify_rules_module(&rm);
                        if !rdiags.is_empty() {
                            for d in &rdiags {
                                eprint!("{}", d.render(rp, &rsrc));
                            }
                            return ExitCode::from(1);
                        }
                        rule_modules.push(rm);
                    }
                    Err(d) => {
                        eprint!("{}", d.render(rp, &rsrc));
                        return ExitCode::from(1);
                    }
                }
            }
            let src = if path == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed to read stdin: {}", e);
                    return ExitCode::from(2);
                }
                buf
            } else {
                match fs::read_to_string(path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read '{}': {}", path, e);
                        return ExitCode::from(2);
                    }
                }
            };
            let mut module = match parser::parse_module(&src) {
                Ok(m) => m,
                Err(d) => {
                    eprint!("{}", d.render(path, &src));
                    return ExitCode::from(1);
                }
            };
            let stamped = verify::stamp_baseline(
                &mut module,
                &rule_modules,
                &reason,
                ticket.as_deref(),
            );
            eprintln!("baseline: stamped {} sorry debt entry(s) on @{}", stamped, module.name);
            print!("{}", printer::print_module(&module));
            ExitCode::SUCCESS
        }
        "impact" => {
            let mut no_new_debt = false;
            let mut rule_paths: Vec<String> = Vec::new();
            let mut positional: Vec<&str> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--no-new-debt" {
                    no_new_debt = true;
                    i += 1;
                } else if a == "--rules" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --rules requires a <rules.sysir> path");
                        return ExitCode::from(2);
                    };
                    rule_paths.push(val.clone());
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--rules=") {
                    rule_paths.push(val.to_string());
                    i += 1;
                } else if a.starts_with('-') {
                    eprintln!("error: unknown impact flag '{}'", a);
                    return ExitCode::from(2);
                } else {
                    positional.push(a);
                    i += 1;
                }
            }
            if positional.len() != 2 {
                eprintln!("error: usage: sysir impact [--no-new-debt] [--rules <r.sysir>] <old.sysir> <new.sysir>");
                return ExitCode::from(2);
            }
            let (old_path, new_path) = (positional[0], positional[1]);
            let mut rule_modules = Vec::new();
            for rp in &rule_paths {
                let rsrc = match fs::read_to_string(rp) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read rules '{}': {}", rp, e);
                        return ExitCode::from(2);
                    }
                };
                match parser::parse_module(&rsrc) {
                    Ok(rm) => {
                        let rdiags = verify::verify_rules_module(&rm);
                        if !rdiags.is_empty() {
                            for d in &rdiags {
                                eprint!("{}", d.render(rp, &rsrc));
                            }
                            return ExitCode::from(1);
                        }
                        rule_modules.push(rm);
                    }
                    Err(d) => {
                        eprint!("{}", d.render(rp, &rsrc));
                        return ExitCode::from(1);
                    }
                }
            }
            let old_src = match fs::read_to_string(old_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to read '{}': {}", old_path, e);
                    return ExitCode::from(2);
                }
            };
            let new_src = match fs::read_to_string(new_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to read '{}': {}", new_path, e);
                    return ExitCode::from(2);
                }
            };
            let old_mod = match parser::parse_module(&old_src) {
                Ok(m) => m,
                Err(d) => {
                    eprint!("{}", d.render(old_path, &old_src));
                    return ExitCode::from(1);
                }
            };
            let new_mod = match parser::parse_module(&new_src) {
                Ok(m) => m,
                Err(d) => {
                    eprint!("{}", d.render(new_path, &new_src));
                    return ExitCode::from(1);
                }
            };
            let rep = impact::analyze_impact(&old_mod, &new_mod);
            println!("=== SysIR Change Impact: {} -> {} ===", old_path, new_path);
            for a in &rep.added {
                println!("  + {}", a);
            }
            for r in &rep.removed {
                println!("  - {}", r);
            }
            for m in &rep.modified {
                println!("  ~ {}", m);
            }
            if !rep.affected_consumers.is_empty() {
                println!("\nDownstream consumers to review:");
                for (sym, consumers) in &rep.affected_consumers {
                    println!("  @{} / %{} -> {}", sym, sym, consumers.join(", "));
                }
            }
            let old_rep = verify::verify_module_with_rules(&old_mod, &rule_modules);
            let new_rep = verify::verify_module_with_rules(&new_mod, &rule_modules);
            let mut new_debt_count = 0usize;
            if !old_rep.sorrys.is_empty() || !new_rep.sorrys.is_empty() {
                println!(
                    "\nMigration debt (sorry): {} -> {}",
                    old_rep.sorrys.len(),
                    new_rep.sorrys.len()
                );
                for s in &old_rep.sorrys {
                    let still_open = new_rep
                        .sorrys
                        .iter()
                        .any(|n| n.code == s.code && n.op_label == s.op_label);
                    if !still_open {
                        let ticket = s
                            .ticket
                            .as_deref()
                            .map(|c| format!(" [via {}]", c))
                            .unwrap_or_default();
                        println!("  [CLOSED] sorry[{}] on {}: {}{}", s.code, s.op_label, s.reason, ticket);
                    }
                }
                for n in &new_rep.sorrys {
                    let was_open = old_rep
                        .sorrys
                        .iter()
                        .any(|s| s.code == n.code && s.op_label == n.op_label);
                    if !was_open {
                        new_debt_count += 1;
                        println!("  [NEW!]   sorry[{}] on {}: {}", n.code, n.op_label, n.reason);
                    }
                }
            }
            let errs = new_rep.errors();
            if errs.is_empty() && !(no_new_debt && new_debt_count > 0) {
                let active_total = new_rep.active_passes().len();
                let vacuous = new_rep.vacuous_passes();
                let exercised = active_total - vacuous.len();
                if vacuous.is_empty() {
                    println!(
                        "\nverify: ok (@{} passed {}/{} active passes, 0 vacuous; profiles=[{}]; {} open sorry(s))",
                        new_mod.name,
                        exercised,
                        active_total,
                        new_rep.active_profiles.join(", "),
                        new_rep.sorrys.len()
                    );
                } else {
                    println!(
                        "\nverify: ok (@{} passed {}/{} active passes; {} vacuous: {}; profiles=[{}]; {} open sorry(s))",
                        new_mod.name,
                        exercised,
                        active_total,
                        vacuous.len(),
                        vacuous.join(", "),
                        new_rep.active_profiles.join(", "),
                        new_rep.sorrys.len()
                    );
                }
                ExitCode::SUCCESS
            } else if errs.is_empty() && no_new_debt && new_debt_count > 0 {
                eprintln!(
                    "\nfailed (--no-new-debt): @{} introduced {} new sorry debt(s)",
                    new_mod.name, new_debt_count
                );
                ExitCode::from(1)
            } else {
                println!("\nverify: {} error(s) in new IR:", errs.len());
                for d in &new_rep.diags {
                    eprint!("{}", d.render(new_path, &new_src));
                }
                ExitCode::from(1)
            }
        }
        "sync" => {
            let mut excludes: Vec<String> = Vec::new();
            let mut positional: Vec<&str> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--exclude" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --exclude requires a path argument");
                        return ExitCode::from(2);
                    };
                    excludes.push(val.clone());
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--exclude=") {
                    excludes.push(val.to_string());
                    i += 1;
                } else if a.starts_with('-') {
                    eprintln!("error: unknown sync flag '{}'", a);
                    return ExitCode::from(2);
                } else {
                    positional.push(a);
                    i += 1;
                }
            }
            if positional.len() != 2 {
                eprintln!("error: usage: sysir sync [--exclude <path>]... <baseline.sysir> <repo_dir>");
                return ExitCode::from(2);
            }
            let (base_path, repo_dir) = (positional[0], positional[1]);
            let base_src = match fs::read_to_string(base_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: failed to read baseline '{}': {}", base_path, e);
                    return ExitCode::from(2);
                }
            };
            let base_mod = match parser::parse_module(&base_src) {
                Ok(m) => m,
                Err(d) => {
                    eprint!("{}", d.render(base_path, &base_src));
                    return ExitCode::from(1);
                }
            };
            match sync::sync_baseline_with_repo(&base_mod, Path::new(repo_dir), &excludes) {
                Ok(rep) => {
                    eprintln!(
                        "sync: preserved {} sorry(s), closed {} removed op sorry(s)",
                        rep.preserved.len(),
                        rep.closed.len()
                    );
                    for (label, code) in &rep.closed {
                        eprintln!("  [CLOSED] sorry[{}] on {}", code, label);
                    }
                    print!("{}", printer::print_module(&rep.merged));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: sync failed: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "lift" => {
            let mut dir_opt: Option<&str> = None;
            let mut excludes: Vec<String> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--exclude" {
                    if let Some(val) = args.get(i + 1) {
                        excludes.push(val.clone());
                        i += 2;
                    } else {
                        eprintln!("error: --exclude requires a path argument");
                        return ExitCode::from(2);
                    }
                } else if let Some(val) = args[i].strip_prefix("--exclude=") {
                    excludes.push(val.to_string());
                    i += 1;
                } else if args[i].starts_with('-') {
                    eprintln!("error: unknown lift flag '{}'", args[i]);
                    return ExitCode::from(2);
                } else if dir_opt.is_none() {
                    dir_opt = Some(args[i].as_str());
                    i += 1;
                } else {
                    eprintln!("error: unexpected extra argument '{}'", args[i]);
                    return ExitCode::from(2);
                }
            }
            let Some(dir) = dir_opt else {
                eprintln!("error: usage: sysir lift [--exclude <path>]... <repo_dir>");
                return ExitCode::from(2);
            };
            match lift::lift_directory_with_excludes(Path::new(dir), &excludes) {
                Ok(m) => {
                    print!("{}", printer::print_module(&m));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: lift failed: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "graph" => {
            let mut path_opt: Option<&str> = None;
            let mut format = "mermaid";
            let mut i = 1;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "--format" {
                    let Some(val) = args.get(i + 1) else {
                        eprintln!("error: --format requires mermaid|dot");
                        return ExitCode::from(2);
                    };
                    format = val.as_str();
                    i += 2;
                } else if let Some(val) = a.strip_prefix("--format=") {
                    format = val;
                    i += 1;
                } else if a.starts_with('-') && a != "-" {
                    eprintln!("error: unknown graph flag '{}'", a);
                    return ExitCode::from(2);
                } else if path_opt.is_none() {
                    path_opt = Some(a);
                    i += 1;
                } else {
                    eprintln!("error: unexpected extra argument '{}'", a);
                    return ExitCode::from(2);
                }
            }
            if !matches!(format, "mermaid" | "dot") {
                eprintln!("error: unsupported graph --format '{}' (expected mermaid or dot)", format);
                return ExitCode::from(2);
            }
            let Some(path) = path_opt else {
                eprintln!("error: usage: sysir graph [--format=mermaid|dot] <file.sysir|->");
                return ExitCode::from(2);
            };
            let src = if path == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed to read stdin: {}", e);
                    return ExitCode::from(2);
                }
                buf
            } else {
                match fs::read_to_string(path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read '{}': {}", path, e);
                        return ExitCode::from(2);
                    }
                }
            };
            match parser::parse_module(&src) {
                Ok(m) => {
                    if format == "dot" {
                        print!("{}", graph::render_dot(&m));
                    } else {
                        print!("{}", graph::render_mermaid(&m));
                    }
                    ExitCode::SUCCESS
                }
                Err(d) => {
                    eprint!("{}", d.render(path, &src));
                    ExitCode::from(1)
                }
            }
        }
        "fmt" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: missing <file> argument");
                return ExitCode::from(2);
            };
            let src = if path == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed to read stdin: {}", e);
                    return ExitCode::from(2);
                }
                buf
            } else {
                match fs::read_to_string(path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read '{}': {}", path, e);
                        return ExitCode::from(2);
                    }
                }
            };
            match parser::parse_module(&src) {
                Ok(m) => {
                    print!("{}", printer::print_module(&m));
                    ExitCode::SUCCESS
                }
                Err(d) => {
                    eprint!("{}", d.render(path, &src));
                    ExitCode::from(1)
                }
            }
        }
        "dump-ast" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: missing <file> argument");
                return ExitCode::from(2);
            };
            let src = if path == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed to read stdin: {}", e);
                    return ExitCode::from(2);
                }
                buf
            } else {
                match fs::read_to_string(path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read '{}': {}", path, e);
                        return ExitCode::from(2);
                    }
                }
            };
            match parser::parse_module(&src) {
                Ok(m) => {
                    println!("{:#?}", m);
                    ExitCode::SUCCESS
                }
                Err(d) => {
                    eprint!("{}", d.render(path, &src));
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("error: unknown subcommand '{}'", other);
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    println!(
        "sysir — standalone parser, formatter, verifier, impact analyzer, graph exporter, and live auditor for SysIR\n\n\
         USAGE:\n  \
           sysir check [--no-sorry] [--format=text|json|sarif] [--rules <r.sysir>] <file|->  Verify IR\n  \
           sysir baseline [--rules <r.sysir>] [--reason <text>] [--ticket <id>] <file|->     Stamp sorry debt on broken legacy IR\n  \
           sysir sync [--exclude <path>]... <baseline.sysir> <repo_dir>                     Re-lift repo while preserving baseline sorry tickets\n  \
           sysir lift [--exclude <path>]... <repo_dir>                                      Lift systemd/NFS/TF/Compose/K8s/Rust/JVM to .sysir\n  \
           sysir graph [--format=mermaid|dot] <file.sysir | ->                              Export topology & SSA dependency graph\n  \
           sysir audit <file.sysir> --probe <p.json> --layout <l.json>                      Reconcile spec against live probe/layout\n  \
           sysir impact [--no-new-debt] [--rules <r.sysir>] <old.sysir> <new.sysir>         Show change impact, consumers, sorry delta\n  \
           sysir fmt <file.sysir | ->                                                       Print canonical SSA SysIR\n  \
           sysir passes                                                                     List all built-in verification passes\n  \
           sysir dump-ast <file.sysir | ->                                                  Dump parsed AST"
    );
}
