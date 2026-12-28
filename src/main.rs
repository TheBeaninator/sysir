use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use sysir::{audit, impact, lift, parser, printer, verify};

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
            for a in args.iter().skip(1) {
                if a == "--no-sorry" {
                    no_sorry = true;
                } else if a.starts_with('-') && a != "-" {
                    eprintln!("error: unknown check flag '{}'", a);
                    return ExitCode::from(2);
                } else if path_opt.is_none() {
                    path_opt = Some(a.as_str());
                } else {
                    eprintln!("error: unexpected extra argument '{}'", a);
                    return ExitCode::from(2);
                }
            }
            let Some(path) = path_opt else {
                eprintln!("error: usage: sysir check [--no-sorry] <file.sysir>");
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
            let module = match parser::parse_module(&src) {
                Ok(m) => m,
                Err(d) => {
                    eprint!("{}", d.render(path, &src));
                    return ExitCode::from(1);
                }
            };
            let report = verify::verify_module_with_coverage(&module);
            let errors = report.errors();
            for d in &report.diags {
                eprint!("{}", d.render(path, &src));
            }
            if !errors.is_empty() {
                eprintln!(
                    "failed: @{} emitted {} verification error(s) (and {} sorry(s))",
                    module.name,
                    errors.len(),
                    report.sorrys.len()
                );
                ExitCode::from(1)
            } else if no_sorry && !report.sorrys.is_empty() {
                eprintln!(
                    "failed (--no-sorry): @{} still has {} open sorry(s) to close",
                    module.name,
                    report.sorrys.len()
                );
                ExitCode::from(1)
            } else {
                let active_total = report.active_passes().len();
                let vacuous = report.vacuous_passes();
                let exercised_count = active_total - vacuous.len();
                let sorry_note = if report.sorrys.is_empty() {
                    String::new()
                } else {
                    format!("; {} open sorry(s)", report.sorrys.len())
                };
                if vacuous.is_empty() {
                    println!(
                        "ok: @{} passed ({}/{} active passes exercised, 0 vacuous; profiles=[{}]{})",
                        module.name,
                        exercised_count,
                        active_total,
                        report.active_profiles.join(", "),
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
                        report.active_profiles.join(", "),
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
        "impact" => {
            let (Some(old_path), Some(new_path)) = (args.get(1), args.get(2)) else {
                eprintln!("error: usage: sysir impact <old.sysir> <new.sysir>");
                return ExitCode::from(2);
            };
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
            let old_rep = verify::verify_module_with_coverage(&old_mod);
            let new_rep = verify::verify_module_with_coverage(&new_mod);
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
                        println!("  [NEW!]   sorry[{}] on {}: {}", n.code, n.op_label, n.reason);
                    }
                }
            }
            let errs = new_rep.errors();
            if errs.is_empty() {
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
            } else {
                println!("\nverify: {} error(s) in new IR:", errs.len());
                for d in &new_rep.diags {
                    eprint!("{}", d.render(new_path, &new_src));
                }
                ExitCode::from(1)
            }
        }
        "lift" => {
            let Some(dir) = args.get(1) else {
                eprintln!("error: usage: sysir lift <repo_dir>");
                return ExitCode::from(2);
            };
            match lift::lift_directory(Path::new(dir)) {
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
        "sysir — standalone parser, formatter, verifier, impact analyzer, and live auditor for SysIR\n\n\
         USAGE:\n  \
           sysir check [--no-sorry] <file.sysir | ->                 Parse and run active verification passes\n  \
           sysir lift <repo_dir>                                     Extract canonical .sysir from systemd, NFS, YAML, and Rust files\n  \
           sysir audit <file.sysir> --probe <p.json> --layout <l.json>  Reconcile spec against live probe/layout\n  \
           sysir impact <old.sysir> <new.sysir>                      Show change impact, consumers, sorry delta, and verify\n  \
           sysir fmt <file.sysir>                                    Print canonical SSA SysIR\n  \
           sysir passes                                              List all built-in verification passes\n  \
           sysir dump-ast <file.sysir>                               Dump parsed AST"
    );
}
