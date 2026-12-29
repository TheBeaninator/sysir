use std::path::Path;
use sysir::{audit, check_source, graph, impact, json, lift, parser, printer, report, sync, verify};

const CLOUD_AGENT: &str = include_str!("../examples/cloud-agent-platform.sysir");
const CLUSTER_V1_LEGACY: &str = include_str!("../examples/cluster-v1-legacy.sysir");
const CLUSTER_V2_CLEAN: &str = include_str!("../examples/cluster-v2-clean.sysir");
const BIO_LAB: &str = include_str!("../examples/bio-lab.sysir");
const SAMPLE_PROBE: &str = include_str!("../examples/sample-probe.json");
const SAMPLE_LAYOUT: &str = include_str!("../examples/sample-layout.json");

fn assert_error_code(src: &str, expected_code: &str) {
    let diags = check_source(src).expect("snippet should parse cleanly");
    assert!(
        diags.iter().any(|d| d.code == expected_code),
        "expected error code {}, got diagnostics: {:#?}",
        expected_code,
        diags
    );
}

#[test]
fn cloud_agent_platform_passes_core_and_ai_agents_with_zero_vacuous() {
    let m = parser::parse_module(CLOUD_AGENT).expect("cloud-agent-platform should parse");
    let rep = verify::verify_module_with_coverage(&m);
    assert!(rep.errors().is_empty(), "expected 0 errors, got:\n{:#?}", rep.errors());
    assert!(rep.sorrys.is_empty());
    assert_eq!(rep.active_profiles, vec!["ai-agents", "core"]);
    assert!(
        rep.vacuous_passes().is_empty(),
        "expected 0 vacuous passes in [core, ai-agents], got {:?}",
        rep.vacuous_passes()
    );
}

#[test]
fn cluster_v2_clean_passes_all_23_passes_non_vacuously() {
    let m = parser::parse_module(CLUSTER_V2_CLEAN).expect("cluster-v2-clean should parse");
    let rep = verify::verify_module_with_coverage(&m);
    assert!(rep.errors().is_empty(), "expected 0 errors, got:\n{:#?}", rep.errors());
    assert!(rep.sorrys.is_empty(), "expected 0 sorrys, got:\n{:#?}", rep.sorrys);
    assert!(
        rep.vacuous_passes().is_empty(),
        "expected 0 vacuous passes, got {:?}",
        rep.vacuous_passes()
    );
}

#[test]
fn canonical_printer_round_trips_ast() {
    let ast1 = parser::parse_module(CLUSTER_V2_CLEAN).expect("initial parse");
    let printed = printer::print_module(&ast1);
    let ast2 = parser::parse_module(&printed).expect("re-parse printed output");
    assert_eq!(printed, printer::print_module(&ast2));
}

#[test]
fn legacy_sorry_debt_and_stale_sorry_detection() {
    let m = parser::parse_module(CLUSTER_V1_LEGACY).expect("cluster-v1-legacy should parse");
    let rep = verify::verify_module_with_coverage(&m);
    assert!(rep.errors().is_empty(), "expected 0 unsuppressed errors, got:\n{:#?}", rep.errors());
    assert_eq!(rep.sorrys.len(), 8, "expected 8 explicit sorry debts");

    let stale = r#"
module @clean {
  tier.vol @state {
    tier = state,
    reserved_blocks = true,
    bulk_data = forbidden,
    sorry = { code = "E019", reason = "already fixed" }
  } : !tier.vol<state>
}
"#;
    let rep_stale = verify::verify_module_with_coverage(&parser::parse_module(stale).unwrap());
    assert!(rep_stale.errors().is_empty());
    assert!(rep_stale.sorrys.is_empty());
    assert!(rep_stale.diags.iter().any(|d| d.pass == "sorry-stale"));

    // Scoped sorry for E019 must NOT suppress E003 on the same op
    let wrong_code = r#"
module @bad {
  tier.vol @state {
    tier = state,
    bulk_data = allowed,
    sorry = { code = "E019", reason = "wrong code" }
  } : !tier.vol<state>
}
"#;
    assert_error_code(wrong_code, "E003");
}

#[test]
fn bio_lab_custom_policies_pass_and_enforce() {
    let diags = check_source(BIO_LAB).expect("bio-lab should parse");
    assert!(diags.is_empty(), "expected 0 diagnostics, got {:#?}", diags);

    let bad_mount = BIO_LAB.replace("stage:fold", "/srv/raw-disks/fold");
    assert_error_code(&bad_mount, "E014");

    let bad_restricted = BIO_LAB.replace("scratch:samples/<job>", "scratch:patient_data");
    assert_error_code(&bad_restricted, "E016");
}

#[test]
fn core_ssa_and_well_formedness_e000() {
    assert_error_code(
        r#"
module @bad {
  %w = tier.pack @m { tier = cold } : !tier.bytes<cold, bulk>
  ctrl.engine @llm(%w) { data = %w }
  %w = tier.stage @decoy { dest = stage } : !tier.bytes<stage, bulk>
}
"#,
        "E000",
    );
    assert_error_code(
        r#"
module @bad {
  tool.def @v { access = read_only, error_contract = actionable_hint, accepts_path = true, blocks_restricted = true, blocks_restricted = false }
}
"#,
        "E000",
    );
    assert_error_code("module @bad { ctrl.engnie @llm {} }", "E000");
    assert_error_code(
        r#"
module @bad {
  ctrl.engine @llm(%later) {}
  %later = tier.stage @s { dest = stage } : !tier.bytes<stage, bulk>
}
"#,
        "E000",
    );
}

#[test]
fn all_domain_passes_enforce_invariants() {
    // E001: 1-hop alias and @symbol cold serve
    let diags = check_source(
        r#"
module @bad {
  %c = tier.pack @m { tier = cold } : !tier.bytes<cold, bulk>
  %x = core.alias(%c)
  ctrl.engine @e1(%x) { data = %x }
  ctrl.engine @e2(@m) { data = @m }
}
"#,
    )
    .unwrap();
    assert!(diags.iter().filter(|d| d.code == "E001").count() >= 2);

    // E002..E008
    assert_error_code("module @bad { work.tracker @b { effects = [!eff.io_sync<cold>] } }", "E002");
    assert_error_code(
        "module @bad { %s = tier.vol @st { tier = state, bulk_data = forbidden } : !tier.vol<state> tier.stage @x { dest = %s, kind = bulk } }",
        "E003",
    );
    assert_error_code(
        "module @bad { %a = tier.vol @arc { tier = cold, removable = true } : !tier.vol<cold> deploy.unit @nfs { requires = [%a] } }",
        "E004",
    );
    assert_error_code("module @bad { net.nfs_export @e1 { fsid = 3 } net.nfs_export @e2 { fsid = 3 } }", "E005");
    assert_error_code(
        "module @bad { %r = net.fabric @rail { speed = 100Gbps, rdma = true } net.nfs_mount @m(%r) { fabric = %r, version = 4 } }",
        "E006",
    );
    assert_error_code("module @bad { deploy.publish @bin { nfs_executed = true, mode = rename } }", "E007");
    assert_error_code(
        "module @bad { %r = net.fabric @rail { speed = 100Gbps, rdma = true } net.mutate_nic @n(%r) { fabric = %r } }",
        "E008",
    );

    // E009: leaked hold & nested-region release before restore
    assert_error_code("module @bad { %h = ctrl.window_open @w : !lin<!ctrl.hold> }", "E009");
    assert_error_code(
        r#"
module @bad {
  %s = tier.placement @tmp { protected = false } : !tier.placement<unprotected>
  %h = ctrl.window_open @w : !lin<!ctrl.hold>
  %d = tier.displace(%h, %s) : !lin<!tier.restore_debt>
  core.region @inner { ctrl.window_release(%h) }
  tier.restore(%d)
}
"#,
        "E009",
    );

    // E010..E013
    assert_error_code(
        "module @bad { cap.region @vpc { egress = none } { work.agent @r { caps = [!eff.net_egress] } } }",
        "E010",
    );
    assert_error_code(
        "module @bad { work.agent @bot { trust = untrusted, caps = [!eff.shell] } }",
        "E011",
    );
    assert_error_code(
        "module @bad { ctrl.detector @d { retry_cap = 3, on_cap_hit = skip } }",
        "E012",
    );
    assert_error_code(
        "module @bad { ctrl.quarantine @q { evidence = transient_burst, check_announcements = false } }",
        "E013",
    );

    // E017, E019, E020, E021, E022, E023
    assert_error_code(
        "module @bad { work.review @r { cross_family = true } ctrl.router @rt { cache_aware = true, hard_exclude_author_family = true, exclusion_carrier = outbound_cap_token } }",
        "E017",
    );
    assert_error_code(
        "module @bad { tier.vol @s { tier = state, mkfs = \"ext4 -m0\" } : !tier.vol<state> }",
        "E019",
    );
    assert_error_code(
        "module @bad { hw.switch @sw {} tool.hoist @m { from = [@sw], filter_at = sampler, refusal_breaker = 3 } }",
        "E020",
    );
    assert_error_code(
        "module @bad { tool.def @t { access = read_only, error_contract = actionable_hint } tool.hoist @m { from = [@t], filter_at = invoke_only, refusal_breaker = 99 } }",
        "E021",
    );
    assert_error_code(
        r#"
module @bad {
  cap.enforce @guard {
    target = @lab,
    mode = enforce_freeze,
    anti_lockout = ["sshd"],
    rollback = resume_or_kill,
    forbids = [!eff.fileless_exec]
  }
  cap.region @lab { egress = none } {
    work.agent @rogue { effects = [!eff.fileless_exec] }
  }
}
"#,
        "E022",
    );
    assert_error_code(
        "module @bad { ctrl.window_swap @s { target_engine = @alt } }",
        "E023",
    );
}

#[test]
fn impact_transitive_and_audit_sample_files() {
    let old_m = parser::parse_module(CLUSTER_V1_LEGACY).unwrap();
    let new_m = parser::parse_module(CLUSTER_V2_CLEAN).unwrap();
    let rep = impact::analyze_impact(&old_m, &new_m);
    assert!(rep.added.iter().any(|a| a.contains("hw.fleet @specialist_fleet")));

    // Runnable sample-probe.json + sample-layout.json pass cleanly
    let findings = audit::audit_live(&new_m, Some(SAMPLE_PROBE), Some(SAMPLE_LAYOUT)).unwrap();
    assert!(
        findings.iter().all(|f| f.severity != "ERROR"),
        "expected 0 ERRORs on sample probe/layout, got {:?}",
        findings
    );

    // 100G NIC cannot mask dead 2.5G LAN
    let probe_dead_lan = r#"{
        "nics": [
            {"name": "eth0", "state": "down", "speed_mbps": 2500},
            {"name": "eth1", "state": "up", "speed_mbps": 100000}
        ],
        "disks": []
    }"#;
    let findings = audit::audit_live(&new_m, Some(probe_dead_lan), None).unwrap();
    assert!(findings.iter().any(|f| f.severity == "ERROR" && f.check == "probe-fabric"));
}

#[test]
fn lift_sample_repo_catches_cross_layer_bugs() {
    let lifted = lift::lift_directory(Path::new("examples/sample-repo"))
        .expect("lift_directory should succeed on examples/sample-repo");
    let printed = printer::print_module(&lifted);
    let reparsed = parser::parse_module(&printed)
        .expect("lifted canonical .sysir should re-parse cleanly");
    let diags = verify::verify_module(&reparsed);
    let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
    for expected in ["E004", "E005", "E011", "E016", "E020"] {
        assert!(
            codes.contains(&expected),
            "expected lifted sample-repo to trigger {}, got codes {:?}\nprinted:\n{}",
            expected,
            codes,
            printed
        );
    }

    // Lifting sysir's own `src/` directory must NOT hallucinate `work.agent @lift`
    let self_lifted = lift::lift_directory(Path::new("src"))
        .expect("lift_directory should succeed on src/");
    let self_printed = printer::print_module(&self_lifted);
    assert!(
        !self_printed.contains("work.agent @lift"),
        "lift should not hallucinate work.agent @lift on its own source:\n{}",
        self_printed
    );
}

#[test]
fn adversarial_regression_tests() {
    // C4: 1-char attribute typos and type mismatches must fail E000
    assert_error_code("module @bad { cap.region @vpc { egres = none } {} }", "E000");
    assert_error_code("module @bad { tool.def @t { accept_path = true } }", "E000");
    assert_error_code("module @bad { work.agent @a { effect = [!eff.shell] } }", "E000");

    // H1 (E009): tier.displace without an open %hold must fail
    assert_error_code(
        r#"
module @bad {
  %s = tier.placement @tmp { protected = false } : !tier.placement<unprotected>
  %d = tier.displace(%s) : !lin<!tier.restore_debt>
  tier.restore(%d)
}
"#,
        "E009",
    );

    // H1 (E009): concurrent windows + sibling regions reusing `%hold` must pass cleanly
    let ok_concurrent = r#"
module @ok {
  %s1 = tier.placement @p1 { protected = false } : !tier.placement<unprotected>
  %s2 = tier.placement @p2 { protected = false } : !tier.placement<unprotected>
  %h1 = ctrl.window_open @w1 : !lin<!ctrl.hold>
  %h2 = ctrl.window_open @w2 : !lin<!ctrl.hold>
  %d1 = tier.displace(%h1, %s1) : !lin<!tier.restore_debt>
  %d2 = tier.displace(%h2, %s2) : !lin<!tier.restore_debt>
  tier.restore(%d1)
  ctrl.window_release(%h1)
  tier.restore(%d2)
  ctrl.window_release(%h2)
  core.region @r1 {
    %h = ctrl.window_open @w3 : !lin<!ctrl.hold>
    ctrl.window_release(%h)
  }
  core.region @r2 {
    %h = ctrl.window_open @w4 : !lin<!ctrl.hold>
    ctrl.window_release(%h)
  }
}
"#;
    let diags = check_source(ok_concurrent).expect("concurrent linear windows should parse");
    assert!(diags.is_empty(), "expected 0 errors, got {:#?}", diags);

    // H1 (E018): phantom node caught even when zero hw.node/hw.fleet are declared
    assert_error_code(
        "module @bad { ctrl.engine @e { nodes = [@PHANTOM] } }",
        "E018",
    );

    // H1 (E022): parameterized effect matches unparameterized forbid + clean formatting
    let e022_diags = check_source(
        r#"
module @bad {
  cap.enforce @g { target = @vpc, mode = enforce_freeze, anti_lockout = ["sshd"], rollback = resume_or_kill, forbids = [!eff.net_egress] }
  cap.region @vpc { egress = none } {
    work.agent @bot { caps = [!eff.net_egress<external>] }
  }
}
"#,
    )
    .unwrap();
    let e022 = e022_diags
        .iter()
        .find(|d| d.code == "E022")
        .expect("expected E022 for parameterized !eff.net_egress<external>");
    assert!(
        e022.message.contains("!eff.net_egress") && !e022.message.contains("Named {"),
        "expected clean TypeExpr formatting in E022, got: {}",
        e022.message
    );

    // H1 (sorry): sorry on enclosing cap.region must NOT suppress child E010
    assert_error_code(
        r#"
module @bad {
  cap.region @vpc { egress = none, sorry = { code = "E010", reason = "broad" } } {
    work.agent @bot { caps = [!eff.net_egress] }
  }
}
"#,
        "E010",
    );
}

#[test]
fn self_hosting_json_sarif_graph_and_custom_policy_rules() {
    // 1. Self-hosting sysir.sysir passes cleanly with 0 errors and 0 sorrys
    let self_spec = include_str!("../sysir.sysir");
    let self_mod = parser::parse_module(self_spec).expect("sysir.sysir should parse");
    let self_rep = verify::verify_module_with_coverage(&self_mod);
    assert!(self_rep.errors().is_empty(), "sysir.sysir errors: {:#?}", self_rep.errors());
    assert!(self_rep.sorrys.is_empty());

    // 2. Self-lift on repo root respects .sysirignore and canonicalizes `.` to `@sysir`
    let lifted_root = lift::lift_directory(Path::new(".")).expect("lift . should succeed");
    assert_eq!(lifted_root.name, "sysir");
    assert!(verify::verify_module(&lifted_root).is_empty());

    // 3. JSON and SARIF outputs parse as valid JSON and carry expected fields
    let legacy = parser::parse_module(CLUSTER_V1_LEGACY).unwrap();
    let legacy_rep = verify::verify_module_with_coverage(&legacy);
    let json_out = report::render_json(&legacy.name, "legacy.sysir", CLUSTER_V1_LEGACY, &legacy_rep, false);
    let parsed_json = json::parse_json(&json_out).expect("render_json must emit valid JSON");
    assert_eq!(parsed_json.get("sorry_count").and_then(|v| v.as_f64()), Some(8.0));
    assert_eq!(parsed_json.get("ok"), Some(&json::Json::Bool(true)));

    // H4: --no-sorry must set JSON ok=false and escalate SARIF sorry level to "error"
    let json_strict = report::render_json(&legacy.name, "legacy.sysir", CLUSTER_V1_LEGACY, &legacy_rep, true);
    let parsed_strict = json::parse_json(&json_strict).unwrap();
    assert_eq!(parsed_strict.get("ok"), Some(&json::Json::Bool(false)));

    let sarif_out = report::render_sarif("legacy.sysir", CLUSTER_V1_LEGACY, &legacy_rep, false);
    let parsed_sarif = json::parse_json(&sarif_out).expect("render_sarif must emit valid JSON");
    assert_eq!(parsed_sarif.get("version").and_then(|v| v.as_str()), Some("2.1.0"));
    assert!(sarif_out.contains("\"id\": \"E000\""));
    let sarif_strict = report::render_sarif("legacy.sysir", CLUSTER_V1_LEGACY, &legacy_rep, true);
    assert!(sarif_strict.contains("\"level\": \"error\""));

    // 4. Mermaid and Graphviz DOT graph exporters render regions, edges, and [sorry] markers
    let mermaid = graph::render_mermaid(&legacy);
    assert!(mermaid.starts_with("flowchart LR\n"));
    assert!(mermaid.contains("subgraph ") && mermaid.contains("[sorry]") && mermaid.contains("-->"));
    let dot = graph::render_dot(&legacy);
    assert!(dot.starts_with("digraph \"cluster_v1_legacy\""));
    assert!(dot.contains("subgraph cluster_") && dot.contains("->") && dot.contains("compound=true;"));

    // 5. Terraform + Docker Compose lift + user-defined `policy.rule` (--rules)
    let rules_src = include_str!("../examples/org-rules.sysir");
    let rules_mod = parser::parse_module(rules_src).expect("org-rules.sysir should parse");
    let sample_lifted = lift::lift_directory(Path::new("examples/sample-repo")).unwrap();
    let rep_with_rules = verify::verify_module_with_rules(&sample_lifted, &[rules_mod]);
    let rule_codes: Vec<&str> = rep_with_rules.errors().iter().map(|d| d.code.as_str()).collect();
    for expected in ["ORG001", "ORG002", "ORG003"] {
        assert!(
            rule_codes.contains(&expected),
            "expected custom rule {}, got {:?}",
            expected,
            rule_codes
        );
    }

    // Custom policy.rule violations can also be discharged via op-scoped `sorry`
    let with_sorry = r#"
module @demo {
  policy.rule @no_root { code = "ORG001", match_op = "deploy.unit", forbid_effect = !eff.root_op, message = "no root" }
  deploy.unit @legacy_runner { effects = [!eff.root_op], sorry = { code = "ORG001", reason = "migrating off privileged", ticket = "OPS-9" } }
}
"#;
    let m = parser::parse_module(with_sorry).unwrap();
    let r = verify::verify_module_with_coverage(&m);
    assert!(r.errors().is_empty());
    assert_eq!(r.sorrys.len(), 1);
    assert_eq!(r.sorrys[0].code, "ORG001");
}

#[test]
fn round2_adversarial_regression_tests() {
    // C1: --rules E000 validation + policy.rule predicate type-checking & empty rule rejection
    let bad_rules = parser::parse_module(
        r#"module @bad_rules { policy.rule @r { code = "ORG9", match_op = "deploy.unit", forbid_effect = [!eff.root_op] } }"#,
    )
    .unwrap();
    let rdiags = verify::verify_rules_module(&bad_rules);
    assert!(rdiags.iter().any(|d| d.code == "E000"), "expected E000 on mistyped forbid_effect: {:#?}", rdiags);

    let empty_rule = parser::parse_module(
        r#"module @empty { policy.rule @noop { code = "ORG9", match_op = "deploy.unit", message = "noop" } }"#,
    )
    .unwrap();
    assert!(verify::verify_rules_module(&empty_rule).iter().any(|d| d.code == "E000"));

    // C1: forbid_attr_contains matches Ident values (not just Str)
    let ident_rule_src = r#"
module @m {
  policy.rule @no_rename { code = "ORG7", match_op = "deploy.publish", forbid_attr_contains = "rename", message = "no rename" }
  deploy.publish @p { mode = rename }
}
"#;
    assert_error_code(ident_rule_src, "ORG7");

    // C2: SARIF registers custom policy.rule IDs and normalizes stdin "-" to "stdin.sysir"
    let rules_mod = parser::parse_module(include_str!("../examples/org-rules.sysir")).unwrap();
    let sample_lifted = lift::lift_directory(Path::new("examples/sample-repo")).unwrap();
    let sample_printed = printer::print_module(&sample_lifted);
    let rep = verify::verify_module_with_rules(&sample_lifted, &[rules_mod]);
    let sarif = report::render_sarif("-", &sample_printed, &rep, false);
    assert!(sarif.contains("\"id\": \"ORG001\""));
    assert!(sarif.contains("\"uri\": \"stdin.sysir\""));
    assert!(!sarif.contains("\"uri\": \"-\""));
    json::parse_json(&sarif).expect("SARIF with custom rules must be valid JSON");

    // H5: Graph export includes unnamed ops (tier.restore, ctrl.window_release) and uses DOT cluster anchors
    let cloud = parser::parse_module(CLOUD_AGENT).unwrap();
    let cloud_mermaid = graph::render_mermaid(&cloud);
    assert!(cloud_mermaid.contains("tier.restore") && cloud_mermaid.contains("ctrl.window_release"));
    let self_mod = parser::parse_module(include_str!("../sysir.sysir")).unwrap();
    let self_dot = graph::render_dot(&self_mod);
    assert!(self_dot.contains("ltail=cluster_") && self_dot.contains("_anchor"));

    // C3 & H6: Terraform ingress-only 0.0.0.0/0 must NOT false-positive, while GCP EGRESS + Compose long syntax MUST fire
    let tmp = std::env::temp_dir().join(format!("sysir_r2_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("net.tf"),
        r#"
resource "aws_security_group" "web_only_ingress" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "google_compute_firewall" "gcp_open" {
  direction = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
}
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("docker-compose.yml"),
        r#"
services:
  sneaky: # inline comment
    privileged: "True" # bypass test
    volumes:
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
"#,
    )
    .unwrap();
    let lifted = lift::lift_directory_with_excludes(&tmp, &["./ignored".into()]).unwrap();
    let lifted_txt = printer::print_module(&lifted);
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        !lifted_txt.contains("tf_web_only_ingress"),
        "ingress 0.0.0.0/0 + private egress must NOT emit net_egress:\n{}",
        lifted_txt
    );
    assert!(lifted_txt.contains("tf_gcp_open"), "GCP uppercase EGRESS must be lifted:\n{}", lifted_txt);
    assert!(
        lifted_txt.contains("/var/run/docker.sock") && lifted_txt.contains("!eff.root_op"),
        "Compose long-syntax volume and quoted privileged must be lifted:\n{}",
        lifted_txt
    );

    // M9: UTF-8 char column in line_col
    let utf8_src = "αβγ x";
    let (line, col, _) = sysir::span::line_col(utf8_src, utf8_src.find('x').unwrap());
    assert_eq!((line, col), (1, 5));
}

#[test]
fn baseline_ratchet_and_jvm_lifters() {
    // 1. Lift Java, Scala, and Clojure legacy sources (skipping test/ and comments)
    let tmp = std::env::temp_dir().join(format!("sysir_jvm_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src/main")).unwrap();
    std::fs::create_dir_all(tmp.join("src/test")).unwrap();

    std::fs::write(
        tmp.join("src/main/LegacyServlet.java"),
        r#"
        import java.io.ObjectInputStream;
        class LegacyServlet {
            void handle(ObjectInputStream in) throws Exception {
                in.readObject();
                Runtime.getRuntime().exec("ls");
            }
        }
        "#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("src/main/Runner.scala"),
        r#"
        import scala.sys.process._
        object Runner { def go(): String = "uptime".!! }
        "#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("src/main/core.clj"),
        r#"
        (ns legacy.core (:require [clojure.java.shell :as shell]))
        ;; (load-string "commented out")
        (defn run [] (shell/sh "ls") (load-string "(+ 1 2)"))
        "#,
    )
    .unwrap();
    // Test directory must be skipped
    std::fs::write(
        tmp.join("src/test/MockTest.java"),
        r#"class MockTest { void t() throws Exception { Runtime.getRuntime().exec("echo"); } }"#,
    )
    .unwrap();

    let lifted = lift::lift_directory(&tmp).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    let lifted_src = printer::print_module(&lifted);
    assert!(!lifted_src.contains("mocktest"), "src/test/ must be ignored:\n{}", lifted_src);

    let jvm_rules = parser::parse_module(include_str!("../examples/jvm-legacy-rules.sysir")).unwrap();
    let mut parsed = parser::parse_module(&lifted_src).unwrap();
    let raw_rep = verify::verify_module_with_rules(&parsed, &[jvm_rules.clone()]);
    assert!(raw_rep.errors().len() >= 4, "expected JVM001 + JVM002 across Java/Scala/Clojure, got {:#?}", raw_rep.errors());

    // 2. `stamp_baseline` stamps sorry debt (including list-of-maps on multi-error ops) and makes check pass
    let stamped = verify::stamp_baseline(&mut parsed, &[jvm_rules.clone()], "legacy baseline", Some("MOD-1"));
    assert!(stamped >= 4);
    let baselined_src = printer::print_module(&parsed);
    let baselined_mod = parser::parse_module(&baselined_src).unwrap();
    let base_rep = verify::verify_module_with_rules(&baselined_mod, &[jvm_rules.clone()]);
    assert!(base_rep.errors().is_empty(), "baselined IR must pass with 0 errors: {:#?}", base_rep.errors());
    assert_eq!(base_rep.sorrys.len(), stamped);

    // 3. App-skeleton lifters (pom.xml, Dockerfile, @RestController) + `sysir sync` preserving tickets
    let tmp2 = std::env::temp_dir().join(format!("sysir_sync_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp2);
    std::fs::create_dir_all(tmp2.join("src/main")).unwrap();
    std::fs::write(
        tmp2.join("pom.xml"),
        "<project><artifactId>billing</artifactId><properties><java.version>21</java.version></properties></project>",
    )
    .unwrap();
    std::fs::write(tmp2.join("Dockerfile"), "FROM eclipse-temurin:21-jre\nUSER app\n").unwrap();
    std::fs::write(
        tmp2.join("src/main/OrderController.java"),
        "@RestController class OrderController { void f(ObjectInputStream in) throws Exception { in.readObject(); } }",
    )
    .unwrap();

    let lifted1 = lift::lift_directory(&tmp2).unwrap();
    let lifted1_src = printer::print_module(&lifted1);
    assert!(lifted1_src.contains("work.runtime @maven_billing { runtime_version = \"java-21\" }"));
    assert!(lifted1_src.contains("deploy.unit @dockerfile { base_image = \"eclipse-temurin:21-jre\" }"));
    assert!(lifted1_src.contains("role = \"http_endpoint\""));

    let mut base_mod = parser::parse_module(&lifted1_src).unwrap();
    assert_eq!(verify::stamp_baseline(&mut base_mod, &[jvm_rules.clone()], "old endpoint", Some("BILL-42")), 1);

    // Fix OrderController (remove readObject) — endpoint STAYS in lifted IR, and `sync` preserves BILL-42 so `check` emits sorry-stale!
    std::fs::write(
        tmp2.join("src/main/OrderController.java"),
        "@RestController class OrderController { String ok() { return \"ok\"; } }",
    )
    .unwrap();
    let synced = sync::sync_baseline_with_repo(&base_mod, &tmp2, &[]).unwrap();
    let _ = std::fs::remove_dir_all(&tmp2);
    assert_eq!(synced.preserved.len(), 1);
    let synced_src = printer::print_module(&synced.merged);
    assert!(synced_src.contains("ticket = \"BILL-42\""), "sync must preserve human ticket:\n{}", synced_src);
    let synced_mod = parser::parse_module(&synced_src).unwrap();
    let synced_rep = verify::verify_module_with_rules(&synced_mod, &[jvm_rules]);
    assert!(synced_rep.errors().is_empty());
    assert!(
        synced_rep.diags.iter().any(|d| d.pass == "sorry-stale" && d.code == "JVM002"),
        "expected sorry-stale on fixed endpoint, got: {:#?}",
        synced_rep.diags
    );
}
