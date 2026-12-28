use std::path::Path;
use sysir::{audit, check_source, impact, lift, parser, printer, verify};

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
