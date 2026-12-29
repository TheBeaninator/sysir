# Tutorial: Lift Existing Repos, Design First, Catch Drift in CI

You can adopt **SysIR** in two directions:
- **Bottom-up (zero app wiring):** Run `sysir lift <repo_dir> | sysir check -` on an existing repository to automatically extract a (potentially broken) `.sysir` model from systemd units, NFS `exports`, K8s/Compose YAML, and Rust source — and surface cross-layer bugs immediately.
- **Top-down (design first):** Author `system.sysir` up front, optionally lower types into your app via `build.rs`, and gate PRs in CI with `sysir check --no-sorry` and `sysir impact`.

---

## Step 0 — Zero-Wiring Start: Lift an Existing Repo (`sysir lift`, experimental)

You do **not** have to wire SysIR into your application to get started. `sysir lift` is an **experimental heuristic bootstrapper** that extracts directly observed structure from systemd units (`*.mount`, `*.service`), NFS `exports`, Kubernetes `hostPath` YAML, and Rust source (`*.rs`) without fabricating unverified security attributes:

```bash
cargo run -- lift examples/sample-repo | cargo run -- check -
```

`examples/sample-repo/` is an ordinary repo with no SysIR dependency — just systemd units (`archive.mount`, `nfs-server.service`), `nfs/exports`, and two Rust files (`file_tool.rs`, `support_agent.rs`). `sysir lift` extracts a canonical `.sysir` module from those files, and `sysir check -` immediately flags the cross-layer breaks and missing tool contracts:

```text
error[E004] (removable-soft-dep): deploy.unit has hard 'requires' on removable volume 'archive'
error[E005] (unique-fsid): duplicate NFS export fsid '3'
error[E016] (tool-sandbox-path-guard): tool.def @read_artifact with accepts_path = true requires safe path_allowlist (no '/' or restricted paths), blocks_restricted = true, and kernel_openat2_no_symlinks = true
error[E020] (tool-single-source-hoist): tool.def @read_artifact must declare access = read_only | write | admin (found None)
error[E020] (tool-single-source-hoist): tool.def @read_artifact must set error_contract = actionable_hint (found None)
error[E011] (cap-isolation): work.agent @support_agent (trust = untrusted) is unconditionally forbidden from holding !eff.shell or !eff.root_op
```

In CI, you can lift on every PR with zero application changes (and diff two lifted snapshots with `sysir impact`):

```bash
sysir lift . > /tmp/pr.sysir
sysir check /tmp/pr.sysir
```

---

## Step 1 — Design the System First (`system.sysir`)

Create `system.sysir` at the root of your repository. Because this is a cloud VPC + AI agent platform (no bare-metal RDMA or NFS), opt into only `["core", "ai-agents"]`:

```mlir
module @support_platform {
  profiles = ["core", "ai-agents"],
  forbid_mount_prefixes = ["/mnt/raw/"],
  restricted_paths = ["secrets", "state:", "pii"]
} {
  cap.airlock @api_gateway {
    ingress = "https_mtls",
    egress = "allowlisted_webhooks"
  }

  cap.region @prod_vpc { egress = none } {
    %nodes = hw.fleet @k8s_pool { members = [@N1, @N2] }

    // Linear maintenance window: displace cache -> restore debt -> release hold
    %cache = tier.placement @hot_index { protected = false } : !tier.placement<unprotected>
    %hold = ctrl.window_open @failover { nodes = [@N1] } : !lin<!ctrl.hold>
    %debt = tier.displace(%hold, %cache) : !lin<!tier.restore_debt>
    tier.restore(%debt)
    ctrl.window_release(%hold)

    // Closed set of privileged ops the supervisor daemon may invoke
    %admin_ops = cap.closed_set @admin_ops {
      ops = [restart_worker, drain_node, rotate_cert]
    }
    ctrl.daemon @supervisor {
      root_set = %admin_ops,
      root_ops_used = [restart_worker, drain_node]
    }

    // Single-source tool registry ("describe once, hoist forever")
    tool.provider @workspace_rpc { listen = "127.0.0.1:8090" }

    tool.def @read_artifact {
      provider = @workspace_rpc,
      access = read_only,
      error_contract = actionable_hint,
      accepts_path = true,
      path_allowlist = ["scratch:jobs/<id>"],
      blocks_restricted = true,
      kernel_openat2_no_symlinks = true
    }

    %toolset = tool.hoist @agent_menu {
      from = [@workspace_rpc, @read_artifact],
      filter_at = sampler,
      refusal_breaker = 3
    }

    // Cross-family review + cache-aware router
    work.review @pr_review { cross_family = true }
    ctrl.router @model_router {
      cache_aware = true,
      hard_exclude_author_family = true,
      exclusion_carrier = thread_metadata
    }

    // Mechanism-agnostic runtime enforcement (lowers to eBPF / Landlock / seccomp)
    cap.enforce @vpc_guard {
      target = @prod_vpc,
      mode = enforce_freeze,
      anti_lockout = ["kubelet", "sshd"],
      rollback = resume_or_kill,
      forbids = [!eff.fileless_exec, !eff.net_egress]
    }

    // Untrusted user-facing agent: unconditionally forbidden from shell/root
    work.agent @support_bot {
      trust = untrusted,
      tools = %toolset,
      caps = [!cap.ticket_read],
      forbids = [!eff.shell, !eff.root_op]
    }
  }
}
```

Verify the design **before writing any service code**:

```bash
sysir check --no-sorry system.sysir
# ok: @support_platform passed (10/10 active passes exercised, 0 vacuous; profiles=[ai-agents, core])
```

---

## Step 2 — Bind the Implementation to the IR (Optional Top-Down)

In addition to bottom-up extraction via `sysir lift`, you can close the gap top-down from `.sysir` to your implementation in two complementary ways:

### A. Compile-Time Lowering (Generate Code from the Verified AST)
Add `sysir` as a `build-dependency` in your service crate and generate your closed capability enum directly in `build.rs`. Because `build.rs` runs `sysir::verify::verify_module` first, **the Rust binary refuses to compile if `system.sysir` violates any invariant**:

```rust
// build.rs
use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=../system.sysir");
    let src = fs::read_to_string("../system.sysir").expect("read system.sysir");
    let module = sysir::parser::parse_module(&src).expect("valid SysIR syntax");
    let report = sysir::verify::verify_module_with_coverage(&module);
    assert!(report.errors().is_empty(), "SysIR verification failed:\n{:#?}", report.errors());
    assert!(report.sorrys.is_empty(), "SysIR has open sorry debt:\n{:#?}", report.sorrys);

    // Lower `cap.closed_set @admin_ops` into a closed Rust enum
    let mut variants = Vec::new();
    collect_closed_set(&module.ops, "admin_ops", &mut variants);

    let mut code = String::from("#[derive(Debug, Clone, Copy, PartialEq, Eq)]\npub enum AdminOp {\n");
    for v in variants {
        code.push_str(&format!("    {},\n", to_pascal(&v)));
    }
    code.push_str("}\n");

    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("admin_ops.rs");
    fs::write(out, code).unwrap();
}
```

Now your supervisor daemon literally **cannot** accept an unlisted privileged operation — adding one requires declaring it in `system.sysir` and passing verification.

### B. Runtime Verification (`sysir audit` + Fault Tests)
For properties that depend on live hosts or OS syscalls, pair the IR with runtime checks:
- **Live host/layout audit:** Dump host NICs, disks, accelerators, and layout paths to JSON (see [examples/sample-probe.json](../examples/sample-probe.json) and [examples/sample-layout.json](../examples/sample-layout.json)) and run:
  ```bash
  sysir audit system.sysir --probe live-probe.json --layout live-layout.json
  ```
- **Contract tests:** Keep an integration test for each critical IR promise (e.g., planting a symlink `scratch/jobs/1/escape.txt -> /etc/passwd` to prove `read_artifact` enforces `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS)`).

---

## Step 3 — Catching Breaking Changes in CI

### Add SysIR to GitHub Actions (`.github/workflows/sysir.yml`)

```yaml
name: SysIR Architecture Gate
on: [pull_request, push]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Build sysir
        run: cargo build --release --manifest-path tools/sysir/Cargo.toml

      - name: Verify architecture (no open sorry debt on main)
        run: ./tools/sysir/target/release/sysir check --no-sorry system.sysir

      - name: Transitive change-impact report on PRs
        if: github.event_name == 'pull_request'
        run: |
          git show "origin/${GITHUB_BASE_REF}:system.sysir" > /tmp/base.sysir
          ./tools/sysir/target/release/sysir impact /tmp/base.sysir system.sysir
```

### What Happens When a Future PR Breaks the Design

#### Scenario A — A developer adds a "quick debug webhook" to `@support_bot`
A PR adds `!eff.net_egress` to `@support_bot`'s `caps` inside `@prod_vpc { egress = none }`:

```mlir
    work.agent @support_bot {
      trust = untrusted,
      tools = %toolset,
      caps = [!cap.ticket_read, !eff.net_egress],
      forbids = [!eff.shell, !eff.root_op]
    }
```

CI immediately rejects the PR with exact spans and remediation hints:

```text
error[E010] (egress-region-seal): work.agent emits or grants !eff.net_egress inside an egress-sealed region
  --> system.sysir:64:7
   |
64 |       caps = [!cap.ticket_read, !eff.net_egress],
   |       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
   = help: route external traffic strictly through an explicit cap.airlock outside the sealed region
error[E022] (runtime-enforcement-safety): work.agent emits or grants !eff.net_egress, which is forbidden by cap.enforce on enclosing region
failed: @support_platform emitted 2 verification error(s)
```

#### Scenario B — A developer edits a shared fleet or tool provider
A PR changes `tool.provider @workspace_rpc` or removes a node from `hw.fleet @k8s_pool`. Even if the edit compiles cleanly, `sysir impact` prints the full transitive blast radius right in the PR log:

```text
=== SysIR Change Impact: /tmp/base.sysir -> system.sysir ===
  ~ tool.provider @workspace_rpc [in root/cap.region @prod_vpc]

Downstream consumers to review:
  @workspace_rpc / %workspace_rpc -> %toolset tool.hoist @agent_menu, tool.def @read_artifact, work.agent @support_bot
```

#### Scenario C — Incremental migration with `sorry`
Suppose you need to merge a new path-taking tool `@read_logs` before `openat2` sandboxing lands in next sprint's ticket `SEC-412`:

```mlir
    tool.def @read_logs {
      provider = @workspace_rpc,
      access = read_only,
      error_contract = actionable_hint,
      accepts_path = true,
      path_allowlist = ["scratch:logs/<id>"],
      blocks_restricted = true,
      sorry = { code = "E016", reason = "openat2 guard in progress", ticket = "SEC-412" }
    }
```

- **Dev branch CI (`sysir check system.sysir`)** exits `0` while printing `sorry[E016] ... [fix: SEC-412]` — *new* unmarked breaks still fail hard.
- **Release gate CI (`sysir check --no-sorry system.sysir`)** blocks production release until `SEC-412` is resolved.
- Once `kernel_openat2_no_symlinks = true` lands, if the developer forgets to delete the `sorry`, `sysir check` emits `warning[E016] (sorry-stale): unused sorry on tool.def @read_logs — invariant now passes cleanly; remove this sorry`.
- `sysir impact` logs `[CLOSED] sorry[E016] on tool.def @read_logs [via SEC-412]`.

---

## Step 4 — Upgrading a Legacy Application (The Ratchet Workflow)

When modernizing an old Java, Scala, Clojure, or infrastructure-heavy application, you rarely start clean. SysIR supports a 3-step ratchet so you can adopt it on Day 1 without blocking merges:

```bash
# Day 1: lift the legacy repo and stamp honest sorry debt onto every existing violation
sysir lift /path/to/legacy-app \
  | sysir baseline --rules examples/jvm-legacy-rules.sysir --reason "legacy baseline" - \
  > legacy.sysir

# Day 2..N (CI): re-lift the live repo while preserving human sorry tickets from legacy.sysir
# Any NEW unmarked break fails immediately; fixed ops emit `warning[sorry-stale]`
sysir sync legacy.sysir /path/to/legacy-app \
  | sysir check --rules examples/jvm-legacy-rules.sysir -
sysir impact --no-new-debt --rules examples/jvm-legacy-rules.sysir origin-legacy.sysir legacy.sysir

# Cutover: once all sorrys are burned down to 0, lock the gate
sysir check --no-sorry --rules examples/jvm-legacy-rules.sysir legacy.sysir
```
