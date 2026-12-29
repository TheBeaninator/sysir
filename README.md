# SysIR

A typed, multi-dialect SSA intermediate representation, static verifier, and migration-debt tracker (`sysir`) for complex systems and compute infrastructure.

Zero external Rust dependencies (`std`-only) — compiles offline in under a second on any host.

---

## 20-Second Example

Terraform and OPA happily apply flat resource configs that hide cross-layer contradictions. SysIR catches them at compile time — and lets you track known legacy breaks honestly with Lean-style `sorry`:

```mlir
module @prod_platform { profiles = ["core", "ai-agents"] } {
  cap.region @prod_vpc { egress = none } {
    %nodes = hw.fleet @k8s_pool { members = [@N1] }
    %cache = tier.placement @hot_index { protected = false } : !tier.placement<unprotected>

    // Bug 1 (E009): maintenance hold released while cache displacement debt is unconsumed
    %hold = ctrl.window_open @failover { nodes = [@N1] } : !lin<!ctrl.hold>
    %debt = tier.displace(%hold, %cache) : !lin<!tier.restore_debt>
    ctrl.window_release(%hold)

    // Bug 2 (E010): agent inside egress=none VPC is granted outbound network capability
    work.agent @support_bot {
      trust = untrusted,
      caps = [!eff.net_egress],
      forbids = [!eff.shell]
    }

    // Bug 3 (E016): path tool lacks symlink-escape guard — tracked as honest migration debt
    tool.def @read_artifact {
      access = read_only, error_contract = actionable_hint,
      accepts_path = true, path_allowlist = ["scratch:jobs/<id>"],
      blocks_restricted = true,
      sorry = { code = "E016", reason = "migrating to openat2", ticket = "SEC-412" }
    }
  }
}
```

Running `sysir check`:
```text
error[E009] (linear-window-debt): ctrl.window_release called while restore debt '%debt' is still unconsumed
error[E010] (egress-region-seal): work.agent emits or grants !eff.net_egress inside an egress-sealed region
sorry[E016] (tool-sandbox-path-guard): tool.def @read_artifact ... requires kernel_openat2_no_symlinks = true
  = help: sorry: migrating to openat2 [fix: SEC-412]
```

Once fixed, `sysir check --no-sorry` enforces zero remaining debt in CI, and `sysir impact old.sysir new.sysir` traces every transitively affected downstream component plus every `sorry` closed (`Migration debt (sorry): 1 -> 0`).

---

## Why SysIR? (And Why Not Just Terraform / Nix / OPA?)

Terraform, Nix, and Ansible are **provisioners and package builders** — they describe *what resources to create* and *in what order*. They do not have a type system for **dataflow, linear resource ownership, or cross-layer effects**.

Bolting policy linters (like OPA/Conftest) onto JSON plan output still only inspects flat resource dicts — it gives you:
- **no SSA def-use taint propagation** (tracking cold/untrusted data through aliases),
- **no linear resource checking** across nested scopes (`!lin<!ctrl.hold>`, `!lin<!tier.restore_debt>`),
- **no transitive symbol/fleet blast-radius graph** (`sysir impact`), and
- **no op-scoped migration debt (`sorry`)** with stale-debt warnings when fixes land.

**SysIR sits in front of provisioners, not in place of them.** Think of Terraform/Nix/Kubernetes/systemd as lowering backends; SysIR is the typed IR that proves cross-layer architectural consistency (SSA taint, linear holds/debts, region effect sealing, closed capability sets, transitive impact) *before* anything deploys, and pairs with `build.rs` codegen, contract tests, and live `audit` to bind runtime truth.

SysIR separates its **general compiler core** (`core` profile + SSA/linear/effect/impact/`sorry` engine + user-defined `policy.rule` checks) from **built-in domain profile packs** (`storage-net`, `hpc-rdma`, `ops-resilience`, `ai-agents`).

---

## Usage

```bash
# Experimental heuristic bootstrapper: lift systemd, NFS exports, Terraform HCL, Compose, K8s hostPath, Rust, and JVM (Java/Scala/Clojure)
cargo run -- lift examples/sample-repo | cargo run -- check --rules examples/org-rules.sysir -

# Legacy app upgrade ratchet: stamp Day-1 sorry baseline, then sync live repo preserving sorry tickets
cargo run -- lift examples/sample-repo | cargo run -- baseline --rules examples/org-rules.sysir - > /tmp/legacy.sysir
cargo run -- sync /tmp/legacy.sysir examples/sample-repo | cargo run -- check --rules examples/org-rules.sysir -
cargo run -- impact --no-new-debt examples/cluster-v1-legacy.sysir examples/cluster-v2-clean.sysir

# Self-hosting check on SysIR itself (and `.sysirignore`-aware self-lift)
cargo run -- check --no-sorry sysir.sysir
cargo run -- lift . | cargo run -- check -

# GitHub Code Scanning SARIF or structured JSON output
cargo run -- check --format=sarif examples/cluster-v1-legacy.sysir
cargo run -- check --format=json examples/cloud-agent-platform.sysir

# Export topology & SSA dependency graph (Mermaid or Graphviz DOT)
cargo run -- graph --format=mermaid examples/cloud-agent-platform.sysir
cargo run -- graph --format=dot examples/cluster-v2-clean.sysir

# Cloud VPC + AI agent platform (profiles = [core, ai-agents], 10/10 passes exercised)
cargo run -- check --no-sorry examples/cloud-agent-platform.sysir

# Full bare-metal cluster (all 5 profiles, 23/23 passes exercised)
cargo run -- check --no-sorry examples/cluster-v2-clean.sysir

# Compare legacy -> target: structural diff, transitive consumers, and sorry closure ledger
cargo run -- impact examples/cluster-v1-legacy.sysir examples/cluster-v2-clean.sysir

# Reconcile a verified spec against live hardware probe and storage layout JSON
cargo run -- audit examples/cluster-v2-clean.sysir \
  --probe examples/sample-probe.json \
  --layout examples/sample-layout.json

# Canonical SSA pretty-printer and pass catalogue
cargo run -- fmt examples/cloud-agent-platform.sysir
cargo run -- passes
```

---

## Profiles & Dialects

Modules opt into only the verification profiles they need via `profiles = [...]` (`core` is always active; vacuous-pass coverage is reported strictly against active profiles):

| Profile | Passes | What It Checks |
|---|---|---|
| **`core`** *(always on)* | `E000`, `E009`, `E010`, `E011`, `E014`, `E018`, `E022` | Strict SSA dominance & closed op schema, recursive linear holds/debts, egress-sealed regions, capability isolation, raw mount bans, phantom-node checks, mechanism-agnostic `cap.enforce` with `anti_lockout` + `rollback` |
| **`storage-net`** | `E001`–`E005`, `E007`, `E019` | Cold-storage taint & sync I/O bans, state-tier bulk isolation & reserved blocks (`-m 0`), removable-disk soft deps, unique NFS `fsid`, NFS-inode-safe publish |
| **`hpc-rdma`** | `E006`, `E008`, `E015`, `E023` | NFSv3 pinning on RDMA fabrics, active-RDMA NIC-mutation lock, exclusive/shared placement & lease-pool quorum, scheduled swap-window restore contracts |
| **`ops-resilience`** | `E012`, `E013` | Bounded retry escalation, fresh-probe alert closure, evidence-gated quarantine with planned-announcement checks |
| **`ai-agents`** | `E016`, `E017`, `E020`, `E021` | `openat2` no-symlinks path-sandbox guards, cross-family review exclusion on thread metadata, single-source `tool.def` / `tool.hoist`, sampler-level filtering, bounded refusal breakers |

See [docs/TUTORIAL.md](docs/TUTORIAL.md) for a step-by-step walkthrough (design first → `build.rs` lowering → catching breaking changes in GitHub Actions CI), and [docs/RFC-0001.md](docs/RFC-0001.md) for the grammar and dialect reference.

## Testing & Public Corpus

```bash
# Offline unit + integration tests (12 tests, zero external crates)
cargo test

# Live smoke test against 14 real public GitHub repos (Rust, systemd, Terraform, Compose, K8s, Java, Scala, Clojure)
./scripts/run-corpus.sh
```

The public corpus ([corpus/repos.tsv](corpus/repos.tsv)) verifies that `sysir lift` + `sysir baseline` produce zero `E000` errors across clean production repos (`ripgrep`, `caddyserver/dist`, `uptime-kuma`, `GoogleCloudPlatform/microservices-demo`, `spring-petclinic`, `scalatra`, `ring`) while catching real policy findings and stamping passing Day-1 baselines on `bridgecrewio/terragoat` (`ORG003`), `containrrr/watchtower` (`ORG002`), `madhuakula/kubernetes-goat` (`ORG002`), `WebGoat/WebGoat` (`JVM001,JVM002`), `junit-team/junit4` (`JVM002`), `twitter/finagle` (`JVM002`), and `technomancy/leiningen` (`JVM001,JVM002`).
