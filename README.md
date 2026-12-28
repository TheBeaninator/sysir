# SysIR

A general, mechanism-agnostic, typed SSA intermediate representation, static verifier, and migration-debt tracker (`sysir`) for complex systems and compute infrastructure.

Zero external Rust dependencies (`std`-only) — compiles offline in under a second on any host.

## Why SysIR? (And Why Not Just Terraform / Nix / OPA?)

Terraform, Nix, and Ansible are **provisioners and package builders** — they describe *what resources to create* and *in what order*. They do not have a type system for **dataflow, linear resource ownership, or cross-layer effects**.

Terraform will happily apply a plan that:
- mounts a cold archive disk and lets a synchronous control-plane lock `stat()` it,
- opens an exclusive hardware maintenance window, displaces cached state, and releases the hold without restoring it,
- mounts NFSv4 over a 100 GbE RoCE rail (silently trunking onto management ethernet),
- exposes a host-side path-reading tool to a sandboxed agent without `openat2(RESOLVE_NO_SYMLINKS)` containment, or
- lets a cache-aware router silently defeat cross-family review by routing back onto a warm author model.

Bolting policy linters (like OPA/Conftest) onto JSON plan output still only inspects flat resource dictionaries — it gives you no SSA def-use taint propagation, no linear resource tracking across nested scopes, no transitive symbol/fleet blast-radius graph, and no scoped debt tracking (`sorry`) for incremental migrations.

**SysIR sits in front of provisioners, not in place of them.** Think of Terraform/Nix/systemd as lowering backends; SysIR is the typed IR that proves cross-layer invariants hold *before* anything is wired or deployed, and reconciles against live hardware *after* it ships.

Key capabilities:
- **Pass 0 (`E000`) + 22 structural verification passes (`E001`–`E022`)** with explicit pass-coverage reporting (no silent vacuous passes).
- **Lean-style op-scoped `sorry` debt tracking:** Describe legacy/imperfect clusters honestly, track open debt per op and invariant code, get `warning[sorry-stale]` when a fix lands, and gate production with `--no-sorry`.
- **Transitive change-impact analysis (`sysir impact`):** Diff two `.sysir` specs by `(region, op, ordinal)`, trace full transitive downstream consumers (including fleet member edits), report closed/new `sorry` debt, and verify the target spec.
- **Live hardware & layout reconciliation (`sysir audit`):** Verify the IR first, then reconcile against live JSON hardware probe and storage layout snapshots.

## Usage

```bash
# Parse and run all 22 verification passes
cargo run -- check examples/cluster-v2-clean.sysir

# Enforce zero open sorry debt (fails on legacy specs)
cargo run -- check --no-sorry examples/cluster-v1-legacy.sysir

# Compare legacy -> target: structural diff, transitive consumers, and sorry closure ledger
cargo run -- impact examples/cluster-v1-legacy.sysir examples/cluster-v2-clean.sysir

# Reconcile a verified spec against live hardware probe and layout JSON
cargo run -- audit examples/cluster-v2-clean.sysir --probe probe.json --layout layout.json

# Canonical SSA pretty-printer
cargo run -- fmt examples/cluster-v2-clean.sysir

# List all built-in verification passes
cargo run -- passes
```

## Dialects

| Dialect | Responsibility |
|---|---|
| `hw` | Nodes, fleets (`single_engine` / `multi_slot`), switches, power relays, thermal authorities, dynamic lease pools |
| `net` | Fabrics, RoCE/PFC/ECN profiles, NFS exports/mounts, RDMA-guarded NIC mutations |
| `tier` | Storage tiers (`cold`, `state`, `stage`, `cache`, `vram`), legal byte-flow edges, linear displacement/restoration |
| `cap` | Air-gap regions, airlocks, closed root-op sets, mechanism-agnostic runtime enforcement (`cap.enforce`) |
| `deploy` | Offline supply, systemd units, NFS-inode-safe publishing, netboot |
| `ctrl` | Engines, daemons, detectors, evidence-gated quarantine, routers, linear holds, scheduled swap windows |
| `work` | Boards, runtimes, agents (`role = operator_voice`), self-closing warnings, cross-family reviews, RPC providers |
| `tool` | Single-source `tool.def` (*describe once, hoist forever*, *errors are instructions*, path-sandbox guards) and `tool.hoist` |

## Verification Passes

See [docs/RFC-0001.md](docs/RFC-0001.md) and `sysir passes` for the full list (`E000` + `E001`–`E022`).

## Testing

```bash
cargo test
```
