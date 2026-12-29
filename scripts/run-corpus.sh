#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS_FILE="${1:-$ROOT_DIR/corpus/repos.tsv}"
ORG_RULES="$ROOT_DIR/examples/org-rules.sysir"
JVM_RULES="$ROOT_DIR/examples/jvm-legacy-rules.sysir"
SYSIR_BIN="${SYSIR_BIN:-$ROOT_DIR/target/release/sysir}"

if [[ ! -x "$SYSIR_BIN" ]]; then
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sysir-corpus.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

failures=0
summary_md="| Repo | Lifted Ops | Findings | Baseline | Expected | Status |\n|---|---:|---|---:|---|---|\n"

echo "Running SysIR public corpus suite ($CORPUS_FILE)..."
printf "%-18s %-6s %-22s %-10s %-16s %s\n" "REPO" "OPS" "FINDINGS" "BASELINE" "EXPECTED" "STATUS"
printf "%-18s %-6s %-22s %-10s %-16s %s\n" "----" "---" "--------" "--------" "--------" "------"

while IFS=$'\t' read -r name url expected; do
  [[ -z "$name" || "$name" == \#* ]] && continue

  dest="$TMP_DIR/$name"
  lifted="$TMP_DIR/$name.sysir"
  baselined="$TMP_DIR/$name.baseline.sysir"
  sarif="$TMP_DIR/$name.sarif"

  if ! git clone --depth 1 --quiet "$url" "$dest"; then
    printf "%-18s %-6s %-22s %-10s %-16s %s\n" "$name" "-" "clone-failed" "-" "$expected" "FAIL"
    summary_md+="| \`$name\` | - | clone-failed | - | \`$expected\` | FAIL |\n"
    failures=$((failures + 1))
    continue
  fi

  if ! "$SYSIR_BIN" lift "$dest" > "$lifted"; then
    printf "%-18s %-6s %-22s %-10s %-16s %s\n" "$name" "-" "lift-failed" "-" "$expected" "FAIL"
    summary_md+="| \`$name\` | - | lift-failed | - | \`$expected\` | FAIL |\n"
    failures=$((failures + 1))
    continue
  fi

  op_count="$(grep -c '^  [^}]' "$lifted" || true)"

  set +e
  "$SYSIR_BIN" check --rules "$ORG_RULES" --rules "$JVM_RULES" --format=sarif "$lifted" > "$sarif"
  chk_exit=$?
  set -e

  codes="$(grep '"ruleId":' "$sarif" | sed -E 's/.*"ruleId": "([^"]+)".*/\1/' | sort -u | paste -sd, - || true)"
  [[ -z "$codes" ]] && codes="none"

  # Prove Day-1 baseline ratchet: stamp sorry debt and verify 0 unsuppressed errors remain
  baseline_note="0 sorry"
  status="PASS"
  if ! grep -q '"version": "2.1.0"' "$sarif" || echo "$codes" | grep -qw "E000"; then
    status="FAIL(E000/SARIF)"
  elif [[ "$expected" == "clean" ]]; then
    if [[ "$chk_exit" -ne 0 ]]; then
      status="FAIL(unexpected:$codes)"
    fi
  else
    IFS=',' read -ra exp_list <<< "$expected"
    for code in "${exp_list[@]}"; do
      if ! echo ",$codes," | grep -q ",$code,"; then
        status="FAIL(missing:$code)"
        break
      fi
    done
    if [[ "$status" == "PASS" ]]; then
      "$SYSIR_BIN" baseline --rules "$ORG_RULES" --rules "$JVM_RULES" --reason "$name legacy baseline" "$lifted" > "$baselined" 2>/dev/null
      if "$SYSIR_BIN" check --rules "$ORG_RULES" --rules "$JVM_RULES" "$baselined" > /dev/null 2>&1; then
        sorry_n="$(grep -o 'code = "' "$baselined" | wc -l | tr -d ' ')"
        baseline_note="${sorry_n} sorry"
      else
        status="FAIL(baseline-check)"
      fi
    fi
  fi

  if [[ "$status" != "PASS" ]]; then
    failures=$((failures + 1))
  fi

  printf "%-18s %-6s %-22s %-10s %-16s %s\n" "$name" "$op_count" "$codes" "$baseline_note" "$expected" "$status"
  summary_md+="| \`$name\` | $op_count | \`$codes\` | $baseline_note | \`$expected\` | $status |\n"
done < "$CORPUS_FILE"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### SysIR Public Corpus Results"
    echo ""
    printf "%b" "$summary_md"
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [[ "$failures" -gt 0 ]]; then
  echo "Corpus suite failed: $failures repo(s) did not match expectations." >&2
  exit 1
fi
echo "Corpus suite passed: all repos lifted cleanly with 0 E000 errors, expected findings, and passing Day-1 baselines."
