#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS_FILE="${1:-$ROOT_DIR/corpus/repos.tsv}"
RULES_FILE="${2:-$ROOT_DIR/examples/org-rules.sysir}"
SYSIR_BIN="${SYSIR_BIN:-$ROOT_DIR/target/release/sysir}"

if [[ ! -x "$SYSIR_BIN" ]]; then
  cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sysir-corpus.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

failures=0
summary_md="| Repo | Lifted Ops | Findings | Expected | Status |\n|---|---:|---|---|---|\n"

echo "Running SysIR public corpus suite ($CORPUS_FILE)..."
printf "%-18s %-10s %-24s %-12s %s\n" "REPO" "OPS" "FINDINGS" "EXPECTED" "STATUS"
printf "%-18s %-10s %-24s %-12s %s\n" "----" "---" "--------" "--------" "------"

while IFS=$'\t' read -r name url expected; do
  [[ -z "$name" || "$name" == \#* ]] && continue

  dest="$TMP_DIR/$name"
  lifted="$TMP_DIR/$name.sysir"
  sarif="$TMP_DIR/$name.sarif"

  if ! git clone --depth 1 --quiet "$url" "$dest"; then
    printf "%-18s %-10s %-24s %-12s %s\n" "$name" "-" "clone-failed" "$expected" "FAIL"
    summary_md+="| \`$name\` | - | clone-failed | \`$expected\` | FAIL |\n"
    failures=$((failures + 1))
    continue
  fi

  if ! "$SYSIR_BIN" lift "$dest" > "$lifted"; then
    printf "%-18s %-10s %-24s %-12s %s\n" "$name" "-" "lift-failed" "$expected" "FAIL"
    summary_md+="| \`$name\` | - | lift-failed | \`$expected\` | FAIL |\n"
    failures=$((failures + 1))
    continue
  fi

  # Count lifted ops (indented lines inside module body)
  op_count="$(grep -c '^  [^}]' "$lifted" || true)"

  set +e
  "$SYSIR_BIN" check --rules "$RULES_FILE" --format=sarif "$lifted" > "$sarif"
  chk_exit=$?
  set -e

  # Extract unique ruleIds emitted in SARIF results
  codes="$(grep '"ruleId":' "$sarif" | sed -E 's/.*"ruleId": "([^"]+)".*/\1/' | sort -u | paste -sd, - || true)"
  [[ -z "$codes" ]] && codes="none"

  status="PASS"
  # Invariant 1: lifted IR must NEVER fail E000 (well-formedness) or produce invalid SARIF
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
  fi

  if [[ "$status" != "PASS" ]]; then
    failures=$((failures + 1))
  fi

  printf "%-18s %-10s %-24s %-12s %s\n" "$name" "$op_count" "$codes" "$expected" "$status"
  summary_md+="| \`$name\` | $op_count | \`$codes\` | \`$expected\` | $status |\n"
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
echo "Corpus suite passed: all repos lifted cleanly with 0 E000 errors and expected findings."
