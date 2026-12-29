use std::collections::BTreeMap;
use std::path::Path;

use crate::ast::*;
use crate::lift;
use crate::span::Span;

/// Result of reconciling a committed baseline `.sysir` (with human-curated `sorry` tickets)
/// against a freshly lifted repository.
pub struct SyncReport {
    pub merged: Module,
    pub preserved: Vec<(String, String)>, // (op_label, code)
    pub closed: Vec<(String, String)>,    // (op_label, code)
}

/// Lift `repo_dir` (respecting `.sysirignore` and `excludes`) and preserve matching op-scoped
/// `sorry` attributes from `baseline` onto the freshly lifted ops.
///
/// - Existing `sorry` tickets/reasons on ops that still exist are preserved verbatim.
/// - Ops/errors that disappeared from the repo are reported as `closed` (burn-down!).
/// - New ops or new error codes introduced in the repo have NO `sorry`, so `sysir check`
///   immediately flags them as hard errors.
pub fn sync_baseline_with_repo(
    baseline: &Module,
    repo_dir: &Path,
    excludes: &[String],
) -> Result<SyncReport, String> {
    let mut lifted = lift::lift_directory_with_excludes(repo_dir, excludes)?;

    // Index every op's `sorry` attribute from baseline by `(dialect, name, symbol)`
    let mut base_sorrys: BTreeMap<(String, String, Option<String>), AttrValue> = BTreeMap::new();
    collect_op_sorrys(&baseline.ops, &mut base_sorrys);

    let mut preserved = Vec::new();
    let mut matched_keys = std::collections::BTreeSet::new();

    apply_sorrys(&mut lifted.ops, &base_sorrys, &mut matched_keys, &mut preserved);

    let mut closed = Vec::new();
    for (key, val) in &base_sorrys {
        if !matched_keys.contains(key) {
            let label = format_key(key);
            for code in extract_sorry_codes(val) {
                closed.push((label.clone(), code));
            }
        }
    }

    Ok(SyncReport {
        merged: lifted,
        preserved,
        closed,
    })
}

fn collect_op_sorrys(ops: &[Op], out: &mut BTreeMap<(String, String, Option<String>), AttrValue>) {
    for op in ops {
        if let Some(val) = op.attr("sorry") {
            let key = (op.dialect.clone(), op.name.clone(), op.symbol.clone());
            out.insert(key, val.clone());
        }
        if !op.region.is_empty() {
            collect_op_sorrys(&op.region, out);
        }
    }
}

fn apply_sorrys(
    ops: &mut [Op],
    base_sorrys: &BTreeMap<(String, String, Option<String>), AttrValue>,
    matched_keys: &mut std::collections::BTreeSet<(String, String, Option<String>)>,
    preserved: &mut Vec<(String, String)>,
) {
    for op in ops.iter_mut() {
        let key = (op.dialect.clone(), op.name.clone(), op.symbol.clone());
        if let Some(val) = base_sorrys.get(&key) {
            matched_keys.insert(key.clone());
            let label = format_key(&key);
            for code in extract_sorry_codes(val) {
                preserved.push((label.clone(), code));
            }
            if let Some(existing) = op.attrs.iter_mut().find(|a| a.key == "sorry") {
                existing.value = val.clone();
            } else {
                op.attrs.push(Attr {
                    key: "sorry".into(),
                    value: val.clone(),
                    span: Span::default(),
                });
            }
        }
        if !op.region.is_empty() {
            apply_sorrys(&mut op.region, base_sorrys, matched_keys, preserved);
        }
    }
}

fn format_key(key: &(String, String, Option<String>)) -> String {
    match &key.2 {
        Some(s) => format!("{}.{} @{}", key.0, key.1, s),
        None => format!("{}.{}", key.0, key.1),
    }
}

fn extract_sorry_codes(val: &AttrValue) -> Vec<String> {
    let mut codes = Vec::new();
    match val {
        AttrValue::Map(attrs) => {
            if let Some(c) = attrs
                .iter()
                .find(|a| a.key == "code")
                .and_then(|a| a.value.as_str())
            {
                codes.push(c.to_string());
            }
        }
        AttrValue::List(items) => {
            for item in items {
                codes.extend(extract_sorry_codes(item));
            }
        }
        _ => {}
    }
    codes
}
