use crate::manifest::SignedListPackage;
use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Metadata describing an archived revision snapshot retained on disk or in ledger history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotGeneration {
    pub revision: u64,
    pub created_at_unix: u64,
    pub bundle_digest_sha256: String,
    pub byte_size: usize,
    pub pinned_baseline: bool,
}

/// Retention & compaction summary showing preserved generations (active + LKG + pinned + recent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionPlan {
    pub active_revision: u64,
    pub lkg_revision: u64,
    pub retained_revisions: Vec<u64>,
    pub pruned_revisions: Vec<u64>,
    pub bytes_reclaimed: usize,
    pub bytes_retained: usize,
}

/// Deduplicated, sorted canonical snapshot pack across multiple signed list packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactedBundleDigest {
    pub list_versions: BTreeMap<String, String>,
    pub merged_sha256: String,
    pub unique_non_comment_lines: usize,
    pub duplicate_lines_collapsed: usize,
}

/// Computes a conservative snapshot retention plan guaranteeing that:
/// 1. `active_revision` is NEVER pruned,
/// 2. `lkg_revision` (last-known-good rollback target) is NEVER pruned,
/// 3. Any generation marked `pinned_baseline = true` is NEVER pruned,
/// 4. Up to `keep_recent_extra` newest remaining snapshots stay retained for rollback history.
pub fn plan_snapshot_compaction(
    generations: &[SnapshotGeneration],
    active_revision: u64,
    lkg_revision: u64,
    keep_recent_extra: usize,
) -> CompactionPlan {
    let mut protected = BTreeSet::new();
    protected.insert(active_revision);
    protected.insert(lkg_revision);

    let mut optional: Vec<&SnapshotGeneration> = Vec::new();
    for snap in generations {
        if snap.pinned_baseline || snap.revision == active_revision || snap.revision == lkg_revision
        {
            protected.insert(snap.revision);
        } else {
            optional.push(snap);
        }
    }

    optional.sort_by(|a, b| b.revision.cmp(&a.revision));
    for snap in optional.into_iter().take(keep_recent_extra) {
        protected.insert(snap.revision);
    }

    let mut retained_revisions = Vec::new();
    let mut pruned_revisions = Vec::new();
    let mut bytes_reclaimed = 0usize;
    let mut bytes_retained = 0usize;

    let mut ordered: Vec<&SnapshotGeneration> = generations.iter().collect();
    ordered.sort_by_key(|g| g.revision);

    for snap in ordered {
        if protected.contains(&snap.revision) {
            retained_revisions.push(snap.revision);
            bytes_retained = bytes_retained.saturating_add(snap.byte_size);
        } else {
            pruned_revisions.push(snap.revision);
            bytes_reclaimed = bytes_reclaimed.saturating_add(snap.byte_size);
        }
    }

    CompactionPlan {
        active_revision,
        lkg_revision,
        retained_revisions,
        pruned_revisions,
        bytes_reclaimed,
        bytes_retained,
    }
}

/// Measures cross-list line deduplication density without altering signed source blobs on disk.
pub fn compact_rule_inventory(packages: &[&SignedListPackage]) -> QfResult<CompactedBundleDigest> {
    if packages.is_empty() {
        return Err(QfError::config_invalid(
            "cannot compact empty list package set",
        ));
    }

    let mut list_versions = BTreeMap::new();
    let mut seen_rules = BTreeSet::new();
    let mut duplicate_lines_collapsed = 0usize;

    let mut ordered: Vec<&SignedListPackage> = packages.to_vec();
    ordered.sort_by(|a, b| a.manifest.list_id.cmp(&b.manifest.list_id));

    for pkg in ordered {
        list_versions.insert(pkg.manifest.list_id.clone(), pkg.manifest.version.clone());
        for line in pkg.raw_text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('!') || t.starts_with('#') || t.starts_with('[') {
                continue;
            }
            if !seen_rules.insert(t.to_string()) {
                duplicate_lines_collapsed += 1;
            }
        }
    }

    let mut canonical_blob = String::new();
    for rule in &seen_rules {
        canonical_blob.push_str(rule);
        canonical_blob.push('\n');
    }

    Ok(CompactedBundleDigest {
        list_versions,
        merged_sha256: sha256_hex(canonical_blob.as_bytes()),
        unique_non_comment_lines: seen_rules.len(),
        duplicate_lines_collapsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::default_builtin_lists;

    #[test]
    fn preserves_active_lkg_and_pinned_revisions_during_compaction() {
        let gens = vec![
            SnapshotGeneration {
                revision: 1,
                created_at_unix: 100,
                bundle_digest_sha256: "h1".into(),
                byte_size: 1000,
                pinned_baseline: true,
            },
            SnapshotGeneration {
                revision: 2,
                created_at_unix: 200,
                bundle_digest_sha256: "h2".into(),
                byte_size: 1000,
                pinned_baseline: false,
            },
            SnapshotGeneration {
                revision: 3,
                created_at_unix: 300,
                bundle_digest_sha256: "h3".into(),
                byte_size: 1000,
                pinned_baseline: false,
            },
            SnapshotGeneration {
                revision: 4,
                created_at_unix: 400,
                bundle_digest_sha256: "h4".into(),
                byte_size: 1000,
                pinned_baseline: false,
            },
            SnapshotGeneration {
                revision: 5,
                created_at_unix: 500,
                bundle_digest_sha256: "h5".into(),
                byte_size: 1000,
                pinned_baseline: false,
            },
        ];

        let plan = plan_snapshot_compaction(&gens, 5, 3, 1);
        assert_eq!(plan.retained_revisions, vec![1, 3, 4, 5]);
        assert_eq!(plan.pruned_revisions, vec![2]);
        assert_eq!(plan.bytes_reclaimed, 1000);
        assert_eq!(plan.bytes_retained, 4000);
    }

    #[test]
    fn compacts_builtin_inventory_deterministically() {
        let builtin = default_builtin_lists().expect("builtin");
        let refs: Vec<&_> = builtin.packages.iter().collect();
        let d1 = compact_rule_inventory(&refs).expect("compact1");
        let mut reversed = refs;
        reversed.reverse();
        let d2 = compact_rule_inventory(&reversed).expect("compact2");
        assert_eq!(d1.merged_sha256, d2.merged_sha256);
        assert!(d1.unique_non_comment_lines > 0);
    }
}
