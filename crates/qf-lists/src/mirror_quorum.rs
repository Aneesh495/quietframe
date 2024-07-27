use crate::manifest::{SignedListPackage, TrustAnchor};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Single signed attestation submitted by one mirror operator for a candidate list version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorObservation {
    pub mirror_id: String,
    pub package: SignedListPackage,
}

/// Quorum verification summary showing mirror agreement on exact `(version, content_sha256)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorQuorumVerdict {
    pub list_id: String,
    pub required_quorum: usize,
    pub total_observations: usize,
    pub agreeing_mirrors: Vec<String>,
    pub dissenting_mirrors: Vec<String>,
    pub agreed_version: Option<String>,
    pub agreed_sha256: Option<String>,
    pub quorum_reached: bool,
}

/// Evaluates candidate packages fetched from independent mirrors against `anchors`,
/// requiring at least `required_quorum` distinct valid mirror signers to agree on the exact
/// same `(list_id, version, content_sha256)` tuple before accepting an update.
pub fn verify_mirror_quorum(
    observations: &[MirrorObservation],
    anchors: &[TrustAnchor],
    required_quorum: usize,
    now_unix: u64,
) -> QfResult<(MirrorQuorumVerdict, Option<SignedListPackage>)> {
    if required_quorum == 0 {
        return Err(QfError::config_invalid("mirror required_quorum must be >= 1"));
    }
    if observations.is_empty() {
        return Err(QfError::verification_failed(
            "cannot evaluate mirror quorum with zero observations",
        ));
    }

    let expected_list_id = observations[0].package.manifest.list_id.clone();
    let mut seen_mirrors = BTreeSet::new();
    let mut buckets: BTreeMap<(String, String), Vec<(String, SignedListPackage)>> = BTreeMap::new();
    let mut rejected_mirrors = Vec::new();

    for obs in observations {
        if obs.package.manifest.list_id != expected_list_id {
            rejected_mirrors.push(format!("{}(wrong_list_id)", obs.mirror_id));
            continue;
        }
        if !seen_mirrors.insert(obs.mirror_id.clone()) {
            rejected_mirrors.push(format!("{}(duplicate_mirror)", obs.mirror_id));
            continue;
        }
        if obs.package.verify(anchors, now_unix).is_err() {
            rejected_mirrors.push(format!("{}(invalid_sig_or_expired)", obs.mirror_id));
            continue;
        }
        let key = (
            obs.package.manifest.version.clone(),
            obs.package.manifest.content_sha256.clone(),
        );
        buckets
            .entry(key)
            .or_default()
            .push((obs.mirror_id.clone(), obs.package.clone()));
    }

    let winning = buckets
        .into_iter()
        .max_by_key(|(_, list)| list.len());

    match winning {
        Some(((ver, sha), winners)) if winners.len() >= required_quorum => {
            let winner_ids: Vec<String> = winners.iter().map(|(id, _)| id.clone()).collect();
            let winner_set: BTreeSet<&str> = winner_ids.iter().map(String::as_str).collect();
            let mut dissenters = rejected_mirrors;
            for obs in observations {
                if !winner_set.contains(obs.mirror_id.as_str())
                    && !dissenters.iter().any(|d| d.starts_with(&obs.mirror_id))
                {
                    dissenters.push(format!("{}(digest_mismatch)", obs.mirror_id));
                }
            }
            let chosen_pkg = winners[0].1.clone();
            Ok((
                MirrorQuorumVerdict {
                    list_id: expected_list_id,
                    required_quorum,
                    total_observations: observations.len(),
                    agreeing_mirrors: winner_ids,
                    dissenting_mirrors: dissenters,
                    agreed_version: Some(ver),
                    agreed_sha256: Some(sha),
                    quorum_reached: true,
                },
                Some(chosen_pkg),
            ))
        }
        Some((_, losers)) => {
            let winner_ids: Vec<String> = losers.iter().map(|(id, _)| id.clone()).collect();
            Ok((
                MirrorQuorumVerdict {
                    list_id: expected_list_id,
                    required_quorum,
                    total_observations: observations.len(),
                    agreeing_mirrors: winner_ids,
                    dissenting_mirrors: rejected_mirrors,
                    agreed_version: None,
                    agreed_sha256: None,
                    quorum_reached: false,
                },
                None,
            ))
        }
        None => Ok((
            MirrorQuorumVerdict {
                list_id: expected_list_id,
                required_quorum,
                total_observations: observations.len(),
                agreeing_mirrors: Vec::new(),
                dissenting_mirrors: rejected_mirrors,
                agreed_version: None,
                agreed_sha256: None,
                quorum_reached: false,
            },
            None,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::{
        signing_key_for_builtin_tests, BUILTIN_ISSUED_UNIX, BUILTIN_KEY_ID,
    };
    use crate::manifest::ListManifestV1;
    use qf_core::PolicyCategory;

    #[test]
    fn accepts_two_of_three_quorum_despite_split_brain_or_tampered_mirror() {
        let key = signing_key_for_builtin_tests().expect("key");
        let anchor = TrustAnchor {
            key_id: BUILTIN_KEY_ID.to_string(),
            public_key_hex: key.public_key_hex().to_string(),
            owner: "Test".to_string(),
        };
        let now = BUILTIN_ISSUED_UNIX + 60;

        let mk = |ver: &str, body: &str| {
            SignedListPackage::create_signed(
                ListManifestV1 {
                    schema_version: 1,
                    list_id: "ads".to_string(),
                    title: "Ads".to_string(),
                    version: ver.to_string(),
                    license: "MIT".to_string(),
                    category: PolicyCategory::Ads,
                    priority_order: 1,
                    issued_at_unix: BUILTIN_ISSUED_UNIX,
                    expires_at_unix: BUILTIN_ISSUED_UNIX + 10_000,
                    content_sha256: String::new(),
                    signer_key_id: BUILTIN_KEY_ID.to_string(),
                    signature_ed25519: String::new(),
                    pinned_baseline: false,
                    rule_count: 1,
                },
                body.to_string(),
                &key,
            )
            .expect("sign")
        };

        let good_pkg = mk("2.0.0", "||ad.qf.test^\n");
        let mut bad_sig_pkg = mk("2.0.0", "||ad.qf.test^\n");
        bad_sig_pkg.raw_text = "||evil.qf.test^\n".to_string(); // breaks SHA-256

        let obs = vec![
            MirrorObservation {
                mirror_id: "mirror-eu".to_string(),
                package: good_pkg.clone(),
            },
            MirrorObservation {
                mirror_id: "mirror-us".to_string(),
                package: good_pkg,
            },
            MirrorObservation {
                mirror_id: "mirror-rogue".to_string(),
                package: bad_sig_pkg,
            },
        ];

        let (verdict, selected) =
            verify_mirror_quorum(&obs, &[anchor.clone()], 2, now).expect("quorum");
        assert!(verdict.quorum_reached);
        assert_eq!(verdict.agreeing_mirrors.len(), 2);
        assert_eq!(verdict.dissenting_mirrors.len(), 1);
        assert!(selected.is_some());

        // Requiring 3-of-3 quorum when rogue mirror disagrees fails cleanly
        let (strict_verdict, strict_sel) =
            verify_mirror_quorum(&obs, &[anchor], 3, now).expect("strict");
        assert!(!strict_verdict.quorum_reached);
        assert!(strict_sel.is_none());
    }
}
