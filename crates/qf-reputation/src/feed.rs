use qf_core::crypto::{sha256_hex, verify_ed25519_hex, SigningKeyMaterial};
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

const REPUTATION_KEY_SEED: [u8; 32] = [
    0x71, 0x66, 0x2d, 0x72, 0x65, 0x70, 0x75, 0x74, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2d, 0x69,
    0x6e, 0x65, 0x72, 0x74, 0x2d, 0x66, 0x65, 0x65, 0x64, 0x2d, 0x76, 0x31, 0x2d, 0x30, 0x30,
    0x30, 0x31,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    MaliciousAdRedirect,
    DeceptiveDownloadTrap,
    HomoglyphPhishingFixture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationEntry {
    pub host: String,
    pub category: ThreatCategory,
    pub list_entry_id: String,
    pub severity: u8,
    pub description: String,
    pub is_inert_test_fixture: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationFeedV1 {
    pub schema_version: u32,
    pub feed_id: String,
    pub version: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub entries: Vec<ReputationEntry>,
    pub entries_sha256: String,
    pub signer_public_key_hex: String,
    pub signature_ed25519: String,
}

impl ReputationFeedV1 {
    pub fn verify(&self, now_unix: u64) -> QfResult<()> {
        if self.schema_version != 1 {
            return Err(QfError::config_version(1, self.schema_version));
        }
        if now_unix > self.expires_at_unix {
            return Err(QfError::list_expired(format!(
                "reputation feed '{}' expired at {}",
                self.feed_id, self.expires_at_unix
            )));
        }
        let entries_bytes = serde_json::to_vec(&self.entries)
            .map_err(|e| QfError::signature_invalid(format!("serialize entries: {e}")))?;
        let actual_sha = sha256_hex(&entries_bytes);
        if actual_sha != self.entries_sha256 {
            return Err(QfError::signature_invalid(
                "reputation feed SHA-256 mismatch",
            ));
        }
        let payload = format!(
            "QF-REP-V1|{}|{}|{}|{}|{}",
            self.feed_id, self.version, self.issued_at_unix, self.expires_at_unix, self.entries_sha256
        );
        verify_ed25519_hex(
            &self.signer_public_key_hex,
            payload.as_bytes(),
            &self.signature_ed25519,
        )
    }
}

/// Generates the built-in signed inert reputation feed for controlled lab fixtures only.
pub fn default_inert_reputation_feed() -> QfResult<ReputationFeedV1> {
    let key = SigningKeyMaterial::from_seed_bytes(&REPUTATION_KEY_SEED)?;
    let entries = vec![
        ReputationEntry {
            host: "malvertising-sim.qf.test".to_string(),
            category: ThreatCategory::MaliciousAdRedirect,
            list_entry_id: "qf-rep:malvertising-01".to_string(),
            severity: 9,
            description: "Synthetic malicious ad redirect fixture (inert local test host)".to_string(),
            is_inert_test_fixture: true,
        },
        ReputationEntry {
            host: "deceptive-redirect.qf.test".to_string(),
            category: ThreatCategory::DeceptiveDownloadTrap,
            list_entry_id: "qf-rep:trap-02".to_string(),
            severity: 8,
            description: "Synthetic deceptive redirect trap fixture (inert local test host)".to_string(),
            is_inert_test_fixture: true,
        },
        ReputationEntry {
            host: "xn--mnchen-3ya.malvert.qf.test".to_string(),
            category: ThreatCategory::HomoglyphPhishingFixture,
            list_entry_id: "qf-rep:homoglyph-03".to_string(),
            severity: 7,
            description: "Synthetic IDNA homoglyph redirect fixture (inert local test host)".to_string(),
            is_inert_test_fixture: true,
        },
    ];

    let entries_bytes = serde_json::to_vec(&entries)
        .map_err(|e| QfError::signature_invalid(format!("serialize entries: {e}")))?;
    let entries_sha256 = sha256_hex(&entries_bytes);
    let issued_at_unix = 1_765_000_000;
    let expires_at_unix = 2_000_000_000;
    let payload = format!(
        "QF-REP-V1|qf-inert-reputation|2026.12.14.1|{issued_at_unix}|{expires_at_unix}|{entries_sha256}"
    );
    let signature_ed25519 = key.sign_hex(payload.as_bytes())?;

    Ok(ReputationFeedV1 {
        schema_version: 1,
        feed_id: "qf-inert-reputation".to_string(),
        version: "2026.12.14.1".to_string(),
        issued_at_unix,
        expires_at_unix,
        entries,
        entries_sha256,
        signer_public_key_hex: key.public_key_hex().to_string(),
        signature_ed25519,
    })
}
