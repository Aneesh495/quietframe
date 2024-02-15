use crate::error::{QfError, QfResult};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};

/// Computes lowercase hex-encoded SHA-256 digest of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes hexadecimal string into bytes.
pub fn hex_decode(input: &str) -> QfResult<Vec<u8>> {
    let clean = input.trim();
    if clean.len() % 2 != 0 {
        return Err(QfError::signature_invalid("odd length hex string"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().chunks_exact(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> QfResult<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(QfError::signature_invalid("non-hex character")),
    }
}

/// Deterministic Ed25519 key material wrapper using PKCS#8 v2 encoding.
pub struct SigningKeyMaterial {
    pkcs8_bytes: Vec<u8>,
    public_key_hex: String,
}

impl SigningKeyMaterial {
    /// Generates a fresh Ed25519 keypair from OS randomness.
    pub fn generate() -> QfResult<Self> {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| QfError::signature_invalid("failed to generate Ed25519 keypair"))?;
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| QfError::signature_invalid("failed to parse generated PKCS#8"))?;
        Ok(Self {
            pkcs8_bytes: doc.as_ref().to_vec(),
            public_key_hex: hex_encode(kp.public_key().as_ref()),
        })
    }

    /// Deterministically derives an Ed25519 keypair from a 32-byte seed for offline starter baselines.
    pub fn from_seed_bytes(seed: &[u8; 32]) -> QfResult<Self> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| QfError::signature_invalid("invalid 32-byte seed"))?;
        // Build minimal PKCS#8 v1 wrapper for Ed25519 private seed (RFC 8410)
        // 30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20 || <32-byte seed>
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(seed);
        Ok(Self {
            pkcs8_bytes: pkcs8,
            public_key_hex: hex_encode(kp.public_key().as_ref()),
        })
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    pub fn sign_hex(&self, payload: &[u8]) -> QfResult<String> {
        let kp = if let Ok(kp) = Ed25519KeyPair::from_pkcs8(&self.pkcs8_bytes) {
            kp
        } else if self.pkcs8_bytes.len() == 48 {
            Ed25519KeyPair::from_seed_unchecked(&self.pkcs8_bytes[16..48])
                .map_err(|_| QfError::signature_invalid("cannot load signing keypair from seed"))?
        } else {
            return Err(QfError::signature_invalid("cannot load signing keypair"));
        };
        let sig = kp.sign(payload);
        Ok(hex_encode(sig.as_ref()))
    }
}

/// Verifies an Ed25519 signature over `payload` given hex-encoded public key and signature.
pub fn verify_ed25519_hex(
    public_key_hex: &str,
    payload: &[u8],
    signature_hex: &str,
) -> QfResult<()> {
    let pub_bytes = hex_decode(public_key_hex)?;
    let sig_bytes = hex_decode(signature_hex)?;
    let peer = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    peer.verify(payload, &sig_bytes)
        .map_err(|_| QfError::signature_invalid("Ed25519 signature verification failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify_round_trip() {
        let seed = [0x42u8; 32];
        let key = SigningKeyMaterial::from_seed_bytes(&seed).expect("seed key");
        let msg = b"quietframe-list-v1:sha256:abcd";
        let sig = key.sign_hex(msg).expect("sign");
        assert!(verify_ed25519_hex(key.public_key_hex(), msg, &sig).is_ok());
        assert!(verify_ed25519_hex(key.public_key_hex(), b"tampered", &sig).is_err());
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
