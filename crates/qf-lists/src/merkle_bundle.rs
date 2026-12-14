use qf_core::crypto::sha256_hex;
use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling_hash: String,
    pub sibling_on_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMerkleTree {
    pub leaf_hashes: Vec<String>,
    pub root_hash: String,
    layers: Vec<Vec<String>>,
}

impl ListMerkleTree {
    /// Builds a deterministic SHA-256 Merkle tree over chunked list rules or multi-list digests.
    pub fn build(items: &[&[u8]]) -> Self {
        if items.is_empty() {
            let empty_root = sha256_hex(b"QF-MERKLE-EMPTY");
            return Self {
                leaf_hashes: Vec::new(),
                root_hash: empty_root,
                layers: Vec::new(),
            };
        }

        let leaves: Vec<String> = items
            .iter()
            .map(|chunk| {
                let mut buf = Vec::with_capacity(4 + chunk.len());
                buf.extend_from_slice(b"LEAF");
                buf.extend_from_slice(chunk);
                sha256_hex(&buf)
            })
            .collect();

        let mut layers = vec![leaves.clone()];
        let mut cur = leaves.clone();

        while cur.len() > 1 {
            let mut next = Vec::with_capacity((cur.len() + 1) / 2);
            for pair in cur.chunks(2) {
                let left = &pair[0];
                let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
                let combined = format!("NODE|{left}|{right}");
                next.push(sha256_hex(combined.as_bytes()));
            }
            layers.push(next.clone());
            cur = next;
        }

        let root_hash = cur[0].clone();
        Self {
            leaf_hashes: leaves,
            root_hash,
            layers,
        }
    }

    pub fn prove(&self, leaf_index: usize) -> QfResult<Vec<MerkleProofStep>> {
        if leaf_index >= self.leaf_hashes.len() {
            return Err(QfError::verification_failed("merkle leaf index out of bounds"));
        }
        let mut proof = Vec::new();
        let mut idx = leaf_index;
        for layer in &self.layers[..self.layers.len().saturating_sub(1)] {
            let is_right = idx % 2 == 1;
            let sib_idx = if is_right {
                idx - 1
            } else if idx + 1 < layer.len() {
                idx + 1
            } else {
                idx
            };
            proof.push(MerkleProofStep {
                sibling_hash: layer[sib_idx].clone(),
                sibling_on_left: is_right,
            });
            idx /= 2;
        }
        Ok(proof)
    }

    pub fn verify_inclusion(
        root_hash: &str,
        leaf_bytes: &[u8],
        proof: &[MerkleProofStep],
    ) -> bool {
        let mut buf = Vec::with_capacity(4 + leaf_bytes.len());
        buf.extend_from_slice(b"LEAF");
        buf.extend_from_slice(leaf_bytes);
        let mut cur = sha256_hex(&buf);

        for step in proof {
            let combined = if step.sibling_on_left {
                format!("NODE|{}|{}", step.sibling_hash, cur)
            } else {
                format!("NODE|{}|{}", cur, step.sibling_hash)
            };
            cur = sha256_hex(combined.as_bytes());
        }
        cur == root_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_merkle_inclusion_proofs() {
        let chunks: Vec<&[u8]> = vec![b"||a.test^", b"||b.test^", b"||c.test^", b"||d.test^", b"||e.test^"];
        let tree = ListMerkleTree::build(&chunks);
        for (idx, chunk) in chunks.iter().enumerate() {
            let proof = tree.prove(idx).expect("prove");
            assert!(ListMerkleTree::verify_inclusion(&tree.root_hash, chunk, &proof));
        }
        let p0 = tree.prove(0).expect("prove");
        assert!(!ListMerkleTree::verify_inclusion(&tree.root_hash, b"||tampered.test^", &p0));
    }
}
