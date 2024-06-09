use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Bit-parallel Shift-Or / Glushkov NFA engine supporting up to 64 active positions
/// for ultra-fast bounded substring/anchorless regex matching in O(input_len).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitParallelMatcher {
    pub pattern: String,
    pub position_count: usize,
    pub case_insensitive: bool,
    masks: Vec<u64>,
    accept_mask: u64,
    optional_mask: u64,
}

#[derive(Debug, Clone, Copy)]
enum TokenKind {
    Literal(u8),
    Any,
    Digit,
    Word,
}

impl BitParallelMatcher {
    /// Compiles a linear/optional/quantified ASCII regex token sequence up to 64 positions.
    pub fn compile_linear(pattern: &str, case_insensitive: bool) -> QfResult<Self> {
        let mut tokens: Vec<(TokenKind, bool)> = Vec::new();
        let bytes = pattern.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            let b = bytes[i];
            let kind = match b {
                b'^' | b'$' => {
                    return Err(QfError::regex_bound(
                        "anchors delegated to full Thompson NFA VM",
                    ));
                }
                b'(' | b')' | b'|' | b'[' | b']' | b'{' | b'}' | b'*' | b'+' => {
                    return Err(QfError::regex_bound(
                        "branching/loops delegated to full Thompson NFA VM",
                    ));
                }
                b'.' => TokenKind::Any,
                b'\\' => {
                    i += 1;
                    if i >= bytes.len() {
                        return Err(QfError::regex_bound("dangling escape"));
                    }
                    match bytes[i] {
                        b'd' => TokenKind::Digit,
                        b'w' => TokenKind::Word,
                        other => TokenKind::Literal(other),
                    }
                }
                other => TokenKind::Literal(other),
            };
            i += 1;
            let optional = if i < bytes.len() && bytes[i] == b'?' {
                i += 1;
                true
            } else {
                false
            };
            tokens.push((kind, optional));
        }

        if tokens.is_empty() || tokens.len() > 63 {
            return Err(QfError::regex_bound(
                "bit-parallel matcher requires 1..=63 positions",
            ));
        }

        let mut masks = vec![0u64; 256];
        let mut optional_mask = 0u64;
        for (pos, (kind, is_opt)) in tokens.iter().enumerate() {
            let bit = 1u64 << pos;
            if *is_opt {
                optional_mask |= bit;
            }
            for ch_code in 0..=255usize {
                let c = ch_code as u8;
                let matches = match kind {
                    TokenKind::Any => c != b'\n',
                    TokenKind::Digit => c.is_ascii_digit(),
                    TokenKind::Word => c.is_ascii_alphanumeric() || c == b'_',
                    TokenKind::Literal(target) => {
                        if case_insensitive {
                            c.to_ascii_lowercase() == target.to_ascii_lowercase()
                        } else {
                            c == *target
                        }
                    }
                };
                if matches {
                    masks[ch_code] |= bit;
                }
            }
        }

        let accept_mask = 1u64 << (tokens.len() - 1);
        Ok(Self {
            pattern: pattern.to_string(),
            position_count: tokens.len(),
            case_insensitive,
            masks,
            accept_mask,
            optional_mask,
        })
    }

    /// Executes bit-parallel Shift-And over `input` in O(input.len()) with zero backtracking.
    pub fn is_match(&self, input: &str) -> bool {
        let mut state = 0u64;
        for &raw_b in input.as_bytes() {
            let b = if self.case_insensitive {
                raw_b.to_ascii_lowercase()
            } else {
                raw_b
            };
            let shifted = (state << 1) | 1;
            // Propagate optional skips across bitset
            let next_raw = shifted & self.masks[b as usize];
            state = next_raw | ((next_raw << 1) & self.optional_mask);
            if (state & self.accept_mask) != 0 {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shift_and_bit_parallel_matches_digits_and_literals() {
        let m = BitParallelMatcher::compile_linear(r"/ads/slot-\d\d\.png", true).expect("compile");
        assert!(m.is_match("https://cdn.qf.test/ads/slot-42.png"));
        assert!(!m.is_match("https://cdn.qf.test/ads/slot-ab.png"));
    }
}
