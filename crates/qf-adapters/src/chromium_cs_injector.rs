use qf_compiler::ir::CompiledPolicy;
use qf_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum UTF-8 byte budget per MV3 programmatic CSS sheet batch passed to `chrome.scripting.insertCSS`.
pub const CHROMIUM_CSS_SHEET_MAX_BYTES: usize = 32_768;

/// Chunked rewrite-free CSS hiding stylesheet ready for MV3 content injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosmeticCssChunk {
    pub scope_domain: Option<String>,
    pub selector_count: usize,
    pub css_text: String,
    pub byte_len: usize,
    pub sha256: String,
}

/// Packaged domain-scoped and global CSS bundles compiled cleanly from `CompiledPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChromiumCosmeticBundle {
    pub policy_sha256: String,
    pub chunks: Vec<CosmeticCssChunk>,
    pub excepted_selector_count: usize,
    pub skipped_unsafe_selectors: Vec<String>,
}

/// Builds deterministic, rewrite-free `display: none !important` CSS chunks grouped by domain,
/// honoring per-selector exceptions (`#@#`) and hard byte-size caps.
pub fn build_chromium_cosmetic_bundle(
    policy: &CompiledPolicy,
    max_chunk_bytes: usize,
) -> ChromiumCosmeticBundle {
    let cap = max_chunk_bytes.max(512);
    let mut global_exceptions = BTreeSet::new();
    let mut domain_exceptions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for cr in &policy.cosmetic_rules {
        if !cr.is_exception {
            continue;
        }
        if cr.include_domains.is_empty() {
            global_exceptions.insert(cr.selector.clone());
        } else {
            for dom in &cr.include_domains {
                domain_exceptions
                    .entry(dom.to_ascii_lowercase())
                    .or_default()
                    .insert(cr.selector.clone());
            }
        }
    }

    let mut global_hide = BTreeSet::new();
    let mut domain_hide: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut skipped_unsafe_selectors = Vec::new();
    let mut excepted_selector_count = 0usize;

    for cr in &policy.cosmetic_rules {
        if cr.is_exception {
            continue;
        }
        if is_unbounded_landmark_selector(&cr.selector) {
            skipped_unsafe_selectors.push(cr.selector.clone());
            continue;
        }
        if global_exceptions.contains(&cr.selector) {
            excepted_selector_count += 1;
            continue;
        }

        if cr.include_domains.is_empty() {
            global_hide.insert(cr.selector.clone());
        } else {
            for dom in &cr.include_domains {
                let d_low = dom.to_ascii_lowercase();
                if domain_exceptions
                    .get(&d_low)
                    .is_some_and(|set| set.contains(&cr.selector))
                {
                    excepted_selector_count += 1;
                    continue;
                }
                domain_hide
                    .entry(d_low)
                    .or_default()
                    .insert(cr.selector.clone());
            }
        }
    }

    let mut chunks = Vec::new();
    emit_selector_chunks(
        None,
        &global_hide.into_iter().collect::<Vec<_>>(),
        cap,
        &mut chunks,
    );
    for (dom, set) in domain_hide {
        let vec: Vec<String> = set.into_iter().collect();
        emit_selector_chunks(Some(dom), &vec, cap, &mut chunks);
    }

    ChromiumCosmeticBundle {
        policy_sha256: policy.policy_sha256.clone(),
        chunks,
        excepted_selector_count,
        skipped_unsafe_selectors,
    }
}

fn emit_selector_chunks(
    scope_domain: Option<String>,
    selectors: &[String],
    cap: usize,
    out: &mut Vec<CosmeticCssChunk>,
) {
    if selectors.is_empty() {
        return;
    }
    let suffix = " { display: none !important; }\n";
    let mut cur_batch: Vec<&str> = Vec::new();
    let mut cur_bytes = suffix.len();

    for sel in selectors {
        let add = sel.len() + if cur_batch.is_empty() { 0 } else { 2 };
        if !cur_batch.is_empty() && cur_bytes + add > cap {
            let css = format!("{}{suffix}", cur_batch.join(", "));
            let byte_len = css.len();
            let sha256 = sha256_hex(css.as_bytes());
            out.push(CosmeticCssChunk {
                scope_domain: scope_domain.clone(),
                selector_count: cur_batch.len(),
                css_text: css,
                byte_len,
                sha256,
            });
            cur_batch.clear();
            cur_bytes = suffix.len() + sel.len();
        } else {
            cur_bytes += add;
        }
        cur_batch.push(sel.as_str());
    }

    if !cur_batch.is_empty() {
        let css = format!("{}{suffix}", cur_batch.join(", "));
        let byte_len = css.len();
        let sha256 = sha256_hex(css.as_bytes());
        out.push(CosmeticCssChunk {
            scope_domain,
            selector_count: cur_batch.len(),
            css_text: css,
            byte_len,
            sha256,
        });
    }
}

fn is_unbounded_landmark_selector(sel: &str) -> bool {
    matches!(
        sel.trim().to_ascii_lowercase().as_str(),
        "*" | "html" | "body" | "main" | "nav" | "header" | "footer"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_compiler::{compile_parsed_rules, CompileInputList};
    use qf_core::{PolicyCategory, PolicyConfigV1};

    #[test]
    fn packs_domain_cosmetic_chunks_with_exception_and_landmark_guards() {
        let raw = "\
news.qf.test##.ad-box
news.qf.test##.promo-strip
news.qf.test#@#.promo-strip
example.qf.test##.banner
news.qf.test##main
";
        let cfg = PolicyConfigV1::default();
        let (policy, _) = compile_parsed_rules(
            &[CompileInputList {
                list_id: "cos".into(),
                version: "1".into(),
                category: PolicyCategory::Cosmetic,
                priority_order: 1,
                raw_text: raw.into(),
            }],
            vec![],
            &cfg,
            1_000,
        )
        .expect("compile");

        let bundle = build_chromium_cosmetic_bundle(&policy, CHROMIUM_CSS_SHEET_MAX_BYTES);
        assert_eq!(bundle.excepted_selector_count, 1);
        assert_eq!(bundle.skipped_unsafe_selectors, vec!["main".to_string()]);
        assert_eq!(bundle.chunks.len(), 2);
        assert!(bundle.chunks[0].css_text.contains("display: none !important"));
    }
}
