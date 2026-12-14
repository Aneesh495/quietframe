use qf_core::idna::normalize_host;
use qf_core::psl::{host_matches_domain_or_sub, is_third_party_request};
use qf_core::url::CanonicalUrl;
use qf_core::{
    OverrideScope, PolicyCategory, PolicyConfigV1, PrecedenceTier, QfResult, RequestContext,
    ResourceType, ResourceTypeMask, RuleAction,
};
use qf_dialect::{parse_filter_list, serialize_rule, NetworkPattern, NetworkRuleAst};
use std::collections::HashSet;

/// Input list descriptor for the independent reference interpreter.
#[derive(Debug, Clone)]
pub struct ReferenceInputList {
    pub list_id: String,
    pub version: String,
    pub category: PolicyCategory,
    pub priority_order: u32,
    pub raw_text: String,
}

#[derive(Debug, Clone)]
struct SpecRule {
    spec_index: usize,
    rule_id: String,
    list_id: String,
    list_priority: u32,
    category: PolicyCategory,
    ast: NetworkRuleAst,
    rt_mask: ResourceTypeMask,
}

/// Independent outcome returned by linear rule-by-rule evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceOutcome {
    pub action: RuleAction,
    pub precedence: PrecedenceTier,
    pub matched_rule_id: Option<String>,
    pub matched_list_id: Option<String>,
}

/// Independent canonical interpreter operating directly on parsed ASTs without tries or AC automata.
#[derive(Debug, Clone)]
pub struct ReferenceInterpreter {
    rules: Vec<SpecRule>,
    overrides: Vec<OverrideScope>,
    pub evicted_by_quota: usize,
    pub rejected_regex_count: usize,
}

impl ReferenceInterpreter {
    /// Builds the reference rule table directly from filter text using canonical spec rules.
    pub fn from_inputs(
        inputs: &[ReferenceInputList],
        overrides: Vec<OverrideScope>,
        config: &PolicyConfigV1,
    ) -> QfResult<Self> {
        config.validate()?;
        let mut ordered: Vec<&ReferenceInputList> = inputs.iter().collect();
        ordered.sort_by_key(|l| (l.priority_order, l.list_id.clone()));

        let mut raw_rules = Vec::new();
        let mut badfilters = HashSet::new();

        for input in ordered {
            let parsed = parse_filter_list(&input.raw_text);
            for nr in parsed.network_rules {
                if nr.modifiers.badfilter {
                    let mut stripped = nr.clone();
                    stripped.modifiers.badfilter = false;
                    badfilters.insert(serialize_rule(&stripped));
                    continue;
                }
                let cat = nr.modifiers.category.unwrap_or(input.category);
                raw_rules.push((input.list_id.clone(), input.priority_order, cat, nr));
            }
            for hr in parsed.hosts_rules {
                let synth = NetworkRuleAst {
                    raw: hr.raw,
                    line_number: hr.line_number,
                    is_exception: false,
                    pattern: NetworkPattern::DomainAnchored {
                        domain: hr.host,
                        remainder: None,
                        exact_host_only: true,
                    },
                    modifiers: qf_dialect::RuleModifiers {
                        resource_types: Some(ResourceTypeMask::ALL),
                        category: Some(input.category),
                        ..Default::default()
                    },
                };
                raw_rules.push((input.list_id.clone(), input.priority_order, input.category, synth));
            }
        }

        let mut seen = HashSet::new();
        let mut filtered = Vec::new();
        for item in raw_rules {
            let canon = serialize_rule(&item.3);
            if badfilters.contains(&canon) {
                continue;
            }
            if !seen.insert(canon) {
                continue;
            }
            filtered.push(item);
        }

        filtered.sort_by_key(|item| {
            let nr = &item.3;
            let tier_rank: u8 = match (nr.is_exception, nr.modifiers.important) {
                (true, true) => 0,
                (false, true) => 1,
                (true, false) => 2,
                (false, false) => 3,
            };
            (tier_rank, item.1, item.0.clone(), nr.line_number)
        });

        let mut rules = Vec::new();
        let mut evicted_by_quota = 0usize;
        let mut rejected_regex_count = 0usize;

        for (list_id, list_priority, category, nr) in filtered {
            if rules.len() >= config.max_total_rules {
                evicted_by_quota += 1;
                continue;
            }
            if let NetworkPattern::Regex { pattern } = &nr.pattern {
                if !validate_spec_regex_bounds(pattern, config.max_regex_states, config.max_regex_steps) {
                    rejected_regex_count += 1;
                    continue;
                }
            }
            let mut rt_mask = nr
                .modifiers
                .resource_types
                .unwrap_or(ResourceTypeMask::DEFAULT_SUBRESOURCE);
            rt_mask.0 &= !nr.modifiers.excluded_resource_types.0;
            let idx = rules.len();
            rules.push(SpecRule {
                spec_index: idx,
                rule_id: format!("{list_id}:L{}", nr.line_number),
                list_id,
                list_priority,
                category,
                ast: nr,
                rt_mask,
            });
        }

        Ok(Self {
            rules,
            overrides,
            evicted_by_quota,
            rejected_regex_count,
        })
    }

    /// Evaluates `req` linearly over every rule in `self.rules` using direct specification semantics.
    pub fn evaluate(&self, req: &RequestContext) -> QfResult<ReferenceOutcome> {
        let url = CanonicalUrl::parse(&req.request_url)?;
        let init_host = req
            .initiator_url
            .as_deref()
            .and_then(|u| CanonicalUrl::parse(u).ok())
            .map(|u| u.host.ascii);

        let mut anc_hosts = Vec::new();
        for anc in &req.frame_ancestors {
            if let Ok(u) = CanonicalUrl::parse(anc) {
                anc_hosts.push(u.host.ascii);
            } else if let Ok(h) = normalize_host(anc) {
                anc_hosts.push(h.ascii);
            }
        }

        let third_party = is_third_party_request(&url.host.ascii, init_host.as_deref(), &anc_hosts);

        let mut ctx_hosts = Vec::new();
        if let Some(ref ih) = init_host {
            ctx_hosts.push(ih.clone());
        }
        ctx_hosts.extend(anc_hosts.iter().cloned());
        if ctx_hosts.is_empty()
            || matches!(req.resource_type, ResourceType::Document | ResourceType::Popup)
        {
            ctx_hosts.push(url.host.ascii.clone());
        }

        let mut winner: Option<(&SpecRule, PrecedenceTier)> = None;

        for rule in &self.rules {
            if self.is_category_disabled(rule.category) {
                continue;
            }
            if !rule.rt_mask.contains(req.resource_type) {
                continue;
            }
            if let Some(tp) = rule.ast.modifiers.third_party {
                if tp != third_party {
                    continue;
                }
            }
            if !spec_domain_ok(
                &rule.ast.modifiers.include_domains,
                &rule.ast.modifiers.exclude_domains,
                &ctx_hosts,
            ) {
                continue;
            }
            if !spec_pattern_matches(rule, &url) {
                continue;
            }

            let tier = match (rule.ast.is_exception, rule.ast.modifiers.important) {
                (true, true) => PrecedenceTier::ImportantException,
                (false, true) => PrecedenceTier::ImportantBlock,
                (true, false) => PrecedenceTier::StandardException,
                (false, false) => PrecedenceTier::StandardBlock,
            };

            match winner {
                None => winner = Some((rule, tier)),
                Some((cur_r, cur_t)) => {
                    if (
                        tier,
                        std::cmp::Reverse(cur_r.list_priority),
                        std::cmp::Reverse(cur_r.spec_index),
                    ) > (
                        cur_t,
                        std::cmp::Reverse(rule.list_priority),
                        std::cmp::Reverse(rule.spec_index),
                    ) {
                        winner = Some((rule, tier));
                    }
                }
            }
        }

        let matched_cat = winner.map(|(r, _)| r.category);

        // Site overrides: Temporary > Persistent
        if let Some((allow, tier)) = self.resolve_site_override(&ctx_hosts, matched_cat, req.timestamp_unix) {
            return Ok(ReferenceOutcome {
                action: if allow {
                    RuleAction::Allow
                } else {
                    RuleAction::Block
                },
                precedence: tier,
                matched_rule_id: winner.map(|(r, _)| r.rule_id.clone()),
                matched_list_id: winner.map(|(r, _)| r.list_id.clone()),
            });
        }

        if let Some((rule, tier)) = winner {
            let action = if rule.ast.is_exception {
                RuleAction::Allow
            } else if rule.ast.modifiers.protective_warn && req.is_protective_opt_in {
                RuleAction::WarnProtective
            } else if req.resource_type == ResourceType::Popup {
                RuleAction::BlockPopup
            } else {
                RuleAction::Block
            };
            return Ok(ReferenceOutcome {
                action,
                precedence: tier,
                matched_rule_id: Some(rule.rule_id.clone()),
                matched_list_id: Some(rule.list_id.clone()),
            });
        }

        Ok(ReferenceOutcome {
            action: RuleAction::Unchanged,
            precedence: PrecedenceTier::DefaultAllow,
            matched_rule_id: None,
            matched_list_id: None,
        })
    }

    fn is_category_disabled(&self, cat: PolicyCategory) -> bool {
        let mut disabled = false;
        for s in &self.overrides {
            if let OverrideScope::CategoryToggle {
                category, enabled, ..
            } = s
            {
                if *category == cat {
                    disabled = !*enabled;
                }
            }
        }
        disabled
    }

    fn resolve_site_override(
        &self,
        hosts: &[String],
        category: Option<PolicyCategory>,
        now_unix: u64,
    ) -> Option<(bool, PrecedenceTier)> {
        let mut temp = None;
        for s in &self.overrides {
            if let OverrideScope::TemporarySite {
                host,
                allow,
                expires_at_unix,
                category: sc,
                ..
            } = s
            {
                if now_unix > *expires_at_unix {
                    continue;
                }
                if let Some(c) = sc {
                    if Some(*c) != category && category.is_some() {
                        continue;
                    }
                }
                if hosts.iter().any(|h| host_matches_domain_or_sub(h, host)) {
                    temp = Some((*allow, PrecedenceTier::TemporarySiteOverride));
                }
            }
        }
        if temp.is_some() {
            return temp;
        }
        let mut persist = None;
        for s in &self.overrides {
            if let OverrideScope::PersistentSite {
                host,
                allow,
                category: sc,
                ..
            } = s
            {
                if let Some(c) = sc {
                    if Some(*c) != category && category.is_some() {
                        continue;
                    }
                }
                if hosts.iter().any(|h| host_matches_domain_or_sub(h, host)) {
                    persist = Some((*allow, PrecedenceTier::PersistentSiteOverride));
                }
            }
        }
        persist
    }
}

fn spec_domain_ok(inc: &[String], exc: &[String], ctx_hosts: &[String]) -> bool {
    if exc
        .iter()
        .any(|ex| ctx_hosts.iter().any(|ch| host_matches_domain_or_sub(ch, ex)))
    {
        return false;
    }
    if inc.is_empty() {
        return true;
    }
    inc.iter()
        .any(|i| ctx_hosts.iter().any(|ch| host_matches_domain_or_sub(ch, i)))
}

fn spec_pattern_matches(rule: &SpecRule, url: &CanonicalUrl) -> bool {
    let ci = !rule.ast.modifiers.match_case;
    match &rule.ast.pattern {
        NetworkPattern::DomainAnchored {
            domain, remainder, ..
        } => {
            if !host_matches_domain_or_sub(&url.host.ascii, domain) {
                return false;
            }
            match remainder.as_deref() {
                None => true,
                Some(rem) => {
                    let port_str = url.port.map(|p| format!(":{p}")).unwrap_or_default();
                    let q_str = url
                        .query
                        .as_deref()
                        .map(|q| format!("?{q}"))
                        .unwrap_or_default();
                    let t1 = format!("{port_str}{}{}", url.path, q_str);
                    let t2 = format!("{}{}", url.path, q_str);
                    rec_glob_start(&t1, rem, ci) || rec_glob_start(&t2, rem, ci)
                }
            }
        }
        NetworkPattern::PrefixAnchored { prefix } => rec_glob_start(&url.canonical, prefix, ci),
        NetworkPattern::SuffixAnchored { suffix } => {
            let tc: Vec<char> = url.canonical.chars().collect();
            let pc: Vec<char> = suffix.chars().collect();
            (0..=tc.len()).any(|i| rec_glob(&tc[i..], &pc, ci, true))
        }
        NetworkPattern::ExactUrl { url: exact } => {
            let tc: Vec<char> = url.canonical.chars().collect();
            let pc: Vec<char> = exact.chars().collect();
            rec_glob(&tc, &pc, ci, true)
        }
        NetworkPattern::WildcardGlob { glob } => {
            let tc: Vec<char> = url.canonical.chars().collect();
            let pc: Vec<char> = glob.chars().collect();
            (0..=tc.len()).any(|i| rec_glob(&tc[i..], &pc, ci, false))
        }
        NetworkPattern::Regex { pattern } => {
            qf_compiler::BoundedRegex::compile(pattern, ci, 512, 4096)
                .and_then(|re| re.is_match(&url.canonical))
                .unwrap_or(false)
        }
    }
}

fn validate_spec_regex_bounds(pattern: &str, max_states: usize, max_steps: usize) -> bool {
    qf_compiler::BoundedRegex::compile(pattern, true, max_states, max_steps).is_ok()
}

fn rec_glob_start(text: &str, pat: &str, ci: bool) -> bool {
    let tc: Vec<char> = text.chars().collect();
    let pc: Vec<char> = pat.chars().collect();
    rec_glob(&tc, &pc, ci, false)
}

/// Independent recursive reference glob evaluator (specification oracle, distinct from compiler's iterative matcher).
fn rec_glob(text: &[char], pat: &[char], ci: bool, require_end: bool) -> bool {
    if pat.is_empty() {
        return !require_end || text.is_empty();
    }
    match pat[0] {
        '*' => {
            let mut rest_p = &pat[1..];
            while rest_p.first() == Some(&'*') {
                rest_p = &rest_p[1..];
            }
            for i in 0..=text.len() {
                if rec_glob(&text[i..], rest_p, ci, require_end) {
                    return true;
                }
            }
            false
        }
        '^' => {
            if !text.is_empty() && !(text[0].is_ascii_alphanumeric() || matches!(text[0], '_' | '-' | '.' | '%')) {
                rec_glob(&text[1..], &pat[1..], ci, require_end)
            } else if text.is_empty() && pat.len() == 1 {
                true
            } else {
                false
            }
        }
        pch => {
            if text.is_empty() {
                return false;
            }
            let eq = if ci {
                text[0].to_ascii_lowercase() == pch.to_ascii_lowercase()
            } else {
                text[0] == pch
            };
            eq && rec_glob(&text[1..], &pat[1..], ci, require_end)
        }
    }
}
