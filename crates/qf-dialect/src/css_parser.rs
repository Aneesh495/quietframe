use serde::{Deserialize, Serialize};

/// Specificity tuple `(id_count, class_attr_pseudo_count, type_element_count)` per W3C Selectors Level 3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CssSpecificity {
    pub ids: u16,
    pub classes_attrs_pseudos: u16,
    pub elements: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CssCombinator {
    Descendant,
    Child,
    AdjacentSibling,
    GeneralSibling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SimpleSelector {
    Universal,
    Tag { name: String },
    Id { name: String },
    Class { name: String },
    Attribute { name: String, op: Option<String>, value: Option<String> },
    PseudoClass { name: String, arg: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompoundSelector {
    pub parts: Vec<SimpleSelector>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplexSelector {
    pub head: CompoundSelector,
    pub tail: Vec<(CssCombinator, CompoundSelector)>,
    pub specificity: CssSpecificity,
}

/// Parses a standard rewrite-free CSS selector list (`sel1, sel2`) into typed ASTs with specificity.
pub fn parse_css_selector_list(raw: &str) -> Result<Vec<ComplexSelector>, String> {
    let mut selectors = Vec::new();
    for part in split_top_level_commas(raw)? {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err("empty selector in comma-separated list".to_string());
        }
        selectors.push(parse_complex_selector(trimmed)?);
    }
    if selectors.is_empty() {
        return Err("empty selector list".to_string());
    }
    Ok(selectors)
}

fn split_top_level_commas(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth_paren = 0usize;
    let mut depth_brack = 0usize;
    let mut quote: Option<char> = None;

    for ch in raw.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                depth_paren += 1;
                cur.push(ch);
            }
            ')' => {
                if depth_paren == 0 {
                    return Err("unmatched ')'".to_string());
                }
                depth_paren -= 1;
                cur.push(ch);
            }
            '[' => {
                depth_brack += 1;
                cur.push(ch);
            }
            ']' => {
                if depth_brack == 0 {
                    return Err("unmatched ']'".to_string());
                }
                depth_brack -= 1;
                cur.push(ch);
            }
            ',' if depth_paren == 0 && depth_brack == 0 => {
                out.push(cur.clone());
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    if quote.is_some() || depth_paren != 0 || depth_brack != 0 {
        return Err("unclosed delimiter in CSS selector".to_string());
    }
    out.push(cur);
    Ok(out)
}

fn parse_complex_selector(raw: &str) -> Result<ComplexSelector, String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut pos = 0usize;
    let mut spec = CssSpecificity::default();

    let head = parse_compound(&chars, &mut pos, &mut spec)?;
    let mut tail = Vec::new();

    while pos < chars.len() {
        let mut saw_space = false;
        while pos < chars.len() && chars[pos].is_ascii_whitespace() {
            saw_space = true;
            pos += 1;
        }
        if pos >= chars.len() {
            break;
        }
        let comb = match chars[pos] {
            '>' => {
                pos += 1;
                CssCombinator::Child
            }
            '+' => {
                pos += 1;
                CssCombinator::AdjacentSibling
            }
            '~' => {
                pos += 1;
                CssCombinator::GeneralSibling
            }
            _ if saw_space => CssCombinator::Descendant,
            other => return Err(format!("unexpected token '{other}' between selectors")),
        };
        while pos < chars.len() && chars[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let next = parse_compound(&chars, &mut pos, &mut spec)?;
        tail.push((comb, next));
    }

    Ok(ComplexSelector {
        head,
        tail,
        specificity: spec,
    })
}

fn parse_compound(
    chars: &[char],
    pos: &mut usize,
    spec: &mut CssSpecificity,
) -> Result<CompoundSelector, String> {
    let mut parts = Vec::new();
    while *pos < chars.len() {
        let ch = chars[*pos];
        if ch.is_ascii_whitespace() || matches!(ch, '>' | '+' | '~') {
            break;
        }
        match ch {
            '*' => {
                *pos += 1;
                parts.push(SimpleSelector::Universal);
            }
            '#' => {
                *pos += 1;
                let ident = read_ident(chars, pos)?;
                spec.ids += 1;
                parts.push(SimpleSelector::Id { name: ident });
            }
            '.' => {
                *pos += 1;
                let ident = read_ident(chars, pos)?;
                spec.classes_attrs_pseudos += 1;
                parts.push(SimpleSelector::Class { name: ident });
            }
            '[' => {
                let attr = read_attr(chars, pos)?;
                spec.classes_attrs_pseudos += 1;
                parts.push(attr);
            }
            ':' => {
                *pos += 1;
                if *pos < chars.len() && chars[*pos] == ':' {
                    *pos += 1;
                }
                let name = read_ident(chars, pos)?;
                let arg = if *pos < chars.len() && chars[*pos] == '(' {
                    *pos += 1;
                    let start = *pos;
                    let mut depth = 1usize;
                    while *pos < chars.len() && depth > 0 {
                        if chars[*pos] == '(' {
                            depth += 1;
                        } else if chars[*pos] == ')' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        *pos += 1;
                    }
                    if depth != 0 {
                        return Err("unclosed pseudo-class '('".to_string());
                    }
                    let s: String = chars[start..*pos].iter().collect();
                    *pos += 1;
                    Some(s)
                } else {
                    None
                };
                spec.classes_attrs_pseudos += 1;
                parts.push(SimpleSelector::PseudoClass { name, arg });
            }
            _ => {
                let tag = read_ident(chars, pos)?;
                spec.elements += 1;
                parts.push(SimpleSelector::Tag { name: tag });
            }
        }
    }
    if parts.is_empty() {
        return Err("empty compound CSS selector".to_string());
    }
    Ok(CompoundSelector { parts })
}

fn read_ident(chars: &[char], pos: &mut usize) -> Result<String, String> {
    let start = *pos;
    while *pos < chars.len()
        && (chars[*pos].is_ascii_alphanumeric() || matches!(chars[*pos], '-' | '_'))
    {
        *pos += 1;
    }
    if *pos == start {
        return Err("expected CSS identifier".to_string());
    }
    Ok(chars[start..*pos].iter().collect())
}

fn read_attr(chars: &[char], pos: &mut usize) -> Result<SimpleSelector, String> {
    *pos += 1; // skip '['
    while *pos < chars.len() && chars[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    let name = read_ident(chars, pos)?;
    while *pos < chars.len() && chars[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if *pos < chars.len() && chars[*pos] == ']' {
        *pos += 1;
        return Ok(SimpleSelector::Attribute {
            name,
            op: None,
            value: None,
        });
    }
    let mut op = String::new();
    while *pos < chars.len() && matches!(chars[*pos], '=' | '~' | '|' | '^' | '$' | '*') {
        op.push(chars[*pos]);
        *pos += 1;
    }
    while *pos < chars.len() && chars[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    let mut value = String::new();
    let mut quote: Option<char> = None;
    if *pos < chars.len() && matches!(chars[*pos], '"' | '\'') {
        quote = Some(chars[*pos]);
        *pos += 1;
    }
    while *pos < chars.len() {
        let c = chars[*pos];
        if let Some(q) = quote {
            if c == q {
                *pos += 1;
                break;
            }
            value.push(c);
        } else if c == ']' || c.is_ascii_whitespace() {
            break;
        } else {
            value.push(c);
        }
        *pos += 1;
    }
    while *pos < chars.len() && chars[*pos] != ']' {
        *pos += 1;
    }
    if *pos >= chars.len() {
        return Err("unclosed '[' attribute selector".to_string());
    }
    *pos += 1;
    Ok(SimpleSelector::Attribute {
        name,
        op: if op.is_empty() { None } else { Some(op) },
        value: if value.is_empty() { None } else { Some(value) },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_complex_css_selectors_and_calculates_specificity() {
        let parsed =
            parse_css_selector_list(r#"div#banner.qf-ad[data-slot="top"] > iframe.frame, .overlay"#)
                .expect("parse css");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].specificity.ids, 1);
        assert_eq!(parsed[0].specificity.classes_attrs_pseudos, 3);
        assert_eq!(parsed[0].specificity.elements, 2);
    }
}
