use qf_core::{QfError, QfResult};
use serde::{Deserialize, Serialize};

/// Character matcher inside a bounded Thompson NFA transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CharPredicate {
    Any,
    Literal(char),
    Digit,
    Word,
    Whitespace,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        singles: Vec<char>,
    },
}

impl CharPredicate {
    fn matches(&self, ch: char, case_insensitive: bool) -> bool {
        match self {
            Self::Any => ch != '\n',
            Self::Literal(target) => {
                if case_insensitive {
                    ch.to_ascii_lowercase() == target.to_ascii_lowercase()
                } else {
                    ch == *target
                }
            }
            Self::Digit => ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::Whitespace => ch.is_ascii_whitespace(),
            Self::Class {
                negated,
                ranges,
                singles,
            } => {
                let c = if case_insensitive {
                    ch.to_ascii_lowercase()
                } else {
                    ch
                };
                let mut hit = singles.iter().any(|&s| {
                    let s2 = if case_insensitive {
                        s.to_ascii_lowercase()
                    } else {
                        s
                    };
                    c == s2
                });
                if !hit {
                    hit = ranges.iter().any(|&(lo, hi)| {
                        let lo2 = if case_insensitive {
                            lo.to_ascii_lowercase()
                        } else {
                            lo
                        };
                        let hi2 = if case_insensitive {
                            hi.to_ascii_lowercase()
                        } else {
                            hi
                        };
                        c >= lo2 && c <= hi2
                    });
                }
                if *negated { !hit } else { hit }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NfaNode {
    Match,
    Split { out1: usize, out2: usize },
    Jump { out: usize },
    Char { pred: CharPredicate, out: usize },
    AnchorStart { out: usize },
    AnchorEnd { out: usize },
}

/// Guaranteed-bounded Thompson NFA regex program immune to catastrophic backtracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedRegex {
    pub pattern: String,
    pub case_insensitive: bool,
    pub max_states: usize,
    pub max_steps: usize,
    pub states: Vec<NfaNode>,
    pub start: usize,
    pub literal_hint: Option<String>,
}

impl BoundedRegex {
    /// Compiles a regex string enforcing `max_states` and `max_steps` bounds.
    pub fn compile(
        pattern: &str,
        case_insensitive: bool,
        max_states: usize,
        max_steps: usize,
    ) -> QfResult<Self> {
        // Reject lookarounds, backreferences, and unsupported zero-width assertions early.
        if pattern.contains("(?=")
            || pattern.contains("(?!")
            || pattern.contains("(?<=")
            || pattern.contains("(?<!")
        {
            return Err(QfError::regex_bound(format!(
                "lookaround assertions are unsupported in bounded regex engine: /{pattern}/"
            )));
        }
        for b in 1..=9 {
            let needle = format!("\\{b}");
            if pattern.contains(&needle) {
                return Err(QfError::regex_bound(format!(
                    "backreference '{needle}' is unsupported in bounded regex engine: /{pattern}/"
                )));
            }
        }

        let ast = parse_regex_ast(pattern)?;
        let literal_hint = extract_longest_literal(&ast);
        let mut builder = NfaBuilder {
            states: Vec::new(),
            max_states,
        };
        let frag = builder.compile_ast(&ast)?;
        let match_id = builder.push(NfaNode::Match)?;
        builder.patch(frag.exits, match_id);

        Ok(Self {
            pattern: pattern.to_string(),
            case_insensitive,
            max_states,
            max_steps,
            states: builder.states,
            start: frag.start,
            literal_hint,
        })
    }

    /// Executes the Thompson NFA over `input` within `max_steps`.
    pub fn is_match(&self, input: &str) -> QfResult<bool> {
        let chars: Vec<char> = input.chars().collect();
        let n = self.states.len();
        let mut step_counter = 0usize;

        // Unanchored search unless regex starts with AnchorStart, simulated cleanly across start indices.
        for start_pos in 0..=chars.len() {
            let mut current = vec![false; n];
            let mut next = vec![false; n];
            self.add_epsilon(self.start, start_pos, chars.len(), &mut current, &mut step_counter)?;
            if self.has_match(&current, start_pos, chars.len()) {
                return Ok(true);
            }

            let mut pos = start_pos;
            while pos < chars.len() {
                let ch = chars[pos];
                next.fill(false);
                let mut any_active = false;
                for (sid, &active) in current.iter().enumerate() {
                    if !active {
                        continue;
                    }
                    step_counter += 1;
                    if step_counter > self.max_steps {
                        return Err(QfError::regex_bound(format!(
                            "regex /{}/ exceeded runtime step bound {}",
                            self.pattern, self.max_steps
                        )));
                    }
                    if let NfaNode::Char { pred, out } = &self.states[sid] {
                        if pred.matches(ch, self.case_insensitive) {
                            self.add_epsilon(*out, pos + 1, chars.len(), &mut next, &mut step_counter)?;
                            any_active = true;
                        }
                    }
                }
                std::mem::swap(&mut current, &mut next);
                pos += 1;
                if self.has_match(&current, pos, chars.len()) {
                    return Ok(true);
                }
                if !any_active {
                    break;
                }
            }
        }
        Ok(false)
    }

    fn has_match(&self, states: &[bool], _pos: usize, _len: usize) -> bool {
        states
            .iter()
            .enumerate()
            .any(|(i, &active)| active && matches!(self.states[i], NfaNode::Match))
    }

    fn add_epsilon(
        &self,
        start_id: usize,
        pos: usize,
        total_len: usize,
        visited: &mut [bool],
        steps: &mut usize,
    ) -> QfResult<()> {
        let mut stack = vec![start_id];
        while let Some(id) = stack.pop() {
            if visited[id] {
                continue;
            }
            *steps += 1;
            if *steps > self.max_steps {
                return Err(QfError::regex_bound(format!(
                    "regex /{}/ exceeded epsilon step bound {}",
                    self.pattern, self.max_steps
                )));
            }
            match &self.states[id] {
                NfaNode::Split { out1, out2 } => {
                    visited[id] = true;
                    stack.push(*out2);
                    stack.push(*out1);
                }
                NfaNode::Jump { out } => {
                    visited[id] = true;
                    stack.push(*out);
                }
                NfaNode::AnchorStart { out } => {
                    visited[id] = true;
                    if pos == 0 {
                        stack.push(*out);
                    }
                }
                NfaNode::AnchorEnd { out } => {
                    visited[id] = true;
                    if pos == total_len {
                        stack.push(*out);
                    }
                }
                NfaNode::Match | NfaNode::Char { .. } => {
                    visited[id] = true;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    AnchorStart,
    AnchorEnd,
    Atom(CharPredicate),
    Concat(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    Repeat {
        inner: Box<RegexAst>,
        min: usize,
        max: Option<usize>,
    },
}

fn parse_regex_ast(pattern: &str) -> QfResult<RegexAst> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pos = 0usize;
    let ast = parse_alt(&chars, &mut pos)?;
    if pos != chars.len() {
        return Err(QfError::regex_bound(format!(
            "unexpected trailing token in regex /{pattern}/ at offset {pos}"
        )));
    }
    Ok(ast)
}

fn parse_alt(chars: &[char], pos: &mut usize) -> QfResult<RegexAst> {
    let mut branches = vec![parse_concat(chars, pos)?];
    while *pos < chars.len() && chars[*pos] == '|' {
        *pos += 1;
        branches.push(parse_concat(chars, pos)?);
    }
    if branches.len() == 1 {
        Ok(branches.pop().unwrap())
    } else {
        Ok(RegexAst::Alt(branches))
    }
}

fn parse_concat(chars: &[char], pos: &mut usize) -> QfResult<RegexAst> {
    let mut seq = Vec::new();
    while *pos < chars.len() {
        let ch = chars[*pos];
        if ch == '|' || ch == ')' {
            break;
        }
        let atom = parse_atom(chars, pos)?;
        let repeated = parse_quantifier(atom, chars, pos)?;
        seq.push(repeated);
    }
    if seq.is_empty() {
        Ok(RegexAst::Empty)
    } else if seq.len() == 1 {
        Ok(seq.pop().unwrap())
    } else {
        Ok(RegexAst::Concat(seq))
    }
}

fn parse_atom(chars: &[char], pos: &mut usize) -> QfResult<RegexAst> {
    let ch = chars[*pos];
    match ch {
        '^' => {
            *pos += 1;
            Ok(RegexAst::AnchorStart)
        }
        '$' => {
            *pos += 1;
            Ok(RegexAst::AnchorEnd)
        }
        '.' => {
            *pos += 1;
            Ok(RegexAst::Atom(CharPredicate::Any))
        }
        '(' => {
            *pos += 1;
            if *pos + 1 < chars.len() && chars[*pos] == '?' && chars[*pos + 1] == ':' {
                *pos += 2;
            }
            let inner = parse_alt(chars, pos)?;
            if *pos >= chars.len() || chars[*pos] != ')' {
                return Err(QfError::regex_bound("unclosed '(' in regex"));
            }
            *pos += 1;
            Ok(inner)
        }
        '[' => parse_char_class(chars, pos),
        '\\' => {
            *pos += 1;
            if *pos >= chars.len() {
                return Err(QfError::regex_bound("dangling escape '\\' in regex"));
            }
            let esc = chars[*pos];
            *pos += 1;
            let pred = match esc {
                'd' => CharPredicate::Digit,
                'w' => CharPredicate::Word,
                's' => CharPredicate::Whitespace,
                other => CharPredicate::Literal(other),
            };
            Ok(RegexAst::Atom(pred))
        }
        '*' | '+' | '?' | '{' => Err(QfError::regex_bound(format!(
            "dangling quantifier '{ch}' with no preceding atom"
        ))),
        other => {
            *pos += 1;
            Ok(RegexAst::Atom(CharPredicate::Literal(other)))
        }
    }
}

fn parse_char_class(chars: &[char], pos: &mut usize) -> QfResult<RegexAst> {
    *pos += 1; // skip '['
    let mut negated = false;
    if *pos < chars.len() && chars[*pos] == '^' {
        negated = true;
        *pos += 1;
    }
    let mut ranges = Vec::new();
    let mut singles = Vec::new();
    let mut first = true;

    while *pos < chars.len() {
        let ch = chars[*pos];
        if ch == ']' && !first {
            *pos += 1;
            return Ok(RegexAst::Atom(CharPredicate::Class {
                negated,
                ranges,
                singles,
            }));
        }
        first = false;
        let current = if ch == '\\' {
            *pos += 1;
            if *pos >= chars.len() {
                return Err(QfError::regex_bound("unterminated escape in char class"));
            }
            let c = chars[*pos];
            *pos += 1;
            c
        } else {
            *pos += 1;
            ch
        };

        if *pos + 1 < chars.len() && chars[*pos] == '-' && chars[*pos + 1] != ']' {
            *pos += 1; // skip '-'
            let end_ch = if chars[*pos] == '\\' {
                *pos += 1;
                if *pos >= chars.len() {
                    return Err(QfError::regex_bound("unterminated range in char class"));
                }
                let c = chars[*pos];
                *pos += 1;
                c
            } else {
                let c = chars[*pos];
                *pos += 1;
                c
            };
            if current > end_ch {
                return Err(QfError::regex_bound("inverted character range in regex"));
            }
            ranges.push((current, end_ch));
        } else {
            singles.push(current);
        }
    }
    Err(QfError::regex_bound("unclosed '[' in regex character class"))
}

fn parse_quantifier(atom: RegexAst, chars: &[char], pos: &mut usize) -> QfResult<RegexAst> {
    if *pos >= chars.len() {
        return Ok(atom);
    }
    let (min, max) = match chars[*pos] {
        '*' => {
            *pos += 1;
            (0, None)
        }
        '+' => {
            *pos += 1;
            (1, None)
        }
        '?' => {
            *pos += 1;
            (0, Some(1))
        }
        '{' => {
            *pos += 1;
            let start_num = parse_uint(chars, pos)?;
            let max_num = if *pos < chars.len() && chars[*pos] == ',' {
                *pos += 1;
                if *pos < chars.len() && chars[*pos] == '}' {
                    None
                } else {
                    Some(parse_uint(chars, pos)?)
                }
            } else {
                Some(start_num)
            };
            if *pos >= chars.len() || chars[*pos] != '}' {
                return Err(QfError::regex_bound("unclosed '{m,n}' quantifier"));
            }
            *pos += 1;
            if let Some(mx) = max_num {
                if mx < start_num || mx > 64 {
                    return Err(QfError::regex_bound(format!(
                        "bounded quantifier {{{start_num},{mx}}} exceeds bound 64"
                    )));
                }
            } else if start_num > 64 {
                return Err(QfError::regex_bound(format!(
                    "bounded quantifier {{{start_num},}} exceeds bound 64"
                )));
            }
            (start_num, max_num)
        }
        _ => return Ok(atom),
    };

    // Consume optional lazy '?' qualifier without changing match existence
    if *pos < chars.len() && chars[*pos] == '?' {
        *pos += 1;
    }

    Ok(RegexAst::Repeat {
        inner: Box::new(atom),
        min,
        max,
    })
}

fn parse_uint(chars: &[char], pos: &mut usize) -> QfResult<usize> {
    let start = *pos;
    while *pos < chars.len() && chars[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err(QfError::regex_bound("expected integer in quantifier"));
    }
    let s: String = chars[start..*pos].iter().collect();
    s.parse::<usize>()
        .map_err(|_| QfError::regex_bound("quantifier integer overflow"))
}

struct Fragment {
    start: usize,
    exits: Vec<usize>,
}

struct NfaBuilder {
    states: Vec<NfaNode>,
    max_states: usize,
}

impl NfaBuilder {
    fn push(&mut self, node: NfaNode) -> QfResult<usize> {
        if self.states.len() >= self.max_states {
            return Err(QfError::regex_bound(format!(
                "compiled regex NFA exceeded max_states {}",
                self.max_states
            )));
        }
        let id = self.states.len();
        self.states.push(node);
        Ok(id)
    }

    fn patch(&mut self, exits: Vec<usize>, target: usize) {
        for idx in exits {
            match &mut self.states[idx] {
                NfaNode::Jump { out }
                | NfaNode::Char { out, .. }
                | NfaNode::AnchorStart { out }
                | NfaNode::AnchorEnd { out } => *out = target,
                NfaNode::Split { out1, out2 } => {
                    if *out1 == usize::MAX {
                        *out1 = target;
                    }
                    if *out2 == usize::MAX {
                        *out2 = target;
                    }
                }
                NfaNode::Match => {}
            }
        }
    }

    fn compile_ast(&mut self, ast: &RegexAst) -> QfResult<Fragment> {
        match ast {
            RegexAst::Empty => {
                let id = self.push(NfaNode::Jump { out: usize::MAX })?;
                Ok(Fragment {
                    start: id,
                    exits: vec![id],
                })
            }
            RegexAst::AnchorStart => {
                let id = self.push(NfaNode::AnchorStart { out: usize::MAX })?;
                Ok(Fragment {
                    start: id,
                    exits: vec![id],
                })
            }
            RegexAst::AnchorEnd => {
                let id = self.push(NfaNode::AnchorEnd { out: usize::MAX })?;
                Ok(Fragment {
                    start: id,
                    exits: vec![id],
                })
            }
            RegexAst::Atom(pred) => {
                let id = self.push(NfaNode::Char {
                    pred: pred.clone(),
                    out: usize::MAX,
                })?;
                Ok(Fragment {
                    start: id,
                    exits: vec![id],
                })
            }
            RegexAst::Concat(items) => {
                let mut iter = items.iter();
                let first = match iter.next() {
                    Some(f) => self.compile_ast(f)?,
                    None => return self.compile_ast(&RegexAst::Empty),
                };
                let start = first.start;
                let mut prev_exits = first.exits;
                for item in iter {
                    let next = self.compile_ast(item)?;
                    self.patch(prev_exits, next.start);
                    prev_exits = next.exits;
                }
                Ok(Fragment {
                    start,
                    exits: prev_exits,
                })
            }
            RegexAst::Alt(branches) => {
                if branches.is_empty() {
                    return self.compile_ast(&RegexAst::Empty);
                }
                let mut compiled = Vec::with_capacity(branches.len());
                for b in branches {
                    compiled.push(self.compile_ast(b)?);
                }
                let mut cur = compiled.pop().unwrap();
                while let Some(left) = compiled.pop() {
                    let split = self.push(NfaNode::Split {
                        out1: left.start,
                        out2: cur.start,
                    })?;
                    let mut exits = left.exits;
                    exits.extend(cur.exits);
                    cur = Fragment {
                        start: split,
                        exits,
                    };
                }
                Ok(cur)
            }
            RegexAst::Repeat { inner, min, max } => {
                let mut parts = Vec::new();
                for _ in 0..*min {
                    parts.push(self.compile_ast(inner)?);
                }
                match max {
                    None => {
                        let rep = self.compile_ast(inner)?;
                        let split = self.push(NfaNode::Split {
                            out1: rep.start,
                            out2: usize::MAX,
                        })?;
                        self.patch(rep.exits, split);
                        parts.push(Fragment {
                            start: split,
                            exits: vec![split],
                        });
                    }
                    Some(mx) => {
                        for _ in *min..*mx {
                            let opt = self.compile_ast(inner)?;
                            let split = self.push(NfaNode::Split {
                                out1: opt.start,
                                out2: usize::MAX,
                            })?;
                            let mut exits = opt.exits;
                            exits.push(split);
                            parts.push(Fragment {
                                start: split,
                                exits,
                            });
                        }
                    }
                }
                if parts.is_empty() {
                    return self.compile_ast(&RegexAst::Empty);
                }
                let start = parts[0].start;
                let mut prev_exits = std::mem::take(&mut parts[0].exits);
                for p in parts.into_iter().skip(1) {
                    self.patch(prev_exits, p.start);
                    prev_exits = p.exits;
                }
                Ok(Fragment {
                    start,
                    exits: prev_exits,
                })
            }
        }
    }
}

fn extract_longest_literal(ast: &RegexAst) -> Option<String> {
    let mut best = String::new();
    let mut cur = String::new();
    collect_literals(ast, &mut cur, &mut best);
    if cur.len() > best.len() {
        best = cur;
    }
    if best.len() >= 3 {
        Some(best)
    } else {
        None
    }
}

fn collect_literals(ast: &RegexAst, cur: &mut String, best: &mut String) {
    match ast {
        RegexAst::Atom(CharPredicate::Literal(c)) => {
            cur.push(*c);
            if cur.len() > best.len() {
                *best = cur.clone();
            }
        }
        RegexAst::Concat(items) => {
            for i in items {
                collect_literals(i, cur, best);
            }
        }
        _ => cur.clear(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_matches_bounded_regex() {
        let re = BoundedRegex::compile(r"^https://ads\.qf\.test/slot-[0-9]{1,3}\.png$", true, 256, 4096)
            .expect("compile");
        assert!(re
            .is_match("https://ads.qf.test/slot-42.png")
            .expect("match"));
        assert!(!re
            .is_match("https://ads.qf.test/slot-1234.png")
            .expect("match"));
    }

    #[test]
    fn rejects_lookarounds_backreferences_and_excessive_states() {
        assert!(BoundedRegex::compile(r"(?=ads)banner", true, 256, 4096).is_err());
        assert!(BoundedRegex::compile(r"(a+)\1", true, 256, 4096).is_err());
        assert!(BoundedRegex::compile(r"a{50}b{50}", true, 16, 4096).is_err());
    }
}
