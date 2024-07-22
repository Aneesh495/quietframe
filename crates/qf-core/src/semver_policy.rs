use crate::error::{QfError, QfResult};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;

/// Parsed SemVer 2.0.0 version structure used across filter bundles, IR snapshots, and policy updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Option<String>,
}

/// Version upgrade classification for anti-downgrade and breaking-change gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionTransition {
    DowngradeRejected,
    Identical,
    CompatibleMinorOrPatchUpgrade,
    MajorSchemaUpgrade,
}

impl PolicySemVer {
    /// Parses a canonical dotted SemVer string (`1.2.3` or `1.2.3-rc.1`).
    pub fn parse(raw: &str) -> QfResult<Self> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let without_build = trimmed.split('+').next().unwrap_or(trimmed);
        let (core, pre_release) = match without_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
            Some((_, _)) => {
                return Err(QfError::config_invalid(format!(
                    "empty pre-release suffix in version `{raw}`"
                )));
            }
            None => (without_build, None),
        };

        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(QfError::config_invalid(format!(
                "SemVer `{raw}` must have MAJOR.MINOR.PATCH"
            )));
        }
        let major = parse_num_component(parts[0], raw)?;
        let minor = parse_num_component(parts[1], raw)?;
        let patch = parse_num_component(parts[2], raw)?;
        Ok(Self {
            major,
            minor,
            patch,
            pre_release,
        })
    }

    /// Checks whether `self` satisfies a simple caret (`^M.m.p`), tilde (`~M.m.p`), or `>=M.m.p` constraint.
    pub fn satisfies(&self, requirement: &str) -> QfResult<bool> {
        let req = requirement.trim();
        if let Some(rest) = req.strip_prefix('^') {
            let bound = Self::parse(rest)?;
            if self < &bound {
                return Ok(false);
            }
            if bound.major > 0 {
                return Ok(self.major == bound.major);
            }
            if bound.minor > 0 {
                return Ok(self.major == 0 && self.minor == bound.minor);
            }
            return Ok(self.major == 0 && self.minor == 0 && self.patch == bound.patch);
        }
        if let Some(rest) = req.strip_prefix('~') {
            let bound = Self::parse(rest)?;
            return Ok(self >= &bound && self.major == bound.major && self.minor == bound.minor);
        }
        if let Some(rest) = req.strip_prefix(">=") {
            let bound = Self::parse(rest)?;
            return Ok(self >= &bound);
        }
        let exact = Self::parse(req)?;
        Ok(self == &exact)
    }

    /// Classifies transitioning from `current` version to `incoming` candidate version.
    pub fn classify_transition(current: &Self, incoming: &Self) -> VersionTransition {
        match incoming.cmp(current) {
            Ordering::Less => VersionTransition::DowngradeRejected,
            Ordering::Equal => VersionTransition::Identical,
            Ordering::Greater => {
                if incoming.major > current.major {
                    VersionTransition::MajorSchemaUpgrade
                } else {
                    VersionTransition::CompatibleMinorOrPatchUpgrade
                }
            }
        }
    }
}

impl Ord for PolicySemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre_release, &other.pre_release) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for PolicySemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PolicySemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre_release {
            Some(pre) => write!(f, "{}.{}.{}-{}", self.major, self.minor, self.patch, pre),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

fn parse_num_component(part: &str, full: &str) -> QfResult<u64> {
    if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
        return Err(QfError::config_invalid(format!(
            "invalid SemVer numeric component `{part}` in `{full}`"
        )));
    }
    part.parse::<u64>()
        .map_err(|_| QfError::config_invalid(format!("non-integer SemVer component `{part}`")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_semver_precedence_caret_bounds_and_downgrade_checks() {
        let v100_rc = PolicySemVer::parse("1.0.0-rc.1").expect("rc");
        let v100 = PolicySemVer::parse("1.0.0").expect("stable");
        let v120 = PolicySemVer::parse("v1.2.0").expect("v1.2.0");
        let v200 = PolicySemVer::parse("2.0.0").expect("v2.0.0");

        assert!(v100_rc < v100);
        assert!(v120.satisfies("^1.0.0").expect("caret ok"));
        assert!(!v200.satisfies("^1.0.0").expect("caret excl"));
        assert!(v120.satisfies("~1.2.0").expect("tilde ok"));
        assert_eq!(
            PolicySemVer::classify_transition(&v120, &v100),
            VersionTransition::DowngradeRejected
        );
        assert_eq!(
            PolicySemVer::classify_transition(&v100, &v120),
            VersionTransition::CompatibleMinorOrPatchUpgrade
        );
        assert_eq!(
            PolicySemVer::classify_transition(&v120, &v200),
            VersionTransition::MajorSchemaUpgrade
        );
    }
}
