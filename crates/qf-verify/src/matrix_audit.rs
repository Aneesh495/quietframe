use qf_adapters::{PlatformMediaMatrix, SupportLevel};
use qf_core::{QfError, QfResult, TargetPlatform};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixAuditReport {
    pub total_entries: usize,
    pub supported_verified_entries: usize,
    pub unverified_entries: usize,
    pub unfilterable_entries: usize,
    pub passed: bool,
}

/// Audits `PlatformMediaMatrix` to guarantee no unverified runtime (such as Safari without Xcode)
/// or boundary-unfilterable surface (such as mixed first-party video streams) is misrepresented.
pub fn audit_platform_media_matrix(
    matrix: &PlatformMediaMatrix,
    chromium_e2e_verified: bool,
    firefox_e2e_verified: bool,
    safari_xcode_verified: bool,
    dns_verified: bool,
) -> QfResult<MatrixAuditReport> {
    let mut supported_verified = 0usize;
    let mut unverified = 0usize;
    let mut unfilterable = 0usize;

    for entry in &matrix.entries {
        if entry.support == SupportLevel::UnfilterableByBoundary {
            unfilterable += 1;
            continue;
        }
        if entry.support == SupportLevel::UnverifiedHostEnvironment {
            if entry.verified_in_ci_or_local {
                return Err(QfError::verification_failed(format!(
                    "matrix entry {:?}/{:?} marked UnverifiedHostEnvironment yet claims verified=true",
                    entry.platform, entry.surface
                )));
            }
            unverified += 1;
            continue;
        }

        let allowed_verified = match entry.platform {
            TargetPlatform::ChromiumMv3 => chromium_e2e_verified,
            TargetPlatform::FirefoxWebExt => firefox_e2e_verified,
            TargetPlatform::SafariContentBlocker => safari_xcode_verified,
            TargetPlatform::LocalDns => dns_verified,
            TargetPlatform::ReferenceInterpreter => true,
        };

        if entry.verified_in_ci_or_local && !allowed_verified {
            return Err(QfError::verification_failed(format!(
                "matrix entry {:?}/{:?} claims verified_in_ci_or_local without supporting evidence",
                entry.platform, entry.surface
            )));
        }

        if entry.verified_in_ci_or_local {
            supported_verified += 1;
        } else {
            unverified += 1;
        }
    }

    Ok(MatrixAuditReport {
        total_entries: matrix.entries.len(),
        supported_verified_entries: supported_verified,
        unverified_entries: unverified,
        unfilterable_entries: unfilterable,
        passed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_adapters::build_platform_media_matrix;

    #[test]
    fn rejects_unsubstantiated_safari_claim_and_passes_honest_matrix() {
        let matrix = build_platform_media_matrix(false);
        let ok = audit_platform_media_matrix(&matrix, true, true, false, true).expect("audit");
        assert!(ok.passed);
        assert!(ok.unverified_entries > 0);
        assert!(ok.unfilterable_entries >= 6);

        let inflated = build_platform_media_matrix(true);
        assert!(audit_platform_media_matrix(&inflated, true, true, false, true).is_err());
    }
}
