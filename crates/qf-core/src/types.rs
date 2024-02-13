use serde::{Deserialize, Serialize};

/// Supported web resource classifications mapped consistently across compiler, reference interpreter, and adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ResourceType {
    Document,
    Subdocument,
    Script,
    Stylesheet,
    Image,
    Font,
    XmlHttpRequest,
    Media,
    WebSocket,
    Ping,
    Object,
    Popup,
    Other,
}

impl ResourceType {
    pub const ALL: [ResourceType; 13] = [
        Self::Document,
        Self::Subdocument,
        Self::Script,
        Self::Stylesheet,
        Self::Image,
        Self::Font,
        Self::XmlHttpRequest,
        Self::Media,
        Self::WebSocket,
        Self::Ping,
        Self::Object,
        Self::Popup,
        Self::Other,
    ];

    pub const fn bit(self) -> u16 {
        match self {
            Self::Document => 1 << 0,
            Self::Subdocument => 1 << 1,
            Self::Script => 1 << 2,
            Self::Stylesheet => 1 << 3,
            Self::Image => 1 << 4,
            Self::Font => 1 << 5,
            Self::XmlHttpRequest => 1 << 6,
            Self::Media => 1 << 7,
            Self::WebSocket => 1 << 8,
            Self::Ping => 1 << 9,
            Self::Object => 1 << 10,
            Self::Popup => 1 << 11,
            Self::Other => 1 << 12,
        }
    }

    pub fn from_keyword(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "document" | "main_frame" | "doc" => Some(Self::Document),
            "subdocument" | "sub_frame" | "iframe" => Some(Self::Subdocument),
            "script" => Some(Self::Script),
            "stylesheet" | "css" => Some(Self::Stylesheet),
            "image" | "img" => Some(Self::Image),
            "font" => Some(Self::Font),
            "xmlhttprequest" | "xhr" | "fetch" => Some(Self::XmlHttpRequest),
            "media" | "video" | "audio" => Some(Self::Media),
            "websocket" | "ws" => Some(Self::WebSocket),
            "ping" | "beacon" => Some(Self::Ping),
            "object" => Some(Self::Object),
            "popup" => Some(Self::Popup),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    pub fn as_chromium_dnr_str(self) -> &'static str {
        match self {
            Self::Document => "main_frame",
            Self::Subdocument => "sub_frame",
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::XmlHttpRequest => "xmlhttprequest",
            Self::Media => "media",
            Self::WebSocket => "websocket",
            Self::Ping => "ping",
            Self::Object => "object",
            Self::Popup => "main_frame",
            Self::Other => "other",
        }
    }
}

/// Bitmask over `ResourceType` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceTypeMask(pub u16);

impl ResourceTypeMask {
    pub const ALL: Self = Self((1 << 13) - 1);
    /// Standard subresource default (excludes top-level document and popup unless specified).
    pub const DEFAULT_SUBRESOURCE: Self =
        Self(Self::ALL.0 & !ResourceType::Document.bit() & !ResourceType::Popup.bit());
    pub const EMPTY: Self = Self(0);

    pub const fn empty() -> Self {
        Self::EMPTY
    }

    pub const fn contains(self, rt: ResourceType) -> bool {
        (self.0 & rt.bit()) != 0
    }

    pub fn insert(&mut self, rt: ResourceType) {
        self.0 |= rt.bit();
    }

    pub fn remove(&mut self, rt: ResourceType) {
        self.0 &= !rt.bit();
    }

    pub fn to_vec(self) -> Vec<ResourceType> {
        ResourceType::ALL
            .iter()
            .copied()
            .filter(|rt| self.contains(*rt))
            .collect()
    }
}

/// Policy category used for explicit category-level toggles and UI attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCategory {
    Ads,
    Trackers,
    Popups,
    VideoAds,
    Cosmetic,
    ProtectiveWarn,
    Compatibility,
}

/// Target runtime adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    ChromiumMv3,
    FirefoxWebExt,
    SafariContentBlocker,
    LocalDns,
    ReferenceInterpreter,
}

/// Action taken by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Block,
    Allow,
    HideCosmetic,
    BlockPopup,
    WarnProtective,
    Unchanged,
}

/// Explicit precedence tier used for deterministic conflict resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrecedenceTier {
    DefaultAllow = 0,
    StandardBlock = 10,
    StandardException = 20,
    ImportantBlock = 30,
    ImportantException = 40,
    CategoryOverride = 50,
    PersistentSiteOverride = 60,
    TemporarySiteOverride = 70,
    ProtectiveSafetyWarning = 80,
}

/// Explicit per-site, temporary, or per-category override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OverrideScope {
    TemporarySite {
        host: String,
        allow: bool,
        expires_at_unix: u64,
        category: Option<PolicyCategory>,
        reason: String,
    },
    PersistentSite {
        host: String,
        allow: bool,
        category: Option<PolicyCategory>,
        reason: String,
    },
    CategoryToggle {
        category: PolicyCategory,
        enabled: bool,
        reason: String,
    },
}

/// Breakage and creative classes tracked in the local lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakageClass {
    StaticBanner,
    AnimatedGif,
    OverlayModal,
    ThirdPartyTracker,
    NestedFrameCreative,
    PopupWindow,
    SeparatelyAddressedVideoAd,
    MixedFirstPartyVideo,
    LoginAndNavigation,
    ProtectiveMaliciousRedirect,
}

/// Expected visible or functional side effect shown to the user before or after enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedSideEffect {
    BlocksSubresourceRequest,
    CollapsesAdContainerLayout,
    BlocksAnalyticsOrBeacon,
    PreventsUnwantedPopup,
    BlocksSharedHostDnsWide,
    ShowsProtectiveInterstitial,
    PreservesLegitimatePlayback,
    NoOperation,
}

/// Safe undo recipe exposed in CLI, Web Console, and Browser UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeUndoRecipe {
    pub action_label: String,
    pub override_to_apply: Option<OverrideScope>,
    pub cli_command: String,
}

/// Canonical request descriptor evaluated identically by compiler and reference interpreter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestContext {
    pub request_url: String,
    pub initiator_url: Option<String>,
    pub frame_ancestors: Vec<String>,
    pub resource_type: ResourceType,
    pub timestamp_unix: u64,
    pub is_protective_opt_in: bool,
}

/// Full explainable outcome produced for every evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionTrace {
    pub action: RuleAction,
    pub precedence: PrecedenceTier,
    pub resource_type: ResourceType,
    pub category: Option<PolicyCategory>,
    pub rule_id: Option<String>,
    pub list_id: Option<String>,
    pub list_version: Option<String>,
    pub matched_pattern: Option<String>,
    pub expected_side_effect: ExpectedSideEffect,
    pub safe_undo: Option<SafeUndoRecipe>,
    pub override_applied: Option<String>,
    pub explanation: String,
}

/// Privacy-safe counters separating network blocks from cosmetic hides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryCounters {
    pub network_requests_evaluated: u64,
    pub network_requests_blocked: u64,
    pub network_requests_allowed: u64,
    pub network_bytes_blocked: u64,
    pub cosmetic_elements_hidden: u64,
    pub popups_blocked: u64,
    pub protective_warnings_shown: u64,
    pub dns_queries_blocked: u64,
    pub dns_queries_allowed: u64,
    pub telemetry_collection_enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_mask_round_trip() {
        let mut mask = ResourceTypeMask::empty();
        mask.insert(ResourceType::Script);
        mask.insert(ResourceType::Media);
        assert!(mask.contains(ResourceType::Script));
        assert!(mask.contains(ResourceType::Media));
        assert!(!mask.contains(ResourceType::Image));
        assert_eq!(mask.to_vec().len(), 2);
    }

    #[test]
    fn precedence_ordering_is_strict() {
        assert!(PrecedenceTier::TemporarySiteOverride > PrecedenceTier::PersistentSiteOverride);
        assert!(PrecedenceTier::PersistentSiteOverride > PrecedenceTier::CategoryOverride);
        assert!(PrecedenceTier::CategoryOverride > PrecedenceTier::ImportantException);
        assert!(PrecedenceTier::ImportantException > PrecedenceTier::ImportantBlock);
        assert!(PrecedenceTier::ImportantBlock > PrecedenceTier::StandardException);
        assert!(PrecedenceTier::StandardException > PrecedenceTier::StandardBlock);
    }
}
