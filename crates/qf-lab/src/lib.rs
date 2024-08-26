//! Local breakage laboratory, synthetic multi-class media fixtures,
//! shared-host video+ad test site, reproducible breakage replay, and Axum control-plane server.

pub mod a11y_audit;
pub mod csp_isolation_check;
pub mod extended_api;
pub mod fixture_generator;
pub mod fixtures;
pub mod har_recorder;
pub mod html_report;
pub mod profile_runner;
pub mod replay;
pub mod scenario_matrix;
pub mod server;
pub mod synthetic_catalog;
pub mod vmap_vast_sim;
pub mod ws_beacon_trap;

pub use fixtures::{
    animated_promo_gif, banner_static_svg, frame_creative_html, hero_photo_svg, lab_suite_html,
    pixel_1x1_gif, popup_landing_html, shared_video_page_html, unsupported_stitched_html,
    FixtureAsset,
};
pub use replay::{run_site_owner_breakage_replay, BreakageReplayReport, FixtureCheckResult};
pub use server::{start_lab_server, LabServerHandle, LabState};
