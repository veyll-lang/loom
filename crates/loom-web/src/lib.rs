//! Self-contained, zero-CDN offline web portal assets for **Loom** (`veyll-lang/loom`).

pub const INDEX_HTML: &str = include_str!("assets/index.html");
pub const STYLE_CSS: &str = include_str!("assets/loom.css");
pub const APP_JS: &str = include_str!("assets/loom.js");
pub const LOOM_ICON_SVG: &str = include_str!("../../../assets/veyll-loom.svg");
pub const LOOM_ICON_DARK_SVG: &str = include_str!("../../../assets/veyll-loom-icon-dark.svg");
pub const LOOM_ICON_LIGHT_SVG: &str = include_str!("../../../assets/veyll-loom-icon-light.svg");
pub const VYLPKG_ICON_SVG: &str = include_str!("../../../assets/icons/veyll-vylpkg-icon.svg");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_external_cdns_and_veyll_tokens() {
        for asset in [INDEX_HTML, STYLE_CSS, APP_JS] {
            assert!(!asset.contains("https://"));
            assert!(!asset.contains("http://cdn."));
            assert!(!asset.contains("fonts.googleapis.com"));
        }
        assert!(!INDEX_HTML.contains("Weave verified modules"));
        assert!(!INDEX_HTML.contains("theme-toggle"));
        assert!(!STYLE_CSS.contains("Weave verified modules"));
        assert!(STYLE_CSS.contains("#07090D"));
        assert!(STYLE_CSS.contains("#34D399"));
        assert!(STYLE_CSS.contains("#0F8A5F"));
        assert!(STYLE_CSS.contains("--bg-dropdown"));
        assert!(STYLE_CSS.contains("appearance: none"));
        assert!(STYLE_CSS.contains("backdrop-filter"));
        assert!(STYLE_CSS.contains("prefers-reduced-motion: reduce"));
        assert!(STYLE_CSS.contains(":focus-visible"));
        assert!(INDEX_HTML.contains('●'));
        assert!(INDEX_HTML.contains('▲'));
        assert!(INDEX_HTML.contains('✕'));
        assert!(INDEX_HTML.contains("feTurbulence"));
        assert!(INDEX_HTML.contains("Knots"));
        assert!(INDEX_HTML.contains("Strands"));
        assert!(INDEX_HTML.contains("Weaves"));
        assert!(INDEX_HTML.contains("loom-dropdown"));
        assert!(INDEX_HTML.contains("theme-dark-btn"));
        assert!(INDEX_HTML.contains("auth-modal"));
        assert!(INDEX_HTML.contains("view-profile"));
        assert!(INDEX_HTML.contains("view-settings"));
        assert!(INDEX_HTML.contains("publish-drawer"));
        assert!(INDEX_HTML.contains("view-constraints"));
        assert!(APP_JS.contains("role=\"tablist\""));
        assert!(APP_JS.contains("renderInteractiveDag"));
        assert!(VYLPKG_ICON_SVG.contains("<svg"));
        assert!(LOOM_ICON_DARK_SVG.contains("<svg"));
        assert!(LOOM_ICON_LIGHT_SVG.contains("<svg"));
    }
}
