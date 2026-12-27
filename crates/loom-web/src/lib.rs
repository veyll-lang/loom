//! Self-contained, zero-CDN offline web portal assets for **Loom** (`veyll-lang/loom`).

pub const INDEX_HTML: &str = include_str!("assets/index.html");
pub const STYLE_CSS: &str = include_str!("assets/loom.css");
pub const APP_JS: &str = include_str!("assets/loom.js");
pub const LOOM_ICON_SVG: &str = include_str!("../../../assets/veyll-loom.svg");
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
        assert!(STYLE_CSS.contains("#34D399"));
        assert!(STYLE_CSS.contains("#0F8A5F"));
        assert!(STYLE_CSS.contains("prefers-reduced-motion: reduce"));
        assert!(STYLE_CSS.contains(":focus-visible"));
        assert!(INDEX_HTML.contains('●'));
        assert!(INDEX_HTML.contains('▲'));
        assert!(INDEX_HTML.contains('✕'));
        assert!(INDEX_HTML.contains("view-constraints"));
        assert!(APP_JS.contains("role=\"tablist\""));
        assert!(VYLPKG_ICON_SVG.contains("<svg"));
    }
}
