//! Nerd Font provider glyphs and display labels shared by the CLI and the
//! TUI. Set `MAOLINE_NO_ICONS` (to anything) to turn the glyphs off.

use std::sync::OnceLock;

use crate::event::Severity;

/// A provider glyph and its brand colour (RGB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icon {
    pub glyph: &'static str,
    pub rgb: (u8, u8, u8),
}

/// Whether glyphs are wanted at all (`MAOLINE_NO_ICONS` unset).
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("MAOLINE_NO_ICONS").is_none())
}

/// The glyph for a provider kind (`SourceStatus.kind`); none for unknown
/// kinds.
pub fn for_kind(kind: &str) -> Option<Icon> {
    let (glyph, rgb) = match kind {
        "openstack" => ("\u{e856}", (0xED, 0x19, 0x44)),
        "oci" => ("\u{e859}", (0xC7, 0x46, 0x34)),
        "wasabi" => ("\u{f1415}", (0x01, 0xCD, 0x3E)),
        "guest" => ("\u{e795}", (0x9A, 0x9A, 0x9A)),
        _ => return None,
    };
    Some(Icon { glyph, rgb })
}

/// The glyph for a source. `kind` is what the status map says about it;
/// the built-in `guest` source is recognised by name when the status is
/// not there yet. Always none when icons are disabled.
pub fn for_source(name: &str, kind: Option<&str>) -> Option<Icon> {
    if !enabled() {
        return None;
    }
    match kind {
        Some(k) if !k.is_empty() => for_kind(k),
        _ if name == "guest" => for_kind("guest"),
        _ => None,
    }
}

/// Upper-case severity for display (JSON and config stay lower-case).
pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::Warning => "WARNING",
        Severity::Info => "INFO",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_kinds() {
        assert_eq!(for_kind("openstack").unwrap().glyph, "\u{e856}");
        assert_eq!(for_kind("oci").unwrap().glyph, "\u{e859}");
        assert_eq!(for_kind("wasabi").unwrap().glyph, "\u{f1415}");
        assert_eq!(for_kind("guest").unwrap().glyph, "\u{e795}");
        assert!(for_kind("other").is_none());
        assert!(for_kind("").is_none());
    }

    #[test]
    fn labels_are_upper_case() {
        assert_eq!(severity_label(Severity::Critical), "CRITICAL");
        assert_eq!(severity_label(Severity::Warning), "WARNING");
        assert_eq!(severity_label(Severity::Info), "INFO");
    }
}
