use crate::ui::theme::{ACCENT_BLURPLE, BOLD_FONT_FAMILY, TEXT_MUTED, TEXT_NORMAL, TEXT_PRIMARY};
use cescord_client_core::markdown_parser::{MdSpanKind, parse_markdown_spans};
use egui::{Color32, FontFamily, FontId, TextFormat, text::LayoutJob};

/// Converts pure Markdown span tokens from `cescord-client-core::markdown_parser` into an `egui::text::LayoutJob`.
pub fn build_markdown_layout(input: &str, base_size: f32) -> LayoutJob {
    let mut job = LayoutJob::default();
    for span in parse_markdown_spans(input) {
        let fmt = match span.kind {
            MdSpanKind::Plain | MdSpanKind::Newline => TextFormat {
                font_id: FontId::new(base_size, FontFamily::Proportional),
                color: TEXT_NORMAL,
                ..Default::default()
            },
            MdSpanKind::Bold => TextFormat {
                font_id: FontId::new(base_size, FontFamily::Name(BOLD_FONT_FAMILY.into())),
                color: Color32::WHITE,
                ..Default::default()
            },
            MdSpanKind::Italic => TextFormat {
                font_id: FontId::new(base_size, FontFamily::Proportional),
                color: TEXT_NORMAL,
                italics: true,
                ..Default::default()
            },
            MdSpanKind::QuotePrefix | MdSpanKind::QuoteBody => TextFormat {
                font_id: FontId::new(base_size, FontFamily::Proportional),
                color: TEXT_MUTED,
                ..Default::default()
            },
            MdSpanKind::Code => TextFormat {
                font_id: FontId::monospace(base_size - 0.5),
                color: Color32::from_rgb(225, 232, 240),
                background: Color32::from_rgb(30, 31, 34),
                ..Default::default()
            },
            MdSpanKind::Mention => TextFormat {
                font_id: FontId::proportional(base_size),
                color: Color32::from_rgb(201, 205, 251),
                background: ACCENT_BLURPLE.linear_multiply(0.35),
                ..Default::default()
            },
        };
        if !matches!(span.kind, MdSpanKind::Newline) && span.kind != MdSpanKind::Plain {
            let _ = TEXT_PRIMARY;
        }
        job.append(&span.text, 0.0, fmt);
    }
    job
}
