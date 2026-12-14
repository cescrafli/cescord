use crate::ui::theme::{ACCENT_BLURPLE, TEXT_MUTED, TEXT_NORMAL, TEXT_PRIMARY};
use egui::{Color32, FontFamily, FontId, TextFormat, text::LayoutJob};

/// Builds a rich `LayoutJob` supporting `**bold**`, `*italic*`, `` `code` ``,
/// `> blockquote`, and `@mention` highlights without panicking on unclosed markers.
pub fn build_markdown_layout(input: &str, base_size: f32) -> LayoutJob {
    let mut job = LayoutJob::default();
    let lines: Vec<&str> = input.split('\n').collect();
    let mut in_fence = false;

    for (idx, raw_line) in lines.iter().enumerate() {
        if idx > 0 {
            append_plain(&mut job, "\n", base_size, TEXT_NORMAL, false, false);
        }
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            append_code(&mut job, raw_line, base_size - 0.5);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("> ") {
            append_plain(&mut job, "▎ ", base_size, TEXT_MUTED, false, false);
            parse_inline(&mut job, rest, base_size, TEXT_MUTED);
        } else {
            parse_inline(&mut job, raw_line, base_size, TEXT_NORMAL);
        }
    }

    job
}

fn parse_inline(job: &mut LayoutJob, text: &str, size: f32, default_col: Color32) {
    let mut i = 0;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        // Inline code: `...`
        if bytes[i] == b'`'
            && let Some(end_rel) = text[i + 1..].find('`')
        {
            let inner = &text[i + 1..i + 1 + end_rel];
            if !inner.is_empty() {
                append_code(job, inner, size - 0.5);
                i += 2 + end_rel;
                continue;
            }
        }

        // Bold: **...**
        if text[i..].starts_with("**")
            && let Some(end_rel) = text[i + 2..].find("**")
        {
            let inner = &text[i + 2..i + 2 + end_rel];
            if !inner.is_empty() {
                append_plain(job, inner, size, TEXT_PRIMARY, true, false);
                i += 4 + end_rel;
                continue;
            }
        }

        // Italic: *...*
        if bytes[i] == b'*'
            && !text[i..].starts_with("**")
            && let Some(end_rel) = text[i + 1..].find('*')
        {
            let inner = &text[i + 1..i + 1 + end_rel];
            if !inner.is_empty() {
                append_plain(job, inner, size, default_col, false, true);
                i += 2 + end_rel;
                continue;
            }
        }

        // @mention highlight
        if bytes[i] == b'@' {
            let after = &text[i + 1..];
            let end_rel = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .unwrap_or(after.len());
            if end_rel > 0 {
                let mention = &text[i..i + 1 + end_rel];
                job.append(
                    mention,
                    0.0,
                    TextFormat {
                        font_id: FontId::proportional(size),
                        color: Color32::from_rgb(201, 205, 251),
                        background: ACCENT_BLURPLE.linear_multiply(0.35),
                        ..Default::default()
                    },
                );
                i += 1 + end_rel;
                continue;
            }
        }

        // Consume up to next special marker safely at UTF-8 char boundary
        let ch = text[i..].chars().next().unwrap();
        let next_start = i + ch.len_utf8();
        let mut end = next_start;
        while end < bytes.len() {
            let b = bytes[end];
            if b == b'`' || b == b'*' || b == b'@' {
                break;
            }
            let c = text[end..].chars().next().unwrap();
            end += c.len_utf8();
        }
        append_plain(job, &text[i..end], size, default_col, false, false);
        i = end;
    }
}

fn append_plain(
    job: &mut LayoutJob,
    s: &str,
    size: f32,
    color: Color32,
    bold: bool,
    italics: bool,
) {
    job.append(
        s,
        0.0,
        TextFormat {
            font_id: FontId::new(
                if bold { size + 0.2 } else { size },
                FontFamily::Proportional,
            ),
            color,
            italics,
            // Strong emphasis simulated via extra-bright primary text + slight scale
            ..Default::default()
        },
    );
}

fn append_code(job: &mut LayoutJob, s: &str, size: f32) {
    job.append(
        s,
        0.0,
        TextFormat {
            font_id: FontId::monospace(size),
            color: Color32::from_rgb(225, 232, 240),
            background: Color32::from_rgb(30, 31, 34),
            ..Default::default()
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_handles_bold_code_mentions_and_unclosed_delimiters() {
        let job = build_markdown_layout(
            "Halo **Bos** cek `ML-KEM-768` dan @cescr *keren*! Unclosed **bintang `backtick",
            14.0,
        );
        assert!(job.text.contains("Bos"));
        assert!(job.text.contains("ML-KEM-768"));
        assert!(job.text.contains("@cescr"));
        assert!(job.text.contains("Unclosed **bintang `backtick"));

        let quote = build_markdown_layout("> kutipan\n```\nlet x = 1;\n```", 14.0);
        assert!(quote.text.contains("▎ kutipan"));
        assert!(quote.text.contains("let x = 1;"));
    }
}
