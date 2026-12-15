//! Pure UTF-8-safe Markdown span parser decoupled from `egui` for zero-GUI fuzzing and testing.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MdSpanKind {
    Plain,
    Bold,
    Italic,
    Code,
    QuotePrefix,
    QuoteBody,
    Mention,
    Newline,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MdSpan {
    pub kind: MdSpanKind,
    pub text: String,
}

/// Parses lines of Markdown supporting ```code blocks```, `> blockquote`, `**bold**`,
/// `*italic*`, `` `code` ``, and `@mention` highlights strictly on valid UTF-8 boundaries.
pub fn parse_markdown_spans(input: &str) -> Vec<MdSpan> {
    let mut out = Vec::new();
    let mut in_fence = false;

    for (idx, raw_line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push(MdSpan {
                kind: MdSpanKind::Newline,
                text: "\n".into(),
            });
        }
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            out.push(MdSpan {
                kind: MdSpanKind::Code,
                text: raw_line.to_string(),
            });
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("> ") {
            out.push(MdSpan {
                kind: MdSpanKind::QuotePrefix,
                text: "▎ ".into(),
            });
            parse_inline(&mut out, rest, true);
        } else {
            parse_inline(&mut out, raw_line, false);
        }
    }

    out
}

fn parse_inline(out: &mut Vec<MdSpan>, text: &str, in_quote: bool) {
    let mut i = 0;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        // Inline code: `...`
        if bytes[i] == b'`'
            && let Some(end_rel) = text[i + 1..].find('`')
        {
            let inner = &text[i + 1..i + 1 + end_rel];
            if !inner.is_empty() {
                out.push(MdSpan {
                    kind: MdSpanKind::Code,
                    text: inner.to_string(),
                });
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
                out.push(MdSpan {
                    kind: MdSpanKind::Bold,
                    text: inner.to_string(),
                });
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
                out.push(MdSpan {
                    kind: MdSpanKind::Italic,
                    text: inner.to_string(),
                });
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
                out.push(MdSpan {
                    kind: MdSpanKind::Mention,
                    text: text[i..i + 1 + end_rel].to_string(),
                });
                i += 1 + end_rel;
                continue;
            }
        }

        // Advance safely at UTF-8 char boundary up to the next marker byte.
        let ch = text[i..].chars().next().unwrap();
        let mut end = i + ch.len_utf8();
        while end < bytes.len() {
            let b = bytes[end];
            if b == b'`' || b == b'*' || b == b'@' {
                break;
            }
            let c = text[end..].chars().next().unwrap();
            end += c.len_utf8();
        }
        out.push(MdSpan {
            kind: if in_quote {
                MdSpanKind::QuoteBody
            } else {
                MdSpanKind::Plain
            },
            text: text[i..end].to_string(),
        });
        i = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_utf8_markdown_fuzz_never_panics() {
        let samples = [
            "Halo **Bos** cek `ML-KEM-768` dan @cescr *keren*! Unclosed **bintang `backtick",
            "> kutipan **tebal**\n```\nlet x = 1;\n```",
            "🦆🚀✨**émoji** `@user_1-2` `````` **** ```\n> line",
        ];
        for s in samples {
            let spans = parse_markdown_spans(s);
            assert!(!spans.is_empty());
        }

        // 15,000 random UTF-8 fuzz strings with markers, zero-width chars, and emojis
        let palette = [
            'a', ' ', '*', '`', '@', '>', '\n', '_', '-', '🦆', 'é', '中', '\u{200D}', '!',
        ];
        let mut seed: u64 = 0x517C_C1B7_2722_0A95;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed
        };
        for _ in 0..15_000 {
            let len = (next() as usize) % 180;
            let s: String = (0..len)
                .map(|_| palette[(next() as usize) % palette.len()])
                .collect();
            let spans = parse_markdown_spans(&s);
            assert!(spans.len() <= s.len() + 2);
        }
    }
}
