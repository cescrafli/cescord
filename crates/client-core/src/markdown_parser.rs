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

fn push_text(out: &mut Vec<MdSpan>, kind: MdSpanKind, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.kind == kind
    {
        last.text.push_str(text);
        return;
    }
    out.push(MdSpan {
        kind,
        text: text.to_string(),
    });
}

fn is_mention_boundary(prev: Option<char>) -> bool {
    match prev {
        None => true,
        Some(c) => !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.',
    }
}

/// Parses lines of Markdown supporting ```code blocks```, `> blockquote`, `\*` escapes, `**bold**`,
/// `*italic*`, `` `code` ``, and word-bounded `@mention` highlights on valid UTF-8 boundaries.
pub fn parse_markdown_spans(input: &str) -> Vec<MdSpan> {
    let mut out = Vec::new();
    let mut in_fence = false;
    let mut emitted_line = false;

    for raw_line in input.split('\n') {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if emitted_line {
            out.push(MdSpan {
                kind: MdSpanKind::Newline,
                text: "\n".into(),
            });
        }
        emitted_line = true;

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

fn find_unescaped_str(haystack: &str, needle: &str) -> Option<usize> {
    let mut iter = haystack.char_indices();
    while let Some((idx, ch)) = iter.next() {
        if ch == '\\' {
            let _ = iter.next();
            continue;
        }
        if haystack[idx..].starts_with(needle) {
            return Some(idx);
        }
    }
    None
}

fn find_unescaped(haystack: &str, needle: char) -> Option<usize> {
    let mut iter = haystack.char_indices();
    while let Some((idx, ch)) = iter.next() {
        if ch == '\\' {
            let _ = iter.next();
            continue;
        }
        if ch == needle {
            return Some(idx);
        }
    }
    None
}

fn unescape_inline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(next) = chars.next()
        {
            out.push(next);
            continue;
        }
        out.push(c);
    }
    out
}

fn parse_inline(out: &mut Vec<MdSpan>, text: &str, in_quote: bool) {
    let plain_kind = if in_quote {
        MdSpanKind::QuoteBody
    } else {
        MdSpanKind::Plain
    };
    let mut i = 0;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        // Backslash escape: `\*`, `` \` ``, `\@`, `\\`
        if bytes[i] == b'\\'
            && let Some(escaped) = text[i + 1..].chars().next()
        {
            let mut tmp = [0u8; 4];
            let s = escaped.encode_utf8(&mut tmp);
            push_text(out, plain_kind.clone(), s);
            i += 1 + escaped.len_utf8();
            continue;
        }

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
            && let Some(end_rel) = find_unescaped_str(&text[i + 2..], "**")
        {
            let inner = &text[i + 2..i + 2 + end_rel];
            if !inner.is_empty() {
                out.push(MdSpan {
                    kind: MdSpanKind::Bold,
                    text: unescape_inline(inner),
                });
                i += 4 + end_rel;
                continue;
            }
        }

        // Italic: *...*
        if bytes[i] == b'*'
            && !text[i..].starts_with("**")
            && let Some(end_rel) = find_unescaped(&text[i + 1..], '*')
        {
            let inner = &text[i + 1..i + 1 + end_rel];
            if !inner.is_empty() {
                out.push(MdSpan {
                    kind: MdSpanKind::Italic,
                    text: unescape_inline(inner),
                });
                i += 2 + end_rel;
                continue;
            }
        }

        // @mention highlight (only on word boundary so `user@example.com` stays Plain)
        if bytes[i] == b'@' && is_mention_boundary(text[..i].chars().next_back()) {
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
            if b == b'\\' || b == b'`' || b == b'*' || b == b'@' {
                break;
            }
            let c = text[end..].chars().next().unwrap();
            end += c.len_utf8();
        }
        push_text(out, plain_kind.clone(), &text[i..end]);
        i = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_escape_and_fence_parsing_work_cleanly() {
        let email_spans = parse_markdown_spans("Hubungi admin@example.com dan @cescr");
        assert!(
            !email_spans
                .iter()
                .any(|s| s.kind == MdSpanKind::Mention && s.text.contains("example")),
            "email address must not produce @mention span: {email_spans:?}"
        );
        assert!(
            email_spans
                .iter()
                .any(|s| s.kind == MdSpanKind::Mention && s.text == "@cescr")
        );

        let fence_spans = parse_markdown_spans("```\nlet x = 1;\n```");
        assert_eq!(fence_spans.len(), 1);
        assert_eq!(fence_spans[0].kind, MdSpanKind::Code);
        assert_eq!(fence_spans[0].text, "let x = 1;");

        let esc_spans = parse_markdown_spans(r"\*bukan miring\*");
        assert!(esc_spans.iter().all(|s| s.kind == MdSpanKind::Plain));

        let esc_bold = parse_markdown_spans(r"**teks \*\* tetap tebal**");
        assert_eq!(esc_bold.len(), 1);
        assert_eq!(esc_bold[0].kind, MdSpanKind::Bold);
        assert_eq!(esc_bold[0].text, "teks ** tetap tebal");
    }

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

        let palette = [
            'a', ' ', '*', '`', '@', '>', '\\', '\n', '_', '-', '🦆', 'é', '中', '\u{200D}', '!',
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
