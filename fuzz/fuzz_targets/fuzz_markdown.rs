#![cfg_attr(not(windows), no_main)]

use cescord_client_core::markdown_parser::parse_markdown_spans;
use cescord_fuzz::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let spans = parse_markdown_spans(s);
        assert!(spans.len() <= s.len() + 2);
    }
});
