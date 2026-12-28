#![cfg_attr(not(windows), no_main)]

use cescord_client_core::image_guard::decode_guarded_image;
use cescord_fuzz::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(decoded) = decode_guarded_image([0u8; 32], data) {
        assert!(decoded.width > 0 && decoded.width <= 1024);
        assert!(decoded.height > 0 && decoded.height <= 1024);
        assert_eq!(
            decoded.rgba.len(),
            (decoded.width as usize) * (decoded.height as usize) * 4
        );
    }
});
