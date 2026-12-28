use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};
use std::io::Cursor;

pub const MAX_IMAGE_DIM: u32 = 4096;
pub const MAX_IMAGE_PIXELS: u64 = 16_777_216;
pub const MAX_IMAGE_DECODE_ALLOC: u64 = 72 * 1024 * 1024;
pub const MAX_PREVIEW_DIM: u32 = 1024;

pub struct DecodedImageReady {
    pub hash: [u8; 32],
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

pub fn detect_strict_image_magic(plain_bytes: &[u8]) -> Option<ImageFormat> {
    if plain_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageFormat::Png)
    } else if plain_bytes.starts_with(b"\xFF\xD8\xFF") {
        Some(ImageFormat::Jpeg)
    } else {
        None
    }
}

/// Validates raw PNG/JPEG magic headers before `ImageReader::with_format` (so feature-unified
/// decoders like TIFF/FAX/LZW can never be reached), attaches `Limits` before reading dimensions,
/// and downscales previews to `<= 1024px` before `.into_rgba8()`.
pub fn decode_guarded_image(hash: [u8; 32], plain_bytes: &[u8]) -> Option<DecodedImageReady> {
    let fmt = detect_strict_image_magic(plain_bytes)?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC);

    let mut dim_reader = ImageReader::with_format(Cursor::new(plain_bytes), fmt);
    dim_reader.limits(limits.clone());
    let (w, h) = dim_reader.into_dimensions().ok()?;
    if w == 0
        || h == 0
        || w > MAX_IMAGE_DIM
        || h > MAX_IMAGE_DIM
        || (w as u64).saturating_mul(h as u64) > MAX_IMAGE_PIXELS
    {
        return None;
    }

    let mut strict_reader = ImageReader::with_format(Cursor::new(plain_bytes), fmt);
    strict_reader.limits(limits);
    let img = strict_reader.decode().ok()?;
    let preview = if img.width() > MAX_PREVIEW_DIM || img.height() > MAX_PREVIEW_DIM {
        img.resize(MAX_PREVIEW_DIM, MAX_PREVIEW_DIM, FilterType::Triangle)
    } else {
        img
    };
    let rgba = preview.into_rgba8();
    Some(DecodedImageReady {
        hash,
        width: rgba.width(),
        height: rgba.height(),
        rgba: rgba.into_raw(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_guarded_image_rejects_tiff_even_with_feature_unification() {
        let tiff_le: &[u8] = b"II\x2a\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let tiff_be: &[u8] = b"MM\x00\x2a\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00";
        assert!(decode_guarded_image([1u8; 32], tiff_le).is_none());
        assert!(decode_guarded_image([1u8; 32], tiff_be).is_none());
        assert!(detect_strict_image_magic(b"RIFF\x24\x00\x00\x00WEBP").is_none());

        let mut png_bytes = Vec::new();
        image::DynamicImage::new_rgba8(2, 2)
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .expect("encode test png");
        let decoded = decode_guarded_image([2u8; 32], &png_bytes).expect("valid PNG must decode");
        assert_eq!((decoded.width, decoded.height), (2, 2));
    }

    #[test]
    fn decode_guarded_image_downscales_large_png_before_rgba8_preview() {
        let mut large_png = Vec::new();
        image::DynamicImage::new_rgb8(2400, 1600)
            .write_to(&mut Cursor::new(&mut large_png), ImageFormat::Png)
            .expect("encode 2400x1600 test png");
        let decoded = decode_guarded_image([3u8; 32], &large_png).expect("2400x1600 PNG decodes");
        assert!(decoded.width <= MAX_PREVIEW_DIM && decoded.height <= MAX_PREVIEW_DIM);
        assert_eq!(decoded.width, 1024);
        assert!((682..=684).contains(&decoded.height));
        assert_eq!(
            decoded.rgba.len(),
            (decoded.width as usize) * (decoded.height as usize) * 4
        );
    }
}
