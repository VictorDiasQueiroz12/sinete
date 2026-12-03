//! The app icon (`assets/brand/sinete-icon.svg`), pre-rendered to PNG at
//! 16, 32, 64 and 256 px under `assets/brand/png/` and embedded here. The
//! tray and the window decode the size they need; no rasterizer runs at
//! build or run time.

/// One decoded icon: RGBA8 pixels, row-major.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rgba {
    pub(crate) pixels: Vec<u8>,
    pub(crate) width: u32,
    pub(crate) height: u32,
}

/// The embedded sizes, smallest first.
pub(crate) const SIZES: [(u32, &[u8]); 4] = [
    (
        16,
        include_bytes!("../../../assets/brand/png/sinete-icon-16.png"),
    ),
    (
        32,
        include_bytes!("../../../assets/brand/png/sinete-icon-32.png"),
    ),
    (
        64,
        include_bytes!("../../../assets/brand/png/sinete-icon-64.png"),
    ),
    (
        256,
        include_bytes!("../../../assets/brand/png/sinete-icon-256.png"),
    ),
];

/// Why an embedded icon could not be used.
#[derive(Debug, thiserror::Error)]
pub(crate) enum IconError {
    /// The PNG did not decode.
    #[error("PNG: {0}")]
    Png(#[from] png::DecodingError),
    /// The PNG is not 8-bit RGBA.
    #[error("unexpected PNG format {0:?}/{1:?}")]
    Format(png::ColorType, png::BitDepth),
}

/// The smallest embedded size that is at least `px` (or the largest).
pub(crate) fn png_for(px: u32) -> &'static [u8] {
    SIZES
        .iter()
        .find(|(size, _)| *size >= px)
        .or(SIZES.last())
        .map_or(&[][..], |(_, bytes)| bytes)
}

/// Decodes an embedded PNG to RGBA8.
pub(crate) fn decode(bytes: &[u8]) -> Result<Rgba, IconError> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info()?;
    let (color, depth) = reader.output_color_type();
    if color != png::ColorType::Rgba || depth != png::BitDepth::Eight {
        return Err(IconError::Format(color, depth));
    }
    let mut pixels = vec![0; reader.output_buffer_size().unwrap_or(0)];
    let info = reader.next_frame(&mut pixels)?;
    pixels.truncate(info.buffer_size());
    Ok(Rgba {
        pixels,
        width: info.width,
        height: info.height,
    })
}

/// The window icon (256 px).
pub(crate) fn window_icon() -> Option<iced::window::Icon> {
    let rgba = decode(png_for(256))
        .map_err(|error| tracing::warn!(%error, "window icon"))
        .ok()?;
    iced::window::icon::from_rgba(rgba.pixels, rgba.width, rgba.height)
        .map_err(|error| tracing::warn!(%error, "window icon"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_size_decodes_to_rgba_of_that_size() {
        for (size, bytes) in SIZES {
            let rgba = decode(bytes).unwrap();
            assert_eq!((rgba.width, rgba.height), (size, size));
            assert_eq!(rgba.pixels.len(), (size * size * 4) as usize);
            // The ink tile has transparent rounded corners and an opaque
            // centre.
            assert_eq!(rgba.pixels[3], 0, "corner of {size}px is transparent");
            let centre = ((size / 2) * size + size / 2) as usize * 4;
            assert_eq!(rgba.pixels[centre + 3], 255, "centre of {size}px is opaque");
        }
    }

    #[test]
    fn picks_the_smallest_size_that_fits() {
        assert_eq!(png_for(16), SIZES[0].1);
        assert_eq!(png_for(22), SIZES[1].1);
        assert_eq!(png_for(48), SIZES[2].1);
        assert_eq!(png_for(4096), SIZES[3].1);
    }
}
