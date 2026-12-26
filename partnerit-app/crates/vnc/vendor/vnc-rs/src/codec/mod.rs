mod cursor;
mod raw;
mod tight;
mod trle;
mod zlib;
mod zrle;
pub(crate) use cursor::Decoder as CursorDecoder;
pub(crate) use raw::Decoder as RawDecoder;
pub(crate) use tight::Decoder as TightDecoder;
pub(crate) use trle::Decoder as TrleDecoder;
pub(crate) use zrle::Decoder as ZrleDecoder;

/// PartnerIT: the pixels of one image event of a rectangle that is not decoded in tiles. A desktop of 8192x8192 in one
/// event would be 256 MiB beside the picture the caller keeps.
const BAND_PIXELS: usize = 1024 * 1024;

/// `rect` cut into bands of whole rows, from the top, each of at most [`BAND_PIXELS`] (or one row).
fn bands(rect: &crate::Rect) -> impl Iterator<Item = crate::Rect> {
    let rect = *rect;
    let rows = (BAND_PIXELS / usize::from(rect.width.max(1))).max(1);
    (0..usize::from(rect.height))
        .step_by(rows)
        .map(move |y| crate::Rect {
            x: rect.x,
            // Both fit: they are at most the height.
            y: rect.y + y as u16,
            width: rect.width,
            height: rows.min(usize::from(rect.height) - y) as u16,
        })
}

fn initialized_vec(len: usize) -> Vec<u8> {
    vec![0; len]
}

#[cfg(test)]
mod tests;
