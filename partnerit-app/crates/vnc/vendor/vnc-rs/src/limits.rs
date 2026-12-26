use crate::{Rect, VncError};
use tokio::io::{AsyncRead, AsyncReadExt};

// PartnerIT: 8,294,400 (3840x2160) in the original; see PARTNERIT.md.
/// The largest desktop, and the largest rectangle that is decoded in pieces ([`crate::codec::bands`], ZRLE's tiles).
pub(crate) const MAX_PIXELS: usize = 8192 * 8192;
/// The largest picture decoded in one piece: the original's limit.
pub(crate) const MAX_PIECE_PIXELS: usize = 8_294_400;
pub(crate) const MAX_DIMENSION: u16 = 8192;
pub(crate) const MAX_COMPRESSED: usize = 64 * 1024 * 1024;
pub(crate) const MAX_TEXT: usize = 1024 * 1024;
pub(crate) const MAX_NAME: usize = 4096;

pub(crate) fn dimensions(width: u16, height: u16) -> Result<(), VncError> {
    if width == 0
        || height == 0
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
        || usize::from(width) * usize::from(height) > MAX_PIXELS
    {
        return Err(VncError::InvalidImageData);
    }
    Ok(())
}

/// [`dimensions`] of a picture that is decoded in one piece: a cursor, a Tight rectangle that is not one colour. (Tight
/// servers cut these at 2048 pixels of width.)
pub(crate) fn piece(width: u16, height: u16) -> Result<(), VncError> {
    dimensions(width, height)?;
    if usize::from(width) * usize::from(height) > MAX_PIECE_PIXELS {
        return Err(VncError::InvalidImageData);
    }
    Ok(())
}

/// The most compressed bytes of a rectangle: a picture that does not compress is a little larger than its pixels.
pub(crate) fn compressed(rect: &Rect) -> usize {
    MAX_COMPRESSED.max(usize::from(rect.width) * usize::from(rect.height) * 4)
}

pub(crate) fn rectangle(rect: &Rect, screen: (u16, u16)) -> Result<(), VncError> {
    dimensions(rect.width, rect.height)?;
    if u32::from(rect.x) + u32::from(rect.width) > u32::from(screen.0)
        || u32::from(rect.y) + u32::from(rect.height) > u32::from(screen.1)
    {
        return Err(VncError::InvalidImageData);
    }
    Ok(())
}

pub(crate) async fn string<S: AsyncRead + Unpin>(
    reader: &mut S,
    limit: usize,
) -> Result<String, VncError> {
    let length = reader.read_u32().await? as usize;
    if length > limit {
        return Err(VncError::General("VNC string exceeds size limit".into()));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
