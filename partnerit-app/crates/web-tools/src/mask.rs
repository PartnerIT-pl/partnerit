//! Covering the fields the user edited in a screenshot (the rule for user text in pictures): each field's box is
//! filled with black before the picture leaves the application, so what the user typed reaches neither the model nor
//! the audit. The boxes are in the picture's pixels.

/// The PNG with every rectangle (x, y, width, height) filled black; rectangles are clipped to the picture.
pub fn mask(png_bytes: &[u8], rects: &[(f64, f64, f64, f64)]) -> Result<Vec<u8>, String> {
    let mut dec = png::Decoder::new(std::io::Cursor::new(png_bytes));
    dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut r = dec.read_info().map_err(|e| e.to_string())?;
    let size = r.output_buffer_size().ok_or("picture too large")?;
    let mut buf = vec![0; size];
    let info = r.next_frame(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(info.buffer_size());
    let channels = match info.color_type {
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Indexed => return Err("indexed colour after expansion".into()),
    };
    let (w, h) = (info.width as i64, info.height as i64);
    let stride = info.line_size;
    for &(x, y, rw, rh) in rects {
        let x0 = (x.floor() as i64 - 1).clamp(0, w);
        let y0 = (y.floor() as i64 - 1).clamp(0, h);
        let x1 = ((x + rw).ceil() as i64 + 1).clamp(0, w);
        let y1 = ((y + rh).ceil() as i64 + 1).clamp(0, h);
        for row in y0..y1 {
            for col in x0..x1 {
                let p = row as usize * stride + col as usize * channels;
                for c in 0..channels {
                    // Colour channels black, alpha opaque.
                    let alpha = (channels == 4 && c == 3) || (channels == 2 && c == 1);
                    buf[p + c] = if alpha { 255 } else { 0 };
                }
            }
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, info.width, info.height);
        enc.set_color(info.color_type);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        let mut wr = enc.write_header().map_err(|e| e.to_string())?;
        wr.write_image_data(&buf).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn white(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&vec![255; (w * h * 4) as usize]).unwrap();
        out
    }

    #[test]
    fn rectangles_are_black_and_the_rest_unchanged() {
        let out = mask(&white(20, 10), &[(5.0, 2.0, 4.0, 3.0)]).unwrap();
        let mut r = png::Decoder::new(std::io::Cursor::new(out)).read_info().unwrap();
        let mut buf = vec![0; r.output_buffer_size().unwrap()];
        let info = r.next_frame(&mut buf).unwrap();
        let px = |x: usize, y: usize| &buf[y * info.line_size + x * 4..y * info.line_size + x * 4 + 4];
        assert_eq!(px(6, 3), &[0, 0, 0, 255]);
        assert_eq!(px(0, 0), &[255, 255, 255, 255]);
        assert_eq!(px(15, 8), &[255, 255, 255, 255]);
    }
}
