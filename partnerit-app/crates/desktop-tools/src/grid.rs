//! The screenshot: the desktop frame with the original's coordinate grid, optionally cropped, as a PNG (a JPEG when the PNG is over the image limit).
//!
//! Port of `add_grid` (`rdp.sh:1343-1358`), which drew with ImageMagick:
//!
//! ```text
//! convert in -stroke 'rgba(255,0,0,0.35)' -strokewidth 1 -fill none -draw "line x,0 x,h ... line 0,y w,y ..." \
//!            -stroke none -fill 'rgba(255,0,0,0.9)' -pointsize 11 -annotate +<x+2>+12 <x> ... -annotate +2+<y-2> <y> ...
//! ```
//!
//! - a line every [`GRID_STEP`] pixels from 100 up to (not including) the width and the height, red at 35 % opacity,
//!   one pixel wide: the vertical line of `x` covers exactly pixel column `x` (and the horizontal one row `y`), so a
//!   coordinate read off a line is the coordinate a click lands on;
//! - each vertical line labelled with its `x` at the top: the text starts at `x + 2` with its baseline on row 12;
//! - each horizontal line labelled with its `y` at the left: the text starts at column 2 with its baseline on row
//!   `y - 2`, just above the line;
//! - labels red at 90 % opacity.
//!
//! Deliberate differences: ImageMagick rendered the labels in its default font at 11 points with anti-aliasing; here
//! they are drawn with a fixed 5x8 pixel digit font ([`DIGITS`]) with a 6-pixel advance, at the same origins, so the
//! labels sit where the original's did without a font library. The lines are drawn on exact pixel columns and rows
//! (ImageMagick's anti-aliased one-pixel line could spread over two). A crop keeps the grid of the whole desktop: the
//! grid is drawn first and the region cut out afterwards, so its labels still give desktop coordinates (the original
//! had no crop). The original also kept a clean copy without the grid for its sessions panel; the application's view
//! reads the frame itself, so only the gridded image is made here.

use std::fmt;

/// Spacing of the grid lines, in pixels (the original's 100).
pub const GRID_STEP: u32 = 100;
/// The colour of the lines: `rgba(255,0,0,0.35)`.
pub const LINE_RGBA: [u8; 4] = [255, 0, 0, 89];
/// The colour of the labels: `rgba(255,0,0,0.9)`.
pub const LABEL_RGBA: [u8; 4] = [255, 0, 0, 230];
/// The baseline of the labels of the vertical lines (the original's `+12`).
pub const TOP_LABEL_BASELINE: u32 = 12;
/// Distance between a label and its line (the original's `x+2` and `2`, `y-2`).
pub const LABEL_OFFSET: u32 = 2;
/// Width of one digit glyph and the advance from one digit to the next.
pub const GLYPH_WIDTH: u32 = 5;
pub const GLYPH_ADVANCE: u32 = 6;
pub const GLYPH_HEIGHT: u32 = 8;

/// A 5x8 digit font: one byte per row, the five low bits from left (bit 4) to right (bit 0).
pub const DIGITS: [[u8; 8]; 10] = [
    [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b10001, 0b01110], // 0
    [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110], // 1
    [0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111], // 2
    [0b11111, 0b00010, 0b00100, 0b00010, 0b00001, 0b00001, 0b10001, 0b01110], // 3
    [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010, 0b00010], // 4
    [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b00001, 0b10001, 0b01110], // 5
    [0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110], // 6
    [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b01000], // 7
    [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b10001, 0b01110], // 8
    [0b01110, 0b10001, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100], // 9
];

/// A rectangle of the desktop, in desktop pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}+{}+{}", self.width, self.height, self.x, self.y)
    }
}

impl Region {
    /// The region inside a `w` x `h` desktop; `Err` with the reason when it is empty or outside.
    pub fn within(self, w: u32, h: u32) -> Result<Region, String> {
        if self.width == 0 || self.height == 0 {
            return Err("`region` is empty: its width and height must each be at least 1 pixel, or there is nothing to cut out. No screenshot was taken. Give a region with a positive size, or leave `region` out for the whole desktop.".into());
        }
        if self.x >= w || self.y >= h {
            return Err(format!("`region` starts at x={}, y={}, outside the {w}x{h} pixel desktop, so nothing of it can be shown. No screenshot was taken. Start the region inside the desktop (x below {w}, y below {h}).", self.x, self.y));
        }
        Ok(Region { width: self.width.min(w - self.x), height: self.height.min(h - self.y), ..self })
    }
}

/// An RGBA image being drawn on.
pub struct Canvas {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    /// Where on the desktop its first pixel is: what is drawn is given in the coordinates of the desktop.
    origin: (u32, u32),
}

impl Canvas {
    pub fn new(width: u32, height: u32, rgba: Vec<u8>) -> Result<Canvas, String> {
        if rgba.len() != (width as usize) * (height as usize) * 4 {
            return Err(format!("The desktop's picture is damaged: {} bytes arrived for a {width}x{height} pixel frame, which needs {}. No screenshot was made. Take a screenshot again; when it repeats, tell the user.", rgba.len(), (width as usize) * (height as usize) * 4));
        }
        Ok(Canvas { width, height, rgba, origin: (0, 0) })
    }

    /// Blends `c` (straight alpha) over the desktop's pixel (`x`, `y`); outside the image nothing happens.
    pub fn blend(&mut self, x: u32, y: u32, c: [u8; 4]) {
        let (Some(x), Some(y)) = (x.checked_sub(self.origin.0), y.checked_sub(self.origin.1)) else { return };
        if x >= self.width || y >= self.height {
            return;
        }
        let i = ((y as usize) * (self.width as usize) + x as usize) * 4;
        let a = u32::from(c[3]);
        for k in 0..3 {
            let under = u32::from(self.rgba[i + k]);
            self.rgba[i + k] = ((u32::from(c[k]) * a + under * (255 - a) + 127) / 255) as u8;
        }
        self.rgba[i + 3] = 255;
    }

    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let i = ((y as usize) * (self.width as usize) + x as usize) * 4;
        [self.rgba[i], self.rgba[i + 1], self.rgba[i + 2], self.rgba[i + 3]]
    }

    /// Draws `text` (digits only; anything else is skipped, with its advance) with its first glyph's left edge at `x`
    /// and its baseline on row `baseline` (the glyph's bottom row is `baseline - 1`).
    pub fn label(&mut self, x: u32, baseline: u32, text: &str, c: [u8; 4]) {
        let top = baseline.saturating_sub(GLYPH_HEIGHT);
        for (n, ch) in text.chars().enumerate() {
            let Some(d) = ch.to_digit(10) else { continue };
            let gx = x + n as u32 * GLYPH_ADVANCE;
            for (row, bits) in DIGITS[d as usize].iter().enumerate() {
                for col in 0..GLYPH_WIDTH {
                    if bits & (1 << (GLYPH_WIDTH - 1 - col)) != 0 {
                        self.blend(gx + col, top + row as u32, c);
                    }
                }
            }
        }
    }

    /// `add_grid`: the lines first, then the labels over them.
    pub fn add_grid(&mut self) {
        self.add_grid_of(self.origin.0 + self.width, self.origin.1 + self.height);
    }

    /// The part of the grid of a `w` x `h` desktop that is in this image.
    fn add_grid_of(&mut self, w: u32, h: u32) {
        let ((left, top), right, bottom) = (self.origin, (self.origin.0 + self.width).min(w), (self.origin.1 + self.height).min(h));
        for x in (GRID_STEP..w).step_by(GRID_STEP as usize) {
            for y in top..bottom {
                self.blend(x, y, LINE_RGBA);
            }
        }
        for y in (GRID_STEP..h).step_by(GRID_STEP as usize) {
            for x in left..right {
                // The crossing gets both lines, as ImageMagick's two overlapping strokes did.
                self.blend(x, y, LINE_RGBA);
            }
        }
        for x in (GRID_STEP..w).step_by(GRID_STEP as usize) {
            self.label(x + LABEL_OFFSET, TOP_LABEL_BASELINE, &x.to_string(), LABEL_RGBA);
        }
        for y in (GRID_STEP..h).step_by(GRID_STEP as usize) {
            self.label(LABEL_OFFSET, y - LABEL_OFFSET, &y.to_string(), LABEL_RGBA);
        }
    }

    /// The pixels of `r` (already inside the image) as a new canvas.
    pub fn crop(&self, r: Region) -> Canvas {
        let mut out = Vec::with_capacity((r.width as usize) * (r.height as usize) * 4);
        for y in r.y..r.y + r.height {
            let start = ((y as usize) * (self.width as usize) + r.x as usize) * 4;
            out.extend_from_slice(&self.rgba[start..start + (r.width as usize) * 4]);
        }
        Canvas { width: r.width, height: r.height, rgba: out, origin: (self.origin.0 + r.x, self.origin.1 + r.y) }
    }

    /// The image as an 8-bit RGB PNG.
    pub fn png(&self) -> Result<Vec<u8>, String> {
        let rgb: Vec<u8> = self.rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[0], p[1], p[2]]).collect();
        let mut buf = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut buf, self.width, self.height);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_compression(png::Compression::Fast);
            let mut w = enc.write_header().map_err(|e| e.to_string())?;
            w.write_image_data(&rgb).map_err(|e| e.to_string())?;
        }
        Ok(buf)
    }
}

/// JPEG qualities tried, best first, when the PNG of a frame is over the limit.
const JPEG_QUALITIES: [u8; 4] = [90, 80, 65, 50];

/// An encoded screenshot: the bytes, their media type and a short description for the tool result.
#[derive(Debug)]
pub struct Screenshot {
    pub data: Vec<u8>,
    /// `image/png` or `image/jpeg`.
    pub mime_type: &'static str,
    /// For example `PNG` or `JPEG quality 80 (PNG was 3012 KiB)`.
    pub format: String,
}

impl Canvas {
    /// The image as a JPEG at `quality`. Deliberate difference from the original (it always wrote PNG): the chroma is
    /// not subsampled (4:4:4), so the one-pixel red grid lines and the labels keep their colour and text stays legible.
    pub fn jpeg(&self, quality: u8) -> Result<Vec<u8>, String> {
        let rgb: Vec<u8> = self.rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[0], p[1], p[2]]).collect();
        let (w, h) = (u16::try_from(self.width).map_err(|e| e.to_string())?, u16::try_from(self.height).map_err(|e| e.to_string())?);
        let mut buf = Vec::new();
        let mut enc = jpeg_encoder::Encoder::new(&mut buf, quality);
        enc.set_sampling_factor(jpeg_encoder::SamplingFactor::F_1_1);
        enc.encode(&rgb, w, h, jpeg_encoder::ColorType::Rgb).map_err(|e| e.to_string())?;
        Ok(buf)
    }
}

/// The screenshot as the tool returns it: the frame with the grid, cut to `region` when one is given. It is a PNG
/// (lossless) unless that is over the bridge's size limit; then a 4:4:4 JPEG at the best quality of
/// [`JPEG_QUALITIES`] that fits. A photo wallpaper makes a 1280x800 PNG over 2 MiB (job-9c0). The picture is never
/// scaled: the grid labels are desktop coordinates, and a scaled picture would make them lie. Still over the limit
/// at the lowest quality: refused, and the agent asks for a smaller piece.
pub fn screenshot(width: u32, height: u32, rgba: Vec<u8>, region: Option<Region>, grid: bool) -> Result<(Screenshot, Region), String> {
    let mut c = Canvas::new(width, height, rgba)?;
    if grid {
        c.add_grid();
    }
    let full = Region { x: 0, y: 0, width, height };
    let r = match region {
        Some(r) => r.within(width, height)?,
        None => full,
    };
    let c = if r == full { c } else { c.crop(r) };
    Ok((encoded(&c)?, r))
}

/// [`screenshot`] of a part `r` (inside the desktop) whose pixels alone were copied: the same picture as the one cut out of the whole
/// `width` x `height` desktop.
pub fn screenshot_of_part(width: u32, height: u32, r: Region, rgba: Vec<u8>, grid: bool) -> Result<Screenshot, String> {
    let mut c = Canvas { origin: (r.x, r.y), ..Canvas::new(r.width, r.height, rgba)? };
    if grid {
        c.add_grid_of(width, height);
    }
    encoded(&c)
}

fn encoded(c: &Canvas) -> Result<Screenshot, String> {
    let png = c.png()?;
    let hint = "Ask for a smaller region (region=\"x,y,width,height\"), or drop the grid, and take the screenshot again.";
    if png.len() <= partnerit_mcp::MAX_IMAGE_BYTES {
        return Ok(Screenshot { data: png, mime_type: "image/png", format: "PNG".into() });
    }
    let png_kib = png.len() / 1024;
    for q in JPEG_QUALITIES {
        let jpeg = c.jpeg(q)?;
        if jpeg.len() <= partnerit_mcp::MAX_IMAGE_BYTES {
            return Ok(Screenshot { data: jpeg, mime_type: "image/jpeg", format: format!("JPEG quality {q} (the PNG was {png_kib} KiB, over the limit)") });
        }
    }
    partnerit_mcp::check_image_size(png.len(), hint)?;
    Err(format!("The picture is too large to return even as the most compressed JPEG: it stays over the {} KiB limit of one tool result. No picture was returned. {hint}", partnerit_mcp::MAX_IMAGE_BYTES / 1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn white(w: u32, h: u32) -> Vec<u8> {
        vec![255; (w * h * 4) as usize]
    }

    fn decode(png_bytes: &[u8]) -> (u32, u32, Vec<u8>) {
        let dec = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut r = dec.read_info().unwrap();
        let mut buf = vec![0; r.output_buffer_size().unwrap()];
        let info = r.next_frame(&mut buf).unwrap();
        assert_eq!(info.color_type, png::ColorType::Rgb);
        (info.width, info.height, buf[..info.buffer_size()].to_vec())
    }

    fn rgb(img: &(u32, u32, Vec<u8>), x: u32, y: u32) -> [u8; 3] {
        let i = ((y * img.0 + x) * 3) as usize;
        [img.2[i], img.2[i + 1], img.2[i + 2]]
    }

    #[test]
    fn lines_and_labels_sit_where_the_original_put_them() {
        let (shot, r) = screenshot(1600, 900, white(1600, 900), None, true).unwrap();
        assert_eq!(r, Region { x: 0, y: 0, width: 1600, height: 900 });
        let img = decode(&shot.data);
        assert_eq!((img.0, img.1), (1600, 900));
        // A line pixel: white under 35 % red.
        let line = [255, 166, 166];
        assert_eq!(rgb(&img, 100, 550), line);
        // A crossing gets both lines.
        assert_eq!(rgb(&img, 100, 500), [255, 108, 108]);
        assert_eq!(rgb(&img, 1500, 50), line);
        assert_eq!(rgb(&img, 750, 800), line);
        // Next to the lines: untouched.
        assert_eq!(rgb(&img, 101, 550), [255, 255, 255]);
        assert_eq!(rgb(&img, 99, 499), [255, 255, 255]);
        // No line at 0 or at the edge (from 100 to below the size).
        assert_eq!(rgb(&img, 0, 450), [255, 255, 255]);
        // The label "100" of the first vertical line: "1" starts at x = 102, rows 4..=11 (baseline 12); the top row of
        // "1" is 0b00100, so its third column.
        assert_eq!(rgb(&img, 104, 4), [255, 25, 25]);
        assert_eq!(rgb(&img, 104, 11), [255, 25, 25]);
        assert_eq!(rgb(&img, 104, 12), [255, 255, 255]);
        // The label "200" of the second horizontal line: column 2, baseline 198, so rows 190..=197; the top row of "2"
        // is 0b01110 (columns 3..=5).
        assert_eq!(rgb(&img, 3, 190), [255, 25, 25]);
        assert_eq!(rgb(&img, 2, 190), [255, 255, 255]);
    }

    #[test]
    fn a_frame_too_large_for_the_bridge_is_refused_and_a_region_of_it_is_not() {
        // A synthetic noisy 4096x2304 frame: a PNG of it is several MiB.
        let (w, h) = (4096u32, 2304u32);
        let mut x = 0x1234_5678u32;
        let rgba: Vec<u8> = (0..w * h * 4)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        let e = screenshot(w, h, rgba.clone(), None, true).unwrap_err();
        assert!(e.contains("too large") && e.contains("smaller region"), "{e}");
        let region = Region { x: 0, y: 0, width: 400, height: 300 };
        let (shot, _) = screenshot(w, h, rgba, Some(region), true).unwrap();
        assert!(shot.data.len() <= partnerit_mcp::MAX_IMAGE_BYTES);
        assert_eq!(shot.mime_type, "image/png");
    }

    /// A photo-like frame: a smooth gradient with moderate noise, a few text-like dark bars on top.
    fn photo(w: u32, h: u32) -> Vec<u8> {
        let mut x = 0x9e37_79b9u32;
        let mut out = Vec::with_capacity((w * h * 4) as usize);
        for py in 0..h {
            for px in 0..w {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let n = (x % 61) as i32 - 30;
                let base = [(px * 255 / w) as i32, (py * 255 / h) as i32, ((px + py) * 255 / (w + h)) as i32];
                for b in base {
                    out.push((b + n).clamp(0, 255) as u8);
                }
                out.push(255);
            }
        }
        out
    }

    #[test]
    fn a_full_hd_photo_frame_over_the_limit_as_png_is_returned_as_a_jpeg() {
        let (w, h) = (1920u32, 1080u32);
        let rgba = photo(w, h);
        let mut c = Canvas::new(w, h, rgba.clone()).unwrap();
        c.add_grid();
        let png_len = c.png().unwrap().len();
        assert!(png_len > partnerit_mcp::MAX_IMAGE_BYTES, "the frame must not fit as a PNG: {png_len}");
        let (shot, r) = screenshot(w, h, rgba, None, true).unwrap();
        assert_eq!(r, Region { x: 0, y: 0, width: w, height: h });
        assert_eq!(shot.mime_type, "image/jpeg");
        assert!(shot.format.starts_with("JPEG quality"), "{}", shot.format);
        assert!(shot.data.len() <= partnerit_mcp::MAX_IMAGE_BYTES);
        assert_eq!(&shot.data[..2], &[0xff, 0xd8]);
        eprintln!("png {} KiB -> {} {} KiB", png_len / 1024, shot.format, shot.data.len() / 1024);
    }

    #[test]
    fn a_crop_keeps_desktop_coordinates() {
        let region = Region { x: 150, y: 250, width: 200, height: 100 };
        let (shot, r) = screenshot(1600, 900, white(1600, 900), Some(region), true).unwrap();
        assert_eq!(r, region);
        let img = decode(&shot.data);
        assert_eq!((img.0, img.1), (200, 100));
        // Desktop x = 200 and y = 300 are lines; in the crop they are at 50 and 50.
        assert_eq!(rgb(&img, 50, 10), [255, 166, 166]);
        assert_eq!(rgb(&img, 10, 50), [255, 166, 166]);
        // A region past the edge is clipped; one outside is refused.
        let (_, r) = screenshot(1600, 900, white(1600, 900), Some(Region { x: 1500, y: 800, width: 500, height: 500 }), true).unwrap();
        assert_eq!(r, Region { x: 1500, y: 800, width: 100, height: 100 });
        assert!(screenshot(1600, 900, white(1600, 900), Some(Region { x: 1600, y: 0, width: 1, height: 1 }), true).is_err());
        assert!(screenshot(10, 10, vec![0; 3], None, true).is_err());
    }

    /// Only the part was copied, and the picture is the same, labels at its edges included.
    #[test]
    fn a_part_that_was_copied_alone_gives_the_same_picture() {
        let (w, h) = (640u32, 480u32);
        let rgba = photo(w, h);
        for (x, y, width, height) in [(0, 0, 640, 480), (150, 250, 200, 100), (99, 199, 3, 3), (104, 5, 40, 120), (3, 192, 120, 9), (539, 379, 101, 101), (639, 479, 1, 1)] {
            let r = Region { x, y, width, height };
            let part = Canvas::new(w, h, rgba.clone()).unwrap().crop(r).rgba;
            for grid in [true, false] {
                assert_eq!(screenshot_of_part(w, h, r, part.clone(), grid).unwrap().data, screenshot(w, h, rgba.clone(), Some(r), grid).unwrap().0.data, "{r} {grid}");
            }
        }
        assert!(screenshot_of_part(w, h, Region { x: 0, y: 0, width: 2, height: 2 }, vec![0; 3], true).is_err());
    }

    #[test]
    fn every_digit_has_ink_and_fits_its_cell() {
        for (d, g) in DIGITS.iter().enumerate() {
            assert!(g.iter().any(|r| *r != 0), "{d}");
            assert!(g.iter().all(|r| *r < 32), "{d}");
        }
    }
}
