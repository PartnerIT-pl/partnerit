use super::*;
use crate::{PixelFormat, Rect, VncError, VncEvent};
use std::sync::Mutex;

#[tokio::test]
async fn tight_fill_copy_and_palette_modes_preserve_pixels() {
    let rect = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 1,
    };
    for (bytes, expected) in [
        (vec![0x80, 1, 2, 3], vec![1, 2, 3, 255, 1, 2, 3, 255]),
        (vec![0, 1, 2, 3, 4, 5, 6], vec![1, 2, 3, 255, 4, 5, 6, 255]),
        (
            vec![0x40, 1, 1, 1, 2, 3, 4, 5, 6, 0x40],
            vec![1, 2, 3, 255, 4, 5, 6, 255],
        ),
        (
            vec![0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 2],
            vec![1, 2, 3, 255, 7, 8, 9, 255],
        ),
    ] {
        let output = Mutex::new(Vec::new());
        TightDecoder::new()
            .decode(
                &PixelFormat::rgba(),
                &rect,
                &mut bytes.as_slice(),
                &|event| {
                    output.lock().unwrap().push(event);
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(&output.into_inner().unwrap()[0], VncEvent::RawImage(_, pixels) if pixels == &expected)
        );
    }
}

#[tokio::test]
async fn tight_rejects_invalid_palette_indexes_and_unsupported_formats() {
    let rect = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 1,
    };
    for bytes in [
        vec![0x40, 1, 0], // a single color must use Fill
        vec![0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 3, 0],
    ] {
        let result = TightDecoder::new()
            .decode(
                &PixelFormat::rgba(),
                &rect,
                &mut bytes.as_slice(),
                &|_| async { Ok(()) },
            )
            .await;
        assert!(matches!(result, Err(VncError::InvalidImageData)));
    }
    let mut format = PixelFormat::rgba();
    format.true_color_flag = 0;
    format.red_shift = 255; // ignored for indexed color, must never be shifted
    let result = TightDecoder::new()
        .decode(&format, &rect, &mut &[][..], &|_| async { Ok(()) })
        .await;
    assert!(matches!(result, Err(VncError::WrongPixelFormat)));
}

#[tokio::test]
async fn cursor_preserves_alpha_mask_and_accepts_empty_shapes() {
    for (width, bytes, expected) in [
        (1, vec![1, 2, 3, 0, 0x80], vec![1, 2, 3, 255]),
        (1, vec![1, 2, 3, 255, 0], vec![1, 2, 3, 0]),
        (0, vec![], vec![]),
    ] {
        let output = Mutex::new(Vec::new());
        CursorDecoder::new()
            .decode(
                &PixelFormat::rgba(),
                &Rect {
                    x: 0,
                    y: 0,
                    width,
                    height: 1,
                },
                &mut bytes.as_slice(),
                &|event| {
                    output.lock().unwrap().push(event);
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(&output.into_inner().unwrap()[0], VncEvent::SetCursor(_, pixels) if pixels == &expected)
        );
    }
}

#[tokio::test]
async fn tight_rejects_component_widths_its_filters_cannot_decode() {
    let mut format = PixelFormat::rgba();
    format.red_max = 65535;
    format.red_shift = 0;
    format.green_max = 127;
    format.green_shift = 16;
    format.blue_max = 1;
    format.blue_shift = 23;
    assert!(format.validate().is_ok());
    let result = TightDecoder::new()
        .decode(
            &format,
            &Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            &mut &[0x40, 2, 255, 255, 255][..],
            &|_| async { Ok(()) },
        )
        .await;
    assert!(matches!(result, Err(VncError::WrongPixelFormat)));
}

// PartnerIT: large rectangles arrive in bands (PARTNERIT.md).
#[tokio::test]
async fn large_raw_and_filled_rectangles_arrive_in_bands_without_a_gap() {
    let rect = Rect {
        x: 5,
        y: 9,
        width: 4096,
        height: 700,
    };
    let mut raw = Vec::new();
    for y in 0..rect.height {
        raw.extend([y as u8, (y >> 8) as u8, 0, 255].repeat(rect.width.into()));
    }
    for (raw_encoding, bytes) in [(true, raw), (false, vec![0x80, 1, 2, 3])] {
        let output = Mutex::new(Vec::new());
        let collect = |event| {
            output.lock().unwrap().push(event);
            async { Ok(()) }
        };
        let (format, mut input) = (PixelFormat::rgba(), bytes.as_slice());
        if raw_encoding {
            RawDecoder::new()
                .decode(&format, &rect, &mut input, &collect)
                .await
        } else {
            TightDecoder::new()
                .decode(&format, &rect, &mut input, &collect)
                .await
        }
        .unwrap();
        assert!(input.is_empty());
        let mut next = rect.y;
        for event in output.into_inner().unwrap() {
            let VncEvent::RawImage(band, pixels) = event else {
                panic!("not an image")
            };
            assert_eq!((band.x, band.y, band.width), (rect.x, next, rect.width));
            assert!(pixels.len() <= BAND_PIXELS * 4);
            assert_eq!(
                pixels.len(),
                usize::from(band.width) * usize::from(band.height) * 4
            );
            if raw_encoding {
                assert_eq!(
                    u16::from_le_bytes([pixels[0], pixels[1]]),
                    band.y - rect.y
                );
            }
            next += band.height;
        }
        assert_eq!(next, rect.y + rect.height);
    }
}

#[test]
fn limits_open_8192_squared_and_keep_the_former_one_for_a_single_piece() {
    use crate::limits::{compressed, dimensions, piece};
    assert!(dimensions(8192, 8192).is_ok() && dimensions(5120, 2880).is_ok());
    assert!(dimensions(8193, 1).is_err() && dimensions(0, 1).is_err());
    assert!(piece(3840, 2160).is_ok() && piece(5120, 2880).is_err());
    let rect = |width, height| Rect {
        x: 0,
        y: 0,
        width,
        height,
    };
    assert_eq!(compressed(&rect(100, 100)), crate::limits::MAX_COMPRESSED);
    assert_eq!(compressed(&rect(8192, 8192)), 8192 * 8192 * 4);
}
