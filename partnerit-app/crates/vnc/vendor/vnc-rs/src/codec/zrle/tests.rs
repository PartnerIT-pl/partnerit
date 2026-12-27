use super::*;
use std::sync::Mutex;

fn compress(compressor: &mut flate2::Compress, data: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(1024);
    compressor
        .compress_vec(data, &mut output, flate2::FlushCompress::Sync)
        .unwrap();
    let mut packet = (output.len() as u32).to_be_bytes().to_vec();
    packet.extend(output);
    packet
}

#[tokio::test]
async fn malformed_palette_index_and_runs_return_errors() {
    // 1x1 tiles: packed index 3 into a three-color palette; overlong plain/indexed
    // runs; index 2 into a two-color palette; illegal subencoding; truncated pixel.
    for data in [
        vec![3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xc0],
        vec![128, 1, 2, 3, 1],
        vec![130, 1, 2, 3, 4, 5, 6, 128, 1],
        vec![130, 1, 2, 3, 4, 5, 6, 2],
        vec![129, 1, 2, 3],
        vec![0, 1],
    ] {
        let mut compressor = flate2::Compress::new(flate2::Compression::fast(), true);
        let packet = compress(&mut compressor, &data);
        let mut input = packet.as_slice();
        let result = Decoder::new()
            .decode(
                &PixelFormat::rgba(),
                &Rect {
                    x: 0,
                    y: 0,
                    width: 1,
                    height: 1,
                },
                &mut input,
                &|_| async { Ok(()) },
            )
            .await;
        assert!(result.is_err(), "malformed input accepted: {data:?}");
    }
}

#[tokio::test]
async fn valid_modes_and_persistent_compression_preserve_pixels() {
    let mut compressor = flate2::Compress::new(flate2::Compression::fast(), true);
    let mut decoder = Decoder::new();
    // Raw, solid, packed-palette, plain RLE and palette RLE for a two-pixel tile.
    for (data, expected) in [
        (vec![0, 1, 2, 3, 4, 5, 6], vec![1, 2, 3, 255, 4, 5, 6, 255]),
        (vec![1, 1, 2, 3], vec![1, 2, 3, 255, 1, 2, 3, 255]),
        (
            vec![2, 1, 2, 3, 4, 5, 6, 0x40],
            vec![1, 2, 3, 255, 4, 5, 6, 255],
        ),
        (vec![128, 1, 2, 3, 1], vec![1, 2, 3, 255, 1, 2, 3, 255]),
        (
            vec![130, 1, 2, 3, 4, 5, 6, 128, 1],
            vec![1, 2, 3, 255, 1, 2, 3, 255],
        ),
    ] {
        let packet = compress(&mut compressor, &data);
        let mut input = packet.as_slice();
        let output = Mutex::new(Vec::new());
        decoder
            .decode(
                &PixelFormat::rgba(),
                &Rect {
                    x: 0,
                    y: 0,
                    width: 2,
                    height: 1,
                },
                &mut input,
                &|event| {
                    output.lock().unwrap().push(event);
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        let VncEvent::RawImage(_, pixels) = output.into_inner().unwrap().remove(0) else {
            panic!("expected pixels");
        };
        assert_eq!(pixels, expected);
    }
}

/// A server's largest rectangle does not have to fit in memory: the compressed bytes are read, and inflated, in pieces.
#[tokio::test]
async fn a_large_rectangle_is_decoded_in_pieces() {
    // 512x512 pixels that do not compress, as raw tiles.
    let (mut data, mut x) = (Vec::new(), 1u32);
    for _ in 0..64 {
        data.push(0);
        for _ in 0..64 * 64 * 3 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((x >> 24) as u8);
        }
    }
    let mut compressor = flate2::Compress::new(flate2::Compression::fast(), true);
    let mut packed = Vec::with_capacity(data.len() * 2);
    compressor
        .compress_vec(&data, &mut packed, flate2::FlushCompress::Sync)
        .unwrap();
    assert!(packed.len() > 700_000, "{}", packed.len());

    let mut input = packed.as_slice();
    let mut stream = ZlibStream::new(flate2::Decompress::new(true), &mut input, packed.len());
    let mut most = 0;
    for tile in data.chunks(1 + 64 * 64 * 3) {
        stream.fill(TILE).await.unwrap();
        most = most.max(stream.held());
        let mut got = vec![0; tile.len()];
        std::io::Read::read_exact(&mut stream, &mut got).unwrap();
        assert!(got == tile, "the tile differs");
    }
    assert!(stream.into_inner().await.is_ok());
    assert!(most <= 128 * 1024, "{most} bytes were held");

    // The decoder reads that way, and asks the connection for a piece at a time.
    struct Largest<'a>(&'a [u8], usize);
    impl AsyncRead for Largest<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.1 = self.1.max(buf.remaining());
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    let mut packet = (packed.len() as u32).to_be_bytes().to_vec();
    packet.extend(&packed);
    let mut input = Largest(&packet, 0);
    let pixels = Mutex::new(0);
    let rect = Rect {
        x: 0,
        y: 0,
        width: 512,
        height: 512,
    };
    Decoder::new()
        .decode(&PixelFormat::rgba(), &rect, &mut input, &|event| {
            if let VncEvent::RawImage(_, p) = event {
                *pixels.lock().unwrap() += p.len();
            }
            async { Ok(()) }
        })
        .await
        .unwrap();
    assert_eq!(pixels.into_inner().unwrap(), 512 * 512 * 4);
    assert!(input.1 <= 128 * 1024, "{} bytes asked for at once", input.1);
}
