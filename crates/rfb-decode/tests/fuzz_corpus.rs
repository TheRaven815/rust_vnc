//! Deterministic in-workspace adversarial fuzzing harness for `rfb-decode`.
//!
//! Mirrors `fuzz/fuzz_targets/fuzz_rfb_decode.rs` and verifies that every RFB decoder
//! (`Raw`, `CopyRect`, `RRE`, `Hextile`, `Zlib`, `TRLE`, `ZRLE`, `Tight`, `JPEG`, `Open H.264`)
//! and `read_rect_payload` reject corrupted, truncated, and bomb inputs safely without panicking.

#![forbid(unsafe_code)]

use flate2::{Compress, Compression, FlushCompress};
use rfb_core::{Encoding, EncodingId, PixelFormat, Rect, RectHeader, RfbError};
use rfb_decode::{Dispatcher, MAX_DECOMPRESSED_RECT_BYTES, read_rect_payload};
use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder};

struct XorShift64(u64);

impl XorShift64 {
    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
}

#[tokio::test]
async fn fuzz_all_rfb_decoders_never_panic_on_corrupt_inputs() {
    let encodings = [
        Encoding::Raw,
        Encoding::CopyRect,
        Encoding::Rre,
        Encoding::Hextile,
        Encoding::Zlib,
        Encoding::Trle,
        Encoding::Zrle,
        Encoding::Tight,
        Encoding::Jpeg,
        Encoding::OpenH264,
    ];
    let formats = [
        PixelFormat::rgba8888(),
        PixelFormat::bgra8888(),
        PixelFormat::rgb565(),
        PixelFormat::rgb332(),
    ];

    let mut rng = XorShift64(0x4445_434F_4445_0007);
    let mut buf = vec![0u8; 512];

    for iter in 0..3_000usize {
        let enc = encodings[iter % encodings.len()];
        let pf = formats[(iter / encodings.len()) % formats.len()];
        let fb_w = u16::try_from((rng.next_u64() % 64) + 1).unwrap_or(16);
        let fb_h = u16::try_from((rng.next_u64() % 64) + 1).unwrap_or(16);
        let rx = u16::try_from(rng.next_u64() % u64::from(fb_w)).unwrap_or(0);
        let ry = u16::try_from(rng.next_u64() % u64::from(fb_h)).unwrap_or(0);
        let rw = u16::try_from((rng.next_u64() % u64::from(fb_w - rx)) + 1).unwrap_or(1);
        let rh = u16::try_from((rng.next_u64() % u64::from(fb_h - ry)) + 1).unwrap_or(1);

        let len = usize::try_from(rng.next_u64() % 512).unwrap_or(0);
        rng.fill_bytes(&mut buf[..len]);

        // Bias length prefixes on Zlib/ZRLE/JPEG toward valid small sizes so decompressor paths run.
        if matches!(enc, Encoding::Zlib | Encoding::Zrle | Encoding::Jpeg)
            && len >= 4
            && iter % 2 == 0
        {
            let body_len = u32::try_from(len - 4).unwrap_or(0);
            buf[..4].copy_from_slice(&body_len.to_be_bytes());
        }

        let header = RectHeader {
            rect: Rect::new(rx, ry, rw, rh),
            encoding: EncodingId::Encoding(enc),
        };
        let payload = &buf[..len];

        let Ok(mut fb) = FullFramePixelBuffer::new(fb_w, fb_h, pf, OutputPixelOrder::Rgba8) else {
            continue;
        };
        let mut dispatcher = Dispatcher::new();

        let mut frame_reader = payload;
        let _ = read_rect_payload(header, &mut frame_reader, pf, fb_w, fb_h).await;

        let mut decode_reader = payload;
        let _ = dispatcher
            .dispatch(header, &mut decode_reader, &mut fb)
            .await;
    }
}

#[tokio::test]
async fn zlib_and_zrle_reject_oversized_and_decompression_bomb_payloads() {
    let mut fb =
        FullFramePixelBuffer::new(32, 32, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)
            .unwrap_or_else(|e| panic!("valid fb: {e}"));
    let mut dispatcher = Dispatcher::new();

    // 1. Declared compressed length exceeding MAX_COMPRESSED_RECT_BYTES is rejected immediately.
    let huge_hdr = u32::MAX.to_be_bytes();
    let mut r = huge_hdr.as_slice();
    let err = dispatcher
        .dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 16, 16),
                encoding: EncodingId::Encoding(Encoding::Zrle),
            },
            &mut r,
            &mut fb,
        )
        .await;
    assert!(matches!(
        err,
        Err(RfbError::DecompressionLimitExceeded { .. } | RfbError::LimitExceeded { .. })
    ));

    // 2. Real compressed bomb: 2 MiB of zeroes inflated into a tiny 1x1 Zlib rectangle (expects 4 bytes).
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let mut comp = Compress::new(Compression::best(), true);
    let mut compressed = vec![0u8; 64 * 1024];
    let _ = comp.compress(&zeros, &mut compressed, FlushCompress::Finish);
    let clen = usize::try_from(comp.total_out()).unwrap_or(0);
    compressed.truncate(clen);
    assert!(clen < 16 * 1024, "zeros should compress tiny");

    let mut wire = Vec::with_capacity(4 + compressed.len());
    wire.extend_from_slice(&u32::try_from(compressed.len()).unwrap_or(0).to_be_bytes());
    wire.extend_from_slice(&compressed);

    // Zlib rect expects only 4 bytes (1x1x4), so inflating > 4 bytes must fail cleanly, not OOM.
    let mut r = wire.as_slice();
    let bomb_res = dispatcher
        .dispatch(
            RectHeader {
                rect: Rect::new(0, 0, 1, 1),
                encoding: EncodingId::Encoding(Encoding::Zlib),
            },
            &mut r,
            &mut fb,
        )
        .await;
    assert!(
        bomb_res.is_err(),
        "decompression bomb into 1x1 rect must be rejected (max_limit={MAX_DECOMPRESSED_RECT_BYTES})"
    );
}
