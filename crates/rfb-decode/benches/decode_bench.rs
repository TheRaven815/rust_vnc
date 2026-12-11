//! Criterion performance benchmarks for `rfb-decode` (`P7.3`):
//! - `Raw`, `Hextile`, `Zlib`, `ZRLE`, `Tight` (`CopyFilter` + Palette + Gradient)
//!   decoding throughput on realistic 1920x1080 frames and 640x360 dirty regions.

#![forbid(unsafe_code)]

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use flate2::{Compress, Compression, FlushCompress};
use rfb_core::{Encoding, EncodingId, PixelFormat, Rect, RectHeader};
use rfb_decode::Dispatcher;
use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder};
use tokio::runtime::Runtime;

const W: u16 = 1280;
const H: u16 = 720;
const PIXELS: u64 = (W as u64) * (H as u64);

fn zlib_compress(input: &[u8]) -> Vec<u8> {
    let mut comp = Compress::new(Compression::fast(), true);
    let mut out = vec![0u8; input.len() + 1024];
    let _ = comp.compress(input, &mut out, FlushCompress::Sync);
    let len = usize::try_from(comp.total_out()).unwrap_or(0);
    out.truncate(len);
    out
}

fn write_compact_len(len: usize, dst: &mut Vec<u8>) {
    if len < 0x80 {
        dst.push(u8::try_from(len).unwrap_or(0));
    } else if len < 0x4000 {
        dst.push(u8::try_from((len & 0x7F) | 0x80).unwrap_or(0));
        dst.push(u8::try_from((len >> 7) & 0x7F).unwrap_or(0));
    } else {
        dst.push(u8::try_from((len & 0x7F) | 0x80).unwrap_or(0));
        dst.push(u8::try_from(((len >> 7) & 0x7F) | 0x80).unwrap_or(0));
        dst.push(u8::try_from((len >> 14) & 0xFF).unwrap_or(0));
    }
}

fn build_synthetic_desktop_rgba(width: u16, height: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(usize::from(width) * usize::from(height) * 4);
    for y in 0..height {
        let band = u8::try_from((y / 16) & 0xFF).unwrap_or(0);
        for x in 0..width {
            // Desktop-like flat UI panels + subtle gradient edges.
            let red = if x < width / 4 {
                24
            } else {
                32u8.wrapping_add(band)
            };
            let green = if y < 36 {
                28
            } else {
                40u8.wrapping_add(u8::try_from((x / 32) & 0xFF).unwrap_or(0))
            };
            let blue = 48u8.wrapping_add(band / 2);
            buf.extend_from_slice(&[red, green, blue, 0]);
        }
    }
    buf
}

fn build_zrle_frame(w: u16, h: u16) -> Vec<u8> {
    // 64x64 tiles: alternate Solid (subenc 1) and Plain RLE (subenc 128) like a real desktop UI.
    let mut tiles = Vec::new();
    let mut y = 0u16;
    let mut tile_idx = 0u32;
    while y < h {
        let th = (h - y).min(64);
        let mut x = 0u16;
        while x < w {
            let tw = (w - x).min(64);
            let total_px = usize::from(tw) * usize::from(th);
            if tile_idx.is_multiple_of(2) {
                // Solid tile (3-byte CPIXEL)
                tiles.push(1);
                tiles.extend_from_slice(&[28, 34, 46]);
            } else {
                // Plain RLE tile: 2 runs covering the tile
                tiles.push(128);
                let half = total_px / 2;
                let rem = total_px - half;
                for (run, rgb) in [(half, [44u8, 88, 160]), (rem, [240u8, 242, 246])] {
                    tiles.extend_from_slice(&rgb);
                    let mut left = run - 1;
                    while left >= 255 {
                        tiles.push(255);
                        left -= 255;
                    }
                    tiles.push(u8::try_from(left).unwrap_or(0));
                }
            }
            tile_idx += 1;
            x += tw;
        }
        y += th;
    }

    let compressed = zlib_compress(&tiles);
    let mut wire = Vec::with_capacity(4 + compressed.len());
    wire.extend_from_slice(&u32::try_from(compressed.len()).unwrap_or(0).to_be_bytes());
    wire.extend_from_slice(&compressed);
    wire
}

fn build_hextile_frame(w: u16, h: u16) -> Vec<u8> {
    // 16x16 tiles with background + 1 subrect per tile.
    let mut wire = Vec::new();
    let mut y = 0u16;
    while y < h {
        let th = (h - y).min(16);
        let mut x = 0u16;
        while x < w {
            let tw = (w - x).min(16);
            // BackgroundSpecified (0x02) | ForegroundSpecified (0x04) | AnySubrects (0x08)
            wire.push(0x02 | 0x04 | 0x08);
            wire.extend_from_slice(&[24, 28, 36, 0]);
            wire.extend_from_slice(&[64, 130, 220, 0]);
            wire.push(1); // 1 subrect
            wire.push((2 << 4) | 2); // (x=2, y=2)
            let sw = u8::try_from(tw.saturating_sub(4).max(1) - 1).unwrap_or(0);
            let sh = u8::try_from(th.saturating_sub(4).max(1) - 1).unwrap_or(0);
            wire.push((sw << 4) | sh);
            x += tw;
        }
        y += th;
    }
    wire
}

fn build_tight_copy_frame(w: u16, h: u16) -> Vec<u8> {
    // Tight Basic CopyFilter using 3-byte TPIXEL compressed on stream 0 (with reset bit 0x01).
    let mut tpixels = Vec::with_capacity(usize::from(w) * usize::from(h) * 3);
    for y in 0..h {
        let v = u8::try_from((y / 8) & 0xFF).unwrap_or(0);
        for _ in 0..w {
            tpixels.extend_from_slice(&[30, 40u8.wrapping_add(v), 58]);
        }
    }
    let z = zlib_compress(&tpixels);
    // Bit 0 = reset stream 0 so each benchmark iteration is self-contained.
    let mut wire = vec![0x01u8];
    write_compact_len(z.len(), &mut wire);
    wire.extend_from_slice(&z);
    wire
}

#[allow(clippy::too_many_lines)]
fn bench_decoders_720p(c: &mut Criterion) {
    let rt = Runtime::new().unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let mut group = c.benchmark_group("rfb_decode_720p");
    group.throughput(Throughput::Elements(PIXELS));

    let raw_payload = build_synthetic_desktop_rgba(W, H);
    let zlib_compressed = zlib_compress(&raw_payload);
    let mut zlib_wire = Vec::with_capacity(4 + zlib_compressed.len());
    zlib_wire.extend_from_slice(
        &u32::try_from(zlib_compressed.len())
            .unwrap_or(0)
            .to_be_bytes(),
    );
    zlib_wire.extend_from_slice(&zlib_compressed);

    let hextile_wire = build_hextile_frame(W, H);
    let zrle_wire = build_zrle_frame(W, H);
    let tight_wire = build_tight_copy_frame(W, H);

    let mut fb = FullFramePixelBuffer::new(W, H, PixelFormat::rgba8888(), OutputPixelOrder::Rgba8)
        .unwrap_or_else(|e| panic!("fb init: {e}"));

    group.bench_function("raw", |b| {
        let mut disp = Dispatcher::new();
        b.iter(|| {
            rt.block_on(async {
                let mut reader = black_box(raw_payload.as_slice());
                let _ = disp
                    .dispatch(
                        RectHeader {
                            rect: Rect::new(0, 0, W, H),
                            encoding: EncodingId::Encoding(Encoding::Raw),
                        },
                        &mut reader,
                        &mut fb,
                    )
                    .await;
            });
        });
    });

    group.bench_function("hextile", |b| {
        let mut disp = Dispatcher::new();
        b.iter(|| {
            rt.block_on(async {
                let mut reader = black_box(hextile_wire.as_slice());
                let _ = disp
                    .dispatch(
                        RectHeader {
                            rect: Rect::new(0, 0, W, H),
                            encoding: EncodingId::Encoding(Encoding::Hextile),
                        },
                        &mut reader,
                        &mut fb,
                    )
                    .await;
            });
        });
    });

    group.bench_function("zlib", |b| {
        let mut disp = Dispatcher::new();
        b.iter(|| {
            disp.reset_streams();
            rt.block_on(async {
                let mut reader = black_box(zlib_wire.as_slice());
                let _ = disp
                    .dispatch(
                        RectHeader {
                            rect: Rect::new(0, 0, W, H),
                            encoding: EncodingId::Encoding(Encoding::Zlib),
                        },
                        &mut reader,
                        &mut fb,
                    )
                    .await;
            });
        });
    });

    group.bench_function("zrle", |b| {
        let mut disp = Dispatcher::new();
        b.iter(|| {
            disp.reset_streams();
            rt.block_on(async {
                let mut reader = black_box(zrle_wire.as_slice());
                let _ = disp
                    .dispatch(
                        RectHeader {
                            rect: Rect::new(0, 0, W, H),
                            encoding: EncodingId::Encoding(Encoding::Zrle),
                        },
                        &mut reader,
                        &mut fb,
                    )
                    .await;
            });
        });
    });

    group.bench_function("tight_copy_zlib", |b| {
        let mut disp = Dispatcher::new();
        b.iter(|| {
            rt.block_on(async {
                let mut reader = black_box(tight_wire.as_slice());
                let _ = disp
                    .dispatch(
                        RectHeader {
                            rect: Rect::new(0, 0, W, H),
                            encoding: EncodingId::Encoding(Encoding::Tight),
                        },
                        &mut reader,
                        &mut fb,
                    )
                    .await;
            });
        });
    });

    group.finish();
}

criterion_group!(benches, bench_decoders_720p);
criterion_main!(benches);
