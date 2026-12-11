//! Criterion performance benchmarks for `rfb-framebuffer` (`P7.3`):
//! - 1080p full-frame color conversion (`BGRA`, `RGBA`, `RGB565`, `Indexed8`)
//! - Overlapping `copy_rect` memmove blit
//! - Dirty-region (`Region`) damage tracking and coalescing

#![forbid(unsafe_code)]

use std::hint::black_box;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use rfb_core::{ColourMapEntry, PixelFormat, Rect};
use rfb_framebuffer::{
    ColorConverter, ColourMap, FullFramePixelBuffer, OutputPixelOrder, Region, WritableFramebuffer,
};

const W_1080P: u16 = 1920;
const H_1080P: u16 = 1080;
const PIXELS_1080P: u64 = (W_1080P as u64) * (H_1080P as u64);

fn bench_color_conversion_1080p(c: &mut Criterion) {
    let mut group = c.benchmark_group("framebuffer_color_convert_1080p");
    group.throughput(Throughput::Elements(PIXELS_1080P));

    let cmap = ColourMap::new();
    let dst_len = usize::from(W_1080P) * usize::from(H_1080P) * 4;
    let mut dst = vec![0u8; dst_len];

    // 1. 32-bit BGRA -> RGBA fast path (most common Linux/Windows VNC server format).
    let src_32 = vec![0x7Au8; dst_len];
    let conv_bgra = ColorConverter::new(PixelFormat::bgra8888(), OutputPixelOrder::Rgba8);
    group.bench_function("bgra8888_to_rgba8", |b| {
        b.iter(|| {
            conv_bgra.convert_row(black_box(&src_32), black_box(&mut dst), &cmap);
        });
    });

    // 2. 32-bit RGBA -> RGBA passthrough/alpha fill.
    let conv_rgba = ColorConverter::new(PixelFormat::rgba8888(), OutputPixelOrder::Rgba8);
    group.bench_function("rgba8888_to_rgba8", |b| {
        b.iter(|| {
            conv_rgba.convert_row(black_box(&src_32), black_box(&mut dst), &cmap);
        });
    });

    // 3. 16-bit RGB565 -> RGBA (Low/Medium bandwidth tier).
    let src_16 = vec![0x5Au8; usize::from(W_1080P) * usize::from(H_1080P) * 2];
    let conv_565 = ColorConverter::new(PixelFormat::rgb565(), OutputPixelOrder::Rgba8);
    group.bench_function("rgb565_to_rgba8", |b| {
        b.iter(|| {
            conv_565.convert_row(black_box(&src_16), black_box(&mut dst), &cmap);
        });
    });

    // 4. 8-bit indexed palette -> RGBA.
    let mut idx_cmap = ColourMap::new();
    let entries: Vec<ColourMapEntry> = (0u16..256)
        .map(|i| ColourMapEntry {
            red: i * 257,
            green: (255 - i) * 257,
            blue: ((i * 3) & 0xFF) * 257,
        })
        .collect();
    idx_cmap.set_entries(0, &entries);
    let src_8: Vec<u8> = (0..usize::from(W_1080P) * usize::from(H_1080P))
        .map(|i| u8::try_from(i & 0xFF).unwrap_or(0))
        .collect();
    let pf_idx = PixelFormat {
        bits_per_pixel: 8,
        depth: 8,
        big_endian: false,
        true_colour: false,
        red_max: 0,
        green_max: 0,
        blue_max: 0,
        red_shift: 0,
        green_shift: 0,
        blue_shift: 0,
    };
    let conv_idx = ColorConverter::new(pf_idx, OutputPixelOrder::Rgba8);
    group.bench_function("indexed8_to_rgba8", |b| {
        b.iter(|| {
            conv_idx.convert_row(black_box(&src_8), black_box(&mut dst), &idx_cmap);
        });
    });

    group.finish();
}

fn bench_copy_rect_and_region(c: &mut Criterion) {
    let mut group = c.benchmark_group("framebuffer_ops");

    // Window scroll (copy 1920x1040 up by 40px inside a 1080p framebuffer).
    let mut fb = FullFramePixelBuffer::new(
        W_1080P,
        H_1080P,
        PixelFormat::rgba8888(),
        OutputPixelOrder::Rgba8,
    )
    .unwrap_or_else(|e| panic!("fb init: {e}"));
    group.throughput(Throughput::Bytes(u64::from(W_1080P) * 1040 * 4));
    group.bench_function("copy_rect_scroll_1080p", |b| {
        b.iter(|| {
            let _ = fb.copy_rect(0, 40, 0, 0, W_1080P, 1040);
            let _ = black_box(fb.take_dirty_region());
        });
    });

    // Region coalescing over 128 dirty 64x64 tiles.
    group.throughput(Throughput::Elements(128));
    group.bench_function("region_coalesce_128_tiles", |b| {
        b.iter_batched(
            Region::new,
            |mut region| {
                for idx in 0u16..128 {
                    let tx = (idx % 16) * 64;
                    let ty = (idx / 16) * 64;
                    region.add_rect(Rect::new(tx, ty, 64, 64));
                }
                black_box(region.bounding_box())
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_color_conversion_1080p,
    bench_copy_rect_and_region
);
criterion_main!(benches);
