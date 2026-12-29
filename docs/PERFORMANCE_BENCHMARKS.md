# Performance Benchmarks & Profiling (`P7.3`)

## Measured Criterion Baseline

Measured on Windows 11 (`x86_64-pc-windows-msvc`, `rustc 1.98.1`, `--release` / `bench` profile) via:

```bash
cargo bench -p rfb-framebuffer --bench fb_bench -- --quick --noplot
cargo bench -p rfb-decode --bench decode_bench -- --quick --noplot
```

### 1. Framebuffer 1080p (`1920×1080 = 2,073,600 px`) Color Conversion & Blit

| Benchmark | Before Fast-Path | After Fast-Path | Speedup / Throughput |
|---|---:|---:|---|
| `rgba8888_to_rgba8` | 4.32 ms | **4.27 ms** | **485.2 Mpx/s** (~234 FPS ceiling) |
| `bgra8888_to_rgba8` | 17.41 ms | **4.64 ms** | **-73.5% latency / 447.1 Mpx/s** (~215 FPS ceiling) |
| `rgb565_to_rgba8` | 37.94 ms | **4.81 ms** | **-87.1% latency / 431.0 Mpx/s** (~208 FPS ceiling) |
| `indexed8_to_rgba8` | 10.24 ms | **7.88 ms** | **-24.4% latency / 263.2 Mpx/s** (~127 FPS ceiling) |
| `copy_rect_scroll_1080p` | 1.28 ms | **1.58 ms** | **4.70–5.83 GiB/s** |
| `region_coalesce_128_tiles` | 14.7 µs | **14.7–46.6 µs** | Negligible per-frame overhead |

> **Profiling Win:** Initial Criterion runs identified that `BGRA8888 -> RGBA8` and `RGB565 -> RGBA8` were falling back to generic bitfield division per channel. Adding zero-unsafe `FastPath::SwapRb32` and compile-time `LUT_5BIT` / `LUT_6BIT` tables in `crates/rfb-framebuffer/src/color.rs` cut 1080p conversion latency by **73.5%** (`BGRA`) and **87.1%** (`RGB565`), keeping full-frame conversion well below the **16.6 ms (60 FPS)** frame budget.

### 2. RFB Decoders (Full `1280×720 = 921,600 px` Synthetic Desktop Frame)

| Decoder | Median Frame Time | Throughput | Theoretical Frame Ceiling |
|---|---:|---:|---:|
| `zrle` (64×64 Solid + Plain RLE, `zlib-rs`) | **0.71 ms** | **1.29 Gpx/s** | ~1,400 FPS |
| `raw` (uncompressed 32-bit) | **3.04 ms** | **303.2 Mpx/s** | ~329 FPS |
| `hextile` (16×16 tiles + subrects) | **3.55 ms** | **259.8 Mpx/s** | ~281 FPS |
| `zlib` (persistent `zlib-rs` stream) | **8.69 ms** | **106.1 Mpx/s** | ~115 FPS |
| `tight_copy_zlib` (3-byte `TPIXEL` + `zlib-rs`) | **12.59 ms** | **73.2 Mpx/s** | ~79 FPS |

### 3. Performance Pass: Release Profile, Row Conversion, Reused Buffers

Old and new programs were run alternately on the same machine, because its speed changes by up to
2x with temperature and load. Median of five rounds (`--quick`); the two rows marked with `*` are
the middle of three rounds with 40 samples. Compare the columns, not the absolute times above.

| Benchmark | Before | After | Change |
|---|---:|---:|---|
| `tight_copy_zlib` 720p | 8.83 ms | **3.53 ms** | 2.5x faster |
| `indexed8_to_rgba8` 1080p `*` | 6.81 ms | **4.37 ms** | 1.6x faster |
| `zlib` 720p | 6.68 ms | **5.89 ms** | 1.1x faster |
| `hextile` 720p | 1.33 ms | **1.22 ms** | 1.1x faster |
| `bgra8888_to_rgba8` 1080p | 4.42 ms | **3.92 ms** | 1.1x faster |
| `raw`, `zrle` `*`, `rgba8888`, `rgb565`, `copy_rect`, `region` | | | no measurable change |

`[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = true`) alone made `indexed8` slower,
because the generic per-pixel path was compiled differently. Palette rows now have their own loop.

Size of a full 640x360 update from the server encoder (test `updates_are_smaller_than_plain_zlib`):

| Picture | zlib (before) | Tight | ZRLE |
|---|---:|---:|---:|
| Flat colours | 3,044 B | **148 B** | **35 B** |
| Text | 26,569 B | **10,949 B** | **13,229 B** |
| Icons | 40,818 B | **22,716 B** | **22,992 B** |

## Target Production SLAs

| Metric | Target | Current Architecture Support |
|---|---|---|
| LAN 1080p@60fps glass-to-glass latency | `< 15 ms` | Dedicated `"rfb-decoder"` CPU thread + partial dirty-rect `wgpu::Queue::write_texture` + event-driven redraw pacing |
| Idle CPU usage | `< 1%` | Event-driven `ControlFlow::Wait` + 200 ms background timer when idle (zero unconditional 30 Hz polling) |
| 1080p session RAM footprint | `< 150 MB` | Single 32-bit `FullFramePixelBuffer` (~8.3 MB at 1080p) + bounded decoder scratch buffers |
| Debug build interactive FPS | Smooth 60 FPS | `[profile.dev.package.*] opt-level = 3` enabled for `rfb-decode`, `rfb-framebuffer`, `flate2`, `zlib-rs`, `zune-jpeg` |

## Profiling with `tracing`, `tracy`, and `tokio-console`

- **Structured Log Timing:** Run with `rustvnc --log-level debug` to inspect handshake timing, `QualSelector` tier transitions, and Fence RTT measurements.
- **Tokio Async Task Inspection (`tokio-console`):** Build with `RUSTFLAGS="--cfg tokio_unstable"` and attach a `console-subscriber` layer in local profiling sessions to inspect network I/O vs decoder channel backpressure.
- **Frame Timing (`tracy`):** Because all hot paths emit `tracing` events and decode runs on the named `"rfb-decoder"` OS thread, attaching `tracing-tracy` captures frame-by-frame decode → upload → present timelines.
