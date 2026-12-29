//! Pure-Rust background local session screen recorder (`ScreenRecorder` — P4.3.1).
//!
//! Captures remote framebuffer RGBA snapshots on a dedicated background OS thread at a
//! configurable FPS and writes a standard playable RIFF/AVI video container
//! (`rustvnc_rec_<unix>.avi`) supporting:
//! - **Compressed MJPEG (`MJPG` `FourCC`, default):** pure-Rust JPEG encoding (`jpeg-encoder`)
//!   with adaptive quality targeting `target_bitrate_kbps` (~10×–20× smaller than raw AVI),
//! - **Uncompressed 24-bit BGR (`DIB ` FourCC):** lossless fallback.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use jpeg_encoder::{ColorType, Encoder as JpegEncoder};
use rfb_client::SharedFramebuffer;
use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;

/// A still picture is stored again after this time, so that players can seek in the recording.
const REPEAT_INTERVAL: Duration = Duration::from_secs(1);

/// Video compression codec used inside the RIFF/AVI recording container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordingCodec {
    /// Motion-JPEG (`MJPG` `FourCC`) compressed frames via pure-Rust `jpeg-encoder` (default).
    #[default]
    Mjpeg,
    /// Uncompressed 24-bit bottom-up BGR frames (`BI_RGB` / `DIB `).
    RawBgr24,
}

/// Configurable screen recording parameters.
#[derive(Debug, Clone)]
pub struct RecorderConfig {
    /// Target capture frame rate (`5..=30`, default `15`).
    pub fps: u32,
    /// Target bitrate in kbps (guides adaptive MJPEG quality; default `4_000`).
    pub target_bitrate_kbps: u32,
    /// Video codec inside the AVI container (`Mjpeg` default, or `RawBgr24`).
    pub codec: RecordingCodec,
    /// Initial MJPEG quality (`40..=95`, default `82`).
    pub jpeg_quality: u8,
    /// Output directory where recordings are saved.
    pub output_dir: PathBuf,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        let dir = rfb_config::AppPaths::resolve_default()
            .map_or_else(|_| std::env::temp_dir(), |p| p.data_dir.join("recordings"));
        Self {
            fps: 15,
            target_bitrate_kbps: 4_000,
            codec: RecordingCodec::Mjpeg,
            jpeg_quality: 82,
            output_dir: dir,
        }
    }
}

/// Live recording telemetry exposed to the session UI.
#[derive(Debug, Clone)]
pub struct RecordingStats {
    /// Output video file path.
    pub output_path: PathBuf,
    /// Number of video frames captured so far.
    pub frames_written: u64,
    /// Total bytes written so far.
    pub bytes_written: u64,
    /// Recording elapsed duration.
    pub elapsed: Duration,
}

/// Active background screen recorder handle.
pub struct ScreenRecorder {
    stop_flag: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    stop_reason: Arc<Mutex<Option<String>>>,
    frames_written: Arc<AtomicU64>,
    bytes_written: Arc<AtomicU64>,
    started_at: Instant,
    output_path: PathBuf,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ScreenRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScreenRecorder")
            .field("output_path", &self.output_path)
            .field(
                "frames_written",
                &self.frames_written.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl ScreenRecorder {
    /// Starts recording `framebuffer` into a new `.avi` file under `config.output_dir`.
    pub fn start(
        framebuffer: Arc<SharedFramebuffer>,
        config: &RecorderConfig,
        session_label: &str,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(&config.output_dir)
            .map_err(|e| format!("failed to create recordings directory: {e}"))?;

        let (width, height, _) = framebuffer.dimensions_and_generation();
        if width == 0 || height == 0 {
            return Err("cannot record zero-sized framebuffer".to_owned());
        }

        let safe_label: String = session_label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(24)
            .collect();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let filename = format!("rustvnc_{safe_label}_{ts}.avi");
        let output_path = config.output_dir.join(filename);

        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&output_path)
            .map_err(|e| format!("failed to create recording file: {e}"))?;

        let fps = config.fps.clamp(5, 30);
        let codec = config.codec;
        let target_bitrate_kbps = config.target_bitrate_kbps.max(250);
        let initial_quality = config.jpeg_quality.clamp(40, 95);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let stop_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let frames_written = Arc::new(AtomicU64::new(0));
        let bytes_written = Arc::new(AtomicU64::new(0));

        let stop_bg = Arc::clone(&stop_flag);
        let finished_bg = Arc::clone(&finished);
        let reason_bg = Arc::clone(&stop_reason);
        let frames_bg = Arc::clone(&frames_written);
        let bytes_bg = Arc::clone(&bytes_written);
        let path_bg = output_path.clone();

        let worker = std::thread::Builder::new()
            .name("rfb-recorder".to_owned())
            .spawn(move || {
                match record_avi_loop(
                    file,
                    &framebuffer,
                    u32::from(width),
                    u32::from(height),
                    fps,
                    codec,
                    target_bitrate_kbps,
                    initial_quality,
                    &stop_bg,
                    &frames_bg,
                    &bytes_bg,
                ) {
                    Ok(Some(limit_msg)) => {
                        tracing::warn!(target: "Recorder", path = %path_bg.display(), "{limit_msg}");
                        if let Ok(mut slot) = reason_bg.lock() {
                            *slot = Some(limit_msg);
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(target: "Recorder", path = %path_bg.display(), %err, "Recording stopped with error");
                        if let Ok(mut slot) = reason_bg.lock() {
                            *slot = Some(format!("Recording error: {err}"));
                        }
                    }
                }
                finished_bg.store(true, Ordering::Release);
            })
            .map_err(|e| format!("failed to spawn recorder thread: {e}"))?;

        Ok(Self {
            stop_flag,
            finished,
            stop_reason,
            frames_written,
            bytes_written,
            started_at: Instant::now(),
            output_path,
            worker: Some(worker),
        })
    }

    /// Returns `Some(reason)` if the recorder stopped early due to an I/O error or hitting the
    /// 3.8 GiB RIFF/AVI size limit.
    #[must_use]
    pub fn poll_finished_reason(&self) -> Option<String> {
        if !self.finished.load(Ordering::Acquire) {
            return None;
        }
        self.stop_reason
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| Some("Recording stopped".to_owned()))
    }

    /// Returns a snapshot of current recording stats.
    #[must_use]
    pub fn stats(&self) -> RecordingStats {
        RecordingStats {
            output_path: self.output_path.clone(),
            frames_written: self.frames_written.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
            elapsed: self.started_at.elapsed(),
        }
    }

    /// Stops recording, finalizes the AVI header/index, and returns the completed file path.
    pub fn stop(mut self) -> RecordingStats {
        self.finish();
        self.stats()
    }

    fn finish(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            // It may be waiting for the next frame.
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

impl Drop for ScreenRecorder {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Opens the recordings directory in the host OS file explorer.
pub fn open_folder_in_os(dir: &Path) -> Result<(), String> {
    crate::desktop::open_folder_in_file_manager(dir)
}

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    offset: u32,
    size: u32,
}

/// The recorded screen in the pixel layout of the video. Only changed areas are converted.
struct VideoFrame {
    codec: RecordingCodec,
    width: u32,
    height: u32,
    stride: usize,
    pixels: Vec<u8>,
    generation: u64,
    /// Copy of a screen whose size differs from the video.
    resized: Vec<u8>,
}

impl VideoFrame {
    fn new(codec: RecordingCodec, width: u32, height: u32) -> Self {
        let row = width as usize * 3;
        let stride = match codec {
            RecordingCodec::Mjpeg => row,
            RecordingCodec::RawBgr24 => row.next_multiple_of(4),
        };
        Self {
            codec,
            width,
            height,
            stride,
            pixels: vec![0; stride * height as usize],
            generation: 0,
            resized: Vec::new(),
        }
    }

    /// Takes over what changed on the screen. Returns `false` if nothing did.
    fn update(&mut self, screen: &SharedFramebuffer) -> bool {
        let mut resized = None;
        let since = self.generation;
        let changed = screen
            .sync_since(
                since,
                |width, height, order, pixels, changed, generation| {
                    if width == 0 || height == 0 || generation == since {
                        return false;
                    }
                    self.generation = generation;
                    if (u32::from(width), u32::from(height)) != (self.width, self.height) {
                        self.resized.clear();
                        self.resized.extend_from_slice(pixels);
                        resized = Some((u32::from(width), u32::from(height), order));
                        return true;
                    }
                    match changed {
                        Some(region) => {
                            for &area in region.rects() {
                                self.convert_area(area, order, pixels);
                            }
                        }
                        None => self.convert_area(Rect::new(0, 0, width, height), order, pixels),
                    }
                    true
                },
            )
            .unwrap_or(false);
        // Scaling is slow, so the screen is not locked meanwhile.
        if let Some((width, height, order)) = resized {
            self.convert_scaled(width, height, order);
        }
        changed
    }

    /// Whether red and blue change places between the screen and the video.
    fn swaps_red_and_blue(&self, order: OutputPixelOrder) -> bool {
        (self.codec == RecordingCodec::RawBgr24) != (order == OutputPixelOrder::Bgra8)
    }

    /// Start of video line `y`; raw frames are stored bottom-up.
    const fn line(&self, y: usize) -> usize {
        match self.codec {
            RecordingCodec::Mjpeg => y * self.stride,
            RecordingCodec::RawBgr24 => (self.height as usize - 1 - y) * self.stride,
        }
    }

    fn convert_area(&mut self, area: Rect, order: OutputPixelOrder, screen: &[u8]) {
        if area.right() > self.width || area.bottom() > self.height {
            return;
        }
        let swap = self.swaps_red_and_blue(order);
        let (x, columns) = (usize::from(area.x), usize::from(area.width));
        for y in usize::from(area.y)..area.bottom() as usize {
            let from = (y * self.width as usize + x) * 4;
            let to = self.line(y) + x * 3;
            let source = screen[from..from + columns * 4].as_chunks::<4>().0;
            let target = self.pixels[to..to + columns * 3].as_chunks_mut::<3>().0;
            if swap {
                for (out, &[a, b, c, _]) in target.iter_mut().zip(source) {
                    *out = [c, b, a];
                }
            } else {
                for (out, &[a, b, c, _]) in target.iter_mut().zip(source) {
                    *out = [a, b, c];
                }
            }
        }
    }

    /// Fits a screen of another size into the video, with black bars.
    fn convert_scaled(&mut self, src_w: u32, src_h: u32, order: OutputPixelOrder) {
        self.pixels.fill(0);
        let swap = self.swaps_red_and_blue(order);
        let (off_x, off_y, fit_w, fit_h) = fit_letterbox(src_w, src_h, self.width, self.height);
        let (src_w, src_h) = (src_w as usize, src_h as usize);
        for y in 0..fit_h {
            let from = (y * src_h / fit_h) * src_w * 4;
            let to = self.line(off_y + y) + off_x * 3;
            let source = self.resized[from..from + src_w * 4].as_chunks::<4>().0;
            let target = self.pixels[to..to + fit_w * 3].as_chunks_mut::<3>().0;
            for (x, out) in target.iter_mut().enumerate() {
                let [a, b, c, _] = source[x * src_w / fit_w];
                *out = if swap { [c, b, a] } else { [a, b, c] };
            }
        }
    }
}

/// Writes the frames of the `movi` list and remembers them for the index.
struct FrameWriter {
    file: BufWriter<File>,
    chunk_id: &'static [u8; 4],
    index: Vec<IndexEntry>,
    /// Size of the `movi` list including its tag.
    movi_bytes: u64,
    largest_frame: u32,
}

impl FrameWriter {
    /// Appends a frame. Players repeat the previous picture for an empty one.
    fn push(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let size = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        self.file.write_all(self.chunk_id)?;
        self.file.write_all(&size.to_le_bytes())?;
        self.file.write_all(payload)?;
        let padding = u64::from(size & 1);
        if padding == 1 {
            self.file.write_all(&[0])?;
        }
        self.index.push(IndexEntry {
            offset: u32::try_from(self.movi_bytes).unwrap_or(u32::MAX),
            size,
        });
        self.largest_frame = self.largest_frame.max(size);
        self.movi_bytes += 8 + u64::from(size) + padding;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn record_avi_loop(
    file: File,
    framebuffer: &SharedFramebuffer,
    width: u32,
    height: u32,
    fps: u32,
    codec: RecordingCodec,
    target_bitrate_kbps: u32,
    initial_quality: u8,
    stop: &AtomicBool,
    frames_written: &AtomicU64,
    bytes_written: &AtomicU64,
) -> std::io::Result<Option<String>> {
    let mut frame = VideoFrame::new(codec, width, height);
    let mut out = FrameWriter {
        file: BufWriter::with_capacity(256 * 1024, file),
        chunk_id: match codec {
            RecordingCodec::Mjpeg => b"00dc",
            RecordingCodec::RawBgr24 => b"00db",
        },
        index: Vec::with_capacity(1024),
        movi_bytes: 4,
        largest_frame: 0,
    };

    // Reserve fixed 224-byte RIFF/AVI header (patched on finalize with exact frame count & sizes).
    write_avi_headers_with_riff(
        &mut out.file,
        width,
        height,
        fps,
        codec,
        0,
        u32::try_from(frame.pixels.len()).unwrap_or(u32::MAX),
        4,
        0,
    )?;

    let interval = Duration::from_secs_f64(1.0 / f64::from(fps));
    let target_frame_bytes =
        usize::try_from((u64::from(target_bitrate_kbps) * 1_000 / 8) / u64::from(fps.max(1)))
            .unwrap_or(32_768)
            .max(2_048);
    let mut jpeg_buf = Vec::with_capacity(64 * 1024);
    let mut quality = initial_quality;
    // Quality of the picture in `jpeg_buf`.
    let mut encoded_quality = None;
    let mut last_payload_at: Option<Instant> = None;
    let mut stop_reason: Option<String> = None;
    let record_start = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        let changed = frame.update(framebuffer);
        let store = changed || last_payload_at.is_none_or(|at| at.elapsed() >= REPEAT_INTERVAL);
        if codec == RecordingCodec::Mjpeg {
            if store && (changed || encoded_quality != Some(quality)) {
                jpeg_buf.clear();
                let w16 = u16::try_from(width).unwrap_or(u16::MAX);
                let h16 = u16::try_from(height).unwrap_or(u16::MAX);
                JpegEncoder::new(&mut jpeg_buf, quality)
                    .encode(&frame.pixels, w16, h16, ColorType::Rgb)
                    .map_err(|e| std::io::Error::other(format!("JPEG encode failed: {e}")))?;
                encoded_quality = Some(quality);
            }
            // Gentle closed-loop bitrate steering. A still picture costs next to nothing, so its
            // next stored copy may look better.
            if store && jpeg_buf.len() > target_frame_bytes && quality > 45 {
                quality = quality.saturating_sub(2);
            } else if jpeg_buf.len() * 2 < target_frame_bytes && quality < 92 {
                quality = quality.saturating_add(1);
            }
        }

        // Determine how many frame slots elapsed on the wall clock so playback timing stays
        // accurate even if capture/encoding runs slower than target FPS.
        let elapsed = record_start.elapsed();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let target_frame_idx = (elapsed.as_secs_f64() * f64::from(fps)).floor() as usize + 1;
        let slots_to_emit = target_frame_idx
            .saturating_sub(out.index.len())
            .clamp(1, (fps as usize).max(1));
        for slot in 0..slots_to_emit {
            // Empty chunks keep the real-time duration without multiplying disk usage.
            out.push(match codec {
                _ if slot > 0 || !store => &[],
                RecordingCodec::Mjpeg => &jpeg_buf,
                RecordingCodec::RawBgr24 => &frame.pixels,
            })?;
        }
        if store {
            last_payload_at = Some(Instant::now());
        }
        frames_written.store(out.index.len() as u64, Ordering::Relaxed);
        bytes_written.store(224 + out.movi_bytes, Ordering::Relaxed);

        // Prevent overflowing 32-bit RIFF AVI file size limit (~3.8 GiB safety cap).
        if out.movi_bytes > 3_800_000_000 {
            stop_reason = Some(
                "Recording stopped automatically after reaching the 3.8 GiB AVI file size limit."
                    .to_owned(),
            );
            break;
        }
        let next_due = record_start
            + interval.saturating_mul(u32::try_from(out.index.len()).unwrap_or(u32::MAX));
        while !stop.load(Ordering::Relaxed)
            && let Some(rem) = next_due.checked_duration_since(Instant::now())
        {
            std::thread::park_timeout(rem);
        }
    }

    // Append `idx1` index chunk so media players support scrubbing.
    let frame_count = u32::try_from(out.index.len()).unwrap_or(u32::MAX);
    let idx_bytes = frame_count.saturating_mul(16);
    out.file.write_all(b"idx1")?;
    out.file.write_all(&idx_bytes.to_le_bytes())?;
    for entry in &out.index {
        out.file.write_all(out.chunk_id)?;
        out.file.write_all(&0x0000_0010u32.to_le_bytes())?; // AVIIF_KEYFRAME
        out.file.write_all(&entry.offset.to_le_bytes())?;
        out.file.write_all(&entry.size.to_le_bytes())?;
    }
    out.file.flush()?;

    // Patch exact header sizes & frame counts at offset 0.
    let mut inner = out.file.into_inner().map_err(std::io::Error::other)?;
    let file_len = inner.stream_position()?;
    inner.seek(SeekFrom::Start(0))?;
    let movi_size = u32::try_from(out.movi_bytes).unwrap_or(u32::MAX);
    let riff_size = u32::try_from(file_len.saturating_sub(8)).unwrap_or(u32::MAX);
    let suggested_buf = out.largest_frame.max(1024);
    write_avi_headers_with_riff(
        &mut inner,
        width,
        height,
        fps,
        codec,
        frame_count,
        suggested_buf,
        movi_size,
        riff_size,
    )?;
    inner.flush()?;
    Ok(stop_reason)
}

/// Computes an aspect-preserving centered letterbox placement of `(src_w, src_h)` inside
/// `(dst_w, dst_h)` so mid-recording desktop resizes scale down instead of cropping.
fn fit_letterbox(src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> (usize, usize, usize, usize) {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return (0, 0, 0, 0);
    }
    if src_w == dst_w && src_h == dst_h {
        return (0, 0, dst_w as usize, dst_h as usize);
    }
    let sx = f64::from(dst_w) / f64::from(src_w);
    let sy = f64::from(dst_h) / f64::from(src_h);
    let scale = sx.min(sy);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let fit_w = ((f64::from(src_w) * scale).round() as usize).clamp(1, dst_w as usize);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let fit_h = ((f64::from(src_h) * scale).round() as usize).clamp(1, dst_h as usize);
    let off_x = (dst_w as usize - fit_w) / 2;
    let off_y = (dst_h as usize - fit_h) / 2;
    (off_x, off_y, fit_w, fit_h)
}

#[allow(clippy::too_many_arguments)]
fn write_avi_headers_with_riff<W: Write>(
    w: &mut W,
    width: u32,
    height: u32,
    fps: u32,
    codec: RecordingCodec,
    total_frames: u32,
    suggested_frame_size: u32,
    movi_size: u32,
    riff_size: u32,
) -> std::io::Result<()> {
    let usec_per_frame = 1_000_000u32 / fps.max(1);
    let bytes_per_sec = suggested_frame_size.saturating_mul(fps);
    let (fcc_handler, bi_compression): (&[u8; 4], [u8; 4]) = match codec {
        RecordingCodec::Mjpeg => (b"MJPG", *b"MJPG"),
        RecordingCodec::RawBgr24 => (b"DIB ", 0u32.to_le_bytes()),
    };

    // RIFF header (12 bytes)
    w.write_all(b"RIFF")?;
    w.write_all(&riff_size.to_le_bytes())?;
    w.write_all(b"AVI ")?;

    // LIST hdrl (size = 192 bytes, total chunk = 200 bytes)
    w.write_all(b"LIST")?;
    w.write_all(&192u32.to_le_bytes())?;
    w.write_all(b"hdrl")?;

    // avih (56 bytes payload, 64 bytes total)
    w.write_all(b"avih")?;
    w.write_all(&56u32.to_le_bytes())?;
    w.write_all(&usec_per_frame.to_le_bytes())?;
    w.write_all(&bytes_per_sec.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?; // padding granularity
    w.write_all(&0x0000_0010u32.to_le_bytes())?; // AVIF_HASINDEX
    w.write_all(&total_frames.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?; // initial frames
    w.write_all(&1u32.to_le_bytes())?; // streams = 1
    w.write_all(&suggested_frame_size.to_le_bytes())?;
    w.write_all(&width.to_le_bytes())?;
    w.write_all(&height.to_le_bytes())?;
    w.write_all(&[0u8; 16])?; // reserved

    // LIST strl (size = 116 bytes, total = 124 bytes)
    w.write_all(b"LIST")?;
    w.write_all(&116u32.to_le_bytes())?;
    w.write_all(b"strl")?;

    // strh (56 bytes payload, 64 bytes total)
    w.write_all(b"strh")?;
    w.write_all(&56u32.to_le_bytes())?;
    w.write_all(b"vids")?;
    w.write_all(fcc_handler)?;
    w.write_all(&0u32.to_le_bytes())?; // flags
    w.write_all(&0u16.to_le_bytes())?; // priority
    w.write_all(&0u16.to_le_bytes())?; // language
    w.write_all(&0u32.to_le_bytes())?; // initial frames
    w.write_all(&1u32.to_le_bytes())?; // scale
    w.write_all(&fps.to_le_bytes())?; // rate
    w.write_all(&0u32.to_le_bytes())?; // start
    w.write_all(&total_frames.to_le_bytes())?; // length
    w.write_all(&suggested_frame_size.to_le_bytes())?; // suggested buffer size
    w.write_all(&0xFFFF_FFFFu32.to_le_bytes())?; // quality
    w.write_all(&0u32.to_le_bytes())?; // sample size
    w.write_all(&0u16.to_le_bytes())?; // rcFrame.left
    w.write_all(&0u16.to_le_bytes())?; // rcFrame.top
    w.write_all(&(u16::try_from(width).unwrap_or(u16::MAX)).to_le_bytes())?;
    w.write_all(&(u16::try_from(height).unwrap_or(u16::MAX)).to_le_bytes())?;

    // strf BITMAPINFOHEADER (40 bytes payload, 48 bytes total)
    w.write_all(b"strf")?;
    w.write_all(&40u32.to_le_bytes())?;
    w.write_all(&40u32.to_le_bytes())?; // biSize
    w.write_all(&width.to_le_bytes())?; // biWidth
    w.write_all(&height.to_le_bytes())?; // biHeight
    w.write_all(&1u16.to_le_bytes())?; // biPlanes
    w.write_all(&24u16.to_le_bytes())?; // biBitCount
    w.write_all(&bi_compression)?; // biCompression (`MJPG` or `BI_RGB`)
    w.write_all(&suggested_frame_size.to_le_bytes())?; // biSizeImage
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;
    w.write_all(&0u32.to_le_bytes())?;

    // LIST movi header (12 bytes) -> total header bytes = 12 + 200 + 12 = 224 bytes!
    w.write_all(b"LIST")?;
    w.write_all(&movi_size.to_le_bytes())?;
    w.write_all(b"movi")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rfb_core::{PixelFormat, RfbError};
    use rfb_framebuffer::{FullFramePixelBuffer, WritableFramebuffer};

    use super::*;

    #[test]
    fn video_frames_follow_changes_and_resizes() -> Result<(), RfbError> {
        let order = OutputPixelOrder::Rgba8;
        let screen = SharedFramebuffer::new(4, 2, order);
        let mut source = FullFramePixelBuffer::new(4, 2, PixelFormat::rgba8888(), order)?;
        let _ = source.take_dirty_region();
        let mut rgb = VideoFrame::new(RecordingCodec::Mjpeg, 4, 2);
        let mut bgr = VideoFrame::new(RecordingCodec::RawBgr24, 3, 2);
        assert!(rgb.update(&screen) && bgr.update(&screen));
        assert!(!rgb.update(&screen) && !bgr.update(&screen));

        let area = Rect::new(1, 1, 2, 1);
        source.fill_rect(area, [1, 2, 3, 255])?;
        source.mark_dirty(area);
        let damage = source.take_dirty_region();
        screen.publish_dirty(&source, &damage);
        assert!(rgb.update(&screen));
        assert_eq!(rgb.pixels[..15], [0; 15]);
        assert_eq!(rgb.pixels[15..], [1, 2, 3, 1, 2, 3, 0, 0, 0]);

        // The screen becomes smaller than the video: scaled, with bars at both sides.
        let mut small = FullFramePixelBuffer::new(1, 1, PixelFormat::rgba8888(), order)?;
        small.fill_rect(Rect::new(0, 0, 1, 1), [7, 8, 9, 255])?;
        small.mark_dirty(Rect::new(0, 0, 1, 1));
        let damage = small.take_dirty_region();
        screen.publish_dirty(&small, &damage);
        assert!(rgb.update(&screen));
        let row = [0, 0, 0, 7, 8, 9, 7, 8, 9, 0, 0, 0];
        assert_eq!(rgb.pixels, [row, row].concat());

        // Raw frames: blue first, bottom line first, lines padded to four bytes.
        let mut exact = FullFramePixelBuffer::new(3, 2, PixelFormat::rgba8888(), order)?;
        exact.fill_rect(Rect::new(0, 0, 3, 1), [4, 5, 6, 255])?;
        exact.mark_dirty(Rect::new(0, 0, 3, 2));
        let damage = exact.take_dirty_region();
        screen.publish_dirty(&exact, &damage);
        assert!(bgr.update(&screen));
        assert_eq!(bgr.pixels[..12], [0; 12]);
        assert_eq!(bgr.pixels[12..], [6, 5, 4, 6, 5, 4, 6, 5, 4, 0, 0, 0]);
        Ok(())
    }

    #[test]
    fn still_pictures_are_not_stored_again_for_every_frame()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("rustvnc_rec_still_{}", std::process::id()));
        let config = RecorderConfig {
            fps: 30,
            codec: RecordingCodec::RawBgr24,
            output_dir: dir.clone(),
            ..RecorderConfig::default()
        };
        let screen = Arc::new(SharedFramebuffer::new(32, 24, OutputPixelOrder::Rgba8));
        let recorder = ScreenRecorder::start(screen, &config, "still")?;
        std::thread::sleep(Duration::from_millis(300));
        let stats = recorder.stop();
        std::fs::remove_dir_all(&dir)?;
        assert!(stats.frames_written >= 5, "{}", stats.frames_written);
        assert!(
            stats.bytes_written < 2 * 32 * 24 * 3,
            "{}",
            stats.bytes_written
        );
        Ok(())
    }

    #[test]
    fn screen_recorder_writes_valid_mjpeg_and_raw_riff_avi_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("rustvnc_rec_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fb = Arc::new(SharedFramebuffer::new(32, 24, OutputPixelOrder::Rgba8));

        // 1. Default compressed MJPEG AVI
        let cfg_mjpeg = RecorderConfig {
            fps: 20,
            target_bitrate_kbps: 2_000,
            codec: RecordingCodec::Mjpeg,
            jpeg_quality: 80,
            output_dir: dir.clone(),
        };
        let rec = ScreenRecorder::start(Arc::clone(&fb), &cfg_mjpeg, "mjpeg")?;
        std::thread::sleep(Duration::from_millis(120));
        let stats = rec.stop();
        assert!(stats.frames_written >= 1);
        let bytes = std::fs::read(&stats.output_path)?;
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(&bytes[8..12], b"AVI ");
        assert!(bytes.windows(4).any(|w| w == b"MJPG"));
        assert!(bytes.windows(4).any(|w| w == b"00dc"));
        assert!(bytes.windows(2).any(|w| w == [0xFF, 0xD8])); // JPEG SOI marker
        assert!(bytes.windows(4).any(|w| w == b"idx1"));

        // 2. Uncompressed Raw BGR24 AVI
        let cfg_raw = RecorderConfig {
            fps: 20,
            target_bitrate_kbps: 2_000,
            codec: RecordingCodec::RawBgr24,
            jpeg_quality: 80,
            output_dir: dir.clone(),
        };
        let rec_raw = ScreenRecorder::start(fb, &cfg_raw, "raw")?;
        std::thread::sleep(Duration::from_millis(100));
        let stats_raw = rec_raw.stop();
        assert!(stats_raw.frames_written >= 1);
        let raw_bytes = std::fs::read(&stats_raw.output_path)?;
        assert!(raw_bytes.windows(4).any(|w| w == b"DIB "));
        assert!(raw_bytes.windows(4).any(|w| w == b"00db"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
