//! `QEMU Audio (-259)` PCM normalization, volume/mute control, peak metering,
//! jitter-buffered playback state, and live OS speaker output: `cpal` on Windows (WASAPI) and
//! macOS (`CoreAudio`), the player programs of the sound system on Linux.

use std::collections::VecDeque;
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use std::process::{Child, Command, Stdio};
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(any(target_os = "windows", target_os = "macos"))]
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use rfb_core::QemuAudioSampleFormat;

/// Target steady-state audio jitter buffer duration in milliseconds.
const TARGET_LATENCY_MS: usize = 80;

/// Maximum buffered audio duration before oldest excess samples are trimmed back to
/// [`TARGET_LATENCY_MS`] (prevents permanent ~0.5 s latency buildup after network bursts).
const MAX_LATENCY_MS: usize = 140;

/// Absolute upper bound on interleaved `f32` samples regardless of sample rate.
const MAX_RING_SAMPLES: usize = 32_768;

/// Thread-safe jitter buffer shared between the UI/RFB session thread and the real-time
/// `cpal` OS audio output callback.
#[derive(Debug)]
struct SharedAudioRing {
    samples: VecDeque<f32>,
    src_channels: u8,
    src_frequency: u32,
    resample_phase: f64,
    last_frame: [f32; 2],
    next_frame: [f32; 2],
    has_next: bool,
}

impl Default for SharedAudioRing {
    fn default() -> Self {
        Self {
            samples: VecDeque::with_capacity(8_192),
            src_channels: 2,
            src_frequency: 44_100,
            resample_phase: 0.0,
            last_frame: [0.0, 0.0],
            next_frame: [0.0, 0.0],
            has_next: false,
        }
    }
}

impl SharedAudioRing {
    fn max_samples(&self) -> usize {
        let rate = usize::try_from(self.src_frequency.max(8_000)).unwrap_or(44_100);
        let ch = usize::from(self.src_channels.max(1));
        ((rate * ch * MAX_LATENCY_MS) / 1000).clamp(ch * 64, MAX_RING_SAMPLES)
    }

    fn target_samples(&self) -> usize {
        let rate = usize::try_from(self.src_frequency.max(8_000)).unwrap_or(44_100);
        let ch = usize::from(self.src_channels.max(1));
        ((rate * ch * TARGET_LATENCY_MS) / 1000).clamp(ch * 32, MAX_RING_SAMPLES)
    }

    fn push_sample(&mut self, sample: f32) {
        self.samples.push_back(sample);
    }

    /// Trims excess buffered samples in whole channel-frames so latency never accumulates
    /// permanently and L/R channels stay aligned.
    fn trim_latency(&mut self) {
        let max = self.max_samples();
        if self.samples.len() > max {
            let ch = usize::from(self.src_channels.max(1));
            let target = self.target_samples();
            let excess = self.samples.len().saturating_sub(target);
            let drop_samples = (excess / ch) * ch;
            for _ in 0..drop_samples {
                let _ = self.samples.pop_front();
            }
        }
    }

    #[allow(dead_code)]
    fn pop_stereo_frame(&mut self) -> Option<[f32; 2]> {
        let ch = usize::from(self.src_channels.max(1));
        if self.samples.len() < ch {
            return None;
        }
        if ch == 1 {
            let s = self.samples.pop_front()?;
            Some([s, s])
        } else {
            let l = self.samples.pop_front()?;
            let r = self.samples.pop_front()?;
            for _ in 2..ch {
                let _ = self.samples.pop_front();
            }
            Some([l, r])
        }
    }

    /// Reads one resampled stereo frame at `dst_rate` Hz using linear interpolation.
    #[allow(dead_code)]
    fn next_resampled_stereo(&mut self, dst_rate: u32) -> [f32; 2] {
        let src_rate = self.src_frequency.max(8_000);
        if src_rate == dst_rate {
            return self.pop_stereo_frame().unwrap_or([0.0, 0.0]);
        }

        let step = f64::from(src_rate) / f64::from(dst_rate.max(8_000));
        if !self.has_next {
            if let Some(first) = self.pop_stereo_frame() {
                self.last_frame = first;
                if let Some(second) = self.pop_stereo_frame() {
                    self.next_frame = second;
                    self.has_next = true;
                } else {
                    self.next_frame = first;
                    return first;
                }
            } else {
                return [0.0, 0.0];
            }
        }

        while self.resample_phase >= 1.0 {
            self.resample_phase -= 1.0;
            self.last_frame = self.next_frame;
            if let Some(frame) = self.pop_stereo_frame() {
                self.next_frame = frame;
            } else {
                self.has_next = false;
                return [0.0, 0.0];
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let t = self.resample_phase as f32;
        let out = [
            self.last_frame[0] + (self.next_frame[0] - self.last_frame[0]) * t,
            self.last_frame[1] + (self.next_frame[1] - self.last_frame[1]) * t,
        ];
        self.resample_phase += step;
        out
    }

    fn clear(&mut self) {
        self.samples.clear();
        self.resample_phase = 0.0;
        self.last_frame = [0.0, 0.0];
        self.next_frame = [0.0, 0.0];
        self.has_next = false;
    }
}

/// Active OS audio output stream backed by `cpal` (Windows WASAPI / macOS `CoreAudio`).
#[cfg(any(target_os = "windows", target_os = "macos"))]
struct OsAudioOutput {
    _stream: cpal::Stream,
    device_name: String,
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
struct OsAudioOutput {
    device_name: String,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
impl Drop for OsAudioOutput {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl std::fmt::Debug for OsAudioOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsAudioOutput")
            .field("device_name", &self.device_name)
            .finish_non_exhaustive()
    }
}

/// Session audio playback controller for `QEMU Audio (-259)` with real-time OS speaker output.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct AudioEngine {
    /// Whether remote audio streaming has been requested from the server.
    pub enabled: bool,
    /// Whether local playback output is muted.
    pub muted: bool,
    /// Playback volume (`0.0..=1.0`).
    pub volume: f32,
    /// Most recently observed channel count.
    pub channels: u8,
    /// Most recently observed sample rate in Hz.
    pub frequency: u32,
    /// Smoothed peak output meter (`0.0..=1.0`) for UI visualization.
    pub peak_level: f32,
    /// Total audio packets received during this session.
    pub packets_received: u64,
    /// Name of the active host OS audio output device, if opened.
    pub output_device_name: Option<String>,
    /// Whether live OS speaker output has been initialized or attempted.
    output_attempted: bool,
    /// Opt-out flag for headless unit tests so CI never touches host audio hardware.
    allow_os_output: bool,
    /// Live `cpal` output stream handle (dropped automatically when cleared/closed).
    os_output: Option<OsAudioOutput>,
    /// Thread-safe bounded PCM sample ring buffer shared with the audio callback.
    ring: Arc<Mutex<SharedAudioRing>>,
}

impl Default for AudioEngine {
    fn default() -> Self {
        Self {
            enabled: false,
            muted: false,
            volume: 0.85,
            channels: 2,
            frequency: 44_100,
            peak_level: 0.0,
            packets_received: 0,
            output_device_name: None,
            output_attempted: false,
            allow_os_output: true,
            os_output: None,
            ring: Arc::new(Mutex::new(SharedAudioRing::default())),
        }
    }
}

impl AudioEngine {
    /// Creates an [`AudioEngine`] with OS audio hardware disabled (for deterministic tests).
    #[cfg(test)]
    #[must_use]
    pub fn headless() -> Self {
        Self {
            allow_os_output: false,
            ..Self::default()
        }
    }

    /// Lazily opens the host OS default audio output stream (`WASAPI` / `CoreAudio` / `ALSA`).
    ///
    /// Gracefully degrades on headless machines without audio devices.
    pub fn ensure_output_started(&mut self) {
        if !self.allow_os_output || self.os_output.is_some() || self.output_attempted {
            return;
        }
        self.output_attempted = true;
        match open_default_os_output(Arc::clone(&self.ring)) {
            Ok(out) => {
                tracing::info!(
                    target: "Audio",
                    device = %out.device_name,
                    "Opened host OS audio output stream"
                );
                self.output_device_name = Some(out.device_name.clone());
                self.os_output = Some(out);
            }
            Err(err) => {
                tracing::warn!(
                    target: "Audio",
                    %err,
                    "Host OS audio output unavailable; continuing with silent jitter buffer"
                );
            }
        }
    }

    /// Stops and closes the active OS audio output stream.
    pub fn stop_output(&mut self) {
        self.os_output = None;
        self.output_attempted = false;
    }

    /// Resets session audio state on reconnect/redirect, stopping playback and draining the ring.
    pub fn reset(&mut self) {
        self.enabled = false;
        self.peak_level = 0.0;
        self.packets_received = 0;
        self.stop_output();
        if let Ok(mut r) = self.ring.lock() {
            r.clear();
        }
    }

    /// Ingests an incoming `QEMU Audio` PCM packet, normalizing samples to `[-1.0, 1.0]`
    /// and feeding the live OS speaker stream.
    pub fn push_pcm(
        &mut self,
        format: QemuAudioSampleFormat,
        channels: u8,
        frequency: u32,
        pcm: &[u8],
    ) {
        self.channels = channels.max(1);
        self.frequency = frequency.max(8_000);
        self.packets_received = self.packets_received.saturating_add(1);
        self.ensure_output_started();

        let gain = if self.muted {
            0.0
        } else {
            self.volume.clamp(0.0, 1.0)
        };
        let mut peak = 0.0f32;

        if let Ok(mut guard) = self.ring.lock() {
            guard.src_channels = self.channels;
            guard.src_frequency = self.frequency;

            let mut push_sample = |s: f32| {
                let scaled = (s * gain).clamp(-1.0, 1.0);
                peak = peak.max(scaled.abs());
                guard.push_sample(scaled);
            };

            match format {
                QemuAudioSampleFormat::U8 => {
                    for &b in pcm {
                        push_sample((f32::from(b) - 128.0) / 128.0);
                    }
                }
                QemuAudioSampleFormat::S8 => {
                    for &b in pcm {
                        let signed = i8::from_le_bytes([b]);
                        push_sample(f32::from(signed) / 128.0);
                    }
                }
                QemuAudioSampleFormat::U16 => {
                    for chunk in pcm.as_chunks::<2>().0 {
                        let v = u16::from_le_bytes([chunk[0], chunk[1]]);
                        push_sample((f32::from(v) - 32_768.0) / 32_768.0);
                    }
                }
                QemuAudioSampleFormat::S16 => {
                    for chunk in pcm.as_chunks::<2>().0 {
                        let v = i16::from_le_bytes([chunk[0], chunk[1]]);
                        push_sample(f32::from(v) / 32_768.0);
                    }
                }
                QemuAudioSampleFormat::U32 => {
                    for chunk in pcm.as_chunks::<4>().0 {
                        let v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        #[allow(clippy::cast_precision_loss)]
                        let norm = (f64::from(v) - 2_147_483_648.0) / 2_147_483_648.0;
                        #[allow(clippy::cast_possible_truncation)]
                        push_sample(norm as f32);
                    }
                }
                QemuAudioSampleFormat::S32 => {
                    for chunk in pcm.as_chunks::<4>().0 {
                        let v = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        #[allow(clippy::cast_precision_loss)]
                        let norm = f64::from(v) / 2_147_483_648.0;
                        #[allow(clippy::cast_possible_truncation)]
                        push_sample(norm as f32);
                    }
                }
            }
            guard.trim_latency();
        }

        self.peak_level = (self.peak_level * 0.65).max(peak);
    }

    /// Gently decays the UI peak meter between frames.
    pub fn decay_meter(&mut self) {
        self.peak_level *= 0.88;
        if self.peak_level < 0.01 {
            self.peak_level = 0.0;
        }
    }

    /// Clears buffered samples and closes the OS audio output stream when stopping audio playback.
    pub fn clear(&mut self) {
        if let Ok(mut guard) = self.ring.lock() {
            guard.clear();
        }
        self.peak_level = 0.0;
        self.stop_output();
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn open_default_os_output(ring: Arc<Mutex<SharedAudioRing>>) -> Result<OsAudioOutput, String> {
    let host = cpal::default_host();
    let device = host
        .default_output_device()
        .ok_or_else(|| "no default audio output device found".to_owned())?;
    let device_name = device.description().map_or_else(
        |_| "Default Audio Device".to_owned(),
        |d| d.name().to_owned(),
    );
    let supported = device
        .default_output_config()
        .map_err(|e| format!("failed to query default output config: {e}"))?;

    let sample_format = supported.sample_format();
    let config: cpal::StreamConfig = supported.into();
    let dst_channels = usize::from(config.channels.max(1));
    let dst_rate = config.sample_rate.max(8_000);

    let err_fn = |err| {
        tracing::warn!(target: "Audio", %err, "Audio output stream error");
    };

    let stream = match sample_format {
        cpal::SampleFormat::F32 => device
            .build_output_stream(
                config,
                move |data: &mut [f32], _| {
                    write_resampled_output(&ring, dst_channels, dst_rate, data, |s| s);
                },
                err_fn,
                None,
            )
            .map_err(|e| format!("failed to build f32 audio stream: {e}"))?,
        cpal::SampleFormat::I16 => device
            .build_output_stream(
                config,
                move |data: &mut [i16], _| {
                    write_resampled_output(&ring, dst_channels, dst_rate, data, |s| {
                        #[allow(clippy::cast_possible_truncation)]
                        let v = (s.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16;
                        v
                    });
                },
                err_fn,
                None,
            )
            .map_err(|e| format!("failed to build i16 audio stream: {e}"))?,
        cpal::SampleFormat::U16 => device
            .build_output_stream(
                config,
                move |data: &mut [u16], _| {
                    write_resampled_output(&ring, dst_channels, dst_rate, data, |s| {
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let v = ((s.clamp(-1.0, 1.0) * 0.5 + 0.5) * f32::from(u16::MAX)) as u16;
                        v
                    });
                },
                err_fn,
                None,
            )
            .map_err(|e| format!("failed to build u16 audio stream: {e}"))?,
        other => {
            return Err(format!("unsupported OS audio sample format: {other:?}"));
        }
    };

    stream
        .play()
        .map_err(|e| format!("failed to start OS audio stream: {e}"))?;

    Ok(OsAudioOutput {
        _stream: stream,
        device_name,
    })
}

/// A program that plays raw audio from its standard input, and its arguments.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
type Player = (&'static str, &'static [&'static str]);

/// `PipeWire`, `PulseAudio` and ALSA.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const PLAYERS: &[Player] = &[
    (
        "pw-cat",
        &[
            "--playback",
            "--raw",
            "--rate=48000",
            "--channels=2",
            "--format=s16",
            "-",
        ],
    ),
    (
        "paplay",
        &["--raw", "--rate=48000", "--channels=2", "--format=s16le"],
    ),
    (
        "aplay",
        &["-q", "-t", "raw", "-f", "S16_LE", "-r", "48000", "-c", "2"],
    ),
];

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn open_default_os_output(ring: Arc<Mutex<SharedAudioRing>>) -> Result<OsAudioOutput, String> {
    open_player(PLAYERS, ring)
}

/// Starts the first of `players` that is installed.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn start_player(players: &mut std::slice::Iter<'_, Player>) -> Option<(&'static str, Child)> {
    players.find_map(|&(name, args)| {
        let child = Command::new(name)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        Some((name, child))
    })
}

/// Plays the sound with the first of `players` that works: an installed one may still fail, e.g.
/// because its sound server is not running.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn open_player(
    players: &'static [Player],
    ring: Arc<Mutex<SharedAudioRing>>,
) -> Result<OsAudioOutput, String> {
    let mut players = players.iter();
    let Some((device_name, child)) = start_player(&mut players) else {
        return Err("no Linux audio playback command found (tried pw-cat, paplay, aplay)".into());
    };
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let worker = std::thread::Builder::new()
        .name("rfb-linux-audio".to_owned())
        .spawn(move || {
            let mut current = Some((device_name, child));
            while let Some((name, mut child)) = current {
                feed_player(&mut child, &ring, &stop_bg);
                let _ = child.kill();
                let _ = child.wait();
                if stop_bg.load(Ordering::Relaxed) {
                    return;
                }
                current = start_player(&mut players);
                let next = current.as_ref().map(|(name, _)| *name);
                tracing::warn!(target: "Audio", name, next, "The audio player stopped");
            }
        })
        .map_err(|e| format!("failed to spawn Linux audio playback thread: {e}"))?;

    Ok(OsAudioOutput {
        device_name: device_name.to_owned(),
        stop,
        worker: Some(worker),
    })
}

/// Sends the sound to `player` until it ends or `stop` is set.
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn feed_player(player: &mut Child, ring: &Mutex<SharedAudioRing>, stop: &AtomicBool) {
    use std::io::Write as _;

    const OUT_RATE: u32 = 48_000;
    const FRAME_BYTES: usize = 4;
    const CHUNK_FRAMES: usize = 960; // 20 ms at 48 kHz

    let Some(mut stdin) = player.stdin.take() else {
        return;
    };
    let mut pcm = vec![0u8; CHUNK_FRAMES * FRAME_BYTES];
    while !stop.load(Ordering::Relaxed) {
        let mut has_audio = false;
        if let Ok(mut guard) = ring.lock() {
            for frame in pcm.as_chunks_mut::<FRAME_BYTES>().0 {
                let [l, r] = guard.next_resampled_stereo(OUT_RATE).map(|sample| {
                    has_audio |= sample != 0.0;
                    #[allow(clippy::cast_possible_truncation)]
                    let sample = (sample.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16;
                    sample.to_le_bytes()
                });
                *frame = [l[0], l[1], r[0], r[1]];
            }
        } else {
            pcm.fill(0);
        }
        if stdin.write_all(&pcm).is_err() {
            return;
        }
        if !has_audio {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn write_resampled_output<T: Copy>(
    ring: &Arc<Mutex<SharedAudioRing>>,
    dst_channels: usize,
    dst_rate: u32,
    data: &mut [T],
    convert: impl Fn(f32) -> T,
) {
    let silence = convert(0.0);
    let Ok(mut guard) = ring.try_lock() else {
        data.fill(silence);
        return;
    };

    for frame in data.chunks_mut(dst_channels) {
        let [l, r] = guard.next_resampled_stereo(dst_rate);
        if dst_channels == 1 {
            frame[0] = convert(f32::midpoint(l, r));
        } else {
            frame[0] = convert(l);
            frame[1] = convert(r);
            for extra in frame.iter_mut().skip(2) {
                *extra = silence;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_engine_normalizes_s16_and_respects_mute() {
        let mut eng = AudioEngine {
            volume: 1.0,
            ..AudioEngine::headless()
        };
        let max_pos = i16::MAX.to_le_bytes();
        eng.push_pcm(QemuAudioSampleFormat::S16, 1, 44_100, &max_pos);
        assert!(eng.peak_level > 0.99);

        let queued = eng.ring.lock().ok().and_then(|mut r| r.samples.pop_front());
        assert!(queued.is_some_and(|sample| sample > 0.99));

        eng.muted = true;
        eng.peak_level = 0.0;
        eng.push_pcm(QemuAudioSampleFormat::S16, 1, 44_100, &max_pos);
        assert!(eng.peak_level < 0.001);
    }

    #[test]
    fn audio_ring_resamples_smoothly_to_48khz() {
        let mut ring = SharedAudioRing {
            src_channels: 1,
            src_frequency: 24_000,
            ..SharedAudioRing::default()
        };
        ring.push_sample(0.0);
        ring.push_sample(1.0);
        ring.push_sample(1.0);
        let f0 = ring.next_resampled_stereo(48_000);
        let f1 = ring.next_resampled_stereo(48_000);
        let f2 = ring.next_resampled_stereo(48_000);
        assert!(f0[0].abs() < 0.01);
        assert!(f1[0] >= 0.0 && f1[0] <= 1.0);
        assert!(f2[0] > 0.45);
    }

    /// An installed player that fails must not leave the session silent.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_next_player_takes_over() -> Result<(), String> {
        const FILE: &str = "/tmp/rustvnc-audio-test";
        let players: &[Player] = &[
            ("rustvnc-missing-player", &[]),
            ("false", &[]),
            ("dd", &["of=/tmp/rustvnc-audio-test", "bs=3840"]),
        ];
        let ring = Arc::new(Mutex::new(SharedAudioRing::default()));
        let output = open_player(players, Arc::clone(&ring))?;
        assert_eq!(output.device_name, "false");
        let limit = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let played = loop {
            if let Ok(mut ring) = ring.lock() {
                ring.samples.resize(2_000, 0.5);
            }
            let bytes = std::fs::read(FILE).unwrap_or_default();
            if bytes.iter().any(|&byte| byte != 0) || std::time::Instant::now() > limit {
                break bytes;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        drop(output);
        let _ = std::fs::remove_file(FILE);
        assert!(played.iter().any(|&byte| byte != 0));
        Ok(())
    }
}
