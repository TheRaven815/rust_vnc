//! Adaptive bandwidth & RTT quality selector (`QualSelector`, modeled on `RealVNC` `QualSelector.cxx`).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rfb_core::{Encoding, EncodingId, PixelFormat, PseudoEncoding};
use rfb_framebuffer::OutputPixelOrder;

/// User-selectable quality mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum QualityMode {
    /// Dynamically adapts encoding priority, JPEG quality, compression level, and colour depth.
    #[default]
    Auto,
    /// Full colour, high JPEG quality (`8`), fast compression (`2`).
    High,
    /// Full colour, balanced JPEG quality (`6`), medium compression (`6`).
    Medium,
    /// 16-bit RGB565 colour, aggressive JPEG (`3`), high compression (`8`).
    Low,
    /// Custom user-defined parameters (never overwritten by auto adaptation).
    Custom,
}

impl QualityMode {
    /// Turkish display label for UI dropdowns.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Kalite: Otomatik",
            Self::High => "Kalite: Yüksek",
            Self::Medium => "Kalite: Orta",
            Self::Low => "Kalite: Düşük",
            Self::Custom => "Kalite: Özel",
        }
    }
}

/// Effective wire colour depth chosen by [`QualSelector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ColorLevel {
    /// 32-bit native true colour (24-bit RGB).
    #[default]
    Full,
    /// 16-bit RGB565 true colour (halves raw/uncompressed bandwidth).
    Medium,
    /// 8-bit RGB332 true colour (ultra-low bandwidth fallback).
    Low,
}

impl ColorLevel {
    /// Returns the RFB wire [`PixelFormat`] matching this colour level and GPU `output_order`.
    #[must_use]
    pub const fn pixel_format(self, output_order: OutputPixelOrder) -> PixelFormat {
        match self {
            Self::Full => output_order.native_rfb_format(),
            Self::Medium => PixelFormat::rgb565(),
            Self::Low => PixelFormat::rgb332(),
        }
    }
}

/// Active quality tier selected by [`QualSelector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QualityTier {
    /// High-bandwidth / low-latency LAN profile.
    High,
    /// Balanced WAN / Wi-Fi profile.
    Medium,
    /// Constrained / high-latency network profile.
    Low,
}

/// Concrete encoding & pixel-format recommendation produced by [`QualSelector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityProfile {
    /// Effective tier.
    pub tier: QualityTier,
    /// Wire colour depth.
    pub color_level: ColorLevel,
    /// Tight/JPEG quality level (`0..=9`).
    pub jpeg_quality: u8,
    /// Zlib/Tight compression level (`0..=9`).
    pub compress_level: u8,
    /// Ordered list of pixel encodings (excluding session pseudo-encodings).
    pub pixel_encodings: Vec<EncodingId>,
}

impl QualityProfile {
    /// Builds the preset profile for `tier`.
    #[must_use]
    pub fn for_tier(tier: QualityTier) -> Self {
        match tier {
            QualityTier::High => Self {
                tier,
                color_level: ColorLevel::Full,
                jpeg_quality: 8,
                compress_level: 1,
                pixel_encodings: vec![
                    EncodingId::Encoding(Encoding::Tight),
                    EncodingId::Encoding(Encoding::Zrle),
                    EncodingId::Encoding(Encoding::CopyRect),
                    EncodingId::Encoding(Encoding::ZlibHex),
                    EncodingId::Encoding(Encoding::Hextile),
                    EncodingId::Encoding(Encoding::Zlib),
                    EncodingId::Encoding(Encoding::Trle),
                    EncodingId::Encoding(Encoding::Jpeg),
                    EncodingId::Encoding(Encoding::CoRre),
                    EncodingId::Encoding(Encoding::Rre),
                    EncodingId::Encoding(Encoding::Raw),
                ],
            },
            QualityTier::Medium => Self {
                tier,
                color_level: ColorLevel::Full,
                jpeg_quality: 6,
                compress_level: 3,
                pixel_encodings: vec![
                    EncodingId::Encoding(Encoding::Tight),
                    EncodingId::Encoding(Encoding::Zrle),
                    EncodingId::Encoding(Encoding::CopyRect),
                    EncodingId::Encoding(Encoding::Zlib),
                    EncodingId::Encoding(Encoding::Hextile),
                    EncodingId::Encoding(Encoding::Trle),
                    EncodingId::Encoding(Encoding::Jpeg),
                    EncodingId::Encoding(Encoding::Raw),
                ],
            },
            QualityTier::Low => Self {
                tier,
                color_level: ColorLevel::Medium,
                jpeg_quality: 3,
                compress_level: 5,
                pixel_encodings: vec![
                    EncodingId::Encoding(Encoding::Tight),
                    EncodingId::Encoding(Encoding::Zrle),
                    EncodingId::Encoding(Encoding::CopyRect),
                    EncodingId::Encoding(Encoding::Zlib),
                    EncodingId::Encoding(Encoding::Jpeg),
                    EncodingId::Encoding(Encoding::Raw),
                ],
            },
        }
    }

    /// Combines this profile's pixel encodings, JPEG quality, compression level, and extra
    /// session pseudo-encodings into a complete `SetEncodings` wire list.
    #[must_use]
    pub fn to_set_encodings(&self, session_pseudos: &[EncodingId]) -> Vec<EncodingId> {
        let mut list = Vec::with_capacity(self.pixel_encodings.len() + session_pseudos.len() + 2);
        list.extend_from_slice(&self.pixel_encodings);
        list.push(EncodingId::Pseudo(PseudoEncoding::jpeg_quality(
            self.jpeg_quality,
        )));
        list.push(EncodingId::Pseudo(PseudoEncoding::compress_level(
            self.compress_level,
        )));
        list.extend_from_slice(session_pseudos);
        list
    }
}

/// Sliding-window network telemetry and adaptive quality state machine.
#[derive(Debug)]
pub struct QualSelector {
    mode: QualityMode,
    current_profile: QualityProfile,
    custom_profile: QualityProfile,
    samples: VecDeque<(Instant, usize)>,
    window: Duration,
    smoothed_rtt_ms: Option<f64>,
    last_switch: Instant,
    min_switch_interval: Duration,
    total_bytes_in_window: usize,
}

impl Default for QualSelector {
    fn default() -> Self {
        Self::new(QualityMode::Auto)
    }
}

impl QualSelector {
    /// Creates a new [`QualSelector`] starting in `mode`.
    #[must_use]
    pub fn new(mode: QualityMode) -> Self {
        let initial_tier = match mode {
            QualityMode::Auto | QualityMode::High | QualityMode::Custom => QualityTier::High,
            QualityMode::Medium => QualityTier::Medium,
            QualityMode::Low => QualityTier::Low,
        };
        let profile = QualityProfile::for_tier(initial_tier);
        let now = Instant::now();
        Self {
            mode,
            current_profile: profile.clone(),
            custom_profile: profile,
            samples: VecDeque::with_capacity(64),
            window: Duration::from_secs(2),
            smoothed_rtt_ms: None,
            last_switch: now,
            min_switch_interval: Duration::from_secs(2),
            total_bytes_in_window: 0,
        }
    }

    /// Returns the active [`QualityMode`].
    #[must_use]
    pub const fn mode(&self) -> QualityMode {
        self.mode
    }

    /// Returns the currently active [`QualityProfile`].
    #[must_use]
    pub const fn current_profile(&self) -> &QualityProfile {
        &self.current_profile
    }

    /// Changes the quality mode and returns `Some(new_profile)` if the active profile changed.
    pub fn set_mode(&mut self, mode: QualityMode) -> Option<QualityProfile> {
        self.mode = mode;
        let next = match mode {
            QualityMode::Auto => self.current_profile.clone(),
            QualityMode::High => QualityProfile::for_tier(QualityTier::High),
            QualityMode::Medium => QualityProfile::for_tier(QualityTier::Medium),
            QualityMode::Low => QualityProfile::for_tier(QualityTier::Low),
            QualityMode::Custom => self.custom_profile.clone(),
        };
        if next == self.current_profile {
            None
        } else {
            self.current_profile = next.clone();
            self.last_switch = Instant::now();
            Some(next)
        }
    }

    /// Configures a custom profile and switches to [`QualityMode::Custom`].
    pub fn set_custom_profile(&mut self, profile: QualityProfile) -> QualityProfile {
        self.custom_profile = profile.clone();
        self.mode = QualityMode::Custom;
        self.current_profile = profile.clone();
        self.last_switch = Instant::now();
        profile
    }

    /// Records `bytes` received from the RFB server at `now`.
    pub fn record_bytes_at(&mut self, bytes: usize, now: Instant) {
        if bytes > 0 {
            self.samples.push_back((now, bytes));
            self.total_bytes_in_window = self.total_bytes_in_window.saturating_add(bytes);
        }
        self.prune_window(now);
    }

    /// Records a measured `Fence` round-trip time sample (smoothed via EWMA).
    pub fn record_rtt(&mut self, rtt: Duration) {
        let sample_ms = rtt.as_secs_f64() * 1000.0;
        self.smoothed_rtt_ms = Some(match self.smoothed_rtt_ms {
            Some(prev) => prev * 0.7 + sample_ms * 0.3,
            None => sample_ms,
        });
    }

    /// Returns smoothed Fence RTT in milliseconds, if measured.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn rtt_ms(&self) -> Option<u32> {
        self.smoothed_rtt_ms.map(|ms| ms.round().max(0.0) as u32)
    }

    /// Estimates recent incoming throughput in kilobits per second (`kbit/s`).
    #[must_use]
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn bandwidth_kbps_at(&mut self, now: Instant) -> u32 {
        self.prune_window(now);
        let Some((oldest, _)) = self.samples.front() else {
            return 0;
        };
        let span = now
            .saturating_duration_since(*oldest)
            .max(Duration::from_millis(250));
        let bits = (self.total_bytes_in_window as f64) * 8.0;
        let kbps = (bits / span.as_secs_f64()) / 1000.0;
        kbps.round().max(0.0) as u32
    }

    /// Evaluates current network telemetry and returns `Some(new_profile)` if `Auto` mode
    /// recommends switching encoding/quality parameters.
    pub fn evaluate_at(&mut self, now: Instant) -> Option<QualityProfile> {
        if self.mode != QualityMode::Auto {
            return None;
        }
        if now.saturating_duration_since(self.last_switch) < self.min_switch_interval {
            return None;
        }

        let kbps = self.bandwidth_kbps_at(now);
        let rtt = self.rtt_ms();

        // Need either an RTT reading or sustained high-volume traffic before adapting.
        // Crucially, an idle/static desktop sends very few bytes over a 2s window — never
        // mistake a quiet LAN desktop for a slow network link!
        if rtt.is_none() && self.total_bytes_in_window < 512 * 1024 {
            return None;
        }
        // On a confirmed low-latency LAN link (RTT <= 35 ms), never downgrade due to
        // low average throughput (which only reflects low screen motion, not link speed).
        let effective_kbps =
            if matches!(rtt, Some(r) if r <= 35) || self.total_bytes_in_window < 512 * 1024 {
                0
            } else {
                kbps
            };

        let desired_tier = classify_tier(effective_kbps, rtt, self.current_profile.tier);
        if desired_tier == self.current_profile.tier {
            return None;
        }

        let next = QualityProfile::for_tier(desired_tier);
        self.current_profile = next.clone();
        self.last_switch = now;
        Some(next)
    }

    fn prune_window(&mut self, now: Instant) {
        while let Some(&(ts, bytes)) = self.samples.front() {
            if now.saturating_duration_since(ts) > self.window {
                let _ = self.samples.pop_front();
                self.total_bytes_in_window = self.total_bytes_in_window.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }
}

/// Classifies target [`QualityTier`] with hysteresis thresholds to avoid flapping.
const fn classify_tier(kbps: u32, rtt_ms: Option<u32>, current: QualityTier) -> QualityTier {
    let high_latency = matches!(rtt_ms, Some(r) if r > 120);
    let med_latency = matches!(rtt_ms, Some(r) if r > 45);

    if high_latency || (kbps > 0 && kbps < 1_200) {
        return QualityTier::Low;
    }

    match current {
        QualityTier::High => {
            if med_latency || (kbps > 0 && kbps < 5_000) {
                QualityTier::Medium
            } else {
                QualityTier::High
            }
        }
        QualityTier::Medium => {
            if !med_latency
                && (kbps >= 8_000 || (kbps == 0 && matches!(rtt_ms, Some(r) if r <= 25)))
            {
                QualityTier::High
            } else {
                QualityTier::Medium
            }
        }
        QualityTier::Low => {
            if (!med_latency && kbps >= 2_500)
                || (!high_latency && kbps == 0 && matches!(rtt_ms, Some(r) if r <= 80))
            {
                QualityTier::Medium
            } else {
                QualityTier::Low
            }
        }
    }
}
