//! H.264 through the codecs of the operating system.
//!
//! Only Windows is supported (Media Foundation). Elsewhere, and on Windows editions without media
//! features, encoders and decoders report [`VideoError`] and callers use another encoding.
//!
//! Pictures are NV12: a full-size plane of brightness, then one of colour pairs with half the
//! width and height.

#[cfg(windows)]
mod windows;

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::time::Duration;

#[cfg(windows)]
use windows as native;

/// A driver that takes longer than this for one picture is considered broken.
const ENCODE_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a video codec cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct VideoError(String);

impl VideoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Where a [`VideoEncoder`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderKind {
    /// On the graphics hardware.
    Hardware,
    /// On the processor.
    Software,
}

/// What a [`VideoEncoder`] produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderSettings {
    /// Even picture width.
    pub width: u16,
    /// Even picture height.
    pub height: u16,
    /// Bits per second to aim for.
    pub bitrate: u32,
    /// Where to compress the pictures.
    pub kind: EncoderKind,
}

/// One compressed picture.
#[derive(Debug)]
pub struct EncodedPicture {
    /// H.264 data with start codes (Annex B).
    pub data: Vec<u8>,
    /// The NV12 buffer given to [`VideoEncoder::encode`], for the next picture.
    pub buffer: Vec<u8>,
}

/// H.264 encoder without delay: every picture is available right away and depends only on earlier
/// ones.
///
/// It works on its own thread, so that a driver that hangs does not stop the caller.
#[derive(Debug)]
pub struct VideoEncoder {
    pictures: Sender<Vec<u8>>,
    results: Receiver<Result<EncodedPicture, VideoError>>,
    /// Name of the encoder, or why there is none. Sent once.
    opened: Receiver<Result<String, VideoError>>,
    ready: bool,
}

impl VideoEncoder {
    /// Starts to open an encoder, which can take a good part of a second. See [`Self::is_ready`].
    pub fn start(settings: EncoderSettings) -> Result<Self, VideoError> {
        let (pictures, picture_queue) = channel();
        let (result_tx, results) = channel();
        let (opened_tx, opened) = channel();
        std::thread::Builder::new()
            .name("video-encoder".to_owned())
            .spawn(move || run_encoder(settings, &opened_tx, &picture_queue, &result_tx))
            .map_err(|err| VideoError::new(format!("no thread for the video encoder: {err}")))?;
        Ok(Self {
            pictures,
            results,
            opened,
            ready: false,
        })
    }

    /// Whether [`Self::encode`] can be used by now. Fails if no encoder could be opened.
    pub fn is_ready(&mut self) -> Result<bool, VideoError> {
        if !self.ready {
            match self.opened.try_recv() {
                Ok(opened) => {
                    opened?;
                    self.ready = true;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return Err(stopped()),
            }
        }
        Ok(self.ready)
    }

    /// Waits until the encoder was opened and returns its name.
    pub fn wait_until_ready(&mut self, timeout: Duration) -> Result<String, VideoError> {
        let name = self.opened.recv_timeout(timeout).map_err(no_answer)??;
        self.ready = true;
        Ok(name)
    }

    /// Compresses an NV12 picture of the size in the settings.
    pub fn encode(&mut self, nv12: Vec<u8>) -> Result<EncodedPicture, VideoError> {
        self.pictures.send(nv12).map_err(|_| stopped())?;
        self.results
            .recv_timeout(ENCODE_TIMEOUT)
            .map_err(no_answer)?
    }
}

fn stopped() -> VideoError {
    VideoError::new("the video encoder stopped")
}

fn no_answer(err: RecvTimeoutError) -> VideoError {
    match err {
        RecvTimeoutError::Timeout => VideoError::new("the video encoder does not answer"),
        RecvTimeoutError::Disconnected => stopped(),
    }
}

fn run_encoder(
    settings: EncoderSettings,
    opened: &Sender<Result<String, VideoError>>,
    pictures: &Receiver<Vec<u8>>,
    results: &Sender<Result<EncodedPicture, VideoError>>,
) {
    let mut encoder = match native::Encoder::open(settings) {
        Ok(encoder) => {
            let _ = opened.send(Ok(encoder.name().to_owned()));
            encoder
        }
        Err(err) => {
            let _ = opened.send(Err(err));
            return;
        }
    };
    for buffer in pictures {
        let result = encoder
            .encode(&buffer)
            .map(|data| EncodedPicture { data, buffer });
        let failed = result.is_err();
        if results.send(result).is_err() || failed {
            return;
        }
    }
}

/// A decoded NV12 picture. It can be larger than what was encoded, with padding at the right and
/// the bottom.
#[derive(Debug, Clone, Copy)]
pub struct Picture<'a> {
    /// Width in pixels.
    pub width: usize,
    /// Height in pixels.
    pub height: usize,
    /// Bytes from one row to the next in both planes.
    pub stride: usize,
    /// Brightness of every pixel.
    pub luma: &'a [u8],
    /// Colour of every second pixel in every second row.
    pub chroma: &'a [u8],
}

/// H.264 decoder, on the graphics hardware if possible. Has to stay on the thread that opened it.
#[derive(Debug)]
pub struct VideoDecoder(native::Decoder);

impl VideoDecoder {
    /// Whether this system has an H.264 decoder.
    #[must_use]
    pub fn is_available() -> bool {
        native::has_decoder()
    }

    /// Opens a decoder for one stream.
    pub fn open() -> Result<Self, VideoError> {
        native::Decoder::open(true).map(Self)
    }

    /// Whether the graphics hardware does the work.
    #[must_use]
    pub const fn is_hardware(&self) -> bool {
        self.0.is_hardware()
    }

    /// Decompresses Annex B `data` and passes every finished picture to `show`.
    pub fn decode(
        &mut self,
        data: &[u8],
        show: &mut dyn FnMut(Picture<'_>),
    ) -> Result<(), VideoError> {
        self.0.decode(data, show)
    }
}

#[cfg(not(windows))]
mod native {
    use super::{EncoderSettings, Picture, VideoError};

    fn unsupported() -> VideoError {
        VideoError::new("H.264 is not supported on this system")
    }

    #[derive(Debug)]
    pub(super) enum Encoder {}

    impl Encoder {
        pub(super) fn open(_: EncoderSettings) -> Result<Self, VideoError> {
            Err(unsupported())
        }

        pub(super) const fn name(&self) -> &str {
            match *self {}
        }

        pub(super) fn encode(&mut self, _: &[u8]) -> Result<Vec<u8>, VideoError> {
            match *self {}
        }
    }

    pub(super) const fn has_decoder() -> bool {
        false
    }

    #[derive(Debug)]
    pub(super) enum Decoder {}

    impl Decoder {
        pub(super) fn open(_: bool) -> Result<Self, VideoError> {
            Err(unsupported())
        }

        pub(super) const fn is_hardware(&self) -> bool {
            match *self {}
        }

        pub(super) fn decode(
            &mut self,
            _: &[u8],
            _: &mut dyn FnMut(Picture<'_>),
        ) -> Result<(), VideoError> {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn other_systems_report_that_there_is_no_codec() -> Result<(), VideoError> {
        let mut encoder = VideoEncoder::start(EncoderSettings {
            width: 64,
            height: 64,
            bitrate: 1_000_000,
            kind: EncoderKind::Software,
        })?;
        assert!(encoder.wait_until_ready(Duration::from_secs(5)).is_err());
        assert!(encoder.encode(vec![0; 64 * 64 * 3 / 2]).is_err());
        assert!(!VideoDecoder::is_available());
        assert!(VideoDecoder::open().is_err());
        Ok(())
    }

    /// Picture `step` of a bright square that moves over a dark background.
    #[cfg(windows)]
    fn picture(width: usize, height: usize, step: usize) -> Vec<u8> {
        let mut nv12 = vec![128; width * height * 3 / 2];
        nv12[..width * height].fill(40);
        for y in 32..96 {
            nv12[y * width + step * 8..][..64].fill(200);
        }
        nv12
    }

    #[cfg(windows)]
    fn round_trip(kind: EncoderKind, hardware_decoder: bool) -> Result<(), VideoError> {
        // Not a multiple of 16, as on a 1080p screen.
        let (width, height) = (640, 360);
        let mut encoder = VideoEncoder::start(EncoderSettings {
            width,
            height,
            bitrate: 4_000_000,
            kind,
        })?;
        let name = match encoder.wait_until_ready(Duration::from_secs(20)) {
            Ok(name) => name,
            Err(err) => {
                eprintln!("skipped, this computer has no encoder: {err}");
                return Ok(());
            }
        };
        let mut decoder = native::Decoder::open(hardware_decoder)?;
        eprintln!("{name}, hardware decoder: {}", decoder.is_hardware());
        let (width, height) = (usize::from(width), usize::from(height));
        let mut sizes = Vec::new();
        for step in 0..30 {
            let result = encoder.encode(picture(width, height, step))?;
            sizes.push(result.data.len());
            let mut shown = 0;
            decoder.decode(&result.data, &mut |picture| {
                shown += 1;
                assert!(picture.width >= width && picture.height >= height);
                let luma = |x: usize, y: usize| picture.luma[y * picture.stride + x];
                assert!(luma(step * 8 + 32, 64).abs_diff(200) < 12);
                assert!(luma(step * 8 + 80, 64).abs_diff(40) < 12);
                assert!(luma(width - 1, height - 1).abs_diff(40) < 12);
                let last = (height / 2 - 1) * picture.stride + width - 1;
                assert!(picture.chroma[last].abs_diff(128) < 12);
            })?;
            assert_eq!(shown, 1, "every picture has to arrive without delay");
        }
        eprintln!("bytes per picture: {sizes:?}");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn hardware_pictures_come_back_without_delay() -> Result<(), VideoError> {
        round_trip(EncoderKind::Hardware, true)
    }

    #[cfg(windows)]
    #[test]
    fn software_pictures_come_back_without_delay() -> Result<(), VideoError> {
        round_trip(EncoderKind::Software, false)
    }

    #[cfg(windows)]
    #[test]
    fn broken_data_is_not_fatal_for_the_program() -> Result<(), VideoError> {
        if !VideoDecoder::is_available() {
            return Ok(());
        }
        let mut decoder = VideoDecoder::open()?;
        for data in [
            &b""[..],
            b"no video",
            &[0, 0, 0, 1, 0x67, 1, 2, 3],
            &[0xFF; 4096],
        ] {
            let _ = decoder.decode(data, &mut |_| {});
        }
        Ok(())
    }
}
