//! `Open H.264 (50)` rectangles: parts of a video stream for one area of the screen.
//!
//! The pictures are decompressed by a [`VideoDecoder`] of the program, which usually comes from
//! the operating system.

use std::fmt;
use std::sync::Arc;

use rfb_core::{Rect, RfbError};
use rfb_framebuffer::{Nv12Picture, WritableFramebuffer};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::wire::{read_into, read_u32_limited};
use crate::zlib::MAX_COMPRESSED_RECT_BYTES;

/// Flag of a rectangle whose stream starts again.
pub const RESET_CONTEXT: u32 = 1;
/// Flag of a rectangle after which the streams of all areas start again.
pub const RESET_ALL_CONTEXTS: u32 = 2;

/// Streams a server may use at the same time. The oldest one ends if there are more.
const MAX_STREAMS: usize = 64;

/// Decompresses one H.264 stream.
pub trait VideoDecoder: fmt::Debug {
    /// Decompresses Annex B `data` and passes every finished picture to `show`.
    fn decode(&mut self, data: &[u8], show: &mut dyn FnMut(Nv12Picture<'_>)) -> Result<(), String>;
}

/// Opens a [`VideoDecoder`] on the thread that uses it.
pub type OpenVideoDecoder = Arc<dyn Fn() -> Result<Box<dyn VideoDecoder>, String> + Send + Sync>;

/// All video streams of a connection.
#[derive(Default)]
pub(crate) struct VideoStreams {
    open: Option<OpenVideoDecoder>,
    streams: Vec<(Rect, Box<dyn VideoDecoder>)>,
    failure: Option<String>,
    data: Vec<u8>,
    row: Vec<u8>,
}

impl fmt::Debug for VideoStreams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VideoStreams")
            .field("streams", &self.streams)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

impl VideoStreams {
    pub(crate) fn new(open: Option<OpenVideoDecoder>) -> Self {
        Self {
            open,
            ..Self::default()
        }
    }

    /// Why video cannot be shown (any more).
    pub(crate) fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// Reads a rectangle and draws its picture.
    ///
    /// A decoder that fails is not an error of the connection: the area keeps its content and
    /// [`Self::failure`] tells the reason, so that the server can be asked to stop using H.264.
    pub(crate) async fn decode<R: AsyncRead + Unpin + Send>(
        &mut self,
        reader: &mut R,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<(), RfbError> {
        rect.validate_bounds(fb.width(), fb.height())?;
        let len = read_u32_limited(reader, "OpenH264.length", MAX_COMPRESSED_RECT_BYTES).await?;
        let flags = reader.read_u32().await?;
        read_into(reader, &mut self.data, len).await?;
        if self.failure.is_some() {
            return Ok(());
        }
        if let Err(err) = self.draw(flags, rect, fb)? {
            self.failure = Some(err);
            self.streams.clear();
        }
        Ok(())
    }

    fn draw(
        &mut self,
        flags: u32,
        rect: Rect,
        fb: &mut dyn WritableFramebuffer,
    ) -> Result<Result<(), String>, RfbError> {
        if flags & RESET_ALL_CONTEXTS != 0 {
            self.streams.clear();
        } else if flags & RESET_CONTEXT != 0 {
            self.streams.retain(|(area, _)| *area != rect);
        }
        if self.data.is_empty() || rect.is_empty() {
            return Ok(Ok(()));
        }
        let stream = self.streams.iter().position(|(area, _)| *area == rect);
        let index = if let Some(index) = stream {
            index
        } else {
            let Some(open) = &self.open else {
                return Ok(Err("no H.264 decoder".to_owned()));
            };
            let decoder = match open() {
                Ok(decoder) => decoder,
                Err(err) => return Ok(Err(err)),
            };
            if self.streams.len() >= MAX_STREAMS {
                self.streams.remove(0);
            }
            self.streams.push((rect, decoder));
            self.streams.len() - 1
        };
        let decoder = &mut self.streams[index].1;
        let (width, height) = (usize::from(rect.width), usize::from(rect.height));
        self.row.resize(width * 4, 0);
        let row = &mut self.row;
        let order = fb.output_order();
        let mut drawn = Ok(());
        let mut wrong_size = false;
        let result = decoder.decode(&self.data, &mut |picture| {
            // Codecs work with whole blocks, so pictures can be larger than the area.
            if picture.width < width || picture.height < height {
                wrong_size = true;
                return;
            }
            for y in 0..rect.height {
                picture.convert_row(usize::from(y), order, row);
                if drawn.is_ok() {
                    drawn = fb.write_converted_row(rect.x, rect.y + y, row);
                }
            }
        });
        drawn?;
        fb.mark_dirty(rect);
        if wrong_size {
            return Ok(Err("video is smaller than its area".to_owned()));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rfb_core::PixelFormat;
    use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder};

    use super::*;

    /// Shows a grey picture with the brightness of the first byte of `data`. Zero fails.
    #[derive(Debug)]
    struct Grey;

    impl VideoDecoder for Grey {
        fn decode(
            &mut self,
            data: &[u8],
            show: &mut dyn FnMut(Nv12Picture<'_>),
        ) -> Result<(), String> {
            if data[0] == 0 {
                return Err("broken".to_owned());
            }
            show(Nv12Picture {
                width: 16,
                height: 16,
                stride: 20,
                luma: &[data[0]; 320],
                chroma: &[128; 160],
            });
            Ok(())
        }
    }

    fn payload(flags: u32, data: &[u8]) -> Vec<u8> {
        let len = u32::try_from(data.len()).unwrap_or(0);
        [&len.to_be_bytes()[..], &flags.to_be_bytes(), data].concat()
    }

    fn streams() -> (VideoStreams, Arc<AtomicUsize>) {
        let opened = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&opened);
        let open: OpenVideoDecoder = Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Grey))
        });
        (VideoStreams::new(Some(open)), opened)
    }

    #[tokio::test]
    async fn every_area_has_a_stream_until_it_is_reset() -> Result<(), RfbError> {
        let format = PixelFormat::rgba8888();
        let mut fb = FullFramePixelBuffer::new(40, 20, format, OutputPixelOrder::Rgba8)?;
        let (mut video, opened) = streams();
        let (left, right) = (Rect::new(0, 0, 14, 12), Rect::new(20, 2, 16, 16));
        for (flags, rect, expected) in [
            (RESET_CONTEXT, left, 1),
            (0, left, 1),
            (0, right, 2),
            (RESET_CONTEXT, right, 3),
            (0, left, 3),
            (RESET_ALL_CONTEXTS, left, 4),
            (0, right, 5),
        ] {
            let data = payload(flags, &[235]);
            video.decode(&mut data.as_slice(), rect, &mut fb).await?;
            assert_eq!(opened.load(Ordering::Relaxed), expected);
        }
        let white = Some([255; 4]);
        assert_eq!((fb.pixel_at(13, 11), fb.pixel_at(20, 2)), (white, white));
        assert_ne!(fb.pixel_at(14, 11), white);
        assert_ne!(fb.pixel_at(13, 12), white);
        Ok(())
    }

    #[tokio::test]
    async fn a_failing_decoder_does_not_end_the_connection() -> Result<(), RfbError> {
        let format = PixelFormat::rgba8888();
        let mut fb = FullFramePixelBuffer::new(40, 20, format, OutputPixelOrder::Rgba8)?;
        for (rect, data) in [
            (Rect::new(0, 0, 16, 16), 0),
            // The pictures are not that large.
            (Rect::new(0, 0, 18, 16), 200),
        ] {
            let (mut video, _) = streams();
            let bytes = [payload(1, &[data]), payload(0, &[200])].concat();
            let mut reader = bytes.as_slice();
            video.decode(&mut reader, rect, &mut fb).await?;
            assert!(video.failure().is_some());
            video.decode(&mut reader, rect, &mut fb).await?;
            assert!(reader.is_empty(), "later rectangles are skipped");
        }
        Ok(())
    }
}
