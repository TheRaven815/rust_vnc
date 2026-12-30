//! The H.264 decoder of the operating system for [`crate::SessionConfig::video_decoder`].

use std::sync::Arc;

use rfb_decode::{OpenVideoDecoder, VideoDecoder};
use rfb_framebuffer::Nv12Picture;
use rfb_platform::video;

#[derive(Debug)]
struct SystemDecoder(video::VideoDecoder);

impl VideoDecoder for SystemDecoder {
    fn decode(&mut self, data: &[u8], show: &mut dyn FnMut(Nv12Picture<'_>)) -> Result<(), String> {
        self.0
            .decode(data, &mut |picture| {
                show(Nv12Picture {
                    width: picture.width,
                    height: picture.height,
                    stride: picture.stride,
                    luma: picture.luma,
                    chroma: picture.chroma,
                });
            })
            .map_err(|err| err.to_string())
    }
}

/// Opens decoders of the operating system. `None` if it has none, as on Linux.
#[must_use]
pub fn system_video_decoder() -> Option<OpenVideoDecoder> {
    video::VideoDecoder::is_available().then(|| {
        Arc::new(|| {
            let decoder = video::VideoDecoder::open().map_err(|err| err.to_string())?;
            tracing::info!(
                target: "RfbClient",
                hardware = decoder.is_hardware(),
                "Receiving a video as H.264"
            );
            Ok(Box::new(SystemDecoder(decoder)) as Box<dyn VideoDecoder>)
        }) as OpenVideoDecoder
    })
}
