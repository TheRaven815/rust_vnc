#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rfb_core::{Encoding, EncodingId, PixelFormat, Rect, RectHeader};
use rfb_decode::{Dispatcher, read_rect_payload};
use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder};
use tokio::runtime::Runtime;

fn fuzz_rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("single-threaded tokio runtime for fuzzing")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }

    // Derive bounded framebuffer & rectangle geometry + pixel format + encoding from header bytes.
    let enc = match data[0] % 9 {
        0 => Encoding::Raw,
        1 => Encoding::CopyRect,
        2 => Encoding::Rre,
        3 => Encoding::Hextile,
        4 => Encoding::Zlib,
        5 => Encoding::Trle,
        6 => Encoding::Zrle,
        7 => Encoding::Tight,
        _ => Encoding::Jpeg,
    };

    let pf = match data[1] % 5 {
        0 => PixelFormat::rgba8888(),
        1 => PixelFormat::bgra8888(),
        2 => PixelFormat::rgb565(),
        3 => PixelFormat::rgb332(),
        _ => PixelFormat {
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
        },
    };

    let fb_w = u16::from(data[2]).clamp(1, 128);
    let fb_h = u16::from(data[3]).clamp(1, 128);
    let rx = u16::from(data[4]) % fb_w;
    let ry = u16::from(data[5]) % fb_h;
    let rw = (u16::from(data[6]) % (fb_w - rx)).max(1);
    let rh = (u16::from(data[7]) % (fb_h - ry)).max(1);

    let header = RectHeader {
        rect: Rect::new(rx, ry, rw, rh),
        encoding: EncodingId::Encoding(enc),
    };
    let payload = &data[8..];

    fuzz_rt().block_on(async {
        let Ok(mut fb) = FullFramePixelBuffer::new(fb_w, fb_h, pf, OutputPixelOrder::Rgba8) else {
            return;
        };
        let mut dispatcher = Dispatcher::new();

        // Exercise both framing reader and direct decoder dispatch.
        let mut frame_reader = payload;
        let _ = read_rect_payload(header, &mut frame_reader, pf, fb_w, fb_h).await;

        let mut decode_reader = payload;
        let _ = dispatcher
            .dispatch(header, &mut decode_reader, &mut fb)
            .await;
    });
});
