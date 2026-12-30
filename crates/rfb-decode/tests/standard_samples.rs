//! Decodes samples written by hand from RFC 6143 and the rfbproto description of Tight, and
//! checks every pixel. Nothing here uses this project's own encoders, so a mistake made in both
//! directions cannot hide.
#![allow(clippy::expect_used)]

use rfb_core::{Encoding, EncodingId, PixelFormat, Rect, RectHeader};
use rfb_decode::{Dispatcher, read_rect_payload};
use rfb_framebuffer::{FullFramePixelBuffer, OutputPixelOrder};

type Rgb = [u8; 3];

const RED: Rgb = [255, 0, 0];
const GREEN: Rgb = [0, 255, 0];
const BLUE: Rgb = [0, 0, 255];
const WHITE: Rgb = [255; 3];
const BLACK: Rgb = [0; 3];

/// The expected picture.
struct Picture {
    width: u16,
    height: u16,
    pixels: Vec<Rgb>,
}

impl Picture {
    /// Starts black.
    fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            pixels: vec![BLACK; usize::from(width) * usize::from(height)],
        }
    }

    fn fill(mut self, x: usize, y: usize, width: usize, height: usize, colour: Rgb) -> Self {
        for row in y..y + height {
            let start = row * usize::from(self.width) + x;
            self.pixels[start..start + width].fill(colour);
        }
        self
    }
}

/// One connection. Zlib streams and the picture live as long as this value.
struct Viewer {
    format: PixelFormat,
    screen: FullFramePixelBuffer,
    dispatcher: Dispatcher,
}

impl Viewer {
    fn new(format: PixelFormat, width: u16, height: u16) -> Self {
        Self {
            format,
            screen: FullFramePixelBuffer::new(width, height, format, OutputPixelOrder::Rgba8)
                .expect("framebuffer"),
            dispatcher: Dispatcher::new(),
        }
    }

    /// Decodes one rectangle covering the whole screen.
    async fn show(&mut self, encoding: Encoding, data: &[u8], expected: &Picture) {
        let header = RectHeader {
            rect: Rect::new(0, 0, expected.width, expected.height),
            encoding: EncodingId::Encoding(encoding),
        };
        // The rectangle has to end exactly where the next message starts.
        let mut stream = data.to_vec();
        stream.push(0xEE);
        let mut reader = &stream[..];
        let framed = read_rect_payload(
            header,
            &mut reader,
            self.format,
            expected.width,
            expected.height,
        )
        .await
        .expect("frame");
        assert_eq!(reader, [0xEE], "{encoding:?} length");
        assert_eq!(framed, data);

        let mut reader = &framed[..];
        self.dispatcher
            .dispatch(header, &mut reader, &mut self.screen)
            .await
            .expect("decode");
        let shown = self.screen.as_bytes().as_chunks::<4>().0;
        for (index, (got, want)) in shown.iter().zip(&expected.pixels).enumerate() {
            let width = usize::from(expected.width);
            assert_eq!(
                got[..3],
                *want,
                "{encoding:?} at ({}, {})",
                index % width,
                index / width
            );
        }
    }
}

async fn check(encoding: Encoding, format: PixelFormat, data: &[u8], expected: &Picture) {
    Viewer::new(format, expected.width, expected.height)
        .show(encoding, data, expected)
        .await;
}

const fn true_colour(bits: u8, big_endian: bool, max: [u16; 3], shift: [u8; 3]) -> PixelFormat {
    PixelFormat {
        bits_per_pixel: bits,
        depth: if bits == 32 { 24 } else { bits },
        big_endian,
        true_colour: true,
        red_max: max[0],
        green_max: max[1],
        blue_max: max[2],
        red_shift: shift[0],
        green_shift: shift[1],
        blue_shift: shift[2],
    }
}

/// Red in the lowest byte.
const RGBX: PixelFormat = true_colour(32, false, [255; 3], [0, 8, 16]);
/// What most servers call their own format: 0x00RRGGBB, little endian.
const BGRX: PixelFormat = true_colour(32, false, [255; 3], [16, 8, 0]);
/// The same number, big endian.
const XRGB: PixelFormat = true_colour(32, true, [255; 3], [16, 8, 0]);
/// 0xRRGGBB00, little endian: the unused byte comes first.
const XBGR: PixelFormat = true_colour(32, false, [255; 3], [24, 16, 8]);
/// 0xRRGGBB00, big endian.
const RGBX_BIG: PixelFormat = true_colour(32, true, [255; 3], [24, 16, 8]);
const RGB565_BIG: PixelFormat = true_colour(16, true, [31, 63, 31], [11, 5, 0]);

/// RFC 1950/1951: a zlib stream made of stored blocks. Only the first part has a header.
fn stored(first: bool, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len()).expect("one block");
    let mut out = if first { vec![0x78, 0x01] } else { Vec::new() };
    out.push(0x00);
    out.extend(length.to_le_bytes());
    out.extend((!length).to_le_bytes());
    out.extend(data);
    out
}

/// RFC 6143 §7.7.4.
#[tokio::test]
async fn hextile_keeps_colours_between_tiles() {
    // Tiles of 16, 16 and 4 columns in rows of 16 and 2 pixels.
    let mut data = vec![
        // Background, foreground and two subrectangles.
        0x02 | 0x04 | 0x08,
        255,
        255,
        255,
        0, // white
        255,
        0,
        0,
        0, // red
        2, //
        0x12,
        0x34, // (1,2) 4x5
        0xF0,
        0x0F, // (15,0) 1x16
        // Coloured subrectangles on the same background.
        0x08 | 0x10,
        2, //
        0,
        255,
        0,
        0,
        0x00,
        0x11, // green (0,0) 2x2
        0,
        0,
        255,
        0,
        0xEE,
        0x11, // blue (14,14) 2x2
        // Nothing: only the background of the previous tile.
        0x00, //
        // Raw, 16x2.
        0x01,
    ];
    data.extend([10, 20, 30, 0].repeat(16));
    data.extend([40, 50, 60, 0].repeat(16));
    // After a raw tile the background has to be sent again. The flags next to raw are ignored.
    data.extend([0x02, 0, 0, 255, 0]);
    data.extend([0x04 | 0x08, 0, 255, 0, 0, 1, 0x31, 0x00]); // green (3,1) 1x1

    let expected = Picture::new(36, 18)
        .fill(0, 0, 36, 16, WHITE)
        .fill(1, 2, 4, 5, RED)
        .fill(15, 0, 1, 16, RED)
        .fill(16, 0, 2, 2, GREEN)
        .fill(30, 14, 2, 2, BLUE)
        .fill(0, 16, 16, 1, [10, 20, 30])
        .fill(0, 17, 16, 1, [40, 50, 60])
        .fill(16, 16, 20, 2, BLUE)
        .fill(35, 17, 1, 1, GREEN);
    check(Encoding::Hextile, RGBX, &data, &expected).await;
}

#[tokio::test]
async fn hextile_uses_the_agreed_pixel_format() {
    let expected = Picture::new(2, 1)
        .fill(0, 0, 1, 1, RED)
        .fill(1, 0, 1, 1, BLUE);
    for (format, red, blue) in [
        (BGRX, vec![0, 0, 255, 0], vec![255, 0, 0, 0]),
        (XRGB, vec![0, 255, 0, 0], vec![0, 0, 0, 255]),
        (XBGR, vec![0, 0, 0, 255], vec![0, 255, 0, 0]),
        (RGB565_BIG, vec![0xF8, 0x00], vec![0x00, 0x1F]),
    ] {
        let data = [&[0x02 | 0x04 | 0x08][..], &red, &blue, &[1, 0x10, 0x00]].concat();
        check(Encoding::Hextile, format, &data, &expected).await;
    }
}

/// The tile types of RFC 6143 §7.7.5 and §7.7.6, each for 16x4 pixels.
fn tiles() -> Vec<(Vec<u8>, Picture)> {
    let picture = || Picture::new(16, 4);
    let raw = [vec![0], [1, 2, 3].repeat(32), [4, 5, 6].repeat(32)].concat();
    let one_colour = [&[1][..], &BLUE].concat();
    // One bit per pixel.
    let two_colours = [
        &[2][..],
        &WHITE,
        &RED,
        &[0, 0, 0, 0, 0, 0, 0b1000_0000, 0b0000_0001],
    ];
    // Two bits per pixel.
    let three_colours = [
        &[3][..],
        &RED,
        &GREEN,
        &BLUE,
        &[0b0001_1000, 0, 0, 0b0000_0010],
        &[0; 12],
    ];
    // Four bits per pixel.
    let five_colours = [
        &[5][..],
        &BLACK,
        &RED,
        &GREEN,
        &BLUE,
        &WHITE,
        &[0x01, 0x23],
        &[0; 22],
        &[0x44; 8],
    ];
    // 1 red, 47 green and 16 blue pixels.
    let runs = [&[128][..], &RED, &[0], &GREEN, &[46], &BLUE, &[15]];
    // 1 white, 62 red and 1 white pixel. A single pixel has no length.
    let palette_runs = [&[130][..], &WHITE, &RED, &[0, 0x81, 61, 0]];
    vec![
        (
            raw,
            picture()
                .fill(0, 0, 16, 2, [1, 2, 3])
                .fill(0, 2, 16, 2, [4, 5, 6]),
        ),
        (one_colour, picture().fill(0, 0, 16, 4, BLUE)),
        (
            two_colours.concat(),
            picture()
                .fill(0, 0, 16, 4, WHITE)
                .fill(0, 3, 1, 1, RED)
                .fill(15, 3, 1, 1, RED),
        ),
        (
            three_colours.concat(),
            picture()
                .fill(0, 0, 16, 4, RED)
                .fill(1, 0, 1, 1, GREEN)
                .fill(2, 0, 1, 1, BLUE)
                .fill(15, 0, 1, 1, BLUE),
        ),
        (
            five_colours.concat(),
            picture()
                .fill(1, 0, 1, 1, RED)
                .fill(2, 0, 1, 1, GREEN)
                .fill(3, 0, 1, 1, BLUE)
                .fill(0, 3, 16, 1, WHITE),
        ),
        (
            runs.concat(),
            picture()
                .fill(0, 0, 16, 3, GREEN)
                .fill(0, 0, 1, 1, RED)
                .fill(0, 3, 16, 1, BLUE),
        ),
        (
            palette_runs.concat(),
            picture()
                .fill(0, 0, 16, 4, RED)
                .fill(0, 0, 1, 1, WHITE)
                .fill(15, 3, 1, 1, WHITE),
        ),
    ]
}

fn zrle(first: bool, tiles: &[u8]) -> Vec<u8> {
    // The stream may be cut anywhere.
    let (left, right) = tiles.split_at(tiles.len() / 2);
    let packed = [stored(first, left), stored(false, right)].concat();
    let length = u32::try_from(packed.len()).expect("length");
    [&length.to_be_bytes()[..], &packed].concat()
}

#[tokio::test]
async fn trle_and_zrle_show_every_tile_type() {
    let mut viewer = Viewer::new(RGBX, 16, 4);
    for (index, (tile, expected)) in tiles().into_iter().enumerate() {
        viewer.show(Encoding::Trle, &tile, &expected).await;
        // One zlib stream for the whole connection.
        let data = zrle(index == 0, &tile);
        viewer.show(Encoding::Zrle, &data, &expected).await;
    }
}

/// §7.7.5: 127 and 129 use the palette of the tile before.
#[tokio::test]
async fn trle_reuses_palettes() {
    let packed = [&[2][..], &GREEN, &WHITE, &[0x0F, 0xF0]].concat();
    let data = [&packed[..], &[127, 0xF0, 0x0F], &[129, 0x81, 14, 0]].concat();
    let expected = Picture::new(48, 1)
        .fill(0, 0, 4, 1, GREEN)
        .fill(4, 0, 8, 1, WHITE)
        .fill(12, 0, 4, 1, GREEN)
        .fill(16, 0, 4, 1, WHITE)
        .fill(20, 0, 8, 1, GREEN)
        .fill(28, 0, 4, 1, WHITE)
        .fill(32, 0, 15, 1, WHITE)
        .fill(47, 0, 1, 1, GREEN);
    check(Encoding::Trle, RGBX, &data, &expected).await;
}

/// §7.7.5: a pixel has three bytes if the colours fit in the lowest or the highest three.
#[tokio::test]
async fn trle_and_zrle_leave_out_the_unused_byte() {
    let colour = [0x11, 0x22, 0x33];
    let expected = Picture::new(5, 3).fill(0, 0, 5, 3, colour);
    // 32 bits, but the colours need all four bytes.
    let spread = true_colour(32, false, [255; 3], [0, 8, 24]);
    for (format, pixel) in [
        (RGBX, vec![0x11, 0x22, 0x33]),
        (BGRX, vec![0x33, 0x22, 0x11]),
        (XRGB, vec![0x11, 0x22, 0x33]),
        (XBGR, vec![0x33, 0x22, 0x11]),
        (RGBX_BIG, vec![0x11, 0x22, 0x33]),
        (spread, vec![0x11, 0x22, 0x00, 0x33]),
    ] {
        let tile = [&[1][..], &pixel].concat();
        check(Encoding::Trle, format, &tile, &expected).await;
        check(Encoding::Zrle, format, &zrle(true, &tile), &expected).await;
    }
    // Other sizes are sent as they are.
    let expected = Picture::new(5, 3).fill(0, 0, 5, 3, RED);
    check(Encoding::Trle, RGB565_BIG, &[1, 0xF8, 0x00], &expected).await;
}

/// §7.7.6: tiles of 64x64 pixels, smaller at the right and at the bottom.
#[tokio::test]
async fn zrle_uses_large_tiles_and_long_runs() {
    let (a, b) = (RED, GREEN);
    let tiles = [
        // 4000 = 1 + 15 * 255 + 174 and 96 = 1 + 95.
        [&[128][..], &a, &[255; 15], &[174], &b, &[95]].concat(),
        // 6x64: 384 = 1 + 255 + 128.
        [&[130][..], &a, &b, &[0x81, 255, 128]].concat(),
        // 64x2.
        [&[2][..], &a, &b, &[0x00; 8], &[0xFF; 8]].concat(),
        // 6x2.
        [&[1][..], &a].concat(),
    ]
    .concat();
    let expected = Picture::new(70, 66)
        .fill(0, 0, 64, 64, a)
        .fill(32, 62, 32, 1, b)
        .fill(0, 63, 64, 1, b)
        .fill(64, 0, 6, 64, b)
        .fill(0, 64, 70, 2, a)
        .fill(0, 65, 64, 1, b);
    check(Encoding::Zrle, RGBX, &zrle(true, &tiles), &expected).await;
}

/// Tight sends 24-bit colours as red, green, blue in every pixel format with 8 bits per colour.
#[tokio::test]
async fn tight_fill_ignores_the_byte_order() {
    let expected = Picture::new(3, 2).fill(0, 0, 3, 2, [0x11, 0x22, 0x33]);
    for format in [RGBX, BGRX, XRGB, XBGR, RGBX_BIG] {
        check(
            Encoding::Tight,
            format,
            &[0x80, 0x11, 0x22, 0x33],
            &expected,
        )
        .await;
    }
    let expected = Picture::new(3, 2).fill(0, 0, 3, 2, RED);
    check(Encoding::Tight, RGB565_BIG, &[0x80, 0xF8, 0x00], &expected).await;
}

/// Less than twelve bytes are sent without zlib and without a length.
#[tokio::test]
async fn tight_sends_little_data_uncompressed() {
    let copy = [&[0x00][..], &RED, &GREEN, &BLUE].concat();
    let expected = Picture::new(3, 1)
        .fill(0, 0, 1, 1, RED)
        .fill(1, 0, 1, 1, GREEN)
        .fill(2, 0, 1, 1, BLUE);
    check(Encoding::Tight, BGRX, &copy, &expected).await;

    // Two colours: one bit per pixel and every row starts at a new byte.
    let palette = [&[0x40, 1, 1][..], &WHITE, &RED, &[0x80, 0x40, 0x00, 0x40]].concat();
    let expected = Picture::new(10, 2)
        .fill(0, 0, 10, 2, WHITE)
        .fill(0, 0, 1, 1, RED)
        .fill(9, 0, 1, 1, RED)
        .fill(9, 1, 1, 1, RED);
    check(Encoding::Tight, BGRX, &palette, &expected).await;

    // Three colours: one byte per pixel.
    let palette = [&[0x40, 1, 2][..], &WHITE, &RED, &BLUE, &[2, 1, 0, 0]].concat();
    let expected = Picture::new(2, 2)
        .fill(0, 0, 2, 2, WHITE)
        .fill(0, 0, 1, 1, BLUE)
        .fill(1, 0, 1, 1, RED);
    check(Encoding::Tight, BGRX, &palette, &expected).await;
}

/// The gradient filter predicts `left + above - above left`, limited to 0..=255.
#[tokio::test]
async fn tight_gradient_limits_the_prediction() {
    let rows: [[Rgb; 2]; 2] = [[[200, 10, 0], [250, 0, 7]], [[250, 0, 7], [255, 5, 14]]];
    let mut data = vec![0x40, 2];
    // The first pixel is predicted as 0 and the first row and column from one neighbour.
    data.extend([200, 10, 0]);
    data.extend([50, 246, 7]);
    data.extend([50, 246, 7]);
    // Red: 250 + 250 - 200 is limited to 255. Green: 0 + 0 - 10 is limited to 0.
    data.extend([0, 5, 0]);
    // Twelve bytes are compressed.
    let packed = stored(true, &data[2..]);
    let mut data = vec![0x40, 2, u8::try_from(packed.len()).expect("length")];
    data.extend(packed);
    let expected = Picture::new(2, 2)
        .fill(0, 0, 1, 1, rows[0][0])
        .fill(1, 0, 1, 1, rows[0][1])
        .fill(0, 1, 1, 1, rows[1][0])
        .fill(1, 1, 1, 1, rows[1][1]);
    check(Encoding::Tight, BGRX, &data, &expected).await;
}

/// Four zlib streams, chosen by bits 4 and 5 and restarted by bits 0 to 3.
#[tokio::test]
async fn tight_streams_are_independent_and_can_be_restarted() {
    let mut dispatcher = Dispatcher::new();
    let mut screen =
        FullFramePixelBuffer::new(80, 80, BGRX, OutputPixelOrder::Rgba8).expect("framebuffer");
    let mut started = [false; 4];
    let mut colour = [0, 77, 200];
    for (stream, restart, size) in [
        (0u8, 0u8, 5u16),
        (1, 0, 40),
        (0, 0, 6),
        (3, 0, 80),
        (2, 0, 7),
        (1, 0, 41),
        // Restarts streams 0 and 1, but uses stream 3.
        (3, 0b0011, 8),
        (1, 0, 9),
        (0, 0b0001, 10),
        (3, 0b1111, 11),
        (2, 0, 12),
    ] {
        for (index, started) in started.iter_mut().enumerate() {
            *started &= (restart >> index) & 1 == 0;
        }
        let started = &mut started[usize::from(stream)];
        colour[0] += 20;
        let pixels = colour.repeat(usize::from(size) * usize::from(size));
        let packed = stored(!*started, &pixels);
        *started = true;

        // The length has 7 bits per byte, lowest first, and 8 bits in the third byte.
        let length = packed.len();
        let byte =
            |shift: usize, mask: usize| u8::try_from((length >> shift) & mask).expect("byte");
        let mut data = vec![(stream << 4) | restart];
        match length {
            0..0x80 => data.push(byte(0, 0x7F)),
            0x80..0x4000 => data.extend([byte(0, 0x7F) | 0x80, byte(7, 0x7F)]),
            _ => data.extend([byte(0, 0x7F) | 0x80, byte(7, 0x7F) | 0x80, byte(14, 0xFF)]),
        }
        data.extend(packed);

        let header = RectHeader {
            rect: Rect::new(0, 0, size, size),
            encoding: EncodingId::Encoding(Encoding::Tight),
        };
        let mut reader = &data[..];
        dispatcher
            .dispatch(header, &mut reader, &mut screen)
            .await
            .expect("decode");
        assert_eq!(reader, [], "stream {stream}, size {size}");
        let [r, g, b] = colour;
        for at in [0, size - 1] {
            assert_eq!(screen.pixel_at(at, at), Some([r, g, b, 255]), "size {size}");
        }
    }
}
