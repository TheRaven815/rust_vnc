//! NV12 pictures of video codecs: a full-size plane of brightness, then one of colour pairs with
//! half the width and height. Colours follow BT.601 with the limited range of 16 to 235.

use crate::OutputPixelOrder;

/// Planes of an NV12 picture.
#[derive(Debug, Clone, Copy)]
pub struct Nv12Picture<'a> {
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

impl Nv12Picture<'_> {
    /// Converts the first pixels of row `y` to `out`, which has 4 bytes for each. Pixels outside
    /// the picture keep their value.
    pub fn convert_row(&self, y: usize, order: OutputPixelOrder, out: &mut [u8]) {
        let row = |plane: &'_ [u8], y: usize| {
            let start = (y * self.stride).min(plane.len());
            start..(start + self.stride).min(plane.len())
        };
        let luma = &self.luma[row(self.luma, y)];
        let chroma = &self.chroma[row(self.chroma, y / 2)];
        match order {
            OutputPixelOrder::Bgra8 => convert(luma, chroma, out, |r, g, b| [b, g, r, 0xFF]),
            OutputPixelOrder::Rgba8 => convert(luma, chroma, out, |r, g, b| [r, g, b, 0xFF]),
        }
    }
}

fn convert(luma: &[u8], chroma: &[u8], out: &mut [u8], pack: impl Fn(u8, u8, u8) -> [u8; 4]) {
    let pixels = out.chunks_mut(8);
    for ((luma, &[u, v]), out) in luma.chunks(2).zip(chroma.as_chunks::<2>().0).zip(pixels) {
        let (u, v) = (i32::from(u) - 128, i32::from(v) - 128);
        for (&y, out) in luma.iter().zip(out.as_chunks_mut::<4>().0) {
            let y = 298 * (i32::from(y) - 16) + 128;
            let channel = |value: i32| u8::try_from((value >> 8).clamp(0, 255)).unwrap_or(0);
            *out = pack(
                channel(y + 409 * v),
                channel(y - 100 * u - 208 * v),
                channel(y + 516 * u),
            );
        }
    }
}

/// Converts a part of a picture with 4 bytes per pixel to NV12. `pixels` starts at the part and
/// has `stride` bytes per row; `width` and `height` are even. `out` is replaced.
pub fn write_nv12(
    pixels: &[u8],
    stride: usize,
    (width, height): (usize, usize),
    order: OutputPixelOrder,
    out: &mut Vec<u8>,
) {
    out.resize(width * height * 3 / 2, 0);
    let (luma, chroma) = out.split_at_mut(width * height);
    let rows = luma
        .chunks_exact_mut((width * 2).max(1))
        .zip(chroma.chunks_exact_mut(width.max(1)));
    for ((luma, chroma), pixels) in rows.zip(pixels.chunks(stride.max(1) * 2)) {
        let (top, bottom) = pixels.split_at(stride.min(pixels.len()));
        let (luma_top, luma_bottom) = luma.split_at_mut(width);
        let rgb = match order {
            OutputPixelOrder::Bgra8 => |p: [u8; 4]| [p[2], p[1], p[0]],
            OutputPixelOrder::Rgba8 => |p: [u8; 4]| [p[0], p[1], p[2]],
        };
        write_luma(top, luma_top, rgb);
        write_luma(bottom, luma_bottom, rgb);
        write_chroma(top, bottom, chroma, rgb);
    }
}

fn write_luma(pixels: &[u8], out: &mut [u8], rgb: impl Fn([u8; 4]) -> [u8; 3]) {
    for (&pixel, out) in pixels.as_chunks::<4>().0.iter().zip(out) {
        let [r, g, b] = rgb(pixel).map(u32::from);
        let value = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
        *out = value.to_le_bytes()[0];
    }
}

/// Writes the average colour of every 2x2 pixels.
fn write_chroma(top: &[u8], bottom: &[u8], out: &mut [u8], rgb: impl Fn([u8; 4]) -> [u8; 3]) {
    let pairs = top.as_chunks::<8>().0.iter().zip(bottom.as_chunks::<8>().0);
    for ((top, bottom), out) in pairs.zip(out.as_chunks_mut::<2>().0) {
        let mut sum = [0; 3];
        for four in [top, bottom] {
            for &pixel in four.as_chunks::<4>().0 {
                for (sum, channel) in sum.iter_mut().zip(rgb(pixel)) {
                    *sum += i32::from(channel);
                }
            }
        }
        let [r, g, b] = sum;
        // The sums are four times the average, hence 10 instead of 8 bits.
        let channel = |value: i32| u8::try_from(((value + 512) >> 10) + 128).unwrap_or(255);
        *out = [
            channel(112 * b - 38 * r - 74 * g),
            channel(112 * r - 94 * g - 18 * b),
        ];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours_survive_the_way_through_nv12() {
        let colours = [
            [0, 0, 0],
            [255, 255, 255],
            [255, 0, 0],
            [0, 255, 0],
            [0, 0, 255],
            [255, 255, 0],
            [18, 52, 86],
            [200, 120, 60],
        ];
        for order in [OutputPixelOrder::Bgra8, OutputPixelOrder::Rgba8] {
            // One row of 2x2 blocks with a colour each, inside of a wider picture.
            let (width, stride) = (colours.len() * 2, colours.len() * 8 + 12);
            let mut pixels = vec![77; stride * 2];
            for row in pixels.chunks_mut(stride) {
                for (block, [r, g, b]) in row.chunks_mut(8).zip(colours) {
                    let pixel = order.pack_rgb(r, g, b);
                    block.copy_from_slice(&[pixel, pixel].concat());
                }
            }
            let mut nv12 = Vec::new();
            write_nv12(&pixels, stride, (width, 2), order, &mut nv12);
            assert_eq!(nv12.len(), width * 3);
            let (luma, chroma) = nv12.split_at(width * 2);
            let picture = Nv12Picture {
                width,
                height: 2,
                stride: width,
                luma,
                chroma,
            };
            for y in 0..2 {
                let mut out = vec![0; width * 4];
                picture.convert_row(y, order, &mut out);
                for (out, expected) in out.iter().zip(&pixels[y * stride..]) {
                    assert!(out.abs_diff(*expected) <= 4, "{out} instead of {expected}");
                }
            }
        }
    }

    #[test]
    fn short_planes_are_not_read_beyond_their_end() {
        let picture = Nv12Picture {
            width: 4,
            height: 4,
            stride: 4,
            luma: &[235; 6],
            chroma: &[128; 2],
        };
        let mut out = [7; 16];
        picture.convert_row(1, OutputPixelOrder::Rgba8, &mut out);
        assert_eq!(out[..8], [255; 8]);
        assert_eq!(out[8..], [7; 8]);
        picture.convert_row(3, OutputPixelOrder::Rgba8, &mut out);
        assert_eq!(out[..8], [255; 8]);
    }
}
