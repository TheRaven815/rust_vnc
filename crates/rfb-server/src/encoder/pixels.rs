//! Row-wise conversion of framebuffer pixels to the pixel format a viewer asked for.
//!
//! Encoders work on `u32` wire values: comparing and counting them is cheap, and two colours the
//! viewer cannot tell apart already count as one.

use rfb_core::{PixelFormat, Rect};
use rfb_framebuffer::OutputPixelOrder;

/// Borrowed 32-bit framebuffer the encoders read from.
#[derive(Clone, Copy)]
pub(super) struct FrameView<'a> {
    pub width: u16,
    pub order: OutputPixelOrder,
    pub pixels: &'a [u8],
}

impl<'a> FrameView<'a> {
    /// Rows of `rect`, four bytes per pixel. `rect` must lie inside the framebuffer.
    pub(super) fn rows(self, rect: Rect) -> impl Iterator<Item = &'a [u8]> {
        let stride = usize::from(self.width) * 4;
        let start = usize::from(rect.y) * stride + usize::from(rect.x) * 4;
        let len = usize::from(rect.width) * 4;
        (0..usize::from(rect.height)).map(move |row| &self.pixels[start + row * stride..][..len])
    }
}

/// Bytes that carry one wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Layout {
    One,
    Two {
        big_endian: bool,
    },
    Four {
        big_endian: bool,
    },
    /// Three bytes, taken from these bit positions.
    Three([u32; 3]),
}

impl Layout {
    /// `PIXEL`: the format exactly as the viewer requested it.
    pub(super) const fn pixel(pf: PixelFormat) -> Self {
        let big_endian = pf.big_endian;
        match pf.bits_per_pixel {
            8 => Self::One,
            16 => Self::Two { big_endian },
            _ => Self::Four { big_endian },
        }
    }

    /// `CPIXEL` of ZRLE (RFC 6143 §7.7.6): leaves out the byte without colour information.
    pub(super) const fn cpixel(pf: PixelFormat) -> Self {
        if pf.true_colour && pf.bits_per_pixel == 32 && pf.depth <= 24 {
            let mask = ((pf.red_max as u32) << pf.red_shift)
                | ((pf.green_max as u32) << pf.green_shift)
                | ((pf.blue_max as u32) << pf.blue_shift);
            let lowest = if (mask & 0xFF00_0000) == 0 {
                Some(0)
            } else if mask.trailing_zeros() >= 8 {
                Some(8)
            } else {
                None
            };
            if let Some(low) = lowest {
                return Self::Three(if pf.big_endian {
                    [low + 16, low + 8, low]
                } else {
                    [low, low + 8, low + 16]
                });
            }
        }
        Self::pixel(pf)
    }

    /// `TPIXEL` of Tight: red, green and blue as one byte each for 24-bit colour.
    pub(super) const fn tpixel(pf: PixelFormat) -> Self {
        if pf.true_colour
            && pf.bits_per_pixel == 32
            && pf.depth == 24
            && pf.red_max == 255
            && pf.green_max == 255
            && pf.blue_max == 255
        {
            Self::Three([
                pf.red_shift as u32,
                pf.green_shift as u32,
                pf.blue_shift as u32,
            ])
        } else {
            Self::pixel(pf)
        }
    }

    /// Bytes per pixel on the wire.
    pub(super) const fn len(self) -> usize {
        match self {
            Self::One => 1,
            Self::Two { .. } => 2,
            Self::Three(_) => 3,
            Self::Four { .. } => 4,
        }
    }

    /// Appends all `values` to `out`.
    #[allow(clippy::cast_possible_truncation)] // Keeps the bits the layout has room for.
    pub(super) fn write(self, values: &[u32], out: &mut Vec<u8>) {
        let start = out.len();
        out.resize(start + values.len() * self.len(), 0);
        let out = &mut out[start..];
        match self {
            Self::One => {
                for (dst, &value) in out.iter_mut().zip(values) {
                    *dst = value as u8;
                }
            }
            Self::Two { big_endian } => {
                for (dst, &value) in out.as_chunks_mut::<2>().0.iter_mut().zip(values) {
                    let value = value as u16;
                    *dst = if big_endian {
                        value.to_be_bytes()
                    } else {
                        value.to_le_bytes()
                    };
                }
            }
            Self::Three([a, b, c]) => {
                for (dst, &value) in out.as_chunks_mut::<3>().0.iter_mut().zip(values) {
                    *dst = [(value >> a) as u8, (value >> b) as u8, (value >> c) as u8];
                }
            }
            Self::Four { big_endian } => {
                for (dst, &value) in out.as_chunks_mut::<4>().0.iter_mut().zip(values) {
                    *dst = if big_endian {
                        value.to_be_bytes()
                    } else {
                        value.to_le_bytes()
                    };
                }
            }
        }
    }
}

/// Relation between the framebuffer's bytes and the wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    /// The little-endian framebuffer pixel is the wire value.
    Same,
    /// Red and blue change places.
    Swapped,
    /// Anything else goes through the tables.
    Tables,
}

/// Turns framebuffer rows into wire values for one pixel format.
pub(super) struct Packer {
    pf: PixelFormat,
    order: OutputPixelOrder,
    path: Path,
    red: [u32; 256],
    green: [u32; 256],
    blue: [u32; 256],
}

impl Packer {
    pub(super) fn new(pf: PixelFormat, order: OutputPixelOrder) -> Self {
        let table = |max: u16, shift: u8| {
            let mut table = [0; 256];
            for (level, slot) in (0u32..).zip(&mut table) {
                *slot = ((level * u32::from(max) + 127) / 255) << shift;
            }
            table
        };
        let bytes_match = |other: PixelFormat| {
            (pf.red_max, pf.green_max, pf.blue_max) == (255, 255, 255)
                && (pf.red_shift, pf.green_shift, pf.blue_shift)
                    == (other.red_shift, other.green_shift, other.blue_shift)
        };
        let (same, swapped) = match order {
            OutputPixelOrder::Bgra8 => (PixelFormat::bgra8888(), PixelFormat::rgba8888()),
            OutputPixelOrder::Rgba8 => (PixelFormat::rgba8888(), PixelFormat::bgra8888()),
        };
        let path = if bytes_match(same) {
            Path::Same
        } else if bytes_match(swapped) {
            Path::Swapped
        } else {
            Path::Tables
        };
        Self {
            pf,
            order,
            path,
            red: table(pf.red_max, pf.red_shift),
            green: table(pf.green_max, pf.green_shift),
            blue: table(pf.blue_max, pf.blue_shift),
        }
    }

    pub(super) fn is_for(&self, pf: PixelFormat, order: OutputPixelOrder) -> bool {
        self.pf == pf && self.order == order
    }

    /// Whether framebuffer rows can be sent unchanged as `PIXEL`s.
    pub(super) fn copies_rows(&self) -> bool {
        self.path == Path::Same && self.pf.bits_per_pixel == 32 && !self.pf.big_endian
    }

    pub(super) fn pack(&self, [r, g, b]: [u8; 3]) -> u32 {
        self.red[usize::from(r)] | self.green[usize::from(g)] | self.blue[usize::from(b)]
    }

    /// Appends the wire values of one framebuffer row.
    pub(super) fn pack_row(&self, row: &[u8], out: &mut Vec<u32>) {
        let pixels = row.as_chunks::<4>().0.iter();
        match (self.path, self.order) {
            (Path::Same, _) => out.extend(pixels.map(|px| u32::from_le_bytes(*px) & 0x00FF_FFFF)),
            (Path::Swapped, _) => out.extend(pixels.map(|px| u32::from_be_bytes(*px) >> 8)),
            (Path::Tables, OutputPixelOrder::Rgba8) => {
                out.extend(pixels.map(|&[r, g, b, _]| self.pack([r, g, b])));
            }
            (Path::Tables, OutputPixelOrder::Bgra8) => {
                out.extend(pixels.map(|&[b, g, r, _]| self.pack([r, g, b])));
            }
        }
    }
}

/// Length of each run of equal values in `pixels`, together with that value.
pub(super) fn runs(pixels: &[u32]) -> impl Iterator<Item = (u32, usize)> {
    pixels
        .chunk_by(|a, b| a == b)
        .map(|run| (run[0], run.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_rows_match_the_channel_formula_for_every_format() {
        let big_endian = |pf: PixelFormat| PixelFormat {
            big_endian: true,
            ..pf
        };
        let high_bytes = PixelFormat {
            red_shift: 24,
            green_shift: 16,
            blue_shift: 8,
            ..PixelFormat::rgba8888()
        };
        for pf in [
            PixelFormat::rgba8888(),
            PixelFormat::bgra8888(),
            big_endian(PixelFormat::bgra8888()),
            high_bytes,
            big_endian(high_bytes),
            PixelFormat::rgb565(),
            big_endian(PixelFormat::rgb565()),
            PixelFormat::rgb332(),
        ] {
            for order in [OutputPixelOrder::Rgba8, OutputPixelOrder::Bgra8] {
                let packer = Packer::new(pf, order);
                let row: Vec<u8> = (0..=255u8).map(|v| v.wrapping_mul(37)).collect();
                let mut values = Vec::new();
                packer.pack_row(&row, &mut values);
                assert_eq!(values.len(), 64);
                for (px, value) in row.as_chunks::<4>().0.iter().zip(&values) {
                    let rgb = match order {
                        OutputPixelOrder::Rgba8 => [px[0], px[1], px[2]],
                        OutputPixelOrder::Bgra8 => [px[2], px[1], px[0]],
                    };
                    assert_eq!(*value, packer.pack(rgb), "{pf:?} {order:?}");
                }
            }
        }
    }

    #[test]
    fn three_byte_layouts_drop_only_the_unused_byte() {
        let value = 0x0011_2233;
        let write = |layout: Layout, value: u32| {
            let mut out = Vec::new();
            layout.write(&[value], &mut out);
            out
        };
        let pf = PixelFormat::bgra8888();
        assert_eq!(write(Layout::cpixel(pf), value), [0x33, 0x22, 0x11]);
        assert_eq!(write(Layout::tpixel(pf), value), [0x11, 0x22, 0x33]);
        let pf = PixelFormat {
            big_endian: true,
            red_shift: 24,
            green_shift: 16,
            blue_shift: 8,
            ..pf
        };
        assert_eq!(write(Layout::cpixel(pf), 0x1122_3300), [0x11, 0x22, 0x33]);
        assert_eq!(Layout::cpixel(PixelFormat::rgb565()).len(), 2);
    }
}
