//! Pixel format conversion (`ColorConverter`) and indexed palette (`ColourMap`).

use rfb_core::{ColourMapEntry, PixelFormat};

/// 32-bit target byte order stored in [`crate::FullFramePixelBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputPixelOrder {
    /// `[B, G, R, A]` — matches `wgpu::TextureFormat::Bgra8UnormSrgb`.
    Bgra8,
    /// `[R, G, B, A]` — matches `wgpu::TextureFormat::Rgba8UnormSrgb`.
    Rgba8,
}

impl OutputPixelOrder {
    /// Packs 8-bit `(r, g, b)` with opaque alpha `0xFF` into target byte order.
    #[inline]
    #[must_use]
    pub const fn pack_rgb(self, r: u8, g: u8, b: u8) -> [u8; 4] {
        match self {
            Self::Bgra8 => [b, g, r, 0xFF],
            Self::Rgba8 => [r, g, b, 0xFF],
        }
    }

    /// Converts a row of 3-byte `[r, g, b]` pixels to 32-bit pixels in `dst`.
    pub fn pack_rgb_row(self, rgb: &[u8], dst: &mut [u8]) {
        let sources = match self {
            Self::Bgra8 => [2, 1, 0],
            Self::Rgba8 => [0, 1, 2],
        };
        expand_3byte_row(rgb, dst, sources);
    }

    /// Returns the native [`PixelFormat`] that avoids channel swizzling for this order.
    #[must_use]
    pub const fn native_rfb_format(self) -> PixelFormat {
        match self {
            Self::Bgra8 => PixelFormat::bgra8888(),
            Self::Rgba8 => PixelFormat::rgba8888(),
        }
    }
}

/// Converts a row of 3-byte pixels to opaque 32-bit pixels in `dst`. `sources` tells which byte
/// of a pixel becomes each of the first three output bytes.
pub fn expand_3byte_row(src: &[u8], dst: &mut [u8], sources: [usize; 3]) {
    let pixels = src
        .as_chunks::<3>()
        .0
        .iter()
        .zip(dst.as_chunks_mut::<4>().0);
    // Constant positions let the compiler convert several pixels at once.
    match sources {
        [0, 1, 2] => pixels.for_each(|(s, d)| *d = [s[0], s[1], s[2], 0xFF]),
        [2, 1, 0] => pixels.for_each(|(s, d)| *d = [s[2], s[1], s[0], 0xFF]),
        [a, b, c] => pixels.for_each(|(s, d)| *d = [s[a], s[b], s[c], 0xFF]),
    }
}

/// Indexed colour palette populated by RFB `SetColourMapEntries (1)` messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColourMap {
    entries: Vec<[u8; 3]>,
}

impl Default for ColourMap {
    fn default() -> Self {
        Self::new()
    }
}

impl ColourMap {
    /// Creates a 256-entry grayscale default palette (safe fallback until server sends entries).
    #[must_use]
    pub fn new() -> Self {
        let entries = (0u16..256)
            .map(|i| {
                let v = u8::try_from(i).unwrap_or(255);
                [v, v, v]
            })
            .collect();
        Self { entries }
    }

    /// Applies a `SetColourMapEntries` update, scaling 16-bit RGB intensities down to 8-bit.
    pub fn set_entries(&mut self, first_colour: u16, colours: &[ColourMapEntry]) {
        let start = usize::from(first_colour);
        let end = start.saturating_add(colours.len());
        if end > self.entries.len() {
            self.entries.resize(end, [0, 0, 0]);
        }
        for (offset, entry) in colours.iter().enumerate() {
            let r = u8::try_from(entry.red >> 8).unwrap_or(255);
            let g = u8::try_from(entry.green >> 8).unwrap_or(255);
            let b = u8::try_from(entry.blue >> 8).unwrap_or(255);
            self.entries[start + offset] = [r, g, b];
        }
    }

    /// Looks up an indexed colour as `[r, g, b]` (returns black for out-of-range indices).
    #[inline]
    #[must_use]
    pub fn lookup_rgb(&self, index: usize) -> [u8; 3] {
        self.entries.get(index).copied().unwrap_or([0, 0, 0])
    }
}

/// Fast-path specialisation precomputed from `(src_format, dst_order)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastPath {
    /// Same channel order (`BGRA -> BGRA` or `RGBA -> RGBA`), only force opaque alpha `0xFF`.
    Passthrough32,
    /// Opposite R/B order (`BGRA -> RGBA` or `RGBA -> BGRA`), swap bytes 0 and 2 + opaque alpha.
    SwapRb32,
    /// Little-endian 16-bit `RGB565` (`red_max=31, green_max=63, blue_max=31, shifts 11/5/0`).
    Rgb565Le,
    /// Generic bitfield/palette fallback.
    Generic,
}

#[allow(clippy::cast_possible_truncation)]
const fn build_lut<const N: usize>(max: u16) -> [u8; N] {
    let mut lut = [0u8; N];
    let mut i = 0usize;
    while i < N {
        let scaled = ((i as u32) * 255 + (max as u32) / 2) / (max as u32);
        lut[i] = if scaled > 255 { 255 } else { scaled as u8 };
        i += 1;
    }
    lut
}

const LUT_5BIT: [u8; 32] = build_lut::<32>(31);
const LUT_6BIT: [u8; 64] = build_lut::<64>(63);

/// Converts server RFB pixel values (`8`, `16`, or `32` bpp, true-colour or paletted)
/// into 32-bit [`OutputPixelOrder`] pixels (`TransPixelBuffer` equivalent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorConverter {
    src_format: PixelFormat,
    dst_order: OutputPixelOrder,
    fast_path: FastPath,
}

impl ColorConverter {
    /// Creates a converter from `src_format` to `dst_order`.
    #[must_use]
    pub fn new(src_format: PixelFormat, dst_order: OutputPixelOrder) -> Self {
        let swapped_format = match dst_order {
            OutputPixelOrder::Bgra8 => PixelFormat::rgba8888(),
            OutputPixelOrder::Rgba8 => PixelFormat::bgra8888(),
        };
        let fast_path = if src_format == dst_order.native_rfb_format() {
            FastPath::Passthrough32
        } else if src_format == swapped_format {
            FastPath::SwapRb32
        } else if src_format == PixelFormat::rgb565() {
            FastPath::Rgb565Le
        } else {
            FastPath::Generic
        };
        Self {
            src_format,
            dst_order,
            fast_path,
        }
    }

    /// Returns the source [`PixelFormat`].
    #[must_use]
    pub const fn src_format(&self) -> PixelFormat {
        self.src_format
    }

    /// Returns the target [`OutputPixelOrder`].
    #[must_use]
    pub const fn dst_order(&self) -> OutputPixelOrder {
        self.dst_order
    }

    /// Returns the number of bytes per pixel in the source stream (`1`, `2`, or `4`).
    #[inline]
    #[must_use]
    pub const fn src_bpp(&self) -> usize {
        self.src_format.bytes_per_pixel()
    }

    /// Converts a single raw wire pixel slice (length `== src_bpp()`) into a 32-bit target pixel.
    #[inline]
    #[must_use]
    pub fn convert_pixel(&self, raw: &[u8], colour_map: &ColourMap) -> [u8; 4] {
        match self.fast_path {
            FastPath::Passthrough32 if raw.len() >= 4 => [raw[0], raw[1], raw[2], 0xFF],
            FastPath::SwapRb32 if raw.len() >= 4 => [raw[2], raw[1], raw[0], 0xFF],
            FastPath::Rgb565Le if raw.len() >= 2 => {
                let v = u16::from_le_bytes([raw[0], raw[1]]);
                let r = LUT_5BIT[usize::from((v >> 11) & 0x1F)];
                let g = LUT_6BIT[usize::from((v >> 5) & 0x3F)];
                let b = LUT_5BIT[usize::from(v & 0x1F)];
                self.dst_order.pack_rgb(r, g, b)
            }
            _ => {
                let val = read_pixel_value(
                    raw,
                    self.src_format.bits_per_pixel,
                    self.src_format.big_endian,
                );
                self.convert_u32(val, colour_map)
            }
        }
    }

    /// Converts an unpacked `u32` wire pixel value into a 32-bit target pixel.
    #[inline]
    #[must_use]
    pub fn convert_u32(&self, val: u32, colour_map: &ColourMap) -> [u8; 4] {
        if !self.src_format.true_colour {
            let [r, g, b] = colour_map.lookup_rgb(val as usize);
            return self.dst_order.pack_rgb(r, g, b);
        }

        let r = scale_channel(
            (val >> self.src_format.red_shift) & u32::from(self.src_format.red_max),
            self.src_format.red_max,
        );
        let g = scale_channel(
            (val >> self.src_format.green_shift) & u32::from(self.src_format.green_max),
            self.src_format.green_max,
        );
        let b = scale_channel(
            (val >> self.src_format.blue_shift) & u32::from(self.src_format.blue_max),
            self.src_format.blue_max,
        );
        self.dst_order.pack_rgb(r, g, b)
    }

    /// Converts a contiguous row of `pixel_count` source pixels into `dst` (`4 * pixel_count` bytes).
    pub fn convert_row(&self, src: &[u8], dst: &mut [u8], colour_map: &ColourMap) {
        let bpp = self.src_bpp();
        debug_assert_eq!(src.len() / bpp * 4, dst.len());

        match self.fast_path {
            FastPath::Passthrough32 => {
                for (s, d) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0.iter_mut())
                {
                    d[0] = s[0];
                    d[1] = s[1];
                    d[2] = s[2];
                    d[3] = 0xFF;
                }
            }
            FastPath::SwapRb32 => {
                for (s, d) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0.iter_mut())
                {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 0xFF;
                }
            }
            FastPath::Rgb565Le => {
                let order = self.dst_order;
                for (s, d) in src
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0.iter_mut())
                {
                    let v = u16::from_le_bytes([s[0], s[1]]);
                    let r = LUT_5BIT[usize::from((v >> 11) & 0x1F)];
                    let g = LUT_6BIT[usize::from((v >> 5) & 0x3F)];
                    let b = LUT_5BIT[usize::from(v & 0x1F)];
                    *d = order.pack_rgb(r, g, b);
                }
            }
            FastPath::Generic if bpp == 1 && !self.src_format.true_colour => {
                let order = self.dst_order;
                for (&index, d) in src.iter().zip(dst.as_chunks_mut::<4>().0) {
                    let [r, g, b] = colour_map.lookup_rgb(usize::from(index));
                    *d = order.pack_rgb(r, g, b);
                }
            }
            FastPath::Generic => {
                for (s, d) in src
                    .chunks_exact(bpp)
                    .zip(dst.as_chunks_mut::<4>().0.iter_mut())
                {
                    *d = self.convert_pixel(s, colour_map);
                }
            }
        }
    }
}

#[inline]
fn read_pixel_value(raw: &[u8], bpp: u8, big_endian: bool) -> u32 {
    match bpp {
        8 => u32::from(raw[0]),
        16 => {
            if big_endian {
                u32::from(u16::from_be_bytes([raw[0], raw[1]]))
            } else {
                u32::from(u16::from_le_bytes([raw[0], raw[1]]))
            }
        }
        32 => {
            if big_endian {
                u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
            } else {
                u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
            }
        }
        _ => 0,
    }
}

#[inline]
fn scale_channel(value: u32, max: u16) -> u8 {
    if max == 0 {
        return 0;
    }
    if max == 255 {
        return u8::try_from(value & 0xFF).unwrap_or(255);
    }
    let scaled = (value * 255 + u32::from(max) / 2) / u32::from(max);
    u8::try_from(scaled.min(255)).unwrap_or(255)
}
