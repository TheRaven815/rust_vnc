//! `PixelFormat`, `ClientInit`, and `ServerInit` wire structures (RFC 6143 §7.3 & §7.4).

use bytes::{Buf, BufMut};

use crate::error::RfbError;
use crate::protocol::{MAX_DESKTOP_NAME_LEN, MAX_FRAMEBUFFER_DIM};

/// 16-byte RFB `PIXEL_FORMAT` descriptor (RFC 6143 §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PixelFormat {
    /// Number of bits used for each pixel on the wire (`8`, `16`, or `32`).
    pub bits_per_pixel: u8,
    /// Number of useful colour bits (`<= bits_per_pixel`).
    pub depth: u8,
    /// Whether multi-byte pixel values are interpreted in big-endian byte order.
    pub big_endian: bool,
    /// `true` for RGB true-colour bitfields; `false` for indexed colour map.
    pub true_colour: bool,
    /// Maximum red intensity value (`2^n - 1`).
    pub red_max: u16,
    /// Maximum green intensity value (`2^n - 1`).
    pub green_max: u16,
    /// Maximum blue intensity value (`2^n - 1`).
    pub blue_max: u16,
    /// Bit shift to extract the red component.
    pub red_shift: u8,
    /// Bit shift to extract the green component.
    pub green_shift: u8,
    /// Bit shift to extract the blue component.
    pub blue_shift: u8,
}

impl PixelFormat {
    /// Fixed wire size of a serialized `PixelFormat`.
    pub const WIRE_LEN: usize = 16;

    /// 32-bit little-endian `B, G, R, X` format (`wgpu::TextureFormat::Bgra8UnormSrgb` native on LE).
    #[must_use]
    pub const fn bgra8888() -> Self {
        Self {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 16,
            green_shift: 8,
            blue_shift: 0,
        }
    }

    /// 32-bit little-endian `R, G, B, X` format (`wgpu::TextureFormat::Rgba8UnormSrgb` native on LE).
    #[must_use]
    pub const fn rgba8888() -> Self {
        Self {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 0,
            green_shift: 8,
            blue_shift: 16,
        }
    }

    /// 16-bit little-endian RGB565 format (low bandwidth true-colour).
    #[must_use]
    pub const fn rgb565() -> Self {
        Self {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        }
    }

    /// 8-bit RGB332 true-colour format (very low bandwidth).
    #[must_use]
    pub const fn rgb332() -> Self {
        Self {
            bits_per_pixel: 8,
            depth: 8,
            big_endian: false,
            true_colour: true,
            red_max: 7,
            green_max: 7,
            blue_max: 3,
            red_shift: 5,
            green_shift: 2,
            blue_shift: 0,
        }
    }

    /// Validates invariants required by RFC 6143 §7.4.
    pub fn validate(&self) -> Result<(), RfbError> {
        if !matches!(self.bits_per_pixel, 8 | 16 | 32) {
            return Err(RfbError::InvalidPixelFormat(
                "bits_per_pixel must be 8, 16, or 32",
            ));
        }
        if self.depth == 0 || self.depth > self.bits_per_pixel {
            return Err(RfbError::InvalidPixelFormat(
                "depth must be in 1..=bits_per_pixel",
            ));
        }
        if self.true_colour {
            if self.red_shift >= self.bits_per_pixel
                || self.green_shift >= self.bits_per_pixel
                || self.blue_shift >= self.bits_per_pixel
            {
                return Err(RfbError::InvalidPixelFormat(
                    "channel shift must be less than bits_per_pixel",
                ));
            }
            if self.red_max == 0 && self.green_max == 0 && self.blue_max == 0 {
                return Err(RfbError::InvalidPixelFormat(
                    "true-colour format must have at least one non-zero channel max",
                ));
            }
        }
        Ok(())
    }

    /// Returns the number of bytes per pixel (`1`, `2`, or `4`).
    #[must_use]
    pub const fn bytes_per_pixel(&self) -> usize {
        (self.bits_per_pixel / 8) as usize
    }

    /// Serializes this `PixelFormat` into big-endian RFC 6143 wire layout (16 bytes).
    pub fn encode(&self, dst: &mut impl BufMut) {
        dst.put_u8(self.bits_per_pixel);
        dst.put_u8(self.depth);
        dst.put_u8(u8::from(self.big_endian));
        dst.put_u8(u8::from(self.true_colour));
        dst.put_u16(self.red_max);
        dst.put_u16(self.green_max);
        dst.put_u16(self.blue_max);
        dst.put_u8(self.red_shift);
        dst.put_u8(self.green_shift);
        dst.put_u8(self.blue_shift);
        dst.put_slice(&[0u8; 3]); // 3 bytes padding
    }

    /// Serializes into a fixed 16-byte array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut arr = [0u8; Self::WIRE_LEN];
        let mut slice = &mut arr[..];
        self.encode(&mut slice);
        arr
    }

    /// Decodes and validates a 16-byte `PixelFormat` from `src`.
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        if src.remaining() < Self::WIRE_LEN {
            return Err(RfbError::IncompletePacket {
                needed: Self::WIRE_LEN,
                available: src.remaining(),
            });
        }
        let bits_per_pixel = src.get_u8();
        let depth = src.get_u8();
        let big_endian = src.get_u8() != 0;
        let true_colour = src.get_u8() != 0;
        let red_max = src.get_u16();
        let green_max = src.get_u16();
        let blue_max = src.get_u16();
        let red_shift = src.get_u8();
        let green_shift = src.get_u8();
        let blue_shift = src.get_u8();
        src.advance(3); // 3 bytes padding

        let pf = Self {
            bits_per_pixel,
            depth,
            big_endian,
            true_colour,
            red_max,
            green_max,
            blue_max,
            red_shift,
            green_shift,
            blue_shift,
        };
        pf.validate()?;
        Ok(pf)
    }
}

/// `ClientInit` message (RFC 6143 §7.3.1): 1 byte `shared-flag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientInit {
    /// If `true`, allow other viewers to remain connected concurrently.
    pub shared: bool,
}

impl ClientInit {
    /// Encodes `ClientInit` (1 byte).
    pub fn encode(&self, dst: &mut impl BufMut) {
        dst.put_u8(u8::from(self.shared));
    }

    /// Decodes `ClientInit` (1 byte).
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        if src.remaining() < 1 {
            return Err(RfbError::IncompletePacket {
                needed: 1,
                available: 0,
            });
        }
        Ok(Self {
            shared: src.get_u8() != 0,
        })
    }
}

/// `ServerInit` message (RFC 6143 §7.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    /// Initial framebuffer width in pixels.
    pub framebuffer_width: u16,
    /// Initial framebuffer height in pixels.
    pub framebuffer_height: u16,
    /// Server's native pixel format.
    pub pixel_format: PixelFormat,
    /// Remote desktop title (UTF-8 lossy decoded from wire bytes).
    pub desktop_name: String,
}

impl ServerInit {
    /// Fixed header length before the variable-length desktop name (`2 + 2 + 16 + 4 = 24`).
    pub const HEADER_LEN: usize = 24;

    /// Validates dimensions and desktop name length.
    pub fn validate(&self) -> Result<(), RfbError> {
        if self.framebuffer_width == 0
            || self.framebuffer_height == 0
            || self.framebuffer_width > MAX_FRAMEBUFFER_DIM
            || self.framebuffer_height > MAX_FRAMEBUFFER_DIM
        {
            return Err(RfbError::ProtocolViolation(format!(
                "invalid ServerInit framebuffer dimensions: {}x{}",
                self.framebuffer_width, self.framebuffer_height
            )));
        }
        self.pixel_format.validate()?;
        if self.desktop_name.len() > MAX_DESKTOP_NAME_LEN {
            return Err(RfbError::LimitExceeded {
                context: "ServerInit.desktop_name",
                actual: self.desktop_name.len(),
                limit: MAX_DESKTOP_NAME_LEN,
            });
        }
        Ok(())
    }

    /// Encodes `ServerInit` into `dst`.
    pub fn encode(&self, dst: &mut impl BufMut) -> Result<(), RfbError> {
        self.validate()?;
        let name_bytes = self.desktop_name.as_bytes();
        let name_len = u32::try_from(name_bytes.len()).map_err(|_| RfbError::LimitExceeded {
            context: "ServerInit.desktop_name",
            actual: name_bytes.len(),
            limit: MAX_DESKTOP_NAME_LEN,
        })?;
        dst.put_u16(self.framebuffer_width);
        dst.put_u16(self.framebuffer_height);
        self.pixel_format.encode(dst);
        dst.put_u32(name_len);
        dst.put_slice(name_bytes);
        Ok(())
    }

    /// Decodes `ServerInit` from `src`.
    pub fn decode(src: &mut impl Buf) -> Result<Self, RfbError> {
        if src.remaining() < Self::HEADER_LEN {
            return Err(RfbError::IncompletePacket {
                needed: Self::HEADER_LEN,
                available: src.remaining(),
            });
        }
        let framebuffer_width = src.get_u16();
        let framebuffer_height = src.get_u16();
        let pixel_format = PixelFormat::decode(src)?;
        let name_len = usize::try_from(src.get_u32()).map_err(|_| RfbError::LimitExceeded {
            context: "ServerInit.desktop_name",
            actual: usize::MAX,
            limit: MAX_DESKTOP_NAME_LEN,
        })?;
        if name_len > MAX_DESKTOP_NAME_LEN {
            return Err(RfbError::LimitExceeded {
                context: "ServerInit.desktop_name",
                actual: name_len,
                limit: MAX_DESKTOP_NAME_LEN,
            });
        }
        if src.remaining() < name_len {
            return Err(RfbError::IncompletePacket {
                needed: name_len,
                available: src.remaining(),
            });
        }
        let mut name_buf = vec![0u8; name_len];
        src.copy_to_slice(&mut name_buf);
        let desktop_name = String::from_utf8_lossy(&name_buf).into_owned();

        let init = Self {
            framebuffer_width,
            framebuffer_height,
            pixel_format,
            desktop_name,
        };
        init.validate()?;
        Ok(init)
    }
}
