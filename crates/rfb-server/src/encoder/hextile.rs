//! `Hextile (5)` tiles (RFC 6143 §7.7.4), either in one colour or raw.

use super::pixels::Layout;

/// `Hextile` tile edge length in pixels.
pub(super) const TILE: u16 = 16;

const RAW: u8 = 1 << 0;
const BACKGROUND: u8 = 1 << 1;

/// Appends one tile to `out`. `background` is the colour the viewer still remembers.
pub(super) fn encode_tile(
    pixels: &[u32],
    layout: Layout,
    background: &mut Option<u32>,
    out: &mut Vec<u8>,
) {
    let first = pixels[0];
    if pixels.iter().any(|&value| value != first) {
        *background = None;
        out.push(RAW);
        layout.write(pixels, out);
    } else if *background == Some(first) {
        out.push(0);
    } else {
        *background = Some(first);
        out.push(BACKGROUND);
        layout.write(&[first], out);
    }
}
