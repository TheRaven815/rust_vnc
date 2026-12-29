//! `ZRLE (16)` tiles (RFC 6143 §7.7.6). Each tile uses the form that is shortest before zlib.

use super::palette::{Palette, pack_indices};
use super::pixels::{Layout, runs};

/// `ZRLE` tile edge length in pixels.
pub(super) const TILE: u16 = 64;

/// Most colours a packed palette tile can have.
const MAX_PACKED: usize = 16;
/// Most colours a palette RLE tile can have.
const MAX_RLE_PALETTE: usize = 127;

/// Bytes the length of a run takes.
const fn run_len_bytes(run: usize) -> usize {
    (run - 1) / 255 + 1
}

#[allow(clippy::cast_possible_truncation)] // The rest is below 255.
fn write_run_len(run: usize, out: &mut Vec<u8>) {
    let rest = run - 1;
    out.resize(out.len() + rest / 255, 255);
    out.push((rest % 255) as u8);
}

const fn packed_bits(colours: usize) -> usize {
    match colours {
        0..=2 => 1,
        3..=4 => 2,
        _ => 4,
    }
}

/// Appends one tile of `width` pixels per row to `out`.
#[allow(clippy::cast_possible_truncation)] // Palette sizes are at most 127.
pub(super) fn encode_tile(
    pixels: &[u32],
    width: usize,
    layout: Layout,
    palette: &mut Palette,
    indices: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    let has_palette = palette.fill(pixels, MAX_RLE_PALETTE, indices);
    let colours = palette.colours().len();
    if has_palette && colours == 1 {
        out.push(1);
        layout.write(palette.colours(), out);
        return;
    }

    let (mut plain_rle, mut palette_rle) = (0, colours * layout.len());
    for (_, run) in runs(pixels) {
        plain_rle += layout.len() + run_len_bytes(run);
        palette_rle += if run == 1 { 1 } else { 1 + run_len_bytes(run) };
    }
    let raw = pixels.len() * layout.len();
    let mut best = raw.min(plain_rle);
    if has_palette {
        best = best.min(palette_rle);
        if colours <= MAX_PACKED {
            let bits = packed_bits(colours);
            let rows = pixels.len() / width;
            let packed = colours * layout.len() + (width * bits).div_ceil(8) * rows;
            if packed <= best {
                out.push(colours as u8);
                layout.write(palette.colours(), out);
                pack_indices(indices, width, bits, out);
                return;
            }
        }
        if palette_rle == best {
            out.push(128 + colours as u8);
            layout.write(palette.colours(), out);
            for run in indices.chunk_by(|a, b| a == b) {
                if run.len() == 1 {
                    out.push(run[0]);
                } else {
                    out.push(run[0] | 0x80);
                    write_run_len(run.len(), out);
                }
            }
            return;
        }
    }
    if plain_rle == best {
        out.push(128);
        for (value, run) in runs(pixels) {
            layout.write(&[value], out);
            write_run_len(run, out);
        }
    } else {
        out.push(0);
        layout.write(pixels, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rfb_core::PixelFormat;

    fn encode(pixels: &[u32], width: usize) -> Vec<u8> {
        let mut out = Vec::new();
        encode_tile(
            pixels,
            width,
            Layout::cpixel(PixelFormat::bgra8888()),
            &mut Palette::new(),
            &mut Vec::new(),
            &mut out,
        );
        out
    }

    #[test]
    fn every_tile_form_is_used_where_it_is_shortest() {
        assert_eq!(encode(&[5; 16], 4), [1, 5, 0, 0]);
        // Two colours: packed bits.
        assert_eq!(encode(&[1, 2, 1, 2], 2), [2, 1, 0, 0, 2, 0, 0, 0x40, 0x40]);
        // Few colours in very long runs: palette RLE, with a run length above 255.
        let mut long: Vec<u32> = vec![1; 2000];
        long.extend([2; 2000]);
        long.extend([1; 96]);
        let mut expected = vec![130, 1, 0, 0, 2, 0, 0, 0x80];
        expected.extend([255; 7]);
        expected.extend([214, 0x81]);
        expected.extend([255; 7]);
        expected.extend([214, 0x80, 95]);
        assert_eq!(encode(&long, 64), expected);
        // Many colours in runs: plain RLE.
        let runs: Vec<u32> = (0..4096).map(|i| i / 16).collect();
        assert_eq!(encode(&runs, 64)[..5], [128, 0, 0, 0, 15]);
        // All different: raw.
        let noise: Vec<u32> = (0..4096).collect();
        assert_eq!(encode(&noise, 64).len(), 1 + 4096 * 3);
        assert_eq!(encode(&noise, 64)[0], 0);
    }
}
