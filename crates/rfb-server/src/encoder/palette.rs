//! Colours of one tile, in order of appearance.

/// Most colours an index byte can address.
pub(super) const MAX_COLOURS: usize = 256;

const SLOTS: usize = 1024;

/// Small hash table from colour to index.
pub(super) struct Palette {
    colours: [u32; MAX_COLOURS],
    len: usize,
    /// Index plus one, or zero for a free slot.
    slots: [u16; SLOTS],
}

impl Palette {
    pub(super) const fn new() -> Self {
        Self {
            colours: [0; MAX_COLOURS],
            len: 0,
            slots: [0; SLOTS],
        }
    }

    pub(super) fn colours(&self) -> &[u32] {
        &self.colours[..self.len]
    }

    /// Collects the colours of `pixels` and writes the index of each pixel to `indices`.
    /// Returns `false` as soon as there are more than `max` colours.
    pub(super) fn fill(&mut self, pixels: &[u32], max: usize, indices: &mut Vec<u8>) -> bool {
        self.len = 0;
        self.slots.fill(0);
        indices.clear();
        indices.reserve(pixels.len());
        let max = max.min(MAX_COLOURS);
        for run in pixels.chunk_by(|a, b| a == b) {
            let Some(index) = self.index_of(run[0], max) else {
                return false;
            };
            indices.resize(indices.len() + run.len(), index);
        }
        true
    }

    #[allow(clippy::cast_possible_truncation)] // `len` never exceeds `MAX_COLOURS`.
    fn index_of(&mut self, colour: u32, max: usize) -> Option<u8> {
        let mut slot = (colour.wrapping_mul(0x9E37_79B1) >> 22) as usize;
        loop {
            match self.slots[slot] {
                0 if self.len == max => return None,
                0 => {
                    let index = self.len;
                    self.colours[index] = colour;
                    self.len += 1;
                    self.slots[slot] = self.len as u16;
                    return Some(index as u8);
                }
                taken if self.colours[usize::from(taken) - 1] == colour => {
                    return Some((taken - 1) as u8);
                }
                _ => slot = (slot + 1) % SLOTS,
            }
        }
    }
}

/// Appends `indices` with `bits` bits each. Every row starts at a new byte.
pub(super) fn pack_indices(indices: &[u8], width: usize, bits: usize, out: &mut Vec<u8>) {
    let per_byte = 8 / bits;
    for row in indices.chunks(width) {
        out.extend(row.chunks(per_byte).map(|group| {
            group
                .iter()
                .enumerate()
                .fold(0, |byte, (i, &index)| byte | index << (8 - bits * (i + 1)))
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_indexes_up_to_its_limit() {
        let mut palette = Palette::new();
        let mut indices = Vec::new();
        let pixels: Vec<u32> = (0..512u32).map(|i| (i % 256) << 14).collect();
        assert!(palette.fill(&pixels, 256, &mut indices));
        assert_eq!(palette.colours().len(), 256);
        for (pixel, index) in pixels.iter().zip(&indices) {
            assert_eq!(palette.colours()[usize::from(*index)], *pixel);
        }
        assert!(!palette.fill(&pixels, 255, &mut indices));
        assert!(palette.fill(&[7, 7, 9], 2, &mut indices));
        assert_eq!(
            (palette.colours(), indices.as_slice()),
            (&[7, 9][..], &[0, 0, 1][..])
        );
    }

    #[test]
    fn packed_rows_start_at_a_new_byte() {
        let mut out = Vec::new();
        pack_indices(&[1, 0, 1, 1, 1, 0], 3, 1, &mut out);
        assert_eq!(out, [0b1010_0000, 0b1100_0000]);
        out.clear();
        pack_indices(&[3, 0, 1, 2, 1], 5, 2, &mut out);
        assert_eq!(out, [0b1100_0110, 0b0100_0000]);
        out.clear();
        pack_indices(&[0xA, 0x5, 0xF], 3, 4, &mut out);
        assert_eq!(out, [0xA5, 0xF0]);
    }
}
