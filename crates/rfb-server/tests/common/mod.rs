//! Helpers shared by the tests of this crate.
#![allow(clippy::expect_used, clippy::missing_panics_doc, dead_code)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rfb_core::Rect;
use rfb_framebuffer::OutputPixelOrder;
use rfb_server::capture::{CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer};
use rfb_server::{HostClipboard, ServerError, SharedScreens, TileDiffer};

/// A test picture as RGBA: two-colour text, a gradient, few colours, one colour and noise, so
/// that an encoder has a reason to use each of its methods. Every `seed` differs everywhere.
#[must_use]
pub fn picture(seed: u32, width: u16, height: u16) -> Vec<u8> {
    const COLOURS: [[u8; 3]; 6] = [
        [255, 0, 0],
        [0, 255, 0],
        [0, 0, 255],
        [255, 255, 0],
        [20, 20, 20],
        [230, 230, 230],
    ];
    let mut out = Vec::with_capacity(usize::from(width) * usize::from(height) * 4);
    for y in 0..u32::from(height) {
        for x in 0..u32::from(width) {
            let [r, g, b] = match (x * 3 / u32::from(width), y * 2 / u32::from(height)) {
                (0, 0) if (x * 7 + y * 3 + seed) % 5 == 0 => [0; 3],
                (0, 0) => [255, 255, 255 - seed.to_le_bytes()[0]],
                (1, 0) => [(x * 2 + seed).to_le_bytes()[0], y.to_le_bytes()[0], 90],
                (2, 0) => COLOURS[((x / 6 + y / 5 + seed) % 6) as usize],
                (0, 1) => [seed.to_le_bytes()[0].wrapping_mul(50), 120, 200],
                _ => {
                    let mixed = (x ^ (y << 9) ^ (seed << 18)).wrapping_mul(0x9E37_79B1);
                    let [_, r, g, b] = (mixed ^ (mixed >> 15)).to_le_bytes();
                    [r, g, b]
                }
            };
            out.extend([r, g, b, 255]);
        }
    }
    out
}

#[derive(Debug)]
struct Content {
    width: u16,
    height: u16,
    pixels: Vec<u8>,
    screens: Arc<[Rect]>,
}

/// The screen of a computer whose content the test changes while viewers are connected.
#[derive(Debug, Clone)]
pub struct FakeScreen(Arc<Mutex<Content>>);

impl FakeScreen {
    #[must_use]
    pub fn new(seed: u32, width: u16, height: u16) -> Self {
        Self(Arc::new(Mutex::new(Content {
            width,
            height,
            pixels: picture(seed, width, height),
            screens: Arc::default(),
        })))
    }

    /// Several monitors show this screen from now on.
    pub fn arrange(&self, screens: &[Rect]) {
        self.content().screens = screens.into();
    }

    fn content(&self) -> MutexGuard<'_, Content> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Shows another picture, which may have another size, and returns it.
    pub fn show(&self, seed: u32, width: u16, height: u16) -> Vec<u8> {
        let pixels = picture(seed, width, height);
        let mut content = self.content();
        content.width = width;
        content.height = height;
        content.pixels.clone_from(&pixels);
        drop(content);
        pixels
    }

    /// Changes the pixels of an area, which are given by their position in it.
    pub fn paint(&self, rect: Rect, pixel: impl Fn(u16, u16) -> [u8; 4]) {
        let mut content = self.content();
        let width = usize::from(content.width);
        for y in 0..rect.height {
            for x in 0..rect.width {
                let at = usize::from(rect.y + y) * width + usize::from(rect.x + x);
                content.pixels[at * 4..][..4].copy_from_slice(&pixel(x, y));
            }
        }
    }

    #[must_use]
    pub fn capturer(&self) -> Box<dyn ScreenCapturer> {
        Box::new(FakeCapturer {
            screen: self.clone(),
            differ: TileDiffer::new(),
            size: (0, 0),
        })
    }
}

struct FakeCapturer {
    screen: FakeScreen,
    differ: TileDiffer,
    size: (u16, u16),
}

impl ScreenCapturer for FakeCapturer {
    fn backend_kind(&self) -> CaptureBackendKind {
        CaptureBackendKind::Synthetic
    }

    fn dimensions(&self) -> (u16, u16) {
        let content = self.screen.content();
        (content.width, content.height)
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        OutputPixelOrder::Rgba8
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        let (width, height) = self.dimensions();
        vec![MonitorInfo {
            id: 1,
            name: "Test".to_owned(),
            x: 0,
            y: 0,
            width,
            height,
            primary: true,
        }]
    }

    fn select_screens(&mut self, _screens: SharedScreens) -> Result<(), ServerError> {
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        let content = self.screen.content();
        let (width, height) = (content.width, content.height);
        let mut dirty_rects = self.differ.diff(width, height, &content.pixels);
        if force_full || std::mem::replace(&mut self.size, (width, height)) != (width, height) {
            dirty_rects = vec![Rect::new(0, 0, width, height)];
        }
        if dirty_rects.is_empty() {
            return Ok(None);
        }
        Ok(Some(CapturedFrame {
            width,
            height,
            origin: (0, 0),
            screens: Arc::clone(&content.screens),
            order: OutputPixelOrder::Rgba8,
            pixels: Arc::new(content.pixels.clone()),
            move_rects: Vec::new(),
            dirty_rects,
            jpeg_tiles: rfb_server::encoder::JpegTiles::default(),
        }))
    }
}

/// Stands in for the clipboard of the computer being shared.
#[derive(Debug, Default, Clone)]
pub struct FakeClipboard(Arc<Mutex<String>>);

impl HostClipboard for FakeClipboard {
    fn read(&mut self) -> Option<String> {
        self.0.lock().ok().map(|text| text.clone())
    }

    fn write(&mut self, text: &str) {
        if let Ok(mut stored) = self.0.lock() {
            text.clone_into(&mut stored);
        }
    }
}
