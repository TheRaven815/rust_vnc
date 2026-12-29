//! `PipeWire` runs on its own loop. Keep only the newest mapped frame; never block the
//! compositor on RFB encoding or let an idle/slow viewer build up a video queue.

#![allow(unsafe_code)]

use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ashpd::desktop::screencast::Stream;
use pipewire as pw;
use pw::spa::{
    self,
    param::video::{VideoFormat, VideoInfoRaw},
    pod::Pod,
};
use pw::stream::{StreamFlags, StreamState};
use rfb_core::{Rect, protocol::MAX_FRAMEBUFFER_DIM};
use rfb_framebuffer::OutputPixelOrder;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::encoder::JpegTiles;
use crate::{
    CaptureBackendKind, CapturedFrame, MonitorInfo, ScreenCapturer, ServerError, TileDiffer,
};

type Slot = Arc<Mutex<Option<CapturedFrame>>>;

enum Command {
    Active(bool),
    Stop,
}

pub(super) struct Capture {
    cancel: CancellationToken,
    monitor: MonitorInfo,
    order: OutputPixelOrder,
    latest: Slot,
    control: Control,
    differ: TileDiffer,
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ScreenCapturer for Capture {
    fn set_active(&mut self, active: bool) {
        // Discard frames queued before suspension. Even an unchanged desktop must
        // produce a new full frame when the first viewer resumes the stream.
        if active {
            self.differ.reset();
            if let Ok(mut slot) = self.latest.lock() {
                *slot = None;
            }
        }
        if self.control.0.send(Command::Active(active)).is_err() {
            self.cancel.cancel();
        }
    }

    fn session_cancel(&self) -> Option<CancellationToken> {
        Some(self.cancel.clone())
    }

    fn backend_kind(&self) -> CaptureBackendKind {
        CaptureBackendKind::LinuxPipeWire
    }

    fn dimensions(&self) -> (u16, u16) {
        (self.monitor.width, self.monitor.height)
    }

    fn pixel_order(&self) -> OutputPixelOrder {
        self.order
    }

    fn monitors(&self) -> Vec<MonitorInfo> {
        vec![self.monitor.clone()]
    }

    fn select_monitor(&mut self, index: Option<usize>) -> Result<(), ServerError> {
        if index.is_some_and(|i| i != 0) {
            return Err(ServerError::Capture(
                "Only the portal-selected display is available".into(),
            ));
        }
        Ok(())
    }

    fn capture_frame(&mut self, force_full: bool) -> Result<Option<CapturedFrame>, ServerError> {
        let Some(mut frame) = self
            .latest
            .lock()
            .map_err(|_| ServerError::Capture("PipeWire frame unavailable".into()))?
            .take()
        else {
            return Ok(None);
        };
        if self.order != frame.order {
            self.differ.reset();
        }
        self.order = frame.order;
        self.monitor.width = frame.width;
        self.monitor.height = frame.height;
        frame.dirty_rects = self.differ.diff(frame.width, frame.height, &frame.pixels);
        if force_full {
            frame.dirty_rects = vec![Rect::new(0, 0, frame.width, frame.height)];
        }
        Ok((!frame.dirty_rects.is_empty()).then_some(frame))
    }
}

pub(super) async fn start(
    fd: OwnedFd,
    stream: &Stream,
    cancel: CancellationToken,
) -> Result<Capture, ServerError> {
    let latest = Slot::default();
    let node = stream.pipe_wire_node_id();
    let (ready, first) = oneshot::channel();
    let (control, commands) = pw::channel::channel();
    let worker_slot = latest.clone();
    let worker_guard = cancel.clone().drop_guard();
    std::thread::Builder::new()
        .name("rfb-pipewire".into())
        .spawn(move || {
            let _guard = worker_guard;
            if let Err(err) = run(fd, node, worker_slot, ready, commands) {
                tracing::error!(%err, "PipeWire capture failed");
            }
        })?;
    // The caller may drop the startup future while waiting for the first frame.
    let control = Control(control);
    tokio::select! {
        () = cancel.cancelled() => return Err(ServerError::Capture("Wayland sharing stopped before the first frame".into())),
        result = tokio::time::timeout(Duration::from_secs(12), first) => {
            result.map_err(|_| ServerError::Capture("PipeWire timed out waiting for video".into()))?
                .map_err(|_| ServerError::Capture("PipeWire failed to start".into()))?;
        }
    }
    let (x, y) = stream.position().unwrap_or_default();
    let (width, height, order) = latest
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(|f| (f.width, f.height, f.order)))
        .ok_or_else(|| ServerError::Capture("No PipeWire frame".into()))?;
    let monitor = MonitorInfo {
        id: node,
        name: stream.id().unwrap_or("Wayland").to_owned(),
        x,
        y,
        width,
        height,
        primary: true,
    };
    Ok(Capture {
        control,
        cancel,
        monitor,
        order,
        latest,
        differ: TileDiffer::new(),
    })
}

struct Control(pw::channel::Sender<Command>);

impl Drop for Control {
    fn drop(&mut self) {
        let _ = self.0.send(Command::Stop);
    }
}

/// Cropping rectangle extracted from `SPA_META_VideoCrop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CropRect {
    x: usize,
    y: usize,
    width: usize,
    height: usize,
}

/// Orientation extracted from `SPA_META_VideoTransform` (`spa_meta_transform_value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum VideoTransform {
    #[default]
    None,
    Rotate90,
    Rotate180,
    Rotate270,
    Flipped,
    Flipped90,
    Flipped180,
    Flipped270,
}

impl VideoTransform {
    const fn from_spa(val: u32) -> Self {
        match val {
            1 => Self::Rotate90,
            2 => Self::Rotate180,
            3 => Self::Rotate270,
            4 => Self::Flipped,
            5 => Self::Flipped90,
            6 => Self::Flipped180,
            7 => Self::Flipped270,
            _ => Self::None,
        }
    }
}

fn read_buffer_meta(buffer: &pw::buffer::Buffer) -> (Option<CropRect>, VideoTransform) {
    // SAFETY: `buffer.as_raw()` returns a valid `pw_buffer` whose `buffer` points to `spa_buffer`
    // for the lifetime of `buffer`.
    unsafe {
        let pw_buf = buffer.as_raw();
        if pw_buf.is_null() {
            return (None, VideoTransform::None);
        }
        let spa_buf = (*pw_buf).buffer;
        if spa_buf.is_null() {
            return (None, VideoTransform::None);
        }
        let mut crop = None;
        let mut transform = VideoTransform::None;
        let metas = std::slice::from_raw_parts((*spa_buf).metas, (*spa_buf).n_metas as usize);
        for meta in metas {
            if meta.data.is_null() {
                continue;
            }
            if meta.type_ == spa::sys::SPA_META_VideoCrop
                && (meta.size as usize) >= std::mem::size_of::<spa::sys::spa_meta_region>()
            {
                let reg = &*(meta.data.cast::<spa::sys::spa_meta_region>());
                if reg.region.size.width > 0 && reg.region.size.height > 0 {
                    crop = Some(CropRect {
                        x: usize::try_from(reg.region.position.x.max(0)).unwrap_or(0),
                        y: usize::try_from(reg.region.position.y.max(0)).unwrap_or(0),
                        width: reg.region.size.width as usize,
                        height: reg.region.size.height as usize,
                    });
                }
            } else if meta.type_ == spa::sys::SPA_META_VideoTransform
                && (meta.size as usize) >= std::mem::size_of::<spa::sys::spa_meta_videotransform>()
            {
                let tf = &*(meta.data.cast::<spa::sys::spa_meta_videotransform>());
                transform = VideoTransform::from_spa(tf.transform);
            }
        }
        (crop, transform)
    }
}

fn read_frame(
    data: &mut spa::buffer::Data,
    info: &VideoInfoRaw,
    crop: Option<CropRect>,
    transform: VideoTransform,
    spare: &mut Vec<u8>,
) -> Result<Option<CapturedFrame>, &'static str> {
    let chunk = data.chunk();
    if chunk.size() == 0 || chunk.flags().contains(spa::buffer::ChunkFlags::CORRUPTED) {
        return Ok(None);
    }
    let (offset, size, stride) = (
        chunk.offset() as usize,
        chunk.size() as usize,
        chunk.stride(),
    );
    let pixels = data
        .data()
        .and_then(|raw| raw.get(offset..offset.checked_add(size)?))
        .ok_or("invalid or unmapped video buffer")?;
    pack_transformed(
        info.format(),
        info.size(),
        stride,
        pixels,
        crop,
        transform,
        std::mem::take(spare),
    )
    .map(Some)
    .ok_or("invalid video format, size or stride")
}

fn run(
    fd: OwnedFd,
    node: u32,
    latest: Slot,
    ready: oneshot::Sender<()>,
    commands: pw::channel::Receiver<Command>,
) -> Result<(), Box<dyn std::error::Error>> {
    pw::init();
    let main = pw::main_loop::MainLoopRc::new(None)?;
    let context = pw::context::ContextRc::new(&main, None)?;
    let core = context.connect_fd_rc(fd, None)?;
    let quit = main.clone();
    let _errors = core
        .add_listener_local()
        .error(move |id, _, _, message| {
            if id == 0 {
                tracing::error!(%message, "PipeWire core disconnected");
                quit.quit();
            }
        })
        .register();
    let stream = pw::stream::StreamRc::new(
        core.clone(),
        "RustVNC desktop",
        pw::properties::properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
        },
    )?;
    let target = stream.clone();
    let quit = main.clone();
    let _control = commands.attach(main.loop_(), move |command| match command {
        Command::Stop => quit.quit(),
        Command::Active(active) => {
            if let Err(err) = target.set_active(active) {
                tracing::error!(%err, "PipeWire stream activation failed");
                quit.quit();
            }
        }
    });
    let quit = main.clone();
    let failed = main.clone();
    let mut ready = Some(ready);
    let mut spare = Vec::new();
    let _listener = stream
        .add_local_listener_with_user_data(VideoInfoRaw::default())
        .state_changed(move |_, _, _, state| {
            if matches!(state, StreamState::Error(_) | StreamState::Unconnected) {
                tracing::warn!(?state, "PipeWire stream ended");
                quit.quit();
            }
        })
        .param_changed(|_, info, id, param| {
            if id == spa::param::ParamType::Format.as_raw() {
                *info = VideoInfoRaw::default();
                if let Some(param) = param {
                    let _ = info.parse(param);
                }
            }
        })
        .process(move |stream, info| {
            let Some(mut buffer) = stream.dequeue_buffer() else {
                return;
            };
            let (crop, transform) = read_buffer_meta(&buffer);
            let Some(data) = buffer.datas_mut().first_mut() else {
                return;
            };
            let frame = match read_frame(data, info, crop, transform, &mut spare) {
                Ok(Some(frame)) => frame,
                Ok(None) => return,
                Err(err) => {
                    tracing::error!(format = ?info.format(), %err, "PipeWire capture failed");
                    failed.quit();
                    return;
                }
            };
            if let Ok(mut slot) = latest.lock() {
                if let Some(old) = slot.replace(frame) {
                    // Nobody else has seen a frame that is still in the slot.
                    spare = std::sync::Arc::try_unwrap(old.pixels).unwrap_or_default();
                }
                if let Some(tx) = ready.take() {
                    let _ = tx.send(());
                }
            }
        })
        .register()?;
    let format = formats()?;
    let pod = Pod::from_bytes(&format).ok_or("invalid video format POD")?;
    stream.connect(
        spa::utils::Direction::Input,
        Some(node),
        StreamFlags::AUTOCONNECT | StreamFlags::MAP_BUFFERS | StreamFlags::DONT_RECONNECT,
        &mut [pod],
    )?;
    main.run();
    Ok(())
}

fn formats() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use spa::param::format::{FormatProperties as Prop, MediaSubtype, MediaType};
    // Prefer CPU-readable native 32-bit pixels; some sources expose only packed RGB24.
    let obj = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamFormat,
        spa::param::ParamType::EnumFormat,
        spa::pod::property!(Prop::MediaType, Id, MediaType::Video),
        spa::pod::property!(Prop::MediaSubtype, Id, MediaSubtype::Raw),
        spa::pod::property!(
            Prop::VideoFormat,
            Choice,
            Enum,
            Id,
            VideoFormat::BGRx,
            VideoFormat::BGRx,
            VideoFormat::BGRA,
            VideoFormat::RGBx,
            VideoFormat::RGBA,
            VideoFormat::RGB,
            VideoFormat::BGR,
        ),
    );
    Ok(spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(obj),
    )?
    .0
    .into_inner())
}

#[cfg(test)]
fn pack(
    format: VideoFormat,
    size: spa::utils::Rectangle,
    stride: i32,
    src: &[u8],
    pixels: Vec<u8>,
) -> Option<CapturedFrame> {
    pack_transformed(
        format,
        size,
        stride,
        src,
        None,
        VideoTransform::None,
        pixels,
    )
}

fn pack_transformed(
    format: VideoFormat,
    size: spa::utils::Rectangle,
    stride: i32,
    src: &[u8],
    crop: Option<CropRect>,
    transform: VideoTransform,
    mut pixels: Vec<u8>,
) -> Option<CapturedFrame> {
    let full_w = usize::try_from(size.width).ok()?;
    let full_h = usize::try_from(size.height).ok()?;
    if full_w == 0 || full_h == 0 {
        return None;
    }
    let (order, bpp) = match format {
        VideoFormat::BGRx | VideoFormat::BGRA => (OutputPixelOrder::Bgra8, 4),
        VideoFormat::RGBx | VideoFormat::RGBA => (OutputPixelOrder::Rgba8, 4),
        VideoFormat::BGR => (OutputPixelOrder::Bgra8, 3),
        VideoFormat::RGB => (OutputPixelOrder::Rgba8, 3),
        _ => return None,
    };
    let full_row = full_w.checked_mul(bpp)?;
    let pitch = if stride == 0 {
        full_row
    } else {
        stride.unsigned_abs() as usize
    };
    if pitch < full_row || (full_h - 1).checked_mul(pitch)?.checked_add(full_row)? > src.len() {
        return None;
    }

    let (crop_x, crop_y, crop_w, crop_h) = match crop {
        Some(c) if c.x < full_w && c.y < full_h => {
            let cw = c.width.min(full_w - c.x);
            let ch = c.height.min(full_h - c.y);
            if cw > 0 && ch > 0 {
                (c.x, c.y, cw, ch)
            } else {
                (0, 0, full_w, full_h)
            }
        }
        _ => (0, 0, full_w, full_h),
    };

    let (out_w_usize, out_h_usize) = match transform {
        VideoTransform::None
        | VideoTransform::Rotate180
        | VideoTransform::Flipped
        | VideoTransform::Flipped180 => (crop_w, crop_h),
        VideoTransform::Rotate90
        | VideoTransform::Rotate270
        | VideoTransform::Flipped90
        | VideoTransform::Flipped270 => (crop_h, crop_w),
    };
    let width = u16::try_from(out_w_usize).ok()?;
    let height = u16::try_from(out_h_usize).ok()?;
    if !(1..=MAX_FRAMEBUFFER_DIM).contains(&width) || !(1..=MAX_FRAMEBUFFER_DIM).contains(&height) {
        return None;
    }

    let out_bytes = out_w_usize.checked_mul(out_h_usize)?.checked_mul(4)?;
    pixels.clear();
    pixels.try_reserve_exact(out_bytes).ok()?;

    if transform == VideoTransform::None
        && crop_x == 0
        && crop_y == 0
        && crop_w == full_w
        && crop_h == full_h
        && bpp == 4
        && pitch == full_row
        && stride >= 0
    {
        pixels.extend_from_slice(&src[..full_row * full_h]);
    } else if transform == VideoTransform::None {
        for y in 0..crop_h {
            let src_y = crop_y + y;
            let row_idx = if stride < 0 {
                full_h - 1 - src_y
            } else {
                src_y
            };
            let start = row_idx * pitch + crop_x * bpp;
            let line = &src[start..start + crop_w * bpp];
            if bpp == 4 {
                pixels.extend_from_slice(line);
            } else {
                for rgb in line.as_chunks::<3>().0 {
                    pixels.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
                }
            }
        }
    } else {
        pixels.resize(out_bytes, 0);
        for y in 0..crop_h {
            let src_y = crop_y + y;
            let row_idx = if stride < 0 {
                full_h - 1 - src_y
            } else {
                src_y
            };
            let row_start = row_idx * pitch + crop_x * bpp;
            for x in 0..crop_w {
                let off = row_start + x * bpp;
                let px = if bpp == 4 {
                    [src[off], src[off + 1], src[off + 2], src[off + 3]]
                } else {
                    [src[off], src[off + 1], src[off + 2], 255]
                };
                let (dx, dy) = match transform {
                    VideoTransform::None => (x, y),
                    VideoTransform::Rotate90 => (crop_h - 1 - y, x),
                    VideoTransform::Rotate180 => (crop_w - 1 - x, crop_h - 1 - y),
                    VideoTransform::Rotate270 => (y, crop_w - 1 - x),
                    VideoTransform::Flipped => (crop_w - 1 - x, y),
                    VideoTransform::Flipped90 => (crop_h - 1 - y, crop_w - 1 - x),
                    VideoTransform::Flipped180 => (x, crop_h - 1 - y),
                    VideoTransform::Flipped270 => (y, x),
                };
                let dst_off = (dy * out_w_usize + dx) * 4;
                pixels[dst_off..dst_off + 4].copy_from_slice(&px);
            }
        }
    }

    Some(CapturedFrame {
        width,
        height,
        origin: (0, 0),
        order,
        pixels: pixels.into(),
        move_rects: Vec::new(),
        dirty_rects: Vec::new(),
        jpeg_tiles: JpegTiles::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthConfig, NoopInputInjector, RfbServer, ServerConfig, StaticApprover};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn revocation_closes_listener_and_unfinished_handshake()
    -> Result<(), Box<dyn std::error::Error>> {
        let cancel = CancellationToken::new();
        let (control, _receiver) = pw::channel::channel();
        let size = spa::utils::Rectangle {
            width: 1,
            height: 1,
        };
        let frame = pack(VideoFormat::RGBA, size, 4, &[1, 2, 3, 255], vec![]);
        let capture = Capture {
            cancel: cancel.clone(),
            monitor: MonitorInfo {
                id: 42,
                name: "test".into(),
                x: 0,
                y: 0,
                width: 1,
                height: 1,
                primary: true,
            },
            order: OutputPixelOrder::Rgba8,
            latest: Arc::new(Mutex::new(frame)),
            control: Control(control),
            differ: TileDiffer::new(),
        };
        let config = ServerConfig {
            bind_addr: "127.0.0.1:0".into(),
            auth: AuthConfig {
                allow_none: true,
                ..AuthConfig::default()
            },
            rsa_bits: 1024,
            ..ServerConfig::default()
        };
        let mut server = RfbServer::start_with_backends(
            config,
            Box::new(capture),
            Box::new(NoopInputInjector),
            Arc::new(StaticApprover::allow()),
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut peer = tokio::net::TcpStream::connect(server.local_addr).await?;
            let mut banner = [0; 12];
            peer.read_exact(&mut banner).await?;
            assert_eq!(&banner, b"RFB 003.008\n");
            cancel.cancel();
            (&mut server.task).await?;
            assert_eq!(peer.read(&mut banner).await?, 0);
            assert!(
                tokio::net::TcpStream::connect(server.local_addr)
                    .await
                    .is_err()
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await?
    }

    #[test]
    fn strips_padding_and_reverses_negative_stride() -> Result<(), &'static str> {
        let size = spa::utils::Rectangle {
            width: 1,
            height: 2,
        };
        let src = [1, 2, 3, 255, 0, 0, 0, 0, 4, 5, 6, 255];
        let frame = pack(VideoFormat::BGRx, size, -8, &src, vec![]).ok_or("valid rows")?;
        assert_eq!(frame.order, OutputPixelOrder::Bgra8);
        assert_eq!(*frame.pixels, [4, 5, 6, 255, 1, 2, 3, 255]);
        let rgb = pack(VideoFormat::RGB, size, 8, &src, vec![]).ok_or("valid RGB24")?;
        assert_eq!(rgb.order, OutputPixelOrder::Rgba8);
        assert_eq!(*rgb.pixels, [1, 2, 3, 255, 4, 5, 6, 255]);
        assert!(pack(VideoFormat::RGBx, size, 8, &src[..11], vec![]).is_none());
        assert!(pack(VideoFormat::RGBx, size, 3, &src, vec![]).is_none());
        assert!(pack(VideoFormat::NV12, size, 4, &src, vec![]).is_none());
        Ok(())
    }
}
