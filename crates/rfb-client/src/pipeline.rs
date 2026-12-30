//! Dedicated CPU decoder thread pipeline.
//!
//! Decouples heavy `Tight`/`ZRLE`/`Zlib`/`JPEG` CPU decompression from the async Tokio
//! network loop and the 60fps `wgpu`/`egui` UI render thread via a bounded channel
//! (providing automatic backpressure) and double-buffered [`crate::SharedFramebuffer`] publishes.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rfb_core::{ColourMapEntry, PixelFormat, RectHeader, RfbError};
use rfb_decode::{Dispatcher, OpenVideoDecoder};
use rfb_framebuffer::FullFramePixelBuffer;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::queue::QueueSender;
use crate::session::{SessionEvent, SharedFramebuffer};

/// Bounded capacity of queued frame/control jobs between network I/O and the CPU decoder thread.
/// What limits memory is [`MAX_QUEUED_KIB`]; this only has to be enough for many small updates.
const PIPELINE_CHANNEL_CAPACITY: usize = 64;

/// Received rectangles that may wait for the decoder. A single larger one is still accepted.
const MAX_QUEUED_KIB: u32 = 32 * 1024;

/// Unfinished updates are shown this often, so that a large one on a slow connection appears
/// step by step.
const PARTIAL_PUBLISH_INTERVAL: Duration = Duration::from_millis(100);

/// Commands sent in strict FIFO order from the async network task to the CPU decoder thread.
#[derive(Debug)]
pub(crate) enum DecodeJob {
    /// Decode some rectangles of an update into the worker's `FullFramePixelBuffer`. The `last`
    /// ones publish the accumulated dirty region and notify the UI.
    FrameBatch {
        rects: Vec<(RectHeader, Vec<u8>)>,
        last: bool,
        /// Share of the queue's memory, given back once decoded.
        memory: OwnedSemaphorePermit,
    },
    /// Resize the worker's `FullFramePixelBuffer` (for `DesktopSize` / `ExtendedDesktopSize`).
    Resize { width: u16, height: u16 },
    /// Update the active wire `PixelFormat` (after `SetPixelFormat`).
    SetPixelFormat(PixelFormat),
    /// Update indexed colour palette entries (`SetColourMapEntries`).
    UpdateColourMap {
        first_colour: u16,
        colours: Vec<ColourMapEntry>,
    },
}

/// Handle to the dedicated `rfb-decoder` OS thread.
pub(crate) struct DecoderPipeline {
    tx: Option<std_mpsc::SyncSender<DecodeJob>>,
    fatal_error: Arc<Mutex<Option<RfbError>>>,
    handle: Option<JoinHandle<()>>,
    /// Set when H.264 cannot be decoded and the server has to use something else.
    video_failed: Arc<AtomicBool>,
    /// Free memory for queued rectangles in KiB.
    memory: Arc<Semaphore>,
}

impl std::fmt::Debug for DecoderPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecoderPipeline")
            .field("running", &self.tx.is_some())
            .finish_non_exhaustive()
    }
}

impl DecoderPipeline {
    /// Spawns the dedicated `"rfb-decoder"` OS thread owning `local_fb` and `Dispatcher`.
    pub(crate) fn spawn(
        local_fb: FullFramePixelBuffer,
        shared_fb: Arc<SharedFramebuffer>,
        event_tx: QueueSender<SessionEvent>,
        video: Option<OpenVideoDecoder>,
    ) -> Result<Self, RfbError> {
        let (tx, rx) = std_mpsc::sync_channel::<DecodeJob>(PIPELINE_CHANNEL_CAPACITY);
        let fatal_error = Arc::new(Mutex::new(None));
        let err_slot = Arc::clone(&fatal_error);
        let video_failed = Arc::new(AtomicBool::new(false));
        let video_flag = Arc::clone(&video_failed);

        let handle = thread::Builder::new()
            .name("rfb-decoder".to_owned())
            .spawn(move || {
                let dispatcher = Dispatcher::new().with_video(video);
                run_decoder_worker(
                    &rx,
                    local_fb,
                    &shared_fb,
                    &event_tx,
                    &err_slot,
                    (dispatcher, &video_flag),
                );
            })
            .map_err(|err| {
                RfbError::ProtocolViolation(format!("failed to spawn rfb-decoder thread: {err}"))
            })?;

        Ok(Self {
            tx: Some(tx),
            fatal_error,
            handle: Some(handle),
            video_failed,
            memory: Arc::new(Semaphore::new(MAX_QUEUED_KIB as usize)),
        })
    }

    /// Queues some rectangles of an update, waiting while too much data is queued already.
    /// `last` tells that the picture is complete with these.
    pub(crate) async fn send_rects(
        &self,
        rects: Vec<(RectHeader, Vec<u8>)>,
        last: bool,
    ) -> Result<(), RfbError> {
        let bytes: usize = rects.iter().map(|(_, payload)| payload.len()).sum();
        let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(MAX_QUEUED_KIB);
        let memory = Arc::clone(&self.memory)
            .acquire_many_owned(kib.min(MAX_QUEUED_KIB))
            .await
            .map_err(|_| {
                RfbError::ProtocolViolation("decoder pipeline already shut down".to_owned())
            })?;
        self.send(DecodeJob::FrameBatch {
            rects,
            last,
            memory,
        })
    }

    /// Sends a [`DecodeJob`] to the worker thread without blocking Tokio's executor when possible,
    /// falling back to `block_in_place` if the bounded channel exerts backpressure.
    pub(crate) fn send(&self, job: DecodeJob) -> Result<(), RfbError> {
        self.check_error()?;
        let Some(tx) = &self.tx else {
            return Err(RfbError::ProtocolViolation(
                "decoder pipeline already shut down".to_owned(),
            ));
        };
        match tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(std_mpsc::TrySendError::Full(job)) => tokio::task::block_in_place(|| tx.send(job))
                .map_err(|_| {
                    self.take_error().unwrap_or_else(|| {
                        RfbError::ProtocolViolation("rfb-decoder thread exited unexpectedly".into())
                    })
                }),
            Err(std_mpsc::TrySendError::Disconnected(_)) => {
                Err(self.take_error().unwrap_or_else(|| {
                    RfbError::ProtocolViolation("rfb-decoder thread exited unexpectedly".into())
                }))
            }
        }
    }

    /// Checks whether the worker thread encountered a fatal decoding error.
    pub(crate) fn check_error(&self) -> Result<(), RfbError> {
        if let Some(err) = self.take_error() {
            return Err(err);
        }
        Ok(())
    }

    /// Whether decoding H.264 failed since the last call.
    pub(crate) fn take_video_failure(&self) -> bool {
        self.video_failed.swap(false, Ordering::Relaxed)
    }

    fn take_error(&self) -> Option<RfbError> {
        self.fatal_error.lock().ok().and_then(|mut g| g.take())
    }
}

impl Drop for DecoderPipeline {
    fn drop(&mut self) {
        // Drop sender first so the worker thread breaks out of `rx.recv()`.
        self.tx = None;
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run_decoder_worker(
    rx: &std_mpsc::Receiver<DecodeJob>,
    mut local_fb: FullFramePixelBuffer,
    shared_fb: &SharedFramebuffer,
    event_tx: &QueueSender<SessionEvent>,
    fatal_error: &Mutex<Option<RfbError>>,
    (mut dispatcher, video_failed): (Dispatcher, &AtomicBool),
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() else {
        if let Ok(mut slot) = fatal_error.lock() {
            *slot = Some(RfbError::ProtocolViolation(
                "failed to build decoder local executor".to_owned(),
            ));
        }
        return;
    };

    let mut video_works = true;
    let mut decoded_rects = 0;
    let mut last_publish = Instant::now();

    while let Ok(job) = rx.recv() {
        let step_res: Result<(), RfbError> = match job {
            DecodeJob::FrameBatch {
                rects,
                last,
                memory,
            } => {
                decoded_rects += rects.len();
                let res = rt.block_on(async {
                    for (header, payload) in rects {
                        let mut reader = payload.as_slice();
                        dispatcher
                            .dispatch(header, &mut reader, &mut local_fb)
                            .await?;
                    }
                    Ok::<(), RfbError>(())
                });
                drop(memory);
                if video_works && let Some(reason) = dispatcher.video_failure() {
                    tracing::warn!(target: "RfbDecoder", reason, "Going on without H.264");
                    video_works = false;
                    video_failed.store(true, Ordering::Relaxed);
                }
                if res.is_ok() && (last || last_publish.elapsed() >= PARTIAL_PUBLISH_INTERVAL) {
                    let dirty = local_fb.take_dirty_region();
                    if !dirty.is_empty() {
                        shared_fb.publish_dirty(&local_fb, &dirty);
                        event_tx.send_lossy(SessionEvent::FrameUpdated {
                            rect_count: decoded_rects,
                        });
                    }
                    decoded_rects = 0;
                    last_publish = Instant::now();
                }
                res
            }
            DecodeJob::Resize { width, height } => match local_fb.resize(width, height) {
                Ok(()) => {
                    let dirty = local_fb.take_dirty_region();
                    if !dirty.is_empty() {
                        shared_fb.publish_dirty(&local_fb, &dirty);
                    }
                    Ok(())
                }
                Err(err) => Err(err),
            },
            DecodeJob::SetPixelFormat(pf) => {
                local_fb.set_source_format(pf);
                Ok(())
            }
            DecodeJob::UpdateColourMap {
                first_colour,
                colours,
            } => {
                local_fb.update_colour_map(first_colour, &colours);
                Ok(())
            }
        };

        if let Err(err) = step_res {
            tracing::error!(target: "RfbDecoder", %err, "Fatal error in CPU decoder thread");
            if let Ok(mut slot) = fatal_error.lock() {
                *slot = Some(err);
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rfb_core::{Encoding, EncodingId, Rect};
    use rfb_framebuffer::OutputPixelOrder;

    fn raw_rows(y: u16, rows: u16, value: u8) -> (RectHeader, Vec<u8>) {
        let rect = Rect::new(0, y, 256, rows);
        let encoding = EncodingId::Encoding(Encoding::Raw);
        (
            RectHeader { rect, encoding },
            vec![value; rect.pixel_count() * 4],
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn large_updates_are_decoded_in_parts_and_in_order() -> Result<(), RfbError> {
        let pf = PixelFormat::rgba8888();
        let fb = FullFramePixelBuffer::new(256, 256, pf, OutputPixelOrder::Rgba8)?;
        let shared = Arc::new(SharedFramebuffer::new(256, 256, OutputPixelOrder::Rgba8));
        let (event_tx, mut events) = crate::queue::queue();
        let pipeline = DecoderPipeline::spawn(fb, Arc::clone(&shared), event_tx, None)?;
        // More than may be queued at once.
        for value in 0..200u8 {
            for part in 0..4 {
                let rects = vec![raw_rows(part * 64, 64, value)];
                pipeline.send_rects(rects, part == 3).await?;
            }
        }
        let budget = Arc::clone(&pipeline.memory);
        drop(pipeline);
        assert_eq!(budget.available_permits(), MAX_QUEUED_KIB as usize);
        for y in [0, 64, 255] {
            assert_eq!(shared.pixel_at(7, y), Some([199, 199, 199, 255]));
        }
        let mut rects = 0;
        while let Ok(event) = events.try_recv() {
            if let SessionEvent::FrameUpdated { rect_count } = event {
                rects += rect_count;
            }
        }
        assert!(rects > 0);
        Ok(())
    }
}
