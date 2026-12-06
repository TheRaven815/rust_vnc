//! Dedicated CPU decoder thread pipeline (`P3.3.2`).
//!
//! Decouples heavy `Tight`/`ZRLE`/`Zlib`/`JPEG` CPU decompression from the async Tokio
//! network loop and the 60fps `wgpu`/`egui` UI render thread via a bounded channel
//! (providing automatic backpressure) and double-buffered [`crate::SharedFramebuffer`] publishes.

use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};

use rfb_core::{ColourMapEntry, PixelFormat, RectHeader, RfbError};
use rfb_decode::Dispatcher;
use rfb_framebuffer::FullFramePixelBuffer;
use tokio::sync::mpsc;

use crate::session::{SessionEvent, SharedFramebuffer};

/// Bounded capacity of queued frame/control jobs between network I/O and the CPU decoder thread.
/// Because each `FramebufferUpdate` is batched into a single [`DecodeJob::FrameBatch`], 16 slots
/// allow multi-frame pipelining without stalling 500+ tile Tight updates on backpressure.
const PIPELINE_CHANNEL_CAPACITY: usize = 16;

/// Commands sent in strict FIFO order from the async network task to the CPU decoder thread.
#[derive(Debug)]
pub(crate) enum DecodeJob {
    /// Decode a full frame batch of framed rectangles into the worker's `FullFramePixelBuffer`,
    /// publish the accumulated dirty region once, and notify the UI.
    FrameBatch { rects: Vec<(RectHeader, Vec<u8>)> },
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
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Result<Self, RfbError> {
        let (tx, rx) = std_mpsc::sync_channel::<DecodeJob>(PIPELINE_CHANNEL_CAPACITY);
        let fatal_error = Arc::new(Mutex::new(None));
        let err_slot = Arc::clone(&fatal_error);

        let handle = thread::Builder::new()
            .name("rfb-decoder".to_owned())
            .spawn(move || {
                run_decoder_worker(&rx, local_fb, &shared_fb, &event_tx, &err_slot);
            })
            .map_err(|err| {
                RfbError::ProtocolViolation(format!("failed to spawn rfb-decoder thread: {err}"))
            })?;

        Ok(Self {
            tx: Some(tx),
            fatal_error,
            handle: Some(handle),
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
    event_tx: &mpsc::Sender<SessionEvent>,
    fatal_error: &Mutex<Option<RfbError>>,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() else {
        if let Ok(mut slot) = fatal_error.lock() {
            *slot = Some(RfbError::ProtocolViolation(
                "failed to build decoder local executor".to_owned(),
            ));
        }
        return;
    };

    let mut dispatcher = Dispatcher::new();

    while let Ok(job) = rx.recv() {
        let step_res: Result<(), RfbError> = match job {
            DecodeJob::FrameBatch { rects } => {
                let decoded_rects = rects.len();
                let res = rt.block_on(async {
                    for (header, payload) in rects {
                        let mut reader = payload.as_slice();
                        dispatcher
                            .dispatch(header, &mut reader, &mut local_fb)
                            .await?;
                    }
                    Ok::<(), RfbError>(())
                });
                if res.is_ok() {
                    let dirty = local_fb.take_dirty_region();
                    if !dirty.is_empty() {
                        shared_fb.publish_dirty(&local_fb, &dirty);
                        let _ = event_tx.try_send(SessionEvent::FrameUpdated {
                            rect_count: decoded_rects,
                        });
                    }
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
