//! Data on its way to a viewer, written independently of reading what the viewer sends.

use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rfb_core::{RfbError, ServerMessage};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

enum Packet {
    /// A framebuffer update. Only one is queued at a time.
    Update(Vec<u8>),
    /// Anything else, such as clipboard text or a file.
    Message(Vec<u8>),
}

#[derive(Debug, Default)]
struct Progress {
    update_queued: AtomicBool,
    message_bytes: AtomicUsize,
    written: Notify,
    /// Buffer of the last update, for the next one.
    spare: Mutex<Vec<u8>>,
}

/// Queues data for a viewer. Dropping it ends the connection after everything was written.
#[derive(Debug)]
pub(super) struct Outbox {
    packets: mpsc::UnboundedSender<Packet>,
    progress: Arc<Progress>,
}

/// Creates the queue and the future that writes it to `writer`.
pub(super) fn channel(
    mut writer: impl AsyncWrite + Unpin + Send,
) -> (Outbox, impl Future<Output = io::Result<()>> + Send) {
    let (packets, mut queue) = mpsc::unbounded_channel();
    let progress = Arc::new(Progress::default());
    let outbox = Outbox {
        packets,
        progress: Arc::clone(&progress),
    };
    let write = async move {
        while let Some(packet) = queue.recv().await {
            let (Packet::Update(data) | Packet::Message(data)) = &packet;
            writer.write_all(data).await?;
            if queue.is_empty() {
                writer.flush().await?;
            }
            match packet {
                Packet::Update(data) => {
                    if let Ok(mut spare) = progress.spare.lock() {
                        *spare = data;
                    }
                    progress.update_queued.store(false, Ordering::Relaxed);
                }
                Packet::Message(data) => {
                    progress
                        .message_bytes
                        .fetch_sub(data.len(), Ordering::Relaxed);
                }
            }
            progress.written.notify_one();
        }
        writer.shutdown().await
    };
    (outbox, write)
}

impl Outbox {
    /// Queues a message other than a framebuffer update.
    pub(super) fn send(&self, message: &ServerMessage) -> Result<(), RfbError> {
        let mut data = Vec::new();
        message.encode(&mut data)?;
        self.send_bytes(data);
        Ok(())
    }

    /// Queues encoded messages other than framebuffer updates with pixels.
    pub(super) fn send_bytes(&self, data: Vec<u8>) {
        self.progress
            .message_bytes
            .fetch_add(data.len(), Ordering::Relaxed);
        // Fails only after the connection broke, which ends the session anyway.
        let _ = self.packets.send(Packet::Message(data));
    }

    pub(super) fn send_update(&self, data: Vec<u8>) {
        self.progress.update_queued.store(true, Ordering::Relaxed);
        let _ = self.packets.send(Packet::Update(data));
    }

    /// Whether an update is still being written.
    pub(super) fn has_update(&self) -> bool {
        self.progress.update_queued.load(Ordering::Relaxed)
    }

    /// Number of queued bytes that are not part of an update.
    pub(super) fn message_bytes(&self) -> usize {
        self.progress.message_bytes.load(Ordering::Relaxed)
    }

    /// Waits until something was written since the last call.
    pub(super) async fn written(&self) {
        self.progress.written.notified().await;
    }

    /// An empty buffer for the next update.
    pub(super) fn update_buffer(&self) -> Vec<u8> {
        let mut data = self
            .progress
            .spare
            .lock()
            .map(|mut spare| std::mem::take(&mut *spare))
            .unwrap_or_default();
        data.clear();
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn everything_queued_is_written_before_the_stream_ends() -> io::Result<()> {
        let (local, mut peer) = tokio::io::duplex(8);
        let (outbox, write) = channel(local);
        outbox.send_update(vec![1; 100]);
        outbox.send_bytes(vec![2; 50]);
        assert!(outbox.has_update());
        assert_eq!(outbox.message_bytes(), 50);
        let session = async {
            while outbox.has_update() {
                outbox.written().await;
            }
            assert!(outbox.update_buffer().capacity() >= 100);
            drop(outbox);
        };
        let mut received = Vec::new();
        let (written, (), read) = tokio::join!(write, session, peer.read_to_end(&mut received));
        written?;
        assert_eq!(read?, 150);
        assert_eq!(received, [vec![1; 100], vec![2; 50]].concat());
        Ok(())
    }
}
