//! Queues between the UI and a session that never lose an important message.
//!
//! A full bounded channel would drop key releases, clipboard text or parts of a file. These
//! queues have no limit for such messages. Only messages that are soon followed by a newer one
//! (pointer moves, frame notifications) are dropped while too many others are waiting.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;

/// Number of waiting messages from which on [`QueueSender::send_lossy`] drops new ones.
pub const LOSSY_LIMIT: usize = 128;

/// The other end of the queue is gone, so the message was not delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the queue is closed")]
pub struct QueueClosed;

/// Sending half of a queue.
#[derive(Debug)]
pub struct QueueSender<T> {
    tx: mpsc::UnboundedSender<T>,
    waiting: Arc<AtomicUsize>,
}

impl<T> Clone for QueueSender<T> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            waiting: Arc::clone(&self.waiting),
        }
    }
}

/// Receiving half of a queue.
#[derive(Debug)]
pub struct QueueReceiver<T> {
    rx: mpsc::UnboundedReceiver<T>,
    waiting: Arc<AtomicUsize>,
}

/// Creates an empty queue.
#[must_use]
pub fn queue<T>() -> (QueueSender<T>, QueueReceiver<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let waiting = Arc::new(AtomicUsize::new(0));
    (
        QueueSender {
            tx,
            waiting: Arc::clone(&waiting),
        },
        QueueReceiver { rx, waiting },
    )
}

impl<T> QueueSender<T> {
    /// Queues `message`. Fails only if the receiver is gone.
    pub fn send(&self, message: T) -> Result<(), QueueClosed> {
        // Counted first, so that the receiver can never count below zero.
        self.waiting.fetch_add(1, Ordering::Relaxed);
        self.tx.send(message).map_err(|_| QueueClosed)
    }

    /// Queues `message` unless [`LOSSY_LIMIT`] messages are already waiting. Only for messages
    /// that a later one replaces.
    pub fn send_lossy(&self, message: T) {
        if self.waiting() < LOSSY_LIMIT {
            let _ = self.send(message);
        }
    }

    /// Number of messages that were not received yet.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Relaxed)
    }

    /// Whether the receiver is gone.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

impl<T> QueueReceiver<T> {
    /// Waits for the next message. Returns `None` once all senders are gone.
    pub async fn recv(&mut self) -> Option<T> {
        let message = self.rx.recv().await?;
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        Some(message)
    }

    /// Returns the next message if one is waiting.
    pub fn try_recv(&mut self) -> Result<T, TryRecvError> {
        let message = self.rx.try_recv()?;
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lossy_messages_are_dropped_when_many_are_waiting() {
        let (tx, mut rx) = queue();
        for n in 0..LOSSY_LIMIT * 2 {
            tx.send_lossy(n);
        }
        assert_eq!(tx.waiting(), LOSSY_LIMIT);
        assert_eq!(tx.send(9999), Ok(()));
        for n in 0..LOSSY_LIMIT {
            assert_eq!(rx.try_recv(), Ok(n));
        }
        assert_eq!(rx.try_recv(), Ok(9999));
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        tx.send_lossy(1);
        assert_eq!(rx.try_recv(), Ok(1));

        drop(rx);
        assert!(tx.is_closed());
        assert_eq!(tx.send(1), Err(QueueClosed));
    }
}
