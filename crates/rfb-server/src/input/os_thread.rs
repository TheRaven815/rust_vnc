//! One fixed OS thread for the Win32 calls that share the per-thread input lock.
//!
//! Only the thread that called `BlockInput(TRUE)` can release it, and while it is held Windows
//! drops `SendInput` calls from every other thread. The lock, its release and all remote input
//! therefore run here, whichever thread asks for them.

use std::sync::OnceLock;
use std::sync::mpsc::{Sender, channel, sync_channel};

type Job = Box<dyn FnOnce() + Send>;

/// Runs `job` on the OS input thread and waits for its result.
/// Returns `None` when the thread could not be started.
pub fn run<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    static JOBS: OnceLock<Option<Sender<Job>>> = OnceLock::new();
    let jobs = JOBS.get_or_init(|| {
        let (tx, rx) = channel::<Job>();
        std::thread::Builder::new()
            .name("rfb-os-input".to_owned())
            .spawn(move || {
                for job in rx {
                    job();
                }
            })
            .map_err(|err| tracing::error!(target: "RfbServer", %err, "Cannot start the OS input thread"))
            .ok()
            .map(|_| tx)
    });
    let (reply, result) = sync_channel(1);
    let job = move || {
        let _ = reply.send(job());
    };
    jobs.as_ref()?.send(Box::new(job)).ok()?;
    result.recv().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_caller_shares_one_thread() {
        let id = || run(|| std::thread::current().id());
        let first = id();
        assert!(first.is_some());
        assert_ne!(first, Some(std::thread::current().id()));
        let others: Vec<_> = (0..8).map(|_| std::thread::spawn(id)).collect();
        for other in others {
            assert_eq!(other.join().ok().flatten(), first);
        }
    }
}
