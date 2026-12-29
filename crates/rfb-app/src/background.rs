//! Threads for work that may wait (database, password store, clipboard), so that the window
//! thread never does.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

type Job<S> = Box<dyn FnOnce(&mut S) + Send>;

/// A thread that owns `S` and runs jobs on it in the order in which they were given.
pub struct Worker<S> {
    name: &'static str,
    jobs: Option<Sender<Job<S>>>,
    finished: Receiver<()>,
}

impl<S: 'static> Worker<S> {
    /// Starts the thread. `init` runs on it, for values that are slow to create.
    pub fn start(
        name: &'static str,
        init: impl FnOnce() -> S + Send + 'static,
    ) -> std::io::Result<Self> {
        let (jobs, queue) = channel::<Job<S>>();
        let (done, finished) = channel();
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let mut state = init();
                for job in queue {
                    // One failed job must not silently end all later ones.
                    if catch_unwind(AssertUnwindSafe(|| job(&mut state))).is_err() {
                        tracing::error!(target: "Background", worker = name, "A background job panicked");
                    }
                }
                drop(state);
                let _ = done.send(());
            })?;
        Ok(Self {
            name,
            jobs: Some(jobs),
            finished,
        })
    }

    /// Queues `job`. It is dropped if the worker has been finished.
    pub fn run(&self, job: impl FnOnce(&mut S) + Send + 'static) {
        if let Some(jobs) = &self.jobs {
            let _ = jobs.send(Box::new(job));
        }
    }

    /// Takes no more jobs and waits up to `limit` until the queued ones are done.
    pub fn finish(&mut self, limit: Duration) {
        if self.jobs.take().is_some() && self.finished.recv_timeout(limit).is_err() {
            tracing::warn!(target: "Background", worker = self.name, "Background jobs were still running at exit");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_run_in_order_and_are_done_after_finish() -> std::io::Result<()> {
        let (tx, rx) = channel();
        let mut worker = Worker::start("test-worker", || 0_u32)?;
        for step in 1..=3 {
            let tx = tx.clone();
            worker.run(move |total| {
                *total += step;
                let _ = tx.send(*total);
            });
        }
        worker.run(|_| panic!("expected by the test"));
        let after_panic = tx.clone();
        worker.run(move |total| {
            let _ = after_panic.send(*total);
        });
        worker.finish(Duration::from_secs(10));
        worker.run(move |_| {
            let _ = tx.send(99);
        });
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), [1, 3, 6, 6]);
        Ok(())
    }

    #[test]
    fn finish_does_not_wait_for_ever() -> std::io::Result<()> {
        let (release, blocked) = channel::<()>();
        let mut worker = Worker::start("test-worker", || ())?;
        worker.run(move |()| {
            let _ = blocked.recv();
        });
        worker.finish(Duration::from_millis(20));
        drop(release);
        Ok(())
    }
}
