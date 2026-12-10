use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A permit stays with its worker until the worker actually exits.
#[derive(Default)]
pub(crate) struct Workers(AtomicUsize);

impl Workers {
    pub(crate) fn acquire(self: &Arc<Self>, limit: usize) -> Option<WorkerPermit> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        Some(WorkerPermit(self.clone()))
    }

    pub(crate) fn wait_zero(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while self.0.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

pub(crate) struct WorkerPermit(Arc<Workers>);

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Default)]
pub(crate) struct FrameQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl FrameQueue {
    pub(crate) fn push(&mut self, frame: Vec<u8>) -> bool {
        if self.frames.len() >= 512 || frame.len() > (2 << 20) - self.bytes {
            return false;
        }
        self.bytes += frame.len();
        self.frames.push_back(frame);
        true
    }

    pub(crate) fn front(&self) -> Option<&Vec<u8>> {
        self.frames.front()
    }
    pub(crate) fn pop_front(&mut self) -> Option<Vec<u8>> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        Some(frame)
    }
    pub(crate) fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_and_frame_limits_release_on_completion() {
        let workers = Arc::new(Workers::default());
        let permit = workers.acquire(1).unwrap();
        assert!(workers.acquire(1).is_none());
        drop(permit);
        assert!(workers.acquire(1).is_some());
        let mut queue = FrameQueue::default();
        for _ in 0..512 {
            assert!(queue.push(vec![1]));
        }
        assert!(!queue.push(vec![2]));
        queue.pop_front().unwrap();
        assert!(queue.push(vec![2]));
        queue.clear();
        assert!(queue.push(vec![0; 2 << 20]));
        assert!(!queue.push(vec![1]));
    }
}
