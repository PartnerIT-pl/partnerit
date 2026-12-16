//! The write queue: one turn at a time per database directory, in arrival order, for everything that writes to the
//! databases of one [`crate::Beads`] (the agents' tool `bd` and the person's commands of the window), so a person's
//! change and an agent's change to the same database never run over each other and never wait in an unfair order.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// One async lock per database directory: the write queue across conversations and the window. `tokio`'s mutex is
/// fair, so waiting writers get their turn in arrival order.
#[derive(Default)]
pub struct WriteQueue {
    locks: Mutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>,
}

/// The turn did not come within the wait.
#[derive(Debug)]
pub struct Busy;

impl WriteQueue {
    /// Waits for the turn on `dir`; the returned guard holds it.
    pub async fn enter(&self, dir: &Path, wait: Duration) -> Result<OwnedMutexGuard<()>, Busy> {
        let lock = self.locks.lock().unwrap_or_else(|p| p.into_inner()).entry(dir.to_path_buf()).or_default().clone();
        tokio::time::timeout(wait, lock.lock_owned()).await.map_err(|_| Busy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writes_to_one_directory_run_in_arrival_order_and_a_long_wait_is_busy() {
        let q = Arc::new(WriteQueue::default());
        let dir = PathBuf::from("/x/db-a");
        let first = q.enter(&dir, Duration::from_secs(1)).await.ok().unwrap();
        // Another directory does not wait.
        assert!(q.enter(Path::new("/x/db-b"), Duration::from_millis(50)).await.is_ok());
        // The same directory: busy after the bound.
        assert!(q.enter(&dir, Duration::from_millis(50)).await.is_err());
        // Arrival order: waiters get the turn one by one in the order they came.
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..5 {
            let (q, dir, order) = (q.clone(), dir.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                let g = q.enter(&dir, Duration::from_secs(10)).await.ok().unwrap();
                order.lock().unwrap().push(i);
                tokio::time::sleep(Duration::from_millis(5)).await;
                drop(g);
            }));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(first);
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3, 4]);
    }
}
