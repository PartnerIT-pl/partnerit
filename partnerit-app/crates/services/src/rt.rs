//! The runtime the services run their tasks on.
//!
//! In the window this is Tauri's runtime: `main` hands its handle in ([`set`]) before anything starts, so every task
//! runs where `tauri::async_runtime` ran it before the services moved here. Without a handle (tests, a program that
//! never calls [`set`]) a runtime of this crate is made on first use, as Tauri makes its own. The functions work from
//! any thread, also from callbacks that have no runtime context (an incident store's listener, a knowledge layer's
//! hook), which a bare `tokio::spawn` would not.

use std::future::Future;
use std::sync::OnceLock;
use tokio::runtime::{Handle, Runtime};
use tokio::task::JoinHandle;

static HANDLE: OnceLock<Handle> = OnceLock::new();
static OWN: OnceLock<Runtime> = OnceLock::new();

/// Runs the services on `handle`. False when a runtime was already chosen (a call came first, or `set` ran twice).
pub fn set(handle: Handle) -> bool {
    HANDLE.set(handle).is_ok()
}

/// The runtime's handle.
pub fn handle() -> &'static Handle {
    HANDLE.get_or_init(|| OWN.get_or_init(|| Runtime::new().expect("the services' runtime could not be made")).handle().clone())
}

/// Spawns a task on the runtime.
pub fn spawn<F>(task: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    handle().spawn(task)
}

/// Runs a blocking function on the runtime's blocking threads.
pub fn spawn_blocking<F, R>(func: F) -> JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    handle().spawn_blocking(func)
}

/// Runs a future to completion. Never from inside the runtime (as with Tauri's `block_on`).
pub fn block_on<F: Future>(task: F) -> F::Output {
    handle().block_on(task)
}
