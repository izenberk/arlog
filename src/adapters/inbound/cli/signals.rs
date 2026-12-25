use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;

use crate::error::ArlogError;

struct ActiveShutdownSlot {
    stop: Arc<AtomicBool>,
    hits: AtomicUsize,
}

static GLOBAL_HANDLER_INIT: OnceLock<Result<(), String>> = OnceLock::new();
static ACTIVE_SLOT: Mutex<Option<Arc<ActiveShutdownSlot>>> = Mutex::new(None);

/// RAII registration guard binding OS termination signals (`SIGINT`/`SIGTERM` on Unix;
/// `Ctrl-C`/`Ctrl-Break` on Windows) to a cooperative `Arc<AtomicBool>` stop flag.
///
/// - First signal: flips `stop` (`Release`) without touching `io::stderr()` (avoids
///   deadlocking with `main()`'s `stderr.lock()`). Callers emit the shutdown notice to
///   their own `stderr: &mut WErr` upon observing `stop.load(Ordering::Acquire)`.
/// - Second signal: forces immediate termination with exit code `130`.
/// - Dropping the guard clears the active slot so subsequent in-process runs do not conflict.
pub(crate) struct CooperativeShutdown {
    slot: Arc<ActiveShutdownSlot>,
}

impl CooperativeShutdown {
    pub(crate) fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.slot.stop)
    }
}

impl Drop for CooperativeShutdown {
    fn drop(&mut self) {
        let mut guard = ACTIVE_SLOT.lock();
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.slot))
        {
            *guard = None;
        }
    }
}

pub(crate) fn install_cooperative_shutdown() -> Result<CooperativeShutdown, ArlogError> {
    let init_res = GLOBAL_HANDLER_INIT.get_or_init(|| {
        ctrlc::set_handler(|| {
            let active = ACTIVE_SLOT.lock().clone();
            let Some(slot) = active else {
                std::process::exit(130);
            };
            let prev = slot.hits.fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                slot.stop.store(true, Ordering::Release);
            } else {
                std::process::exit(130);
            }
        })
        .map_err(|err| err.to_string())
    });

    if let Err(msg) = init_res {
        return Err(ArlogError::Io {
            context: "register OS termination signal handler",
            source: io::Error::other(msg.clone()),
        });
    }

    let slot = Arc::new(ActiveShutdownSlot {
        stop: Arc::new(AtomicBool::new(false)),
        hits: AtomicUsize::new(0),
    });
    *ACTIVE_SLOT.lock() = Some(Arc::clone(&slot));
    Ok(CooperativeShutdown { slot })
}
