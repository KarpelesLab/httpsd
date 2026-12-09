//! A cooperative graceful-shutdown signal shared with the running server.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A cloneable handle used to ask a running server to shut down gracefully:
/// stop accepting new connections, let in-flight ones finish (up to a grace
/// period), then return from the `run*` call. Clone it freely — all clones
/// share one flag. Pass it to [`Server::graceful`] and trigger it from your own
/// signal handler / control plane.
///
/// [`Server::graceful`]: crate::Server::graceful
#[derive(Clone, Default)]
pub struct Shutdown {
    flag: Arc<AtomicBool>,
    /// Callbacks fired on [`trigger`](Shutdown::trigger): event-loop runtimes
    /// register one to wake up at once instead of polling the flag.
    #[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
    hooks: Arc<std::sync::Mutex<Hooks>>,
}

/// Registered trigger callbacks, by id.
#[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
#[derive(Default)]
struct Hooks {
    next: u64,
    list: Vec<(u64, Arc<dyn Fn() + Send + Sync>)>,
}

/// Unregisters a [`Shutdown::on_trigger`] callback when dropped.
#[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
pub(crate) struct TriggerHook {
    hooks: Arc<std::sync::Mutex<Hooks>>,
    id: u64,
}

#[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
impl Drop for TriggerHook {
    fn drop(&mut self) {
        let mut hooks = self.hooks.lock().unwrap_or_else(|e| e.into_inner());
        hooks.list.retain(|(id, _)| *id != self.id);
    }
}

#[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
impl Shutdown {
    /// Call `f` (on the triggering thread) whenever the handle is triggered,
    /// until the returned guard is dropped. It should only wake the caller.
    /// Check [`is_triggered`](Shutdown::is_triggered) after registering: a
    /// trigger that happened before is not replayed.
    pub(crate) fn on_trigger(&self, f: impl Fn() + Send + Sync + 'static) -> TriggerHook {
        let mut hooks = self.hooks.lock().unwrap_or_else(|e| e.into_inner());
        let id = hooks.next;
        hooks.next += 1;
        hooks.list.push((id, Arc::new(f)));
        TriggerHook {
            hooks: Arc::clone(&self.hooks),
            id,
        }
    }
}

impl Shutdown {
    /// Create a fresh, untriggered handle.
    pub fn new() -> Shutdown {
        Shutdown::default()
    }
    /// Request graceful shutdown. Idempotent.
    pub fn trigger(&self) {
        self.flag.store(true, Ordering::SeqCst);
        #[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
        {
            // Call outside the lock: a hook may itself touch the handle.
            let hooks: Vec<_> = {
                let hooks = self.hooks.lock().unwrap_or_else(|e| e.into_inner());
                hooks.list.iter().map(|(_, f)| Arc::clone(f)).collect()
            };
            for f in hooks {
                f();
            }
        }
    }
    /// Whether shutdown has been requested.
    pub fn is_triggered(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::Shutdown;

    #[test]
    fn starts_untriggered_and_triggers() {
        let s = Shutdown::new();
        assert!(!s.is_triggered());
        s.trigger();
        assert!(s.is_triggered());
        // Idempotent.
        s.trigger();
        assert!(s.is_triggered());
    }

    #[test]
    fn clones_share_one_flag() {
        let a = Shutdown::new();
        let b = a.clone();
        assert!(!b.is_triggered());
        // Triggering one clone is observed by the other.
        a.trigger();
        assert!(b.is_triggered());
        assert!(a.is_triggered());
    }

    #[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
    #[test]
    fn trigger_hooks_fire_until_dropped() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let s = Shutdown::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let hook = s.clone().on_trigger(move || {
            h.fetch_add(1, Ordering::SeqCst);
        });
        s.trigger();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        drop(hook);
        s.trigger();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
