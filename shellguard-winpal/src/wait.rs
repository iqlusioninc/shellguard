//! Events, timers and a wait for any one of several handles.

use crate::{
    check,
    fs::{Private, wide},
};
use std::{
    ffi::OsStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        Threading::{
            CREATE_WAITABLE_TIMER_MANUAL_RESET, CreateEventW, CreateWaitableTimerExW,
            EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, SetWaitableTimer, TIMER_ALL_ACCESS,
            WaitForMultipleObjects,
        },
        WindowsProgramming::{QueryInterruptTime, QueryUnbiasedInterruptTime},
    },
};

/// The system waits on at most this many handles at once.
pub const MAX_HANDLES: usize = 64;

/// A shared handle that can be waited on but not otherwise used.
#[derive(Clone)]
pub struct Waitable(Arc<OwnedHandle>);

impl Waitable {
    /// # Safety
    /// A non-null `handle` must be waitable and owned by the caller.
    pub(crate) unsafe fn adopt(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the caller transfers ownership.
        Ok(Self(Arc::new(unsafe {
            OwnedHandle::from_raw_handle(handle)
        })))
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    pub fn is_signaled(&self) -> io::Result<bool> {
        Ok(any(&[self], Some(Duration::ZERO))?.is_some())
    }
}

/// Return the index of the first signaled handle, or `None` on timeout.
/// A timeout counts only time while the machine is awake.
pub fn any(handles: &[&Waitable], timeout: Option<Duration>) -> io::Result<Option<usize>> {
    if handles.is_empty() || handles.len() > MAX_HANDLES {
        return Err(io::Error::other("unsupported number of wait handles"));
    }
    let raw: Vec<_> = handles.iter().map(|h| h.raw()).collect();
    let end = timeout.and_then(|t| Instant::now().checked_add(t));
    loop {
        let left = end.map_or(INFINITE, |end| {
            let left = end.saturating_duration_since(Instant::now());
            // Round up, or a short remainder would spin.
            left.as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(INFINITE - 1)) as u32
        });
        // SAFETY: every handle stays open while its Waitable is borrowed.
        let result = unsafe { WaitForMultipleObjects(raw.len() as u32, raw.as_ptr(), 0, left) };
        match result {
            WAIT_FAILED => return Err(io::Error::last_os_error()),
            WAIT_TIMEOUT if end.is_some_and(|end| Instant::now() >= end) => return Ok(None),
            WAIT_TIMEOUT => {}
            n => {
                // An abandoned mutex cannot occur, since we never wait on one.
                return Ok(Some((n - WAIT_OBJECT_0) as usize));
            }
        }
    }
}

/// A flag that stays set. Any number of threads can wait for it.
#[derive(Clone)]
pub struct Event(Waitable);

fn global(name: &str) -> io::Result<Vec<u16>> {
    wide(OsStr::new(&format!("Global\\{name}")))
}

impl Event {
    pub fn new() -> io::Result<Self> {
        // SAFETY: null attributes and a null name are valid. The result is
        // a new handle that we alone own.
        unsafe { Waitable::adopt(CreateEventW(ptr::null(), 1, 0, ptr::null())) }.map(Self)
    }

    /// Create a named event that only this account and SYSTEM can open.
    /// Fail if the name is taken, since its creator would control access.
    pub fn named(name: &str) -> io::Result<Self> {
        let (private, name) = (Private::new("")?, global(name)?);
        let attributes = private.attributes();
        // SAFETY: the name is NUL-terminated and the attributes outlive the
        // call. The result is a handle that we alone own.
        let (event, error) = unsafe {
            let handle = CreateEventW(&attributes, 1, 0, name.as_ptr());
            let error = io::Error::last_os_error();
            (Waitable::adopt(handle)?, error)
        };
        if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
        Ok(Self(event))
    }

    /// Set an event created by another process of the same account.
    pub fn set_named(name: &str) -> io::Result<()> {
        let name = global(name)?;
        // SAFETY: the name is NUL-terminated and the result is a new handle.
        let event = unsafe { Waitable::adopt(OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr())) }?;
        // SAFETY: the handle is open with the required access.
        check(unsafe { SetEvent(event.raw()) })
    }

    pub fn set(&self) {
        // SAFETY: we own this event with full access, so this cannot fail.
        unsafe { SetEvent(self.0.raw()) };
    }

    pub fn is_set(&self) -> io::Result<bool> {
        self.0.is_signaled()
    }

    pub fn waitable(&self) -> &Waitable {
        &self.0
    }
}

/// Time since boot, including sleep and hibernation. Never goes back.
pub fn now() -> Duration {
    let mut ticks = 0;
    // SAFETY: the output is writable.
    unsafe { QueryInterruptTime(&mut ticks) };
    Duration::from_nanos(ticks.saturating_mul(100))
}

/// Time that the system has been awake. `Instant` also counts sleep here.
pub fn awake() -> Duration {
    let mut ticks = 0;
    // SAFETY: the output is writable. The call fails only for a null one.
    unsafe { QueryUnbiasedInterruptTime(&mut ticks) };
    Duration::from_nanos(ticks.saturating_mul(100))
}

/// Signaled once after `left`, counting time asleep.
///
/// This follows the wall clock, the only timer that expires on resume. The
/// caller should also pass `left` as the timeout of its wait, which covers
/// a clock set backwards, and must check [`now`] after every wake.
pub fn alarm(left: Duration) -> io::Result<Waitable> {
    const UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
    let due = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .saturating_add(Duration::from_secs(UNIX_EPOCH_SECONDS))
        .saturating_add(left);
    let due = i64::try_from(due.as_nanos().div_ceil(100)).unwrap_or(i64::MAX);
    // SAFETY: null attributes and a null name are valid. The result is a
    // new handle that we alone own.
    let timer = unsafe {
        Waitable::adopt(CreateWaitableTimerExW(
            ptr::null(),
            ptr::null(),
            CREATE_WAITABLE_TIMER_MANUAL_RESET,
            TIMER_ALL_ACCESS,
        ))
    }?;
    // SAFETY: the handle and `due` are valid. No completion routine is used.
    check(unsafe { SetWaitableTimer(timer.raw(), &due, 0, None, ptr::null(), 0) })?;
    Ok(timer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_report_events_alarms_and_timeouts() -> io::Result<()> {
        let (a, b) = (Event::new()?, Event::new()?);
        let both = [a.waitable(), b.waitable()];
        assert_eq!(any(&both, Some(Duration::from_millis(5)))?, None);
        b.set();
        assert!(!a.is_set()? && b.is_set()?);
        assert_eq!(any(&both, None)?, Some(1));

        let (start, start_awake) = (now(), awake());
        let timer = alarm(Duration::from_millis(30))?;
        assert_eq!(any(&[&timer], Some(Duration::from_secs(5)))?, Some(0));
        assert!(now() - start >= Duration::from_millis(15));
        assert!(awake() - start_awake >= Duration::from_millis(15));
        Ok(())
    }

    #[test]
    fn a_named_event_has_one_creator() -> io::Result<()> {
        let name = format!("shellguard-test-{}", std::process::id());
        assert!(Event::set_named(&name).is_err());
        let event = Event::named(&name)?;
        assert!(Event::named(&name).is_err());
        assert!(!event.is_set()?);
        Event::set_named(&name)?;
        assert!(event.is_set()?);
        Ok(())
    }
}
