//! Fence deferred terminal effects against reuse of a name, slot or driver.
//!
//! Keep one [Instances] for the entire listener lifetime. The host must keep
//! all three types private to that inventory. Counters in another inventory
//! can coincide. They are local state and never authenticate wire input.
//! Admission, scope, path and allowed operations remain host responsibilities.

use core::ops::Range;

/// Allocate once per PTY, including ones born detached. Never recycle a
/// serial, even on failed startup or after the inventory becomes empty.
#[derive(Default)]
pub struct Instances(u64);

impl Instances {
    /// Fail closed on exhaustion.
    pub fn allocate(&mut self) -> Option<Instance> {
        self.0 = self.0.checked_add(1)?;
        Some(Instance {
            serial: self.0,
            generation: 0,
            occupied: false,
        })
    }
}

/// Lives with a single PTY. A verified handover changes neither counter.
pub struct Instance {
    serial: u64,
    generation: u64,
    occupied: bool,
}

/// Evidence of one acquisition. Keep it with the driver and its queue.
/// A stale value cannot operate a replacement, even in the same slot.
/// This stamp may be copied into pending work. The host must separately
/// seal the approved operation and its channel. A stamp grants no access.
#[derive(Clone, Copy)]
pub struct Tenure {
    serial: u64,
    generation: u64,
}

impl Instance {
    /// Check before a fallible resize or admission that must preserve
    /// an existing driver on failure.
    pub fn has_capacity(&self) -> bool {
        self.generation != u64::MAX
    }

    /// Install a freshly authorized driver. Refuse replacement until
    /// the previous driver and its unfinished work have been retired.
    pub fn acquire(&mut self) -> Option<Tenure> {
        if self.occupied {
            return None;
        }
        self.generation = self.generation.checked_add(1)?;
        self.occupied = true;
        Some(Tenure {
            serial: self.serial,
            generation: self.generation,
        })
    }

    /// Retire all work from this acquisition before allowing another.
    pub fn retire(&mut self) {
        self.occupied = false;
    }

    /// Check immediately before a write or disclosure. Supply the driver's
    /// original certificate bounds and the current wall clock in seconds.
    pub fn permits(&self, tenure: &Tenure, validity: &Range<u64>, unix: Option<u64>) -> bool {
        self.occupied
            && self.serial == tenure.serial
            && self.generation == tenure.generation
            && unix.is_some_and(|now| validity.contains(&now))
    }
}

#[cfg(any(test, kani))]
mod proofs;
