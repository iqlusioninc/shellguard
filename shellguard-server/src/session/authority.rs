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

    /// Current monotonic driver generation on this PTY instance.
    pub fn current_generation(&self) -> u64 {
        self.generation
    }

    /// Atomically replace the occupant only if the caller observed the
    /// exact `expected_generation` and capacity remains. Fails closed
    /// without retiring the current occupant on mismatch or exhaustion.
    pub fn takeover(&mut self, expected_generation: u64) -> Option<Tenure> {
        if self.generation != expected_generation {
            return None;
        }
        let next = self.generation.checked_add(1)?;
        self.generation = next;
        self.occupied = true;
        Some(Tenure {
            serial: self.serial,
            generation: next,
        })
    }
}

#[cfg(test)]
mod takeover_tests {
    use super::*;

    #[test]
    fn takeover_requires_exact_generation_and_fails_closed() {
        let mut instances = Instances::default();
        let mut instance = instances.allocate().unwrap();
        let first = instance.acquire().unwrap();
        assert_eq!(instance.current_generation(), 1);
        assert!(instance.permits(&first, &(0..10), Some(5)));

        // Mismatch leaves the existing occupant live.
        assert!(instance.takeover(0).is_none());
        assert!(instance.takeover(2).is_none());
        assert!(instance.permits(&first, &(0..10), Some(5)));

        // Exact generation retires the old tenure and installs expected + 1.
        let second = instance.takeover(1).unwrap();
        assert_eq!(instance.current_generation(), 2);
        assert!(!instance.permits(&first, &(0..10), Some(5)));
        assert!(instance.permits(&second, &(0..10), Some(5)));

        // Exhaustion fails closed without retiring the occupant.
        let mut exhausted = Instance {
            serial: 9,
            generation: u64::MAX,
            occupied: true,
        };
        let old = Tenure {
            serial: 9,
            generation: u64::MAX,
        };
        assert!(exhausted.takeover(u64::MAX).is_none());
        assert!(exhausted.permits(&old, &(0..10), Some(5)));
    }
}

#[cfg(any(test, kani))]
mod proofs;
