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

    /// Create a non-wrapping allocator for shared read-only viewers bound
    /// to this PTY instance.
    pub fn viewers(&self) -> Viewers {
        Viewers {
            serial: self.serial,
            next: 0,
        }
    }
}

/// Allocates monotonic, non-wrapping read-only viewer generations scoped
/// to one PTY instance.
pub struct Viewers {
    serial: u64,
    next: u64,
}

impl Viewers {
    /// Acquire one independent viewer slot and tenure. Fails closed on
    /// generation exhaustion.
    pub fn acquire(&mut self) -> Option<(ViewerSlot, ViewerTenure)> {
        let generation = self.next.checked_add(1)?;
        self.next = generation;
        Some((
            ViewerSlot {
                serial: self.serial,
                generation,
                live: true,
            },
            ViewerTenure {
                serial: self.serial,
                generation,
            },
        ))
    }
}

/// Revocable slot held by a single read-only viewer on one PTY instance.
pub struct ViewerSlot {
    serial: u64,
    generation: u64,
    live: bool,
}

impl ViewerSlot {
    /// Permanently revoke this viewer without affecting the driver or siblings.
    pub fn retire(&mut self) {
        self.live = false;
    }

    /// Check immediately before disclosing a screen frame or signal to this viewer.
    pub fn permits(&self, tenure: &ViewerTenure, validity: &Range<u64>, unix: Option<u64>) -> bool {
        self.live
            && self.serial == tenure.serial
            && self.generation == tenure.generation
            && unix.is_some_and(|now| validity.contains(&now))
    }
}

/// Evidence of one read-only viewer acquisition. Distinct from [`Tenure`]
/// so a viewer stamp can never be passed to a driver handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ViewerTenure {
    serial: u64,
    generation: u64,
}

#[cfg(test)]
mod viewer_tests {
    use super::*;

    #[test]
    fn viewer_slots_are_isolated_non_wrapping_and_revocable() {
        let mut instances = Instances::default();
        let mut first_instance = instances.allocate().unwrap();
        let driver = first_instance.acquire().unwrap();
        let mut viewers = first_instance.viewers();

        let (mut v1, t1) = viewers.acquire().unwrap();
        let (v2, t2) = viewers.acquire().unwrap();
        assert_ne!(t1, t2);
        assert!(v1.permits(&t1, &(10..20), Some(10)));
        assert!(!v1.permits(&t1, &(10..20), Some(20)));
        assert!(!v1.permits(&t1, &(10..20), None));
        assert!(!v1.permits(&t2, &(10..20), Some(10)));

        v1.retire();
        assert!(!v1.permits(&t1, &(10..20), Some(10)));
        assert!(v2.permits(&t2, &(10..20), Some(10)));
        assert!(first_instance.permits(&driver, &(10..20), Some(10)));

        let second_instance = instances.allocate().unwrap();
        let mut second_viewers = second_instance.viewers();
        let (r1, rt1) = second_viewers.acquire().unwrap();
        assert_ne!(rt1, t1);
        assert!(!r1.permits(&t1, &(10..20), Some(10)));
        assert!(r1.permits(&rt1, &(10..20), Some(10)));

        let mut exhausted = Viewers {
            serial: 1,
            next: u64::MAX,
        };
        assert!(exhausted.acquire().is_none());
    }
}

#[cfg(any(test, kani))]
mod proofs;
