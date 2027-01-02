//! A clock that keeps running while the computer sleeps.
//!
//! `std::time::Instant` stands still during sleep on macOS (`CLOCK_UPTIME_RAW`) and on Linux
//! (`CLOCK_MONOTONIC`), so a lifetime measured with it means "time awake". A lifetime of secret
//! material has to end by the time that really passed.

use std::ops::{Add, Sub};
use std::time::Duration;

#[cfg(target_vendor = "apple")]
const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

/// The origin lies this long before boot, so a moment before boot has a value too, as with `Instant`.
const BEFORE_BOOT: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// A moment on a monotonic clock that counts sleep. It means nothing outside this boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BootInstant(Duration);

impl BootInstant {
    /// The current moment.
    ///
    /// # Panics
    ///
    /// If the system refuses the clock. Nothing may then be taken for still valid.
    pub fn now() -> Self {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // Safety: `now` is a valid, writable `timespec` for the whole call.
        let status = unsafe { libc::clock_gettime(CLOCK, &mut now) };
        assert_eq!(status, 0, "the system clock that counts sleep is missing");
        Self(BEFORE_BOOT + Duration::new(now.tv_sec as u64, now.tv_nsec as u32))
    }

    /// The time that passed since `earlier`, or zero if `earlier` is later.
    pub fn duration_since(&self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    /// `self + duration`, or `None` if it cannot be represented.
    pub fn checked_add(&self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }
}

impl Add<Duration> for BootInstant {
    type Output = Self;

    fn add(self, duration: Duration) -> Self {
        Self(self.0 + duration)
    }
}

impl Sub<Duration> for BootInstant {
    type Output = Self;

    fn sub(self, duration: Duration) -> Self {
        Self(self.0 - duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_the_clock_that_goes_on_in_sleep() {
        #[cfg(target_vendor = "apple")]
        assert_eq!(CLOCK, libc::CLOCK_MONOTONIC_RAW); // CLOCK_UPTIME_RAW stands still
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(CLOCK, libc::CLOCK_BOOTTIME); // CLOCK_MONOTONIC stands still
    }

    #[test]
    fn runs_forward_and_measures_like_the_wall() {
        let (start, wall) = (BootInstant::now(), std::time::Instant::now());
        std::thread::sleep(Duration::from_millis(50));
        let (passed, wall) = (BootInstant::now().duration_since(start), wall.elapsed());
        assert!(passed >= Duration::from_millis(50));
        assert!(passed <= wall + Duration::from_millis(50));
        assert_eq!(start.duration_since(BootInstant::now()), Duration::ZERO);
    }

    #[test]
    fn names_a_moment_before_boot() {
        let now = BootInstant::now();
        let month = Duration::from_secs(30 * 24 * 60 * 60);
        assert_eq!(now.duration_since(now - month), month);
    }

    /// `/proc/uptime` is the kernel's own figure for the time since boot, sleep included.
    #[cfg(target_os = "linux")]
    #[test]
    fn is_the_time_since_boot_with_sleep() {
        let text = std::fs::read_to_string("/proc/uptime").unwrap();
        let uptime: f64 = text.split_whitespace().next().unwrap().parse().unwrap();
        let ours = (BootInstant::now().0 - BEFORE_BOOT).as_secs_f64();
        assert!((ours - uptime).abs() < 5.0, "{ours} against {uptime}");
    }

    /// `mach_continuous_time` is the time since boot, sleep included; `Instant` is not.
    #[cfg(target_os = "macos")]
    #[test]
    fn is_the_time_since_boot_with_sleep() {
        #[repr(C)]
        struct Timebase {
            numer: u32,
            denom: u32,
        }
        extern "C" {
            fn mach_continuous_time() -> u64;
            fn mach_timebase_info(info: *mut Timebase) -> i32;
        }
        let mut base = Timebase { numer: 0, denom: 0 };
        // Safety: both calls only read the clock; `base` is valid and writable.
        let ticks = unsafe {
            assert_eq!(mach_timebase_info(&mut base), 0);
            mach_continuous_time()
        };
        let nanos = u128::from(ticks) * u128::from(base.numer) / u128::from(base.denom);
        let ours = (BootInstant::now().0 - BEFORE_BOOT).as_nanos();
        assert!(
            ours.abs_diff(nanos) < 5_000_000_000,
            "{ours} against {nanos}"
        );
    }
}
