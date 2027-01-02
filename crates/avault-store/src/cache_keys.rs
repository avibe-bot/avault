//! Per-account cache keys. Share physical pages, never key bytes or key lifetimes.
use super::{LockedKeyPage, MASTER_KEY_BYTES};
use rand::{rngs::OsRng, RngCore};
use std::sync::{Arc, Mutex, Weak};
use zeroize::Zeroize;

// One bit per slot, also on hosts with larger pages.
const SLOTS: usize = u128::BITS as usize;
type Key = [u8; MASTER_KEY_BYTES];

struct Page {
    memory: LockedKeyPage,
    occupied: u128,
}

// Safety: Page owns its allocation exclusively and has no thread-affine
// resources. Only the mutex owner can borrow, generate or wipe a slot.
unsafe impl Send for Page {}

impl Page {
    fn slot(&mut self, index: usize) -> &mut Key {
        // Safety: allocation is at least SLOTS * MASTER_KEY_BYTES (checked
        // on construction), initialized and exclusively borrowed via &mut self.
        assert!(index < SLOTS);
        unsafe { &mut *self.memory.ptr.as_ptr().cast::<Key>().add(index) }
    }
}

/// One pool per source. Weak references let the last key release its page
/// immediately, even if the source itself stays connected.
#[derive(Default)]
pub struct CacheKeyPool {
    pages: Vec<Weak<Mutex<Page>>>,
}

/// A non-cloneable handle to one independently generated, locked cache key.
pub struct CacheKey {
    page: Arc<Mutex<Page>>,
    index: usize,
}

impl CacheKeyPool {
    /// Allocate a fresh key in a strictly locked slot. Never fall back to
    /// unlocked memory when the operating system refuses another page.
    pub fn generate(&mut self) -> anyhow::Result<CacheKey> {
        self.pages.retain(|page| page.strong_count() != 0);
        for page in self.pages.iter().filter_map(Weak::upgrade) {
            if let Some(key) = CacheKey::reserve(&page) {
                return Ok(key);
            }
        }
        let memory = LockedKeyPage::new_cache()?;
        anyhow::ensure!(
            memory.len() >= SLOTS * MASTER_KEY_BYTES,
            "cache page too small"
        );
        let page = Arc::new(Mutex::new(Page {
            memory,
            occupied: 0,
        }));
        self.pages.push(Arc::downgrade(&page));
        Ok(CacheKey::reserve(&page).expect("fresh cache page has a free slot"))
    }
}

impl CacheKey {
    fn reserve(page: &Arc<Mutex<Page>>) -> Option<Self> {
        let mut guard = page.lock().unwrap_or_else(|e| e.into_inner());
        let index = guard.occupied.trailing_ones() as usize;
        if index == SLOTS {
            return None;
        }
        OsRng.fill_bytes(guard.slot(index));
        guard.occupied |= 1 << index;
        Some(Self {
            page: page.clone(),
            index,
        })
    }

    /// Borrow only for a synchronous crypto operation; do not access other
    /// pool keys inside the callback, which holds this page's mutex.
    pub fn with_bytes<T>(&self, f: impl FnOnce(&Key) -> T) -> T {
        let mut guard = self.page.lock().unwrap_or_else(|e| e.into_inner());
        f(guard.slot(self.index))
    }
}

impl Drop for CacheKey {
    fn drop(&mut self) {
        let mut guard = self.page.lock().unwrap_or_else(|e| e.into_inner());
        guard.slot(self.index).zeroize();
        guard.occupied &= !(1 << self.index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_keys_pack_wipe_reuse_and_release_by_account() {
        let mut pool = CacheKeyPool::default();
        let mut keys: Vec<_> = (0..SLOTS).map(|_| pool.generate().unwrap()).collect();
        assert_eq!(pool.pages.len(), 1);
        let other = CacheKeyPool::default().generate().unwrap();
        assert!(!Arc::ptr_eq(&other.page, &keys[0].page));
        let overflow = pool.generate().unwrap();
        assert!(!Arc::ptr_eq(&overflow.page, &keys[0].page));
        let tail = Arc::downgrade(&overflow.page);
        drop(overflow);
        assert!(tail.upgrade().is_none());
        let index = keys[5].index;
        drop(keys.swap_remove(5));
        {
            let mut page = keys[0].page.lock().unwrap();
            assert!(page.slot(index).iter().all(|b| *b == 0));
            assert!(page.slot(0).iter().any(|b| *b != 0));
        }
        let reused = pool.generate().unwrap();
        assert!(Arc::ptr_eq(&reused.page, &keys[0].page));
        assert_eq!(reused.index, index);
        assert!(reused.with_bytes(|k| k.iter().any(|b| *b != 0)));
        drop(keys);
        drop(reused);
        assert!(pool.pages.iter().all(|page| page.upgrade().is_none()));
    }
}
