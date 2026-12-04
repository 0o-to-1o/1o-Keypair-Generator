//! A sealed region: one page that holds a secret, cannot be paged out and can never change again.
//!
//! Three properties, in the order they matter:
//!
//! * **`mlock`** — the page is pinned in RAM, so the seed never reaches swap or a hibernation file.
//! * **`mseal`** (syscall 462, Linux >= 6.10) — the mapping's bounds become immutable. After this
//!   call no `mprotect`, `munmap`, `madvise` or `mremap` can touch it, which removes a whole class
//!   of attacks: a bug elsewhere in the process can no longer remap the seed's memory, and an
//!   `munmap`+`mmap` reuse cannot hand the page to a different allocation.
//! * **deliberate leak** — the page is *never* returned to the allocator. That is not a bug: `mseal`
//!   cannot be undone, so freeing is impossible by construction. One page (4 KiB) per sealed
//!   secret is the price.
//!
//! **What this does not do.** `mseal` protects against *modification*, not against *reading*. A
//! process that can read this memory can still read it. The protection is aimed at integrity and
//! lifetime, not at confidentiality against a compromised process — for that the secret would have
//! to be dropped entirely, and the derivation needs it.
//!
//! **The syscall, not the wrapper.** glibc exposes `mseal()` only from 2.43, and referencing that
//! symbol would make the whole binary demand `GLIBC_2.43` — it would then start on Ubuntu 26.04+
//! and nowhere else. `libc::syscall(SYS_mseal, …)` reaches the same kernel feature without the
//! symbol version, so the binary keeps its older floor and simply reports `sealed: false` on
//! kernels below 6.10 (ENOSYS). On non-Linux targets (Windows, the browser build) the region is a
//! plain in-memory copy — `mseal` has no equivalent there.

#[cfg(target_os = "linux")]
use std::ptr::NonNull;

/// A copy of a secret with a page of its own.
///
/// Constructed by [`SealedRegion::new`]; read it through [`SealedRegion::as_slice`]. There is no
/// `Deref` to `Vec` on purpose — the region cannot be resized or released.
pub struct SealedRegion {
    inner: Inner,
    /// `true` when the kernel accepted `mseal`; `false` for pins-only or a plain copy.
    sealed: bool,
    /// `true` when `mlock` succeeded (no swap).
    locked: bool,
}

enum Inner {
    #[cfg(target_os = "linux")]
    Mapped {
        ptr: NonNull<u8>,
        /// Rounded up to whole pages — the unit `mlock`/`mseal` work in.
        len: usize,
        /// The handful of bytes the caller actually wrote; `len` is the page-rounded size.
        used: usize,
    },
    /// Windows, the browser build, and any failed `mmap`: an ordinary copy.
    Owned(Vec<u8>),
}

impl SealedRegion {
    /// Copies `bytes` into a page of its own and seals it where the platform allows it.
    ///
    /// Never fails: if `mmap`, `mlock` or `mseal` are unavailable the returned region still holds
    /// the bytes (the `sealed`/`locked` flags report what actually happened).
    pub fn new(bytes: &[u8]) -> Self {
        #[cfg(target_os = "linux")]
        if let Some(mapped) = linux::map(bytes) {
            return Self {
                sealed: mapped.sealed,
                locked: mapped.locked,
                inner: Inner::Mapped {
                    ptr: mapped.ptr,
                    len: mapped.len,
                    used: bytes.len(),
                },
            };
        }

        Self {
            sealed: false,
            locked: false,
            inner: Inner::Owned(bytes.to_vec()),
        }
    }

    /// The secret. The length is the caller's, not the page-rounded one.
    pub fn as_slice(&self) -> &[u8] {
        match &self.inner {
            #[cfg(target_os = "linux")]
            Inner::Mapped { ptr, used, .. } => {
                // SAFETY: `ptr` is a live mapping of at least `len >= used` bytes that is never
                // unmapped or resized (that is what `mseal` guarantees), so the slice stays valid
                // for the whole process lifetime.
                unsafe { std::slice::from_raw_parts(ptr.as_ptr(), *used) }
            }
            Inner::Owned(bytes) => bytes.as_slice(),
        }
    }

    /// Whether the kernel accepted `mseal` — the value worth showing in a diagnostic footer.
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Whether the page is pinned in RAM (`mlock`), i.e. cannot be swapped out.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for SealedRegion {
    fn drop(&mut self) {
        // A mapped region is intentionally **not** unmapped: `mseal` makes that impossible, and the
        // page must not be reused by another allocation. Only the plain fallback is cleared, because
        // there the kernel gives us no guarantee and a zeroed `Vec` is better than nothing.
        match &mut self.inner {
            #[cfg(target_os = "linux")]
            Inner::Mapped { .. } => {}
            Inner::Owned(bytes) => zero(bytes),
        }
    }
}

impl std::fmt::Debug for SealedRegion {
    /// Never prints the contents — a secret in a log is a leak (`AGENTS.md`, security).
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedRegion")
            .field("bytes", &self.len())
            .field("sealed", &self.sealed)
            .field("locked", &self.locked)
            .finish()
    }
}

/// Overwrites a buffer with zeros through a `*mut` write, so the optimiser cannot elide it.
pub fn zero(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned `*mut u8` for the duration of the loop.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    // Keep the compiler from assuming the memory is still what it was.
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ptr::NonNull;

    pub struct Mapped {
        pub ptr: NonNull<u8>,
        pub len: usize,
        pub locked: bool,
        pub sealed: bool,
    }

    fn page_size() -> usize {
        // SAFETY: `sysconf` with a valid name is always safe; a failure falls back to 4 KiB.
        match unsafe { libc::sysconf(libc::_SC_PAGESIZE) } {
            size if size > 0 => size as usize,
            _ => 4096,
        }
    }

    /// `mmap` a page-rounded region, copy `bytes` in, then pin and seal it.
    pub fn map(bytes: &[u8]) -> Option<Mapped> {
        if bytes.is_empty() {
            return None;
        }
        let page = page_size();
        let len = bytes.len().div_ceil(page) * page;

        // SAFETY: a fresh anonymous private mapping with the size we just computed. The returned
        // pointer is checked against `MAP_FAILED` before any use.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return None;
        }
        let ptr = NonNull::new(raw as *mut u8)?;

        // SAFETY: the mapping is at least `len >= bytes.len()` bytes and `bytes` does not overlap it.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.as_ptr(), bytes.len()) };

        // Roll back the mapping when the pin fails — an unpinned page could reach swap, and then the
        // "sealed" claim would be a lie. Better a plain copy than a swapped-out one.
        // SAFETY: `ptr`/`len` describe the mapping created above.
        let locked = unsafe { libc::mlock(ptr.as_ptr().cast(), len) } == 0;
        if !locked {
            // SAFETY: same mapping, not yet sealed.
            unsafe { libc::munmap(ptr.as_ptr().cast(), len) };
            return None;
        }

        // 0 = MSEAL_ALL. `syscall` returns -1 with ENOSYS on kernels < 6.10 and EPERM where the
        // call is not permitted; both leave the mapping usable, only unprotected against rewrites.
        // SAFETY: the same live mapping; `mseal` only tightens its own permissions.
        let sealed = unsafe {
            libc::syscall(
                libc::SYS_mseal,
                ptr.as_ptr().cast::<libc::c_void>(),
                len,
                0u64,
            )
        } == 0;

        Some(Mapped {
            ptr,
            len,
            locked,
            sealed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_region_returns_exactly_what_was_stored() {
        let secret = [7u8, 8, 9, 10];
        let region = SealedRegion::new(&secret);
        assert_eq!(region.as_slice(), &secret);
        assert_eq!(region.len(), secret.len());
    }

    #[test]
    fn a_secret_never_appears_in_debug_output() {
        let secret = b"abandon ability able";
        let region = SealedRegion::new(secret);
        let rendered = format!("{region:?}");
        assert!(
            !rendered.contains("abandon"),
            "debug output leaked the secret"
        );
        assert!(
            rendered.contains(&format!("bytes: {}", secret.len())),
            "the length should be reported, got {rendered}"
        );
    }

    #[test]
    fn an_empty_region_is_allowed_and_harmless() {
        let region = SealedRegion::new(&[]);
        assert!(region.is_empty());
        assert!(!region.is_sealed());
    }

    /// The whole point: on a kernel with `mseal`, the page can no longer be made writable again.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_sealed_page_cannot_be_reprotected() {
        let region = SealedRegion::new(b"a bip39 seed would live here");
        if !region.is_sealed() {
            // Kernel < 6.10 or seccomp — the call is optional, the fallback is honest about it.
            eprintln!("mseal not accepted on this kernel — test skipped by design");
            return;
        }
        let page = {
            // SAFETY: `region` owns a live mapping; `sysconf` is always safe.
            let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            (size, size)
        };
        let address = region.as_slice().as_ptr() as *mut libc::c_void;
        // SAFETY: the address is inside the sealed mapping; the call must fail with EPERM.
        let result = unsafe { libc::mprotect(address, page.0, libc::PROT_READ) };
        assert_eq!(result, -1, "mprotect on a sealed page must fail");
        let errno = std::io::Error::last_os_error().raw_os_error();
        assert_eq!(errno, Some(libc::EPERM), "expected EPERM, got {errno:?}");
    }
}
