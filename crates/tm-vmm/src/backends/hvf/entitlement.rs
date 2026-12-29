//! Query the current task's code-signing entitlement without creating a VM.
#![expect(
    unsafe_code,
    reason = "Security and CoreFoundation task entitlement query"
)]

use std::ffi::c_void;
use std::ptr;

type Cf = *const c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecTaskCreateFromSelf(allocator: Cf) -> Cf;
    fn SecTaskCopyValueForEntitlement(task: Cf, entitlement: Cf, error: *mut Cf) -> Cf;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(allocator: Cf, text: *const std::ffi::c_char, encoding: u32)
    -> Cf;
    fn CFEqual(lhs: Cf, rhs: Cf) -> u8;
    fn CFRelease(value: Cf);
    static kCFBooleanTrue: Cf;
}

struct Owned(Cf);

impl Owned {
    fn new(value: Cf) -> Option<Self> {
        if value.is_null() {
            None
        } else {
            Some(Self(value))
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: constructed only from non-null owned CoreFoundation objects.
        unsafe { CFRelease(self.0) };
    }
}

pub(super) fn hypervisor() -> Option<bool> {
    const UTF8: u32 = 0x0800_0100;
    // SAFETY: default allocator, live owned task and string, writable error slot.
    unsafe {
        let task = Owned::new(SecTaskCreateFromSelf(ptr::null()))?;
        let key = Owned::new(CFStringCreateWithCString(
            ptr::null(),
            c"com.apple.security.hypervisor".as_ptr(),
            UTF8,
        ))?;
        let mut error = ptr::null();
        let value = Owned::new(SecTaskCopyValueForEntitlement(task.0, key.0, &mut error));
        if Owned::new(error).is_some() {
            return None;
        }
        Some(value.is_some_and(|value| CFEqual(value.0, kCFBooleanTrue) != 0))
    }
}
