// Copyright 2022 TiKV Project Authors. Licensed under Apache-2.0.

use std::ptr::null_mut;

use libc::c_void;

use crate::addr_validate::validate;

#[derive(Clone, Debug)]
pub struct Frame {
    pub ip: usize,
}

extern "C" {
    fn _Unwind_FindEnclosingFunction(pc: *mut c_void) -> *mut c_void;

}

impl super::Frame for Frame {
    type S = backtrace::Symbol;

    fn ip(&self) -> usize {
        self.ip
    }

    fn resolve_symbol<F: FnMut(&Self::S)>(&self, cb: F) {
        backtrace::resolve(self.ip as *mut c_void, cb);
    }

    fn symbol_address(&self) -> *mut libc::c_void {
        if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
            self.ip as *mut c_void
        } else {
            unsafe { _Unwind_FindEnclosingFunction(self.ip as *mut c_void) }
        }
    }
}

/// helper to read a pointer from a potentially unaligned address
///
/// # Safety
///
/// Same as [`std::ptr::read_unaligned`]
#[inline]
unsafe fn read_ptr<T>(ptr: *const T) -> T {
    if ptr.align_offset(std::mem::align_of::<T>()) == 0 {
        std::ptr::read(ptr)
    } else {
        std::ptr::read_unaligned(ptr)
    }
}

/// The program counter of the interrupted instruction, or `None` when the context carries none.
///
/// The frame-pointer chain only yields the return addresses of the callers, so the function
/// that was running when the signal arrived must be taken from the context itself.
fn interrupted_pc(ucontext: *mut libc::ucontext_t) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let pc = unsafe { (*ucontext).uc_mcontext.gregs[libc::REG_RIP as usize] as usize };

    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    let pc = unsafe {
        let mcontext = (*ucontext).uc_mcontext;
        if mcontext.is_null() {
            0
        } else {
            (*mcontext).__ss.__rip as usize
        }
    };

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    let pc = unsafe { (*ucontext).uc_mcontext.pc as usize };

    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    let pc = unsafe {
        let mcontext = (*ucontext).uc_mcontext;
        if mcontext.is_null() {
            0
        } else {
            (*mcontext).__ss.__pc as usize
        }
    };

    #[cfg(all(target_arch = "riscv64", target_os = "linux"))]
    let pc = unsafe { (*ucontext).uc_mcontext.__gregs[libc::REG_PC] as usize };

    #[cfg(all(target_arch = "loongarch64", target_os = "linux"))]
    let pc = unsafe { (*ucontext).uc_mcontext.__pc as usize };

    (pc != 0).then_some(pc)
}

pub struct Trace {}
impl super::Trace for Trace {
    type Frame = Frame;

    fn trace<F: FnMut(&Self::Frame) -> bool>(ucontext: *mut libc::c_void, mut cb: F) {
        let ucontext: *mut libc::ucontext_t = ucontext as *mut libc::ucontext_t;
        if ucontext.is_null() {
            return;
        }

        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        let frame_pointer =
            unsafe { (*ucontext).uc_mcontext.gregs[libc::REG_RBP as usize] as usize };

        #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
        let frame_pointer = unsafe {
            let mcontext = (*ucontext).uc_mcontext;
            if mcontext.is_null() {
                0
            } else {
                (*mcontext).__ss.__rbp as usize
            }
        };

        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        let frame_pointer = unsafe { (*ucontext).uc_mcontext.regs[29] as usize };

        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        let frame_pointer = unsafe {
            let mcontext = (*ucontext).uc_mcontext;
            if mcontext.is_null() {
                0
            } else {
                (*mcontext).__ss.__fp as usize
            }
        };

        #[cfg(all(target_arch = "riscv64", target_os = "linux"))]
        let frame_pointer = unsafe { (*ucontext).uc_mcontext.__gregs[libc::REG_S0] as usize };

        #[cfg(all(target_arch = "loongarch64", target_os = "linux"))]
        let frame_pointer = unsafe { (*ucontext).uc_mcontext.__gregs[22] as usize };

        if let Some(ip) = interrupted_pc(ucontext) {
            if !cb(&Frame { ip }) {
                return;
            }
        }

        let mut frame_pointer = frame_pointer as *mut FramePointerLayout;

        let mut last_frame_pointer: *mut FramePointerLayout = null_mut();
        loop {
            // The stack grow from high address to low address.
            // but we don't have a reasonable assumption for the hightest address
            // the `__libc_stack_end` is not thread-local, and only represent the
            // stack end of the main thread. For other thread, their stacks are allocated
            // by the `pthread`.
            //
            // TODO: If we can hook the thread creation, we will have chance to get the
            // stack end through `pthread_get_attr`.

            // the frame pointer should never be smaller than the former one.
            if !last_frame_pointer.is_null() && frame_pointer < last_frame_pointer {
                break;
            }

            if !validate(frame_pointer as *const libc::c_void) {
                break;
            }
            last_frame_pointer = frame_pointer;

            // iterate to the next frame
            let frame = Frame {
                ip: unsafe { read_ptr(frame_pointer).ret },
            };

            if !cb(&frame) {
                break;
            }
            frame_pointer = unsafe { read_ptr(frame_pointer).frame_pointer };
        }
    }
}

#[repr(C)]
struct FramePointerLayout {
    frame_pointer: *mut FramePointerLayout,
    ret: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(64))]
    struct AlignToSixtyFour([u8; 64]);

    impl Default for AlignToSixtyFour {
        fn default() -> Self {
            AlignToSixtyFour([0; 64])
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn test_trace_reports_interrupted_pc_first() {
        let mut ucontext: libc::ucontext_t = unsafe { std::mem::zeroed() };
        ucontext.uc_mcontext.gregs[libc::REG_RIP as usize] = 0x1234;
        // A null frame pointer fails validation, so only the interrupted pc is reported.
        ucontext.uc_mcontext.gregs[libc::REG_RBP as usize] = 0;
        let mut ips = Vec::new();
        <Trace as crate::backtrace::Trace>::trace(
            &mut ucontext as *mut libc::ucontext_t as *mut libc::c_void,
            |frame| {
                ips.push(frame.ip);
                true
            },
        );
        assert_eq!(ips, vec![0x1234]);
    }

    #[test]
    fn test_read_ptr_aligned() {
        let x = AlignToSixtyFour::default();
        let ptr = &x.0[0] as *const u8;
        assert_eq!(unsafe { read_ptr(ptr) }, x.0[0]);
    }

    #[test]
    fn test_read_ptr_unaligned() {
        let mut x = AlignToSixtyFour::default();
        let expected = usize::MAX / 2;
        x.0[1..9].copy_from_slice(&expected.to_ne_bytes()[..]);
        let ptr: *const usize = unsafe { std::mem::transmute(&x.0[1] as *const u8) };
        assert_eq!(unsafe { read_ptr(ptr) }, expected);
    }
}
