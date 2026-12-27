//! The freestanding runtime both appliance binaries are built on: entry point,
//! panic handler, the C symbols the compiler expects, and raw syscalls. The
//! build script compiles each binary with bare rustc, so they share this as a
//! module rather than a crate.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

pub const SYS_READ: usize = 0;
pub const SYS_WRITE: usize = 1;
pub const SYS_OPEN: usize = 2;
pub const SYS_CLOSE: usize = 3;
pub const SYS_EXIT: usize = 60;
pub const SYS_MKDIR: usize = 83;

pub const O_RDONLY: usize = 0;
pub const EINTR: isize = -4;

global_asm!(
    ".global _start",
    "_start:",
    "mov rdi, rsp",
    "call rust_start",
);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT, 127);
    }
    loop {}
}

#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

#[no_mangle]
pub unsafe extern "C" fn memset(dest: *mut core::ffi::c_void, value: i32, count: usize) -> *mut core::ffi::c_void {
    let bytes = dest as *mut u8;
    let mut index = 0;
    while index < count {
        core::ptr::write_volatile(bytes.add(index), value as u8);
        index += 1;
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dest: *mut core::ffi::c_void, src: *const core::ffi::c_void, count: usize) -> *mut core::ffi::c_void {
    let out = dest as *mut u8;
    let input = src as *const u8;
    let mut index = 0;
    while index < count {
        core::ptr::write_volatile(out.add(index), core::ptr::read_volatile(input.add(index)));
        index += 1;
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memmove(dest: *mut core::ffi::c_void, src: *const core::ffi::c_void, count: usize) -> *mut core::ffi::c_void {
    if (dest as usize) <= (src as usize) {
        return memcpy(dest, src, count);
    }
    let out = dest as *mut u8;
    let input = src as *const u8;
    let mut index = count;
    while index > 0 {
        index -= 1;
        core::ptr::write_volatile(out.add(index), core::ptr::read_volatile(input.add(index)));
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(left: *const core::ffi::c_void, right: *const core::ffi::c_void, count: usize) -> i32 {
    let a = left as *const u8;
    let b = right as *const u8;
    let mut index = 0;
    while index < count {
        let x = core::ptr::read_volatile(a.add(index));
        let y = core::ptr::read_volatile(b.add(index));
        if x != y {
            return x as i32 - y as i32;
        }
        index += 1;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn strlen(text: *const core::ffi::c_char) -> usize {
    let bytes = text as *const u8;
    let mut len = 0;
    while *bytes.add(len) != 0 {
        len += 1;
    }
    len
}

#[inline(always)]
pub unsafe fn syscall1(n: usize, a: usize) -> isize {
    let ret: isize;
    asm!(
        "syscall",
        inlateout("rax") n as isize => ret,
        in("rdi") a,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline(always)]
pub unsafe fn syscall2(n: usize, a: usize, b: usize) -> isize {
    let ret: isize;
    asm!(
        "syscall",
        inlateout("rax") n as isize => ret,
        in("rdi") a,
        in("rsi") b,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline(always)]
pub unsafe fn syscall3(n: usize, a: usize, b: usize, c: usize) -> isize {
    let ret: isize;
    asm!(
        "syscall",
        inlateout("rax") n as isize => ret,
        in("rdi") a,
        in("rsi") b,
        in("rdx") c,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

pub fn write_all(fd: usize, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let written = unsafe {
            syscall3(SYS_WRITE, fd, bytes.as_ptr() as usize, bytes.len())
        };
        if written > 0 {
            bytes = &bytes[written as usize..];
        } else if written == EINTR {
            continue;
        } else {
            break;
        }
    }
}

pub fn read_all(fd: usize, buf: &mut [u8]) -> usize {
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            break;
        }
        let got = unsafe {
            syscall3(
                SYS_READ,
                fd,
                buf.as_mut_ptr().add(total) as usize,
                buf.len() - total,
            )
        };
        if got > 0 {
            total += got as usize;
        } else if got == EINTR {
            continue;
        } else {
            break;
        }
    }
    total
}
