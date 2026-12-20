//! Static work probe run by Loom inside the appliance initramfs.
//!
//! Copies `/work/input.txt` to `/work/out/result.txt` and writes the declared
//! `APPLIANCE` environment binding into the output.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_OPEN: usize = 2;
const SYS_CLOSE: usize = 3;
const SYS_EXIT: usize = 60;
const SYS_MKDIR: usize = 83;

const O_RDONLY: usize = 0;
const O_WRONLY: usize = 1;
const O_CREAT: usize = 0o100;
const O_TRUNC: usize = 0o1000;
const EINTR: isize = -4;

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
unsafe fn syscall1(n: usize, a: usize) -> isize {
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
unsafe fn syscall2(n: usize, a: usize, b: usize) -> isize {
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
unsafe fn syscall3(n: usize, a: usize, b: usize, c: usize) -> isize {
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

fn write_all(fd: usize, mut bytes: &[u8]) {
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

fn read_all(fd: usize, buf: &mut [u8]) -> usize {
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

unsafe fn find_env(stack: usize, key: &[u8]) -> Option<&'static [u8]> {
    let argc = *(stack as *const usize);
    let envp = stack as *const *const u8;
    // argc, argv[0..argc], NULL, then envp entries.
    let mut cursor = envp.add(argc + 2);
    loop {
        let entry = *cursor;
        if entry.is_null() {
            return None;
        }
        let mut end = 0usize;
        while *entry.add(end) != 0 {
            end += 1;
        }
        let bytes = core::slice::from_raw_parts(entry, end);
        if bytes.len() > key.len()
            && &bytes[..key.len()] == key
            && bytes[key.len()] == b'='
        {
            return Some(core::slice::from_raw_parts(
                entry.add(key.len() + 1),
                end - key.len() - 1,
            ));
        }
        cursor = cursor.add(1);
    }
}

#[no_mangle]
pub extern "C" fn rust_start(stack: usize) -> ! {
    let mut input = [0u8; 4096];
    let input_fd = unsafe {
        syscall3(
            SYS_OPEN,
            b"/work/input.txt\0".as_ptr() as usize,
            O_RDONLY,
            0,
        )
    };
    if input_fd < 0 {
        write_all(2, b"workprobe: cannot open input\n");
        unsafe {
            let _ = syscall1(SYS_EXIT, 1);
        }
    }
    let input_len = read_all(input_fd as usize, &mut input);
    unsafe {
        let _ = syscall1(SYS_CLOSE, input_fd as usize);
    }

    unsafe {
        let _ = syscall2(SYS_MKDIR, b"/work/out\0".as_ptr() as usize, 0o755);
    }
    let output_fd = unsafe {
        syscall3(
            SYS_OPEN,
            b"/work/out/result.txt\0".as_ptr() as usize,
            O_WRONLY | O_CREAT | O_TRUNC,
            0o644,
        )
    };
    if output_fd < 0 {
        write_all(2, b"workprobe: cannot open output\n");
        unsafe {
            let _ = syscall1(SYS_EXIT, 1);
        }
    }
    let output_fd = output_fd as usize;
    write_all(output_fd, b"appliance:");
    match unsafe { find_env(stack, b"APPLIANCE") } {
        Some(value) => write_all(output_fd, value),
        None => write_all(output_fd, b"missing"),
    }
    write_all(output_fd, b"\n");
    write_all(output_fd, &input[..input_len]);
    unsafe {
        let _ = syscall1(SYS_CLOSE, output_fd);
        let _ = syscall1(SYS_EXIT, 0);
    }
    loop {}
}
