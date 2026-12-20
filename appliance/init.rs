//! Minimal static PID 1 for the Loom work-only appliance.
//!
//! Mounts proc, sysfs, and devtmpfs, opens the console, runs a Keel action
//! through the bundled Loom binary, verifies its proof, and either powers off
//! (`weft.halt` on the kernel command line) or stays as a reaping init.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr;

const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_OPEN: usize = 2;
const SYS_CLOSE: usize = 3;
const SYS_DUP2: usize = 33;
const SYS_PAUSE: usize = 34;
const SYS_FORK: usize = 57;
const SYS_EXECVE: usize = 59;
const SYS_EXIT: usize = 60;
const SYS_WAIT4: usize = 61;
const SYS_MKDIR: usize = 83;
const SYS_MOUNT: usize = 165;
const SYS_REBOOT: usize = 169;

const O_RDONLY: usize = 0;
const O_RDWR: usize = 2;
const O_CLOEXEC: usize = 0o2000000;
const EINTR: isize = -4;

const LINUX_REBOOT_MAGIC1: usize = 0xfee1_dead;
const LINUX_REBOOT_MAGIC2: usize = 672_274_793;
const LINUX_REBOOT_CMD_POWER_OFF: usize = 0x4321_fedc;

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

#[inline(always)]
unsafe fn syscall4(n: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
    let ret: isize;
    asm!(
        "syscall",
        inlateout("rax") n as isize => ret,
        in("rdi") a,
        in("rsi") b,
        in("rdx") c,
        in("r10") d,
        out("rcx") _,
        out("r11") _,
        options(nostack)
    );
    ret
}

#[inline(always)]
unsafe fn syscall5(n: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
    let ret: isize;
    asm!(
        "syscall",
        inlateout("rax") n as isize => ret,
        in("rdi") a,
        in("rsi") b,
        in("rdx") c,
        in("r10") d,
        in("r8") e,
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

fn write_uint(fd: usize, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut index = digits.len();
    if value == 0 {
        write_all(fd, b"0");
        return;
    }
    while value > 0 {
        index -= 1;
        digits[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    write_all(fd, &digits[index..]);
}

fn mkdir(path: &'static [u8]) {
    unsafe {
        let _ = syscall2(SYS_MKDIR, path.as_ptr() as usize, 0o755);
    }
}

fn mount(source: &'static [u8], target: &'static [u8], fstype: &'static [u8]) {
    unsafe {
        let _ = syscall5(
            SYS_MOUNT,
            source.as_ptr() as usize,
            target.as_ptr() as usize,
            fstype.as_ptr() as usize,
            0,
            0,
        );
    }
}

fn open_console() {
    unsafe {
        let fd = syscall3(
            SYS_OPEN,
            b"/dev/console\0".as_ptr() as usize,
            O_RDWR,
            0,
        );
        if fd >= 1 {
            let fd = fd as usize;
            for target in 0..=2 {
                let _ = syscall2(SYS_DUP2, fd, target);
            }
            if fd > 2 {
                let _ = syscall1(SYS_CLOSE, fd);
            }
        }
    }
}

pub fn read_cmdline(buf: &mut [u8]) -> usize {
    let fd = unsafe {
        syscall3(
            SYS_OPEN,
            b"/proc/cmdline\0".as_ptr() as usize,
            O_RDONLY | O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return 0;
    }
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            break;
        }
        let got = unsafe {
            syscall3(
                SYS_READ,
                fd as usize,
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
    unsafe {
        let _ = syscall1(SYS_CLOSE, fd as usize);
    }
    total
}

fn run_loom(action: &[u8], proof_only: bool) -> i32 {
    let env_home = b"HOME=/\0";
    let env_path = b"PATH=/usr/bin:/bin\0";
    let envp = [
        env_home.as_ptr(),
        env_path.as_ptr(),
        ptr::null(),
    ];
    let program = b"/usr/bin/loom\0";
    let dir_flag = b"--dir\0";
    let state = b"/var/lib/loom\0";
    let manifest_flag = b"--manifest\0";
    let manifest = b"/etc/loom/keel.json\0";
    let workspace_flag = b"--workspace\0";
    let workspace = b"/work\0";
    let op_run = b"run\0";
    let op_proof = b"proof\0";
    let grant = b"--grant\0";
    let sandbox = b"--sandbox\0";
    let auto = b"auto\0";
    let json = b"--json\0";

    let pid = unsafe { syscall1(SYS_FORK, 0) };
    if pid < 0 {
        write_all(2, b"weft-appliance: fork failed\n");
        return -1;
    }
    if pid == 0 {
        unsafe {
            if proof_only {
                let argv: [*const u8; 11] = [
                    program.as_ptr(),
                    dir_flag.as_ptr(),
                    state.as_ptr(),
                    manifest_flag.as_ptr(),
                    manifest.as_ptr(),
                    workspace_flag.as_ptr(),
                    workspace.as_ptr(),
                    op_proof.as_ptr(),
                    action.as_ptr(),
                    json.as_ptr(),
                    ptr::null(),
                ];
                let _ = syscall3(
                    SYS_EXECVE,
                    program.as_ptr() as usize,
                    argv.as_ptr() as usize,
                    envp.as_ptr() as usize,
                );
            } else {
                let argv: [*const u8; 14] = [
                    program.as_ptr(),
                    dir_flag.as_ptr(),
                    state.as_ptr(),
                    manifest_flag.as_ptr(),
                    manifest.as_ptr(),
                    workspace_flag.as_ptr(),
                    workspace.as_ptr(),
                    op_run.as_ptr(),
                    action.as_ptr(),
                    grant.as_ptr(),
                    sandbox.as_ptr(),
                    auto.as_ptr(),
                    json.as_ptr(),
                    ptr::null(),
                ];
                let _ = syscall3(
                    SYS_EXECVE,
                    program.as_ptr() as usize,
                    argv.as_ptr() as usize,
                    envp.as_ptr() as usize,
                );
            }
            write_all(2, b"weft-appliance: execve /usr/bin/loom failed\n");
            let _ = syscall1(SYS_EXIT, 127);
        }
        loop {}
    }

    let mut status: i32 = 0;
    loop {
        let waited = unsafe {
            syscall4(
                SYS_WAIT4,
                pid as usize,
                &mut status as *mut i32 as usize,
                0,
                0,
            )
        };
        if waited == pid {
            break;
        }
        if waited == EINTR {
            continue;
        }
        write_all(2, b"weft-appliance: wait4 failed\n");
        return -1;
    }
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

fn power_off() -> ! {
    unsafe {
        let _ = syscall4(
            SYS_REBOOT,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            LINUX_REBOOT_CMD_POWER_OFF,
            0,
        );
    }
    loop {
        unsafe {
            let _ = syscall1(SYS_PAUSE, 0);
        }
    }
}

fn stay_alive() -> ! {
    loop {
        let mut status = 0;
        unsafe {
            let _ = syscall4(SYS_WAIT4, usize::MAX, &mut status as *mut i32 as usize, 0, 0);
            let _ = syscall1(SYS_PAUSE, 0);
        }
    }
}

#[no_mangle]
pub extern "C" fn rust_start(_stack: usize) -> ! {
    mkdir(b"/proc\0");
    mkdir(b"/sys\0");
    mkdir(b"/dev\0");
    mkdir(b"/tmp\0");
    mkdir(b"/run\0");
    mkdir(b"/var\0");
    mkdir(b"/var/lib\0");
    mkdir(b"/var/lib/loom\0");
    mkdir(b"/work\0");
    mount(b"devtmpfs\0", b"/dev\0", b"devtmpfs\0");
    open_console();
    mount(b"proc\0", b"/proc\0", b"proc\0");
    mount(b"sysfs\0", b"/sys\0", b"sysfs\0");

    write_all(1, b"weft-appliance: init\n");

    let mut cmdline = [0u8; 4096];
    let len = read_cmdline(&mut cmdline);
    let cmdline = &cmdline[..len];
    let mut action_buf = [0u8; 64];
    let default_action = b"hello";
    for (slot, byte) in action_buf.iter_mut().zip(default_action.iter()) {
        *slot = *byte;
    }
    let mut action_len = default_action.len();
    let mut halt = false;

    let mut index = 0usize;
    while index < cmdline.len() {
        while index < cmdline.len() && cmdline[index].is_ascii_whitespace() {
            index += 1;
        }
        let start = index;
        while index < cmdline.len() && !cmdline[index].is_ascii_whitespace() {
            index += 1;
        }
        let token = &cmdline[start..index];
        if token == b"weft.halt" || token == b"weft.halt=1" {
            halt = true;
        } else if let Some(value) = token.strip_prefix(b"weft.action=") {
            if !value.is_empty() && value.len() < action_buf.len() {
                action_buf = [0u8; 64];
                for (slot, byte) in action_buf.iter_mut().zip(value.iter()) {
                    *slot = *byte;
                }
                action_len = value.len();
            }
        }
    }
    let action = &action_buf[..action_len];

    let run_status = run_loom(action, false);
    let proof_status = if run_status == 0 {
        run_loom(action, true)
    } else {
        -1
    };

    if run_status == 0 && proof_status == 0 {
        write_all(1, b"weft-appliance: action ");
        write_all(1, action);
        write_all(1, b" ok\n");
    } else {
        write_all(2, b"weft-appliance: action ");
        write_all(2, action);
        write_all(2, b" failed (run=");
        write_uint(2, run_status.max(0) as u32);
        write_all(2, b", proof=");
        write_uint(2, proof_status.max(0) as u32);
        write_all(2, b")\n");
    }

    if halt {
        power_off();
    }
    stay_alive();
}
