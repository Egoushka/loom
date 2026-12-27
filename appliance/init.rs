//! Minimal static PID 1 for the Loom work-only appliance.
//!
//! Mounts proc, sysfs, and devtmpfs, opens the console, runs a Keel action
//! through the bundled Loom binary, verifies its proof, and either powers off
//! (`weft.halt` on the kernel command line) or stays as a reaping init.
#![no_std]
#![no_main]

mod rt;

use core::arch::asm;
use core::ptr;
use rt::{
    read_all, syscall1, syscall2, syscall3, write_all, EINTR, O_RDONLY, SYS_CLOSE, SYS_EXIT,
    SYS_MKDIR, SYS_OPEN,
};

const SYS_DUP2: usize = 33;
const SYS_PAUSE: usize = 34;
const SYS_FORK: usize = 57;
const SYS_EXECVE: usize = 59;
const SYS_WAIT4: usize = 61;
const SYS_MOUNT: usize = 165;
const SYS_REBOOT: usize = 169;

const O_RDWR: usize = 2;
const O_CLOEXEC: usize = 0o2000000;

const LINUX_REBOOT_MAGIC1: usize = 0xfee1_dead;
const LINUX_REBOOT_MAGIC2: usize = 672_274_793;
const LINUX_REBOOT_CMD_POWER_OFF: usize = 0x4321_fedc;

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
    let total = read_all(fd as usize, buf);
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
        let proof_argv: [*const u8; 11] = [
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
        let run_argv: [*const u8; 14] = [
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
        let argv: &[*const u8] = if proof_only { &proof_argv } else { &run_argv };
        unsafe {
            let _ = syscall3(
                SYS_EXECVE,
                program.as_ptr() as usize,
                argv.as_ptr() as usize,
                envp.as_ptr() as usize,
            );
            write_all(2, b"weft-appliance: execve /usr/bin/loom failed\n");
            let _ = syscall1(SYS_EXIT, 127);
        }
        loop {}
    }

    wait_exit_code(pid)
}

/// The child's exit status the way a shell reports it, or -1 if wait4 fails.
fn wait_exit_code(pid: isize) -> i32 {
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

fn set_action(buf: &mut [u8; 64], name: &[u8]) -> usize {
    *buf = [0u8; 64];
    for (slot, byte) in buf.iter_mut().zip(name.iter()) {
        *slot = *byte;
    }
    name.len()
}

/// Reads `weft.action=` and `weft.halt`: the action's length in `action`, and
/// whether to power off afterwards.
fn parse_cmdline(cmdline: &[u8], action: &mut [u8; 64]) -> (usize, bool) {
    let mut action_len = set_action(action, b"hello");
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
            if !value.is_empty() && value.len() < action.len() {
                action_len = set_action(action, value);
            }
        }
    }
    (action_len, halt)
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
    let (action_len, halt) = parse_cmdline(cmdline, &mut action_buf);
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
