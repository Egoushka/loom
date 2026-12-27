//! Static work probe run by Loom inside the appliance initramfs.
//!
//! Copies `/work/input.txt` to `/work/out/result.txt` and writes the declared
//! `APPLIANCE` environment binding into the output.
#![no_std]
#![no_main]

mod rt;

use rt::{
    read_all, syscall1, syscall2, syscall3, write_all, O_RDONLY, SYS_CLOSE, SYS_EXIT, SYS_MKDIR,
    SYS_OPEN,
};

const O_WRONLY: usize = 1;
const O_CREAT: usize = 0o100;
const O_TRUNC: usize = 0o1000;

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
