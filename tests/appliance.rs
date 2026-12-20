#![cfg(target_os = "linux")]

use loom::manifest::Manifest;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

struct ArchiveEntry {
    name: String,
    mode: u32,
    data: Vec<u8>,
}

fn parse_hex(field: &[u8]) -> u32 {
    let text = std::str::from_utf8(field).unwrap();
    u32::from_str_radix(text, 16).unwrap()
}

fn parse_newc(raw: &[u8]) -> Vec<ArchiveEntry> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 110 <= raw.len() {
        let header = &raw[offset..offset + 110];
        assert_eq!(&header[..6], b"070701");
        let mode = parse_hex(&header[14..22]);
        let file_size = parse_hex(&header[54..62]) as usize;
        let name_size = parse_hex(&header[94..102]) as usize;
        offset += 110;
        let name_bytes = &raw[offset..offset + name_size];
        assert_eq!(*name_bytes.last().unwrap(), 0);
        let name = String::from_utf8(name_bytes[..name_size - 1].to_vec()).unwrap();
        offset = (offset + name_size + 3) & !3;
        let data = raw[offset..offset + file_size].to_vec();
        offset = (offset + file_size + 3) & !3;
        if name == "TRAILER!!!" {
            assert_eq!(offset, raw.len());
            break;
        }
        entries.push(ArchiveEntry { name, mode, data });
    }
    entries
}

fn assert_static_executable(bytes: &[u8], what: &str) {
    assert_eq!(&bytes[..4], b"\x7fELF", "{what}: not ELF");
    assert_eq!(bytes[4], 2, "{what}: expected 64-bit ELF");
    assert_eq!(bytes[5], 1, "{what}: expected little-endian ELF");
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    assert_eq!(e_type, 2, "{what}: expected ET_EXEC static binary");
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let mut saw_load = false;
    for index in 0..phnum {
        let start = phoff + index * phentsize;
        let p_type = u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
        assert_ne!(p_type, 2, "{what}: has PT_DYNAMIC");
        assert_ne!(p_type, 3, "{what}: has PT_INTERP");
        saw_load |= p_type == 1;
    }
    assert!(saw_load, "{what}: missing PT_LOAD");
}

#[test]
fn appliance_archive_contains_static_init_and_work_manifest() {
    let dir = tempdir().unwrap();
    let out = dir.path().join("appliance");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/build-appliance.sh");
    let status = Command::new("bash")
        .arg(&script)
        .arg(&out)
        .env("LOOM_BIN", env!("CARGO_BIN_EXE_loom"))
        .status()
        .unwrap();
    assert!(status.success(), "build-appliance.sh failed");

    let raw_path = out.join("initramfs.cpio");
    let gz_path = out.join("initramfs.cpio.gz");
    let sha_path = out.join("initramfs.cpio.gz.sha256");
    let raw = fs::read(&raw_path).unwrap();
    let gz = fs::read(&gz_path).unwrap();
    let sha_text = fs::read_to_string(&sha_path).unwrap();
    let expected_sha = sha_text.split_whitespace().next().unwrap();
    assert_eq!(expected_sha, weft::hash::sha256_hex(&gz));
    assert_eq!(expected_sha.len(), 64);

    let decompressed = Command::new("gzip")
        .arg("-dc")
        .arg(&gz_path)
        .output()
        .unwrap();
    assert!(decompressed.status.success());
    assert_eq!(decompressed.stdout, raw);

    let entries = parse_newc(&raw);
    let find = |name: &str| {
        entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap_or_else(|| panic!("missing archive entry {name}"))
    };

    for required_dir in [
        "dev",
        "etc/loom",
        "proc",
        "run",
        "sys",
        "tmp",
        "usr/bin",
        "var/lib/loom",
        "work",
    ] {
        let entry = find(required_dir);
        assert_eq!(
            entry.mode & 0o170000,
            0o040000,
            "{required_dir} must be a directory"
        );
    }

    let init = find("init");
    assert_eq!(init.mode & 0o777, 0o755);
    assert_eq!(init.mode & 0o170000, 0o100000);
    assert_static_executable(&init.data, "init");

    let probe = find("usr/bin/workprobe");
    assert_eq!(probe.mode & 0o777, 0o755);
    assert_eq!(probe.mode & 0o170000, 0o100000);
    assert_static_executable(&probe.data, "workprobe");

    let loom = find("usr/bin/loom");
    assert_eq!(loom.mode & 0o777, 0o755);
    assert_eq!(loom.data, fs::read(env!("CARGO_BIN_EXE_loom")).unwrap());

    let loader = entries
        .iter()
        .find(|entry| entry.name.ends_with("ld-linux-x86-64.so.2"))
        .expect("dynamic loader for Loom");
    assert_eq!(loader.mode & 0o170000, 0o100000);
    assert!(
        entries.iter().any(|entry| entry.name.contains("libc.so.6")),
        "libc for Loom"
    );

    let manifest_text = std::str::from_utf8(&find("etc/loom/keel.json").data).unwrap();
    let document: Value = serde_json::from_str(manifest_text).unwrap();
    assert_eq!(document["actions"][0]["name"], "hello");
    assert_eq!(document["actions"][0]["command"][0], "/usr/bin/workprobe");
    assert_eq!(
        document["actions"][0]["environment"]["APPLIANCE"]["value"],
        "work-only"
    );
    let manifest = Manifest::parse(manifest_text).expect("appliance manifest parses");
    let action = manifest.action("hello").expect("hello action");
    assert_eq!(action.command, vec!["/usr/bin/workprobe"]);
    assert_eq!(find("work/input.txt").data, b"work-only appliance input\n");
}
