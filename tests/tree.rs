use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

use loom::tree::tree_entries;

#[test]
fn entries_record_the_executable_bit_and_refuse_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    for (name, mode) in [("plain", 0o644), ("tool", 0o755)] {
        let path = dir.path().join(name);
        fs::write(&path, name).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
    let patterns = ["**".to_string()];

    let found: Vec<(String, bool)> = tree_entries(dir.path(), &patterns)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.path, entry.executable))
        .collect();
    assert_eq!(
        found,
        [("plain".to_string(), false), ("tool".to_string(), true)]
    );

    symlink("plain", dir.path().join("link")).unwrap();
    let error = tree_entries(dir.path(), &patterns).unwrap_err();
    assert!(error.to_string().contains("symlink"), "{error}");
}
