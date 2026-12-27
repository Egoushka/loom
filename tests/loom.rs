use loom::error::Error;
use loom::manifest::Manifest;
use loom::workbench::{CacheState, RunOptions, Workbench};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;
use weft::sandbox::SandboxMode;
use weft::scheduler::{JobState, ResourceLimits};

fn manifest(actions: Value, capabilities: Value) -> Value {
    json!({
        "keel": "v1",
        "id": "https://example.org/demo/repo",
        "name": "demo",
        "version": "0.1.0",
        "summary": "Demo manifest for Loom tests.",
        "capabilities": capabilities,
        "actions": actions,
    })
}

fn workspace_capabilities() -> Value {
    json!({
        "ws.read": { "kind": "fs.read", "scope": "$workspace" },
        "ws.write": { "kind": "fs.write", "scope": "$workspace" },
        "ws.exec": { "kind": "process.exec", "scope": "$workspace" }
    })
}

fn build_action(script: &str) -> Value {
    json!({
        "name": "build",
        "command": ["sh", "-c", script],
        "cwd": ".",
        "inputs": ["src/**"],
        "outputs": ["out/**"],
        "purity": "pure",
        "cache": "content",
        "proof": "required",
        "requires": ["ws.read", "ws.write", "ws.exec"],
        "toolchain": ["demo@0.1.0"]
    })
}

fn open_workbench(root: &Path, manifest_value: &Value) -> (Workbench, PathBuf) {
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(manifest_value).unwrap(),
    )
    .unwrap();
    let workbench =
        Workbench::open(&manifest_path, root.join("state"), Some(repo.clone())).unwrap();
    (workbench, repo)
}

#[test]
fn environment_secret_refs_resolve_without_entering_keys_or_proofs() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let secrets = dir.path().join("secrets");
    fs::create_dir_all(&secrets).unwrap();
    let token_path = secrets.join("demo.token");
    fs::write(&token_path, "s3cr3t-value\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();

    let document = manifest(
        json!([{
            "name": "secret",
            "command": ["sh", "-c", "mkdir -p out && printf '%s:%s' \"$PUBLIC\" \"$TOKEN\" > out/result.txt"],
            "inputs": ["src/**"],
            "outputs": ["out/**"],
            "purity": "pure",
            "cache": "content",
            "proof": "required",
            "requires": ["ws.read", "ws.write", "ws.exec"],
            "environment": {
                "PUBLIC": { "value": "public-value" },
                "TOKEN": { "secret": "demo.token" }
            }
        }]),
        workspace_capabilities(),
    );
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let mut workbench = Workbench::open_with_secret_dir(
        &manifest_path,
        dir.path().join("state"),
        Some(repo.clone()),
        Some(secrets.clone()),
    )
    .unwrap();

    let plan = workbench.plan("secret").unwrap();
    assert_eq!(
        plan.key_fields["environment"],
        json!({
            "PUBLIC": { "value": "public-value" },
            "TOKEN": { "secret": "demo.token" }
        })
    );
    assert!(!plan.key_fields.to_string().contains("s3cr3t-value"));

    let first = workbench
        .run_action(
            "secret",
            RunOptions {
                grant: true,
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(first.ok);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "public-value:s3cr3t-value"
    );
    let summary_json = serde_json::to_string(&first).unwrap();
    assert!(!summary_json.contains("s3cr3t-value"), "{summary_json}");
    assert!(!plan.key_fields.to_string().contains("s3cr3t-value"));
    assert!(!fs::read_to_string(dir.path().join("state/events.jsonl"))
        .unwrap()
        .contains("s3cr3t-value"));

    // Rotating the secret value does not change the action key or its cache.
    fs::write(&token_path, "rotated\n").unwrap();
    fs::remove_dir_all(repo.join("out")).unwrap();
    let cached = workbench
        .run_action("secret", RunOptions::default())
        .unwrap();
    assert_eq!(cached.cache, CacheState::Hit);
    assert_eq!(cached.action_key, first.action_key);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "public-value:s3cr3t-value"
    );
    let rerun = workbench
        .run_action(
            "secret",
            RunOptions {
                cache: false,
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert_eq!(rerun.action_key, first.action_key);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "public-value:rotated"
    );

    let mut changed = document.clone();
    changed["actions"][0]["environment"]["TOKEN"] = json!({ "secret": "demo.token_v2" });
    fs::write(&manifest_path, serde_json::to_vec_pretty(&changed).unwrap()).unwrap();
    workbench.reload_manifest().unwrap();
    let other_plan = workbench.plan("secret").unwrap();
    assert_ne!(other_plan.key, plan.key);
    let error = workbench
        .run_action("secret", RunOptions::default())
        .unwrap_err();
    assert!(error.to_string().contains("demo.token_v2"), "{error}");
    assert!(!error.to_string().contains("rotated"), "{error}");

    let mut bad = document.clone();
    bad["actions"][0]["environment"] = json!({ "TOKEN": { "value": "x", "secret": "y" } });
    assert!(Manifest::parse(&serde_json::to_string(&bad).unwrap()).is_err());
    let mut bad_name = document;
    bad_name["actions"][0]["environment"] = json!({ "1BAD": { "value": "x" } });
    assert!(Manifest::parse(&serde_json::to_string(&bad_name).unwrap()).is_err());
}

#[test]
fn bundled_example_manifest_plans() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/hello");
    let manifest = Manifest::load(&root.join("keel.json")).unwrap();
    let plan = loom::action::plan_action(&manifest, "build", &root).unwrap();
    assert_eq!(plan.action.name, "build");
    assert_eq!(plan.action.effective_proof(), "required");
    assert!(plan.key.starts_with("sha256:"));
}

#[test]
fn keys_match_python_reference_and_digest_ignores_provenance() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src/.git")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    fs::write(repo.join("src/run.sh"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(repo.join("src/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(repo.join("src/.git/ignored"), "no").unwrap();
    let document = json!({
        "keel": "v1",
        "id": "https://example.org/acme/scanner",
        "name": "scanner",
        "version": "0.4.0",
        "summary": "Scan a diff for risky patterns and prove the check before merge.",
        "capabilities": {},
        "actions": [{
            "name": "test",
            "command": ["sh", "scripts/check.sh"],
            "cwd": ".",
            "inputs": ["src/**"],
            "outputs": ["proofs/test.json"],
            "purity": "effectful",
            "cache": "none",
            "proof": "required",
            "requires": [],
            "toolchain": ["scanner@0.4.0"],
            "timeoutSeconds": 1800
        }]
    });
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let parsed = Manifest::load(&manifest_path).unwrap();
    let plan = loom::action::plan_action(&parsed, "test", &repo).unwrap();
    assert_eq!(
        plan.tree,
        "sha256:abd706510564c75bac30966229feaed5684db93675715f54ed6c8c5df214a3cc"
    );
    assert_eq!(
        plan.key,
        "sha256:18461703daa66ef47e8440b47e475fcc408a9ef635f2541f699e527dabc8643c"
    );

    let mut with_provenance = document.clone();
    with_provenance["provenance"] = json!({
        "publisher": "someone",
        "signature": { "alg": "ed25519", "key": "abc", "sig": "def" }
    });
    let other = Manifest::parse(&serde_json::to_string(&with_provenance).unwrap()).unwrap();
    assert_eq!(parsed.digest, other.digest);
}

#[test]
fn manifest_validation_rejects_bad_actions() {
    let cases = [
        json!({ "name": "Bad", "command": ["sh"], "inputs": [], "purity": "pure" }),
        json!({ "name": "empty", "command": [], "inputs": [], "purity": "pure" }),
        json!({ "name": "purity", "command": ["sh"], "inputs": [], "purity": "strange" }),
        json!({ "name": "needs", "command": ["sh"], "inputs": [], "purity": "pure", "requires": ["missing"] }),
        json!({ "name": "escape", "command": ["sh"], "inputs": ["../secret"], "purity": "pure" }),
        json!({ "name": "absolute", "command": ["sh"], "inputs": ["/etc/passwd"], "purity": "pure" }),
        json!({ "name": "cwd", "command": ["sh"], "inputs": [], "cwd": "../up", "purity": "pure" }),
        json!({ "name": "cache", "command": ["sh"], "inputs": [], "purity": "pure", "cache": "always" }),
        json!({ "name": "proof", "command": ["sh"], "inputs": [], "purity": "pure", "proof": "maybe" }),
        json!({ "name": "timeout", "command": ["sh"], "inputs": [], "purity": "pure", "timeoutSeconds": 0 }),
        json!({ "name": "empty-limits", "command": ["sh"], "inputs": [], "purity": "pure", "limits": {} }),
        json!({ "name": "zero-limit", "command": ["sh"], "inputs": [], "purity": "pure", "limits": { "openFiles": 0 } }),
        json!({ "name": "unknown-limit", "command": ["sh"], "inputs": [], "purity": "pure", "limits": { "bogus": 1 } }),
    ];
    for action in cases {
        let document = manifest(json!([action]), json!({}));
        assert!(
            Manifest::parse(&serde_json::to_string(&document).unwrap()).is_err(),
            "accepted invalid action {document}"
        );
    }
    let action = build_action("printf ok");
    let duplicate = manifest(json!([action.clone(), action]), workspace_capabilities());
    assert!(Manifest::parse(&serde_json::to_string(&duplicate).unwrap()).is_err());
}

#[test]
fn resource_limits_parse_and_apply() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([
            {
                "name": "limited",
                "command": ["sh", "-c", "mkdir -p out; dd if=/dev/zero of=out/big bs=1024 count=8"],
                "inputs": [],
                "outputs": ["out/**"],
                "purity": "effectful",
                "cache": "none",
                "limits": { "fileSizeBytes": 1024 }
            },
            {
                "name": "fds",
                "command": ["sh", "-c", "i=3; while [ $i -lt 64 ]; do eval \"exec $i</dev/null\"; i=$((i+1)); done"],
                "inputs": [],
                "outputs": [],
                "purity": "effectful",
                "cache": "none"
            }
        ]),
        json!({}),
    );
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let summary = workbench
        .run_action(
            "limited",
            RunOptions {
                sandbox: SandboxMode::None,
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(!summary.ok);
    assert_eq!(summary.state, "failed");
    let summary = workbench
        .run_action(
            "fds",
            RunOptions {
                sandbox: SandboxMode::None,
                limits: ResourceLimits {
                    open_files: Some(16),
                    ..ResourceLimits::default()
                },
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(!summary.ok);
    assert_eq!(summary.state, "failed");
}

#[test]
fn grants_cache_restore_and_proofs_work_end_to_end() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([build_action(
            "mkdir -p out && cat src/a.txt > out/result.txt"
        )]),
        workspace_capabilities(),
    );
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();

    let refused = workbench
        .run_action("build", RunOptions::default())
        .unwrap_err();
    match refused {
        Error::MissingCapability { missing, .. } => assert_eq!(missing.len(), 3),
        other => panic!("unexpected error: {other}"),
    }
    assert!(workbench.kernel().jobs().is_empty());
    assert_eq!(workbench.proof_count().unwrap(), 0);

    let grant_options = RunOptions {
        grant: true,
        ..RunOptions::default()
    };
    let first = workbench.run_action("build", grant_options).unwrap();
    assert!(first.ok);
    assert_eq!(first.cache, CacheState::Miss);
    assert_eq!(first.state, "succeeded");
    assert_eq!(first.exit_code, Some(0));
    assert!(first.job_id.is_some());
    let outputs = first.outputs.as_ref().unwrap();
    assert_eq!(outputs.files.len(), 1);
    assert_eq!(outputs.files[0].path, "out/result.txt");
    assert_eq!(outputs.files[0].size, 6);
    let proof = first.proof.as_ref().unwrap().clone();
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );
    assert_eq!(workbench.kernel().active_grants().len(), 3);

    let created = workbench.grant_action("build").unwrap();
    assert!(created.is_empty());
    assert_eq!(workbench.kernel().active_grants().len(), 3);

    fs::remove_dir_all(repo.join("out")).unwrap();
    let second = workbench
        .run_action("build", RunOptions::default())
        .unwrap();
    assert_eq!(second.cache, CacheState::Hit);
    assert_eq!(second.action_key, first.action_key);
    assert_eq!(second.outputs.as_ref().unwrap().tree, outputs.tree);
    assert_eq!(second.proof.as_ref().unwrap().record, proof.record);
    assert_eq!(second.job_id, first.job_id);
    assert_eq!(workbench.kernel().jobs().len(), 1);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );

    fs::write(repo.join("src/a.txt"), "world!\n").unwrap();
    let third = workbench
        .run_action("build", RunOptions::default())
        .unwrap();
    assert_eq!(third.cache, CacheState::Miss);
    assert_ne!(third.action_key, first.action_key);
    assert_ne!(third.job_id, first.job_id);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "world!\n"
    );

    let (plan, verified) = workbench.proof_for_current_tree("build").unwrap();
    assert_eq!(plan.key, third.action_key);
    let verified = verified.unwrap();
    assert!(verified.body.ok);
    assert_eq!(verified.body.exit_code, Some(0));
    assert_eq!(verified.body.action_key, third.action_key);
    assert_eq!(verified.body.manifest.digest, workbench.manifest().digest);
    let checked = workbench.verify_record(&verified.record).unwrap();
    assert_eq!(checked.digest, verified.digest);
}

#[test]
fn failed_proofs_do_not_hide_earlier_cached_outputs() {
    let dir = tempdir().unwrap();
    let script = "if [ -f flag ]; then exit 7; fi; mkdir -p out && printf ok > out/x";
    let document = manifest(json!([build_action(script)]), workspace_capabilities());
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();

    let grant_options = RunOptions {
        grant: true,
        ..RunOptions::default()
    };
    let first = workbench.run_action("build", grant_options).unwrap();
    assert!(first.ok);
    let first_record = first.proof.as_ref().unwrap().record.clone();
    assert_eq!(fs::read_to_string(repo.join("out/x")).unwrap(), "ok");

    fs::write(repo.join("flag"), "fail now").unwrap();
    fs::remove_dir_all(repo.join("out")).unwrap();
    let failed = workbench
        .run_action(
            "build",
            RunOptions {
                cache: false,
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(!failed.ok);
    assert_eq!(failed.state, "failed");
    assert_eq!(failed.exit_code, Some(7));
    assert_eq!(failed.cache, CacheState::Disabled);
    assert!(failed.outputs.is_none());
    let failed_record = failed.proof.as_ref().unwrap().record.clone();
    assert_ne!(failed_record, first_record);
    assert!(!repo.join("out").exists());

    let (_, latest) = workbench.proof_for_current_tree("build").unwrap();
    let latest = latest.unwrap();
    assert!(!latest.body.ok);
    assert_eq!(latest.body.exit_code, Some(7));
    assert!(latest.body.outputs.is_none());

    let cached = workbench
        .run_action("build", RunOptions::default())
        .unwrap();
    assert_eq!(cached.cache, CacheState::Hit);
    assert!(cached.ok);
    assert_eq!(cached.proof.as_ref().unwrap().record, first_record);
    assert_eq!(fs::read_to_string(repo.join("out/x")).unwrap(), "ok");
    assert_eq!(workbench.kernel().jobs().len(), 2);
}

#[test]
fn sandbox_policy_refusals_are_not_recorded_as_proofs() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([{
            "name": "inspect",
            "command": ["sh", "-c", "printf hi"],
            "inputs": ["src/**"],
            "outputs": [],
            "purity": "read",
            "cache": "none",
            "proof": "required",
            "requires": ["env"]
        }]),
        json!({ "env": { "kind": "env.read" } }),
    );
    let (mut workbench, _repo) = open_workbench(dir.path(), &document);
    let error = workbench
        .run_action(
            "inspect",
            RunOptions {
                grant: true,
                ..RunOptions::default()
            },
        )
        .unwrap_err();
    match error {
        Error::Weft(weft::Error::Sandbox(message)) => {
            assert!(message.contains("sandbox mapping"), "{message}");
        }
        other => panic!("unexpected error: {other}"),
    }
    assert_eq!(workbench.proof_count().unwrap(), 0);
    assert!(workbench
        .proof_for_current_tree("inspect")
        .unwrap()
        .1
        .is_none());
    let jobs = workbench.kernel().jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state, JobState::Failed);
}

#[test]
fn action_timeout_override_records_a_failed_verdict() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([{
            "name": "slow",
            "command": ["sh", "-c", "sleep 5; mkdir -p out; printf late > out/x"],
            "inputs": ["src/**"],
            "outputs": ["out/**"],
            "purity": "effectful",
            "cache": "none",
            "proof": "required",
            "timeoutSeconds": 30
        }]),
        json!({}),
    );
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let summary = workbench
        .run_action(
            "slow",
            RunOptions {
                sandbox: SandboxMode::None,
                timeout_ms: Some(100),
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(!summary.ok);
    assert_eq!(summary.state, "failed");
    assert_eq!(summary.exit_code, None);
    assert_eq!(summary.sandbox.as_deref(), Some("none"));
    assert!(summary
        .error
        .as_deref()
        .is_some_and(|error| error.contains("timed out after 100 ms")));
    let proof = summary.proof.as_ref().unwrap();
    let verified = workbench.verify_record(&proof.record).unwrap();
    assert!(!verified.body.ok);
    assert_eq!(verified.body.exit_code, None);
    assert!(verified.body.outputs.is_none());
    assert_eq!(workbench.kernel().jobs().len(), 1);
    assert_eq!(workbench.kernel().jobs()[0].state, JobState::Failed);
}

#[test]
fn tampered_records_and_output_objects_force_a_rerun_and_repair() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([build_action(
            "mkdir -p out && cat src/a.txt > out/result.txt"
        )]),
        workspace_capabilities(),
    );
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let first = workbench
        .run_action(
            "build",
            RunOptions {
                grant: true,
                ..RunOptions::default()
            },
        )
        .unwrap();
    let first_record = first.proof.as_ref().unwrap().record.clone();
    let output_hash = first.outputs.as_ref().unwrap().files[0].hash.clone();
    let record_hex = first_record.strip_prefix("sha256:").unwrap();
    let record_path = workbench
        .state_dir()
        .join("cas/objects")
        .join(&record_hex[..2])
        .join(record_hex);
    fs::write(&record_path, b"{}").unwrap();

    fs::remove_dir_all(repo.join("out")).unwrap();
    let rerun = workbench
        .run_action("build", RunOptions::default())
        .unwrap();
    assert_eq!(rerun.cache, CacheState::Miss);
    assert!(rerun.ok);
    assert_ne!(rerun.proof.as_ref().unwrap().record, first_record);
    assert_eq!(workbench.kernel().jobs().len(), 2);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );

    let output_hex = output_hash.strip_prefix("sha256:").unwrap();
    let output_path = workbench
        .state_dir()
        .join("cas/objects")
        .join(&output_hex[..2])
        .join(output_hex);
    fs::write(&output_path, b"corrupt").unwrap();
    fs::remove_dir_all(repo.join("out")).unwrap();
    let repaired = workbench
        .run_action("build", RunOptions::default())
        .unwrap();
    assert_eq!(repaired.cache, CacheState::Miss);
    assert!(repaired.ok);
    assert_eq!(workbench.kernel().jobs().len(), 3);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );
    assert!(workbench.kernel().cas().verify(&output_hash).unwrap());
}

fn run_loom(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    run_loom_env(args, stdin, &[])
}

fn run_loom_env(
    args: &[&str],
    stdin: Option<&str>,
    envs: &[(&str, &str)],
) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_loom"));
    command.args(args);
    command.env_remove("LOOM_TOKEN");
    command.env_remove("LOOM_TOKEN_FILE");
    for (key, value) in envs {
        command.env(key, value);
    }
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    if let Some(input) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(input.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

struct Daemon {
    child: Child,
    socket: PathBuf,
    announce: Value,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_daemon(dir: &Path, manifest_path: &Path, state: &Path, repo: &Path) -> Daemon {
    start_daemon_with(dir, manifest_path, state, repo, &[], &[])
}

fn start_daemon_with(
    dir: &Path,
    manifest_path: &Path,
    state: &Path,
    repo: &Path,
    extra_args: &[&str],
    envs: &[(&str, &str)],
) -> Daemon {
    let socket = dir.join("loom.sock");
    let mut command = Command::new(env!("CARGO_BIN_EXE_loom"));
    command
        .arg("--dir")
        .arg(state)
        .arg("--manifest")
        .arg(manifest_path)
        .arg("--workspace")
        .arg(repo)
        .args(["serve", "--socket"])
        .arg(&socket)
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("daemon exited before listening: {status}: {stderr}");
        }
        if UnixStream::connect(&socket).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("daemon did not listen at {}", socket.display());
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut line = String::new();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    reader.read_line(&mut line).unwrap();
    let announce: Value = serde_json::from_str(line.trim())
        .unwrap_or_else(|error| panic!("invalid daemon announce {line:?}: {error}"));
    Daemon {
        child,
        socket,
        announce,
    }
}

#[test]
fn daemon_serves_remote_cli_console_and_refuses_a_second_listener() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let document = manifest(
        json!([build_action(
            "mkdir -p out && cat src/a.txt > out/result.txt"
        )]),
        workspace_capabilities(),
    );
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let state = dir.path().join("state");
    let daemon = start_daemon(dir.path(), &manifest_path, &state, &repo);
    assert_eq!(daemon.announce["protocol"], "loom/v1");
    assert_eq!(daemon.announce["manifest"]["name"], "demo");
    assert_eq!(daemon.announce["manifest"]["version"], "0.1.0");
    let mode = fs::metadata(&daemon.socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "daemon socket should be owner-only");
    let socket_s = daemon.socket.to_str().unwrap();

    let response = weft::protocol::call(
        &daemon.socket,
        &weft::protocol::Request::new("bogus", json!({})),
    )
    .unwrap();
    assert!(!response.ok);
    let error = response.error.unwrap();
    assert_eq!(error.kind, "invalid_input");
    assert!(error.message.contains("unknown operation"), "{error:?}");

    let response = weft::protocol::call(
        &daemon.socket,
        &weft::protocol::Request::new("run", json!({ "action": "build", "timeoutMs": 0 })),
    )
    .unwrap();
    assert!(!response.ok);
    assert_eq!(response.error.unwrap().kind, "invalid_input");

    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "plan", "build", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let plan: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(plan["action"], "build");
    assert_eq!(plan["requires"].as_array().unwrap().len(), 3);
    assert!(plan["keyFields"].is_object());
    let action_key = plan["key"].as_str().unwrap().to_string();
    assert!(action_key.starts_with("sha256:"));

    let (code, stdout, stderr) =
        run_loom(&["--socket", socket_s, "requires", "build", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let requires: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(requires.as_array().unwrap().len(), 3);
    assert_eq!(requires[0]["alias"], "ws.read");

    let (code, _stdout, stderr) = run_loom(&["--socket", socket_s, "run", "build"], None);
    assert_eq!(code, 1);
    assert!(stderr.contains("missing capability grants"), "{stderr}");
    assert!(!stderr.contains("missing_capability:"), "{stderr}");

    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "status", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["jobs"]["queued"], 0);
    assert_eq!(status["proofs"], 0);
    assert_eq!(status["grants"].as_array().unwrap().len(), 0);

    let (code, stdout, stderr) = run_loom(
        &["--socket", socket_s, "run", "build", "--grant", "--json"],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let first: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(first["cache"], "miss");
    assert_eq!(first["ok"], true);
    assert_eq!(first["actionKey"], action_key);
    let record = first["proof"]["record"].as_str().unwrap().to_string();
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );
    let (code, stdout, stderr) =
        run_loom(&["--socket", socket_s, "grant", "build", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let grant: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(grant["action"], "build");
    assert_eq!(grant["created"].as_array().unwrap().len(), 0);

    fs::remove_dir_all(repo.join("out")).unwrap();
    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "run", "build", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let second: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(second["cache"], "hit");
    assert_eq!(second["proof"]["record"], record);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );

    let (code, stdout, stderr) =
        run_loom(&["--socket", socket_s, "proof", "build", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let proof: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(proof["actionKey"], action_key);
    assert_eq!(proof["proof"]["record"], record);
    assert_eq!(proof["proof"]["body"]["ok"], true);

    let (code, stdout, stderr) =
        run_loom(&["--socket", socket_s, "verify", &record, "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let verified: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["record"], record);
    assert_eq!(verified["body"]["actionKey"], action_key);

    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "status"], None);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("grants: 3 active"), "{stdout}");
    assert!(stdout.contains("proofs: 1"), "{stdout}");

    let (code, stdout, stderr) = run_loom(
        &["--socket", socket_s, "console"],
        Some("plan build --json\nstatus\nrun build --json\nquit\n"),
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("\"actionKey\""), "{stdout}");
    assert!(stdout.contains("grants: 3 active"), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");

    let (code, _stdout, stderr) = run_loom(
        &[
            "--dir",
            state.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "serve",
            "--socket",
            socket_s,
        ],
        None,
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("already in use"), "{stderr}");
}

#[test]
fn daemon_replaces_stale_socket_and_reloads_manifest() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let document = manifest(json!([build_action("true")]), workspace_capabilities());
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let state = dir.path().join("state");
    let socket = dir.path().join("loom.sock");
    {
        let stale = UnixListener::bind(&socket).unwrap();
        drop(stale);
    }
    assert!(socket.exists(), "stale socket path should remain");

    let daemon = start_daemon(dir.path(), &manifest_path, &state, &repo);
    let socket_s = daemon.socket.to_str().unwrap();
    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "status", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["manifest"]["version"], "0.1.0");

    let mut updated = document;
    updated["version"] = json!("0.2.0");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&updated).unwrap()).unwrap();
    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "status", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["manifest"]["version"], "0.2.0");
    let (code, stdout, stderr) = run_loom(&["--socket", socket_s, "plan", "build", "--json"], None);
    assert_eq!(code, 0, "{stderr}");
    let plan: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(plan["manifest"]["version"], "0.2.0");
}

#[test]
fn cli_and_console_cover_plan_grant_run_cache_proof_and_verify() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let document = manifest(
        json!([build_action(
            "mkdir -p out && cat src/a.txt > out/result.txt"
        )]),
        workspace_capabilities(),
    );
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let state = dir.path().join("state");
    let state_s = state.to_str().unwrap();
    let manifest_s = manifest_path.to_str().unwrap();

    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "plan",
            "build",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let plan: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(plan["action"], "build");
    assert_eq!(plan["requires"].as_array().unwrap().len(), 3);
    assert!(plan["key"].as_str().unwrap().starts_with("sha256:"));
    assert!(!state.exists());

    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "requires",
            "build",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let requires: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(requires.as_array().unwrap().len(), 3);

    let (code, _stdout, stderr) = run_loom(
        &["--dir", state_s, "--manifest", manifest_s, "run", "build"],
        None,
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("missing capability grants"), "{stderr}");

    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "run",
            "build",
            "--grant",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let first: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(first["cache"], "miss");
    assert_eq!(first["ok"], true);
    assert_eq!(first["outputs"]["files"][0]["path"], "out/result.txt");
    let record = first["proof"]["record"].as_str().unwrap().to_string();
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );

    fs::remove_dir_all(repo.join("out")).unwrap();
    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "run",
            "build",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let second: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(second["cache"], "hit");
    assert_eq!(second["proof"]["record"], record);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "hello\n"
    );

    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "status",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["jobs"]["succeeded"], 1);
    assert_eq!(status["jobs"]["failed"], 0);
    assert_eq!(status["proofs"], 1);
    assert_eq!(status["grants"].as_array().unwrap().len(), 3);

    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "proof",
            "build",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let proof: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(proof["proof"]["body"]["ok"], true);
    assert_eq!(proof["proof"]["record"], record);

    let (code, stdout, stderr) = run_loom(
        &[
            "--dir",
            state_s,
            "--manifest",
            manifest_s,
            "verify",
            &record,
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "{stderr}");
    let verified: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["record"], record);
    assert_eq!(verified["body"]["actionKey"], plan["key"]);

    let (code, stdout, stderr) = run_loom(
        &["--dir", state_s, "--manifest", manifest_s, "console"],
        Some("plan build --json\nrequires build --json\nrun build --json\nstatus\nquit\n"),
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("\"cache\": \"hit\""), "{stdout}");
    assert!(stdout.contains("\"actionKey\""), "{stdout}");
    assert!(stdout.contains("grants: 3 active"), "{stdout}");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn dependency_graph_validates_and_plans_dependencies_first() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([
            {
                "name": "finish",
                "command": ["sh", "-c", "mkdir -p dist && cat out/gen.txt > dist/final.txt"],
                "inputs": ["out/**"],
                "outputs": ["dist/**"],
                "purity": "pure",
                "cache": "content",
                "proof": "required",
                "requires": ["ws.read", "ws.write", "ws.exec"],
                "dependsOn": ["prepare"]
            },
            {
                "name": "prepare",
                "command": ["sh", "-c", "mkdir -p out && cat src/a.txt > out/gen.txt"],
                "inputs": ["src/**"],
                "outputs": ["out/**"],
                "purity": "pure",
                "cache": "content",
                "proof": "required",
                "requires": ["ws.read", "ws.write", "ws.exec"]
            }
        ]),
        workspace_capabilities(),
    );
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();

    let graph = workbench.plan_graph("finish").unwrap();
    assert_eq!(graph.root, "finish");
    let order: Vec<&str> = graph
        .nodes
        .iter()
        .map(|node| node.action.name.as_str())
        .collect();
    assert_eq!(order, ["prepare", "finish"]);
    assert_eq!(
        graph.nodes[0].key,
        "sha256:a83c19a2683cbc63c75ae82386ac8f083d37b69f7ca746f39af97755db5535c8"
    );
    assert_eq!(graph.nodes[1].key_fields["dependsOn"], json!(["prepare"]));
    let graph_digest_before = graph.digest.clone();

    // Running the graph produces inputs consumed by the dependent action and
    // re-plans it so its key covers the generated file tree.
    let first = workbench
        .run_graph(
            "finish",
            RunOptions {
                grant: true,
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(first.ok);
    assert_eq!(first.failed, None);
    assert_eq!(
        first
            .nodes
            .iter()
            .map(|node| node.action.as_str())
            .collect::<Vec<_>>(),
        ["prepare", "finish"]
    );
    assert_eq!(
        first.nodes[1].action_key,
        "sha256:982012cbcae07720daec81f5f04d9b9ee600118506155c4859723f6a50b3333d"
    );
    assert_eq!(
        first.nodes[1].input_tree,
        "sha256:5cff1f9a263e6f8037387438c9f063272fd90892ed5160a88c9231681d45711e"
    );
    assert_ne!(first.graph_digest, graph_digest_before);
    assert_eq!(
        fs::read_to_string(repo.join("dist/final.txt")).unwrap(),
        "hello\n"
    );
    for node in &first.nodes {
        let proof = node.proof.as_ref().unwrap();
        let verified = workbench.verify_record(&proof.record).unwrap();
        assert!(verified.body.ok);
        assert_eq!(verified.body.action_key, node.action_key);
    }

    // Planning after execution includes the generated tree and matches the
    // executed graph digest; a second run is fully cached.
    let graph_after = workbench.plan_graph("finish").unwrap();
    assert_eq!(graph_after.digest, first.graph_digest);
    assert_eq!(graph_after.nodes[1].key, first.nodes[1].action_key);
    let jobs_after_first = workbench.kernel().jobs().len();
    fs::remove_dir_all(repo.join("out")).unwrap();
    fs::remove_dir_all(repo.join("dist")).unwrap();
    let second = workbench
        .run_graph("finish", RunOptions::default())
        .unwrap();
    assert!(second.ok);
    assert_eq!(second.graph_digest, first.graph_digest);
    assert!(second
        .nodes
        .iter()
        .all(|node| node.cache == CacheState::Hit));
    assert_eq!(workbench.kernel().jobs().len(), jobs_after_first);
    assert_eq!(
        fs::read_to_string(repo.join("dist/final.txt")).unwrap(),
        "hello\n"
    );
}

#[test]
fn dependency_graph_stops_at_first_failed_node() {
    let dir = tempdir().unwrap();
    let document = manifest(
        json!([
            {
                "name": "finish",
                "command": ["sh", "-c", "mkdir -p dist && printf should-not-run > dist/final.txt"],
                "inputs": ["src/**"],
                "outputs": ["dist/**"],
                "purity": "pure",
                "cache": "content",
                "proof": "required",
                "requires": ["ws.read", "ws.write", "ws.exec"],
                "dependsOn": ["prepare"]
            },
            {
                "name": "prepare",
                "command": ["sh", "-c", "exit 9"],
                "inputs": ["src/**"],
                "outputs": ["out/**"],
                "purity": "pure",
                "cache": "content",
                "proof": "required",
                "requires": ["ws.read", "ws.write", "ws.exec"]
            }
        ]),
        workspace_capabilities(),
    );
    let (mut workbench, repo) = open_workbench(dir.path(), &document);
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let result = workbench
        .run_graph(
            "finish",
            RunOptions {
                grant: true,
                ..RunOptions::default()
            },
        )
        .unwrap();
    assert!(!result.ok);
    assert_eq!(result.failed.as_deref(), Some("prepare"));
    assert_eq!(result.nodes.len(), 1);
    assert_eq!(result.nodes[0].action, "prepare");
    assert!(!result.nodes[0].ok);
    assert!(!repo.join("dist/final.txt").exists());
    assert_eq!(workbench.kernel().jobs().len(), 1);
}

#[test]
fn dependency_graph_rejects_invalid_edges() {
    let base = |dependencies: Value| {
        manifest(
            json!([
                {
                    "name": "one",
                    "command": ["true"],
                    "purity": "pure",
                    "dependsOn": dependencies
                },
                {
                    "name": "two",
                    "command": ["true"],
                    "purity": "pure"
                }
            ]),
            json!({}),
        )
    };
    for bad in [
        json!(["missing"]),
        json!(["one"]),
        json!(["two", "two"]),
        json!(["../two"]),
    ] {
        let document = base(bad.clone());
        let error = Manifest::parse(&serde_json::to_string(&document).unwrap()).unwrap_err();
        assert!(
            error.to_string().contains("depends") || error.to_string().contains("depend"),
            "{bad}: {error}"
        );
    }
    let cycle = manifest(
        json!([
            { "name": "one", "command": ["true"], "purity": "pure", "dependsOn": ["two"] },
            { "name": "two", "command": ["true"], "purity": "pure", "dependsOn": ["one"] }
        ]),
        json!({}),
    );
    let error = Manifest::parse(&serde_json::to_string(&cycle).unwrap()).unwrap_err();
    assert!(error.to_string().contains("cycle"), "{error}");
}

#[test]
fn daemon_requires_configured_token_and_remote_client_sends_it() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let document = manifest(
        json!([build_action(
            "mkdir -p out && cat src/a.txt > out/result.txt"
        )]),
        workspace_capabilities(),
    );
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let state = dir.path().join("state");
    let token_path = dir.path().join("token");
    fs::write(&token_path, "s3cret-token\n").unwrap();
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
    let token_s = token_path.to_str().unwrap();
    let daemon = start_daemon_with(
        dir.path(),
        &manifest_path,
        &state,
        &repo,
        &["--token-file", token_s],
        &[],
    );
    assert_eq!(daemon.announce["auth"], true);
    let socket_s = daemon.socket.to_str().unwrap();

    let response = weft::protocol::call(
        &daemon.socket,
        &weft::protocol::Request::new("status", json!({})),
    )
    .unwrap();
    assert!(!response.ok);
    assert_eq!(response.error.unwrap().kind, "unauthorized");

    let response = weft::protocol::call(
        &daemon.socket,
        &weft::protocol::Request::new("status", json!({})).with_auth("wrong-token"),
    )
    .unwrap();
    assert!(!response.ok);
    assert_eq!(response.error.unwrap().kind, "unauthorized");

    let response = weft::protocol::call(
        &daemon.socket,
        &weft::protocol::Request::new("status", json!({})).with_auth("s3cret-token"),
    )
    .unwrap();
    assert!(response.ok, "{:?}", response.error);
    assert_eq!(response.result.unwrap()["proofs"], 0);

    // Remote CLI without a token fails; env token and token-file both work.
    let (code, _stdout, stderr) = run_loom_env(&["--socket", socket_s, "status"], None, &[]);
    assert_ne!(code, 0);
    assert!(stderr.contains("valid auth token required"), "{stderr}");
    let (code, _stdout, stderr) = run_loom_env(
        &["--socket", socket_s, "status"],
        None,
        &[("LOOM_TOKEN", "wrong-token")],
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("valid auth token required"), "{stderr}");

    let (code, stdout, stderr) = run_loom_env(
        &["--socket", socket_s, "plan", "build", "--json"],
        None,
        &[("LOOM_TOKEN", "s3cret-token")],
    );
    assert_eq!(code, 0, "{stderr}");
    let plan: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(plan["action"], "build");

    let (code, stdout, stderr) = run_loom_env(
        &["--socket", socket_s, "run", "build", "--grant", "--json"],
        None,
        &[("LOOM_TOKEN_FILE", token_s)],
    );
    assert_eq!(code, 0, "{stderr}");
    let run: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(run["ok"], true);

    // Global --token-file also authenticates the remote client.
    let (code, _stdout, stderr) = run_loom_env(
        &[
            "--token-file",
            token_s,
            "--socket",
            socket_s,
            "status",
            "--json",
        ],
        None,
        &[],
    );
    assert_eq!(code, 0, "{stderr}");

    // Environment-configured daemon token (LOOM_TOKEN_FILE).
    let daemon2 = start_daemon_with(
        &dir.path().join("second"),
        &manifest_path,
        &state,
        &repo,
        &[],
        &[("LOOM_TOKEN_FILE", token_s)],
    );
    assert_eq!(daemon2.announce["auth"], true);
    let socket2 = daemon2.socket.to_str().unwrap();
    let (code, _stdout, stderr) = run_loom_env(&["--socket", socket2, "status"], None, &[]);
    assert_ne!(code, 0);
    assert!(stderr.contains("valid auth token required"), "{stderr}");
    let (code, _stdout, stderr) = run_loom_env(
        &["--socket", socket2, "status", "--json"],
        None,
        &[("LOOM_TOKEN", "s3cret-token")],
    );
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn daemon_status_and_plans_stay_responsive_while_a_run_holds_the_lock() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.txt"), "hello\n").unwrap();
    let document = manifest(
        json!([{
            "name": "slow",
            "command": ["sh", "-c", "i=0; while [ ! -e release ] && [ $i -lt 1200 ]; do sleep 0.05; i=$((i+1)); done; mkdir -p out && printf done > out/result.txt"],
            "inputs": ["src/**"],
            "outputs": ["out/**"],
            "purity": "effectful",
            "cache": "none",
            "proof": "required",
            "requires": ["ws.read", "ws.write", "ws.exec"]
        }]),
        workspace_capabilities(),
    );
    let manifest_path = repo.join("keel.json");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let state = dir.path().join("state");
    let daemon = start_daemon(dir.path(), &manifest_path, &state, &repo);
    let socket_s = daemon.socket.to_str().unwrap();

    // Grant first so the run only has to execute the slow job.
    let (code, _stdout, stderr) =
        run_loom(&["--socket", socket_s, "grant", "slow", "--json"], None);
    assert_eq!(code, 0, "{stderr}");

    let run_child = Command::new(env!("CARGO_BIN_EXE_loom"))
        .args([
            "--socket",
            socket_s,
            "run",
            "slow",
            "--sandbox",
            "none",
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // The job runs until this test writes `release`, so an answer that shows it running was given while the run held the lock,
    // however busy the machine is. A call that waited for the run would come back after the job's own 60 s limit, with it finished.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut saw_running = false;
    while Instant::now() < deadline {
        let status = weft::protocol::call_value(&daemon.socket, "status", json!({})).unwrap();
        if status["jobs"]["running"] == 1 {
            saw_running = true;
            assert_eq!(status["jobs"]["queued"], 0);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_running, "status never observed the running job");

    let plan =
        weft::protocol::call_value(&daemon.socket, "plan", json!({ "action": "slow" })).unwrap();
    assert_eq!(plan["action"], "slow");
    let graph =
        weft::protocol::call_value(&daemon.socket, "graph", json!({ "action": "slow" })).unwrap();
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 1);

    let status = weft::protocol::call_value(&daemon.socket, "status", json!({})).unwrap();
    assert_eq!(
        status["jobs"]["running"], 1,
        "plan or graph waited for the run to finish"
    );
    fs::write(repo.join("release"), "").unwrap();

    let output = run_child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["ok"], true);
    assert_eq!(
        fs::read_to_string(repo.join("out/result.txt")).unwrap(),
        "done"
    );
    let status = weft::protocol::call_value(&daemon.socket, "status", json!({})).unwrap();
    assert_eq!(status["jobs"]["running"], 0);
    assert_eq!(status["jobs"]["succeeded"], 1);
}

#[test]
fn value_flags_accept_both_spellings() {
    let parse = |line: &str| {
        let tokens: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        format!("{:?}", loom::args::parse(&tokens).unwrap())
    };
    for (spaced, joined) in [
        (
            "--dir d --manifest m --workspace w --socket s --secrets-dir k --token-file t status",
            "--dir=d --manifest=m --workspace=w --socket=s --secrets-dir=k --token-file=t status",
        ),
        (
            "run a --sandbox none --timeout-ms 5 --job-id j --cpu-seconds 1 --memory-bytes 2",
            "run a --sandbox=none --timeout-ms=5 --job-id=j --cpu-seconds=1 --memory-bytes=2",
        ),
        (
            "run a --file-size-bytes 3 --open-files 4 --processes 5 --grant --no-cache --json",
            "run a --file-size-bytes=3 --open-files=4 --processes=5 --grant --no-cache --json",
        ),
        (
            "serve --socket s --token-file t",
            "serve --socket=s --token-file=t",
        ),
    ] {
        assert_eq!(parse(spaced), parse(joined), "{spaced}");
    }
}
