use loom::error::Error;
use loom::solve::{
    execute, verify_solve_proof, verify_trace_document, SolveRequest, SolveSummary,
    MANAGED_CANDIDATE_PATH, MANAGED_INPUT_PATH,
};
use loom::workbench::{CacheState, Workbench};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn capabilities() -> Value {
    json!({
        "ws.read": { "kind": "fs.read", "scope": "$workspace" },
        "ws.write": { "kind": "fs.write", "scope": "$workspace" },
        "ws.exec": { "kind": "process.exec", "scope": "$workspace" }
    })
}

fn manifest(actions: Value) -> Value {
    json!({
        "keel": "v1",
        "id": "https://example.org/solve/demo",
        "name": "solve-demo",
        "version": "0.1.0",
        "summary": "Solve ladder test manifest.",
        "capabilities": capabilities(),
        "actions": actions,
    })
}

fn shell_action(
    name: &str,
    script: &str,
    inputs: &[&str],
    outputs: &[&str],
    requires: &[&str],
) -> Value {
    json!({
        "name": name,
        "command": ["sh", "-c", script],
        "cwd": ".",
        "inputs": inputs,
        "outputs": outputs,
        "purity": "pure",
        "cache": "content",
        "proof": "required",
        "requires": requires,
    })
}

fn open_workbench(root: &Path, document: &Value) -> (Workbench, PathBuf, PathBuf) {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let manifest_path = repo.join("keel.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    let state = root.join("state");
    let workbench = Workbench::open(&manifest_path, &state, Some(repo.clone())).unwrap();
    (workbench, manifest_path, repo)
}

fn solve_request(value: Value) -> SolveRequest {
    serde_json::from_value(value).unwrap()
}

fn read_cas_json(workbench: &Workbench, record: &str) -> Value {
    let hash = record.strip_prefix("sha256:").unwrap();
    let bytes = workbench.kernel().cas().get(hash).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn verify_artifacts(workbench: &Workbench, summary: &SolveSummary) -> Value {
    let verified = verify_solve_proof(workbench.kernel(), &summary.proof.record).unwrap();
    assert_eq!(verified.body.format, "loom/v1/solve-proof");
    assert_eq!(verified.body.ok, summary.accepted);
    assert!(verified.body.cache_key.starts_with("sha256:"));
    let trace = read_cas_json(workbench, &summary.trace.record);
    let trace_check = verify_trace_document(&trace).unwrap();
    assert_eq!(trace_check.digest, summary.trace.digest);
    assert_eq!(trace_check.signatures, 1);
    assert_eq!(trace["keel"], "trace/v1");
    assert_eq!(trace["id"], summary.solve_id);
    assert_eq!(trace["actor"]["runtime"], "loom");
    assert_eq!(trace["outcome"]["verified"], summary.accepted);
    let recorded = workbench.kernel().trace(&summary.trace.id).unwrap();
    assert_eq!(recorded.role, trace["actor"]["role"].as_str().unwrap());
    assert_eq!(recorded.model, trace["actor"]["model"].as_str().unwrap());
    assert_eq!(recorded.label, summary.task);
    assert_eq!(recorded.action, "solve");
    assert_eq!(
        recorded.source,
        trace["decision"]["source"].as_str().unwrap()
    );
    assert_eq!(recorded.verified, summary.accepted);
    assert_eq!(recorded.accepted, Some(summary.accepted));
    assert_eq!(recorded.abstained, !summary.accepted);
    assert_eq!(recorded.score, trace["decision"]["score"].as_f64().unwrap());
    assert_eq!(
        recorded.latency_ms,
        trace["decision"]["latencyMs"].as_f64().unwrap()
    );
    assert_eq!(
        recorded.cost_usd,
        trace["outcome"]["costUsd"].as_f64().unwrap()
    );
    assert_eq!(
        recorded.prompt_digest,
        trace["task"]["promptDigest"].as_str().unwrap()
    );
    assert_eq!(
        recorded.proof_digest.as_deref(),
        Some(summary.proof.record.as_str())
    );
    assert_eq!(
        recorded.digest.as_deref(),
        Some(summary.trace.digest.as_str())
    );
    assert_eq!(recorded.privacy.label, summary.privacy.label);
    assert_eq!(recorded.privacy.egress, summary.privacy.egress);
    trace
}

struct TestHttp {
    endpoint: String,
    requests: Arc<Mutex<Vec<Value>>>,
    calls: Arc<AtomicUsize>,
}

fn read_http_request(stream: &mut TcpStream) -> Value {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "request ended before headers");
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]);
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buffer.len() < body_start + content_length {
        let read = stream.read(&mut chunk).unwrap();
        assert!(read > 0, "request ended before body");
        buffer.extend_from_slice(&chunk[..read]);
    }
    serde_json::from_slice(&buffer[body_start..body_start + content_length]).unwrap()
}

fn write_http_response(stream: &mut TcpStream, response: &Value) {
    let body = serde_json::to_vec(response).unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
}

fn start_http(responses: Vec<Value>) -> TestHttp {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let captured_requests = Arc::clone(&requests);
    let captured_calls = Arc::clone(&calls);
    thread::spawn(move || {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let request = read_http_request(&mut stream);
            captured_requests.lock().unwrap().push(request);
            captured_calls.fetch_add(1, Ordering::SeqCst);
            write_http_response(&mut stream, &response);
        }
    });
    TestHttp {
        endpoint: format!("http://{address}/infer"),
        requests,
        calls,
    }
}

#[test]
fn action_rung_accepts_caches_and_emits_verifiable_proof_and_trace() {
    let dir = tempdir().unwrap();
    let action = shell_action(
        "echo",
        "mkdir -p out && cat .loom/managed/input.txt > out/answer.txt && printf 'run\\n' >> runs.log",
        &[MANAGED_INPUT_PATH],
        &["out/**"],
        &["ws.read", "ws.write", "ws.exec"],
    );
    let (mut workbench, _, repo) = open_workbench(dir.path(), &manifest(json!([action])));
    let request = solve_request(json!({
        "task": "echo",
        "input": "hello world",
        "grant": true,
        "verifier": { "kind": "equals", "expected": "hello world" },
        "rungs": [{ "kind": "action", "action": "echo", "outputPath": "out/answer.txt" }]
    }));
    let first = execute(&mut workbench, request.clone()).unwrap();
    assert!(first.accepted, "{:?}", first.error);
    assert_eq!(first.answer.as_deref(), Some("hello world"));
    assert_eq!(first.accepted_rung.as_deref(), Some("action:echo"));
    assert_eq!(first.accepted_kind.as_deref(), Some("action"));
    assert_eq!(first.cache_state, CacheState::Miss);
    assert_eq!(first.cost_usd, 0.0);
    assert_eq!(first.model_calls, 0);
    assert_eq!(first.rungs.len(), 1);
    assert_eq!(first.rungs[0].status, "accepted");
    assert!(first.rungs[0].action_key.is_some());
    assert!(first
        .answer_digest
        .as_deref()
        .unwrap()
        .starts_with("sha256:"));
    let trace = verify_artifacts(&workbench, &first);
    assert_eq!(trace["decision"]["source"], "compiled");
    assert_eq!(trace["actor"]["role"], "runtime");
    assert_eq!(trace["outcome"]["verifier"], "equals");
    assert_eq!(fs::read_to_string(repo.join("runs.log")).unwrap(), "run\n");

    let second = execute(&mut workbench, request).unwrap();
    assert!(second.accepted);
    assert_eq!(second.cache_state, CacheState::Hit);
    assert_eq!(second.answer.as_deref(), Some("hello world"));
    assert_eq!(second.accepted_rung.as_deref(), Some("cache:cache"));
    assert_eq!(second.proof.record, first.proof.record);
    assert_eq!(second.rungs.len(), 1);
    assert_eq!(second.rungs[0].kind, "cache");
    assert_ne!(second.solve_id, first.solve_id);
    assert_ne!(second.trace.record, first.trace.record);
    let cached_trace = verify_artifacts(&workbench, &second);
    assert_eq!(cached_trace["decision"]["source"], "cache");
    assert_eq!(fs::read_to_string(repo.join("runs.log")).unwrap(), "run\n");
}

#[test]
fn trace_events_persist_and_replay_in_weft_log() {
    let dir = tempdir().unwrap();
    let action = shell_action(
        "echo",
        "mkdir -p out && cat .loom/managed/input.txt > out/answer.txt",
        &[MANAGED_INPUT_PATH],
        &["out/**"],
        &["ws.read", "ws.write", "ws.exec"],
    );
    let (mut workbench, manifest_path, repo) =
        open_workbench(dir.path(), &manifest(json!([action])));
    let request = solve_request(json!({
        "task": "echo",
        "input": "hello",
        "grant": true,
        "privacy": { "label": "private", "egress": "none" },
        "verifier": { "kind": "equals", "expected": "hello" },
        "rungs": [{ "kind": "action", "action": "echo", "outputPath": "out/answer.txt" }]
    }));
    let first = execute(&mut workbench, request.clone()).unwrap();
    let second = execute(&mut workbench, request).unwrap();
    assert!(first.accepted && second.accepted);
    assert_eq!(workbench.kernel().traces().len(), 2);
    let recorded_prompt = {
        let recorded = workbench.kernel().trace(&second.trace.id).unwrap();
        assert_eq!(recorded.source, "cache");
        assert_eq!(recorded.privacy.label, "private");
        assert_eq!(recorded.privacy.egress, "none");
        recorded.prompt_digest.clone()
    };
    let first_trace_id = first.trace.id.clone();
    let first_proof = first.proof.record.clone();
    let first_trace_digest = first.trace.digest.clone();
    workbench.kernel().verify().unwrap();
    drop(workbench);

    let state = dir.path().join("state");
    let reopened = Workbench::open(&manifest_path, &state, Some(repo)).unwrap();
    reopened.kernel().verify().unwrap();
    assert_eq!(reopened.kernel().traces().len(), 2);
    let replayed = reopened.kernel().trace(&first_trace_id).unwrap();
    assert_eq!(replayed.prompt_digest, recorded_prompt);
    assert_eq!(replayed.proof_digest, Some(first_proof));
    assert_eq!(replayed.digest, Some(first_trace_digest));
}

#[test]
fn verifier_rejection_escalates_from_action_to_retrieval_and_library_change_invalidates_cache() {
    let dir = tempdir().unwrap();
    let wrong = shell_action(
        "wrong",
        "cat .loom/managed/input.txt >/dev/null; printf 8",
        &[MANAGED_INPUT_PATH],
        &[],
        &["ws.read", "ws.exec"],
    );
    let (mut workbench, _, repo) = open_workbench(dir.path(), &manifest(json!([wrong])));
    fs::write(
        repo.join("library.jsonl"),
        "{\"task\":\"math\",\"text\":\"what is three plus four\",\"answer\":\"7\"}\n",
    )
    .unwrap();
    let request = solve_request(json!({
        "task": "math",
        "input": "what is three plus four?",
        "grant": true,
        "verifier": { "kind": "equals", "expected": "7" },
        "rungs": [
            { "kind": "action", "action": "wrong" },
            { "kind": "retrieve", "libraryPath": "library.jsonl", "minScore": 0.2 }
        ]
    }));
    let first = execute(&mut workbench, request.clone()).unwrap();
    assert!(first.accepted, "{:?}", first.error);
    assert_eq!(first.answer.as_deref(), Some("7"));
    assert_eq!(first.accepted_rung.as_deref(), Some("retrieve:library"));
    assert_eq!(first.accepted_kind.as_deref(), Some("retrieve"));
    assert_eq!(first.rungs.len(), 2);
    assert_eq!(first.rungs[0].kind, "action");
    assert_eq!(first.rungs[0].status, "rejected");
    assert_eq!(first.rungs[1].kind, "retrieve");
    assert_eq!(first.rungs[1].status, "accepted");
    assert!(first.rungs[1].score > 0.2);
    let trace = verify_artifacts(&workbench, &first);
    assert_eq!(trace["decision"]["source"], "retrieval");
    assert_eq!(trace["actor"]["role"], "librarian");

    fs::write(
        repo.join("library.jsonl"),
        "{\"task\":\"math\",\"text\":\"what is three plus four\",\"answer\":\"9\"}\n",
    )
    .unwrap();
    let second = execute(&mut workbench, request).unwrap();
    assert!(!second.accepted);
    assert_eq!(second.cache_state, CacheState::Miss);
    assert_eq!(second.rungs.len(), 2);
    assert_eq!(second.rungs[0].status, "rejected");
    assert_eq!(second.rungs[1].status, "rejected");
    assert!(second.error.is_some());
    let trace = verify_artifacts(&workbench, &second);
    assert_eq!(trace["outcome"]["verified"], false);
}

#[test]
fn http_reflex_then_model_records_requests_cost_tokens_and_calls() {
    let dir = tempdir().unwrap();
    let server = start_http(vec![
        json!({
            "answer": "no",
            "score": 0.9,
            "costUsd": 0.01,
            "tokensIn": 5,
            "tokensOut": 1,
            "model": "scout-v0"
        }),
        json!({
            "answer": "ok",
            "score": 0.95,
            "costUsd": 0.02,
            "tokensIn": 11,
            "tokensOut": 2,
            "model": "flagship-a"
        }),
    ]);
    let (mut workbench, _, _) = open_workbench(dir.path(), &manifest(json!([])));
    let request = solve_request(json!({
        "task": "classify",
        "input": "hello world",
        "privacy": { "label": "local", "egress": "approved" },
        "budget": { "maxUsd": 1.0, "maxModelCalls": 3 },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "reflex", "name": "scout", "endpoint": server.endpoint, "minScore": 0.5 },
            { "kind": "model", "name": "flagship", "model": "flagship-a", "endpoint": server.endpoint }
        ]
    }));
    let summary = execute(&mut workbench, request).unwrap();
    assert!(summary.accepted, "{:?}", summary.error);
    assert_eq!(summary.answer.as_deref(), Some("ok"));
    assert_eq!(summary.accepted_rung.as_deref(), Some("model:flagship"));
    assert_eq!(summary.cost_usd, 0.03);
    assert_eq!(summary.model_calls, 2);
    assert_eq!(summary.rungs.len(), 2);
    assert_eq!(summary.rungs[0].status, "rejected");
    assert_eq!(summary.rungs[0].model, "scout-v0");
    assert_eq!(summary.rungs[0].tokens_in, Some(5));
    assert_eq!(summary.rungs[1].status, "accepted");
    assert_eq!(summary.rungs[1].model, "flagship-a");
    assert_eq!(summary.rungs[1].tokens_out, Some(2));
    assert_eq!(server.calls.load(Ordering::SeqCst), 2);
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0]["task"], "classify");
    assert_eq!(requests[0]["input"], "hello world");
    assert_eq!(requests[0]["kind"], "reflex");
    assert_eq!(requests[0]["role"], "scout");
    assert_eq!(requests[0]["model"], "scout");
    assert_eq!(requests[0]["privacy"]["label"], "local");
    assert_eq!(requests[0]["privacy"]["egress"], "host");
    assert_eq!(requests[1]["kind"], "model");
    assert_eq!(requests[1]["role"], "conductor");
    assert_eq!(requests[1]["model"], "flagship-a");
    drop(requests);
    let trace = verify_artifacts(&workbench, &summary);
    assert_eq!(trace["decision"]["source"], "model");
    assert_eq!(trace["actor"]["role"], "conductor");
    assert_eq!(trace["actor"]["model"], "flagship-a");
    assert_eq!(trace["privacy"]["egress"], "host");
    assert_eq!(trace["outcome"]["costUsd"], 0.03);
}

#[test]
fn min_score_and_abstain_escalate_through_three_reflex_rungs() {
    let dir = tempdir().unwrap();
    let server = start_http(vec![
        json!({ "answer": "ok", "score": 0.99, "abstain": true }),
        json!({ "answer": "ok", "score": 0.4, "abstained": false }),
        json!({ "answer": "ok", "score": 0.99 }),
    ]);
    let (mut workbench, _, _) = open_workbench(dir.path(), &manifest(json!([])));
    let request = solve_request(json!({
        "task": "classify",
        "input": "hello",
        "privacy": { "label": "local", "egress": "approved" },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "reflex", "name": "r1", "endpoint": server.endpoint, "minScore": 0.8 },
            { "kind": "reflex", "name": "r2", "endpoint": server.endpoint, "minScore": 0.8 },
            { "kind": "reflex", "name": "r3", "endpoint": server.endpoint, "minScore": 0.8 }
        ]
    }));
    let summary = execute(&mut workbench, request).unwrap();
    assert!(summary.accepted, "{:?}", summary.error);
    assert_eq!(summary.accepted_rung.as_deref(), Some("reflex:r3"));
    assert_eq!(summary.rungs.len(), 3);
    assert_eq!(summary.rungs[0].status, "abstained");
    assert_eq!(summary.rungs[1].status, "below_threshold");
    assert_eq!(summary.rungs[2].status, "accepted");
    assert_eq!(summary.model_calls, 3);
    verify_artifacts(&workbench, &summary);
}

#[test]
fn privacy_budget_and_loopback_gates_apply_before_adapters_run() {
    let dir = tempdir().unwrap();
    let (mut workbench, _, _) = open_workbench(dir.path(), &manifest(json!([])));

    let confidential = solve_request(json!({
        "task": "secret",
        "input": "do not leave",
        "privacy": { "label": "confidential", "egress": "approved" },
        "budget": { "maxUsd": 10.0 },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "reflex", "name": "local", "endpoint": "http://127.0.0.1:9/infer" },
            { "kind": "teacher", "name": "cloud", "endpoint": "http://127.0.0.1:9/infer", "estimatedCostUsd": 1.0 }
        ]
    }));
    let summary = execute(&mut workbench, confidential).unwrap();
    assert!(!summary.accepted);
    assert_eq!(summary.privacy.egress, "none");
    assert_eq!(summary.model_calls, 0);
    assert_eq!(summary.cost_usd, 0.0);
    assert_eq!(summary.rungs.len(), 2);
    for rung in &summary.rungs {
        assert_eq!(rung.status, "skipped");
        assert!(rung.reason.as_deref().unwrap().contains("privacy"));
    }
    let trace = verify_artifacts(&workbench, &summary);
    assert_eq!(trace["privacy"]["egress"], "none");

    let over_budget = solve_request(json!({
        "task": "too-pricey",
        "input": "hello",
        "privacy": { "label": "public", "egress": "approved" },
        "budget": { "maxUsd": 0.25 },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "teacher", "name": "cloud", "endpoint": "http://127.0.0.1:9/infer", "estimatedCostUsd": 0.3 }
        ]
    }));
    let summary = execute(&mut workbench, over_budget).unwrap();
    assert!(!summary.accepted);
    assert_eq!(summary.rungs[0].status, "skipped");
    assert!(summary.rungs[0]
        .reason
        .as_deref()
        .unwrap()
        .contains("estimated cost"));
    assert_eq!(summary.model_calls, 0);

    let no_calls = solve_request(json!({
        "task": "call-capped",
        "input": "hello",
        "privacy": { "label": "public", "egress": "approved" },
        "budget": { "maxUsd": 1.0, "maxModelCalls": 0 },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "teacher", "name": "cloud", "endpoint": "http://127.0.0.1:9/infer", "estimatedCostUsd": 0.1 }
        ]
    }));
    let summary = execute(&mut workbench, no_calls).unwrap();
    assert_eq!(summary.rungs[0].status, "skipped");
    assert!(summary.rungs[0]
        .reason
        .as_deref()
        .unwrap()
        .contains("max model calls"));
    assert_eq!(summary.model_calls, 0);

    let missing_cost = solve_request(json!({
        "task": "unpriced",
        "input": "hello",
        "privacy": { "label": "public", "egress": "approved" },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "teacher", "name": "cloud", "endpoint": "http://127.0.0.1:9/infer" }
        ]
    }));
    let error = execute(&mut workbench, missing_cost).unwrap_err();
    assert!(matches!(error, Error::Invalid(_)), "{error}");
    assert!(error.to_string().contains("estimatedCostUsd"), "{error}");

    let non_loopback = solve_request(json!({
        "task": "host-egress",
        "input": "hello",
        "privacy": { "label": "local", "egress": "host" },
        "budget": { "maxUsd": 1.0 },
        "verifier": { "kind": "equals", "expected": "ok" },
        "rungs": [
            { "kind": "reflex", "name": "remote", "endpoint": "http://192.0.2.1:9/infer" }
        ]
    }));
    let summary = execute(&mut workbench, non_loopback).unwrap();
    assert!(!summary.accepted);
    assert_eq!(summary.rungs[0].status, "failed");
    assert!(summary.rungs[0]
        .reason
        .as_deref()
        .unwrap()
        .contains("loopback"));
    assert_eq!(summary.model_calls, 0);
    verify_artifacts(&workbench, &summary);
}

#[test]
fn action_verifier_binds_candidate_and_records_verifier_proofs() {
    let dir = tempdir().unwrap();
    let wrong = shell_action(
        "wrong",
        "cat .loom/managed/input.txt >/dev/null; printf wrong",
        &[MANAGED_INPUT_PATH],
        &[],
        &["ws.read", "ws.exec"],
    );
    let mut check = shell_action(
        "check",
        "test \"$(cat .loom/managed/candidate.txt)\" = right",
        &[MANAGED_CANDIDATE_PATH],
        &[],
        &["ws.read", "ws.exec"],
    );
    check["purity"] = json!("read");
    check["cache"] = json!("none");
    let server = start_http(vec![json!({ "answer": "right", "score": 1.0 })]);
    let (mut workbench, _, _) = open_workbench(dir.path(), &manifest(json!([wrong, check])));
    let request = solve_request(json!({
        "task": "verify",
        "input": "say right",
        "grant": true,
        "privacy": { "label": "local", "egress": "approved" },
        "verifier": { "kind": "action", "action": "check" },
        "rungs": [
            { "kind": "action", "action": "wrong" },
            { "kind": "reflex", "name": "candidate", "endpoint": server.endpoint }
        ]
    }));
    let summary = execute(&mut workbench, request).unwrap();
    assert!(summary.accepted, "{:?}", summary.error);
    assert_eq!(summary.answer.as_deref(), Some("right"));
    assert_eq!(summary.rungs.len(), 2);
    assert_eq!(summary.rungs[0].status, "rejected");
    assert_eq!(summary.rungs[1].status, "accepted");
    assert!(summary.rungs[0].verifier_proof.is_some());
    assert!(summary.rungs[1].verifier_proof.is_some());
    let trace = verify_artifacts(&workbench, &summary);
    assert_eq!(trace["outcome"]["verifier"], "action:check");
    let proof = verify_solve_proof(workbench.kernel(), &summary.proof.record).unwrap();
    assert!(proof.body.rungs[0].verifier_proof.is_some());
}

#[test]
fn builtin_verifiers_cover_numeric_json_and_contains() {
    let dir = tempdir().unwrap();
    let (mut workbench, _, repo) = open_workbench(dir.path(), &manifest(json!([])));
    let library = [
        json!({ "task": "num", "text": "alpha beta", "answer": "42.0005" }),
        json!({ "task": "obj", "text": "gamma delta", "answer": "{\"a\":1,\"b\":2}" }),
        json!({ "task": "text", "text": "epsilon zeta", "answer": "the quick brown fox" }),
    ];
    let mut lines = String::new();
    for entry in library {
        lines.push_str(&serde_json::to_string(&entry).unwrap());
        lines.push('\n');
    }
    fs::write(repo.join("library.jsonl"), lines).unwrap();
    let cases = [
        (
            "num",
            "alpha beta",
            json!({ "kind": "numeric", "expected": "42", "tolerance": 0.001 }),
        ),
        (
            "obj",
            "gamma delta",
            json!({ "kind": "json", "requiredKeys": ["a", "b"] }),
        ),
        (
            "text",
            "epsilon zeta",
            json!({ "kind": "contains", "needle": "brown" }),
        ),
    ];
    for (task, input, verifier) in cases {
        let request = solve_request(json!({
            "task": task,
            "input": input,
            "verifier": verifier,
            "rungs": [{ "kind": "retrieve", "libraryPath": "library.jsonl", "minScore": 0.2 }]
        }));
        let summary = execute(&mut workbench, request).unwrap();
        assert!(summary.accepted, "{task}: {:?}", summary.error);
        verify_artifacts(&workbench, &summary);
    }
}

fn run_loom(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_loom"));
    command
        .args(args)
        .env_remove("LOOM_TOKEN")
        .env_remove("LOOM_TOKEN_FILE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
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

fn start_daemon(state: &Path, manifest_path: &Path, repo: &Path, socket: &Path) -> Daemon {
    let mut child = Command::new(env!("CARGO_BIN_EXE_loom"))
        .arg("--dir")
        .arg(state)
        .arg("--manifest")
        .arg(manifest_path)
        .arg("--workspace")
        .arg(repo)
        .args(["serve", "--socket"])
        .arg(socket)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("daemon exited before listening: {status}: {stderr}");
        }
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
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
    let announce: Value = serde_json::from_str(line.trim()).unwrap();
    Daemon {
        child,
        socket: socket.to_path_buf(),
        announce,
    }
}

#[test]
fn cli_console_and_daemon_solve_share_the_same_operation() {
    let dir = tempdir().unwrap();
    let (_, manifest_path, repo) = open_workbench(dir.path(), &manifest(json!([])));
    let state = dir.path().join("state");
    fs::write(
        repo.join("library.jsonl"),
        "{\"task\":\"math\",\"text\":\"two plus two\",\"answer\":\"4\"}\n",
    )
    .unwrap();
    let request = json!({
        "task": "math",
        "input": "two plus two",
        "verifier": { "kind": "equals", "expected": "4" },
        "rungs": [{ "kind": "retrieve", "libraryPath": "library.jsonl", "minScore": 0.2 }]
    });
    let request_path = dir.path().join("request.json");
    fs::write(&request_path, serde_json::to_vec_pretty(&request).unwrap()).unwrap();
    let manifest_s = manifest_path.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    let state_s = state.to_str().unwrap();
    let request_s = request_path.to_str().unwrap();

    let base = [
        "--dir",
        state_s,
        "--manifest",
        manifest_s,
        "--workspace",
        repo_s,
    ];
    let mut args = base.to_vec();
    args.extend(["solve", request_s, "--json"]);
    let (code, stdout, stderr) = run_loom(&args, None);
    assert_eq!(code, 0, "{stderr}");
    let first: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(first["accepted"], true);
    assert_eq!(first["cacheState"], "miss");
    assert_eq!(first["answer"], "4");

    let (code, stdout, stderr) = run_loom(&args, None);
    assert_eq!(code, 0, "{stderr}");
    let second: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(second["cacheState"], "hit");
    assert_eq!(second["acceptedRung"], "cache:cache");

    let mut text_args = base.to_vec();
    text_args.extend(["solve", request_s, "--no-cache"]);
    let (code, stdout, stderr) = run_loom(&text_args, None);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("accepted: true (retrieve:library)"),
        "{stdout}"
    );
    assert!(stdout.contains("trace: trace-"), "{stdout}");

    let request_text = serde_json::to_string(&request).unwrap();
    let mut stdin_args = base.to_vec();
    stdin_args.extend(["solve", "-", "--json"]);
    let (code, stdout, stderr) = run_loom(&stdin_args, Some(&request_text));
    assert_eq!(code, 0, "{stderr}");
    let from_stdin: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(from_stdin["accepted"], true);

    let mut console_args = base.to_vec();
    console_args.push("console");
    let console_input = format!("solve {request_s} --json\nquit\n");
    let (code, stdout, stderr) = run_loom(&console_args, Some(&console_input));
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("\"accepted\": true"), "{stdout}");

    let socket = dir.path().join("loom.sock");
    let daemon = start_daemon(&state, &manifest_path, &repo, &socket);
    let operations = daemon.announce["operations"].as_array().unwrap();
    assert!(operations.iter().any(|value| value == "solve"));
    let socket_s = daemon.socket.to_str().unwrap();
    let remote_args = vec!["--socket", socket_s, "solve", request_s, "--json"];
    let (code, stdout, stderr) = run_loom(&remote_args, None);
    assert_eq!(code, 0, "{stderr}");
    let remote: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(remote["accepted"], true);
}
