use crate::args::{Cli, Command, GlobalOptions, RunArgs, SolveArgs};
use crate::client::Client;
use crate::console;
use crate::error::{Error, Result};
use crate::ops::{GrantResponse, PlanView, ProofView, RequirementView};
use crate::proof::VerifiedProof;
use crate::solve::{SolveRequest, SolveSummary};
use crate::workbench::{CacheState, GraphRunSummary, RunOptions, RunSummary, Workbench};
use serde_json::Value;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use weft::capability::Grant;
use weft::hash::sha256_hex;

const HELP: &str = "\
loom - console-first work OS shell over Weft

usage:
  loom [--dir DIR] [--manifest FILE] [--workspace DIR] [--socket PATH] <command> [options]

commands:
  init                         initialize state and print identity
  status                       show kernel, manifest, grants, jobs, and proofs
  plan ACTION [--json]         show input tree, action key, and requirements
  graph ACTION [--json]        show dependency graph, per-node keys, and digest
  requires ACTION [--json]     list capability requests for an action
  grant ACTION [--json]        provision missing grants for an action
  run ACTION [options]         run an action with content cache and proof
  solve REQUEST [--json]       run the proof-carrying solve ladder from JSON
                               (REQUEST is a file path, or - for stdin)
  proof ACTION [--json]        show the latest signed proof for current inputs
  verify RECORD [--json]       verify a signed proof record in CAS
  serve --socket PATH          listen as a Loom daemon for remote clients
  console                      interactive line console
  help                         show this help

run options:
  --sandbox MODE               none | auto | required (default auto)
  --grant                      provision missing grants before running
  --no-cache                   ignore cached outputs and run again
  --timeout-ms N               override the action timeout for this attempt
  --cpu-seconds N              RLIMIT_CPU ceiling for the job
  --memory-bytes N             RLIMIT_AS ceiling for the job
  --file-size-bytes N          RLIMIT_FSIZE ceiling for the job
  --open-files N               RLIMIT_NOFILE ceiling for the job
  --processes N                RLIMIT_NPROC ceiling for the job
  --job-id ID                  choose the Weft job id
  --json                       emit machine-readable JSON

solve options:
  --grant                      provision missing grants for action rungs and verifiers
  --no-cache                   bypass the accepted-solve cache
  --json                       emit machine-readable JSON

global options:
  --socket PATH                connect to a running Loom daemon instead of
                               opening local state (not used by serve)
  --secrets-dir PATH           directory of logical secret files for action
                               environment bindings (default: WEFT_SECRETS_DIR)
  --token-file PATH            daemon auth token file (default: LOOM_TOKEN_FILE
                               or LOOM_TOKEN); serve also accepts it as a
                               command option

defaults:
  manifest is keel.json in the workspace; workspace is the manifest directory
  state lives under $XDG_STATE_HOME/loom/<workspace-hash> or ~/.local/state/loom
";

struct Resolved {
    manifest: PathBuf,
    workspace: PathBuf,
    dir: PathBuf,
    socket: Option<PathBuf>,
    secrets_dir: Option<PathBuf>,
    token_file: Option<PathBuf>,
}

fn absolutize(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn default_state_dir(workspace: &Path) -> PathBuf {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("state"))
        });
    let Some(base) = base else {
        return workspace.join(".loom");
    };
    let canonical = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let hash = sha256_hex(canonical.to_string_lossy().as_bytes());
    base.join("loom").join(format!("workspace-{}", &hash[..16]))
}

fn resolve(global: &GlobalOptions) -> Result<Resolved> {
    let cwd = env::current_dir()?;
    let manifest = match &global.manifest {
        Some(path) => absolutize(&cwd, path),
        None => {
            let workspace = match &global.workspace {
                Some(path) => absolutize(&cwd, path),
                None => cwd.clone(),
            };
            workspace.join("keel.json")
        }
    };
    let workspace = match &global.workspace {
        Some(path) => absolutize(&cwd, path),
        None => manifest
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(&cwd)
            .to_path_buf(),
    };
    let dir = match &global.dir {
        Some(path) => absolutize(&cwd, path),
        None => default_state_dir(&workspace),
    };
    let socket = global.socket.as_ref().map(|path| absolutize(&cwd, path));
    let secrets_dir = global
        .secrets_dir
        .as_ref()
        .map(|path| absolutize(&cwd, path));
    let token_file = global
        .token_file
        .as_ref()
        .map(|path| absolutize(&cwd, path));
    Ok(Resolved {
        manifest,
        workspace,
        dir,
        socket,
        secrets_dir,
        token_file,
    })
}

fn print_json<T: serde::Serialize>(out: &mut dyn Write, value: &T) -> Result<()> {
    writeln!(out, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

fn write_error(err: &mut dyn Write, error: &Error) {
    let _ = writeln!(err, "error: {error}");
}

fn open(resolved: &Resolved) -> Result<Workbench> {
    Workbench::open_with_secret_dir(
        &resolved.manifest,
        &resolved.dir,
        Some(resolved.workspace.clone()),
        resolved.secrets_dir.clone(),
    )
}

fn connect(resolved: &Resolved) -> Result<Client> {
    match &resolved.socket {
        Some(socket) => {
            let token = crate::auth::load_token(resolved.token_file.as_deref())?;
            Ok(Client::remote_with_token(socket.clone(), token))
        }
        None => Ok(Client::local_with_secret_dir(
            resolved.manifest.clone(),
            resolved.dir.clone(),
            resolved.workspace.clone(),
            resolved.secrets_dir.clone(),
        )),
    }
}

fn format_request(requirement: &RequirementView) -> String {
    let mut text = requirement.alias.clone();
    text.push_str(" -> ");
    text.push_str(&requirement.kind);
    match (&requirement.scope, requirement.max) {
        (Some(scope), Some(max)) => text.push_str(&format!(" (scope {scope}, max {max})")),
        (Some(scope), None) => text.push_str(&format!(" (scope {scope})")),
        (None, Some(max)) => text.push_str(&format!(" (max {max})")),
        (None, None) => {}
    }
    text
}

fn format_grant(grant: &Grant) -> String {
    let mut text = format!("{}: {}", grant.id, grant.kind);
    if let Some(scope) = &grant.scope {
        text.push_str(&format!(" scope {scope}"));
    }
    if let Some(max) = grant.max {
        text.push_str(&format!(" max {max}"));
    }
    text
}

fn write_summary(out: &mut dyn Write, summary: &RunSummary) -> Result<()> {
    writeln!(out, "action: {}", summary.action)?;
    writeln!(out, "action key: {}", summary.action_key)?;
    writeln!(out, "input tree: {}", summary.input_tree)?;
    let cache = match summary.cache {
        CacheState::Hit => "hit",
        CacheState::Miss => "miss",
        CacheState::Disabled => "disabled",
    };
    writeln!(out, "cache: {cache}")?;
    if let Some(exit_code) = summary.exit_code {
        if summary.ok {
            writeln!(out, "state: {} (exit 0)", summary.state)?;
        } else {
            writeln!(out, "state: {} (exit {exit_code})", summary.state)?;
        }
    } else {
        writeln!(out, "state: {}", summary.state)?;
    }
    if let Some(job_id) = &summary.job_id {
        writeln!(
            out,
            "job: {job_id} (attempt {})",
            summary.attempt.unwrap_or_default()
        )?;
    }
    if let Some(sandbox) = &summary.sandbox {
        let enforced = summary.sandbox_enforced.unwrap_or(false);
        write!(out, "sandbox: {sandbox} (enforced: {enforced})")?;
        if let Some(note) = &summary.sandbox_note {
            write!(out, " - {note}")?;
        }
        writeln!(out)?;
    }
    if let Some(outputs) = &summary.outputs {
        writeln!(
            out,
            "outputs: {} ({} files, manifest {})",
            outputs.tree,
            outputs.files.len(),
            outputs.manifest
        )?;
    }
    if let Some(proof) = &summary.proof {
        writeln!(out, "proof: {} (digest {})", proof.record, proof.digest)?;
    }
    if let Some(error) = &summary.error {
        writeln!(out, "error: {error}")?;
    }
    Ok(())
}

fn write_verified(out: &mut dyn Write, verified: &VerifiedProof) -> Result<()> {
    writeln!(out, "record: {}", verified.record)?;
    writeln!(out, "key id: {}", verified.key_id)?;
    writeln!(out, "digest: {}", verified.digest)?;
    writeln!(out, "action key: {}", verified.body.action_key)?;
    writeln!(out, "ok: {}", verified.body.ok)?;
    if let Some(exit_code) = verified.body.exit_code {
        writeln!(out, "exit: {exit_code}")?;
    }
    if let Some(run) = &verified.body.run {
        writeln!(
            out,
            "job: {} (attempt {}, sandbox {} enforced: {})",
            run.job_id, run.attempt, run.sandbox, run.sandbox_enforced
        )?;
    }
    if let Some(outputs) = &verified.body.outputs {
        writeln!(
            out,
            "outputs: {} (manifest {})",
            outputs.tree, outputs.manifest
        )?;
    }
    if let Some(error) = &verified.body.error {
        writeln!(out, "error: {error}")?;
    }
    Ok(())
}

fn str_field<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn u64_field(value: &Value, pointer: &str) -> u64 {
    value.pointer(pointer).and_then(Value::as_u64).unwrap_or(0)
}

fn array_len(value: &Value, pointer: &str) -> usize {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn command_plan(resolved: &Resolved, action: &str, json: bool, out: &mut dyn Write) -> Result<i32> {
    let mut client = connect(resolved)?;
    let plan = client.plan(action)?;
    if json {
        print_json(out, &plan)?;
    } else {
        write_plan(out, &plan)?;
    }
    Ok(0)
}

fn write_plan(out: &mut dyn Write, plan: &PlanView) -> Result<()> {
    writeln!(out, "action: {}", plan.action)?;
    if let Some(summary) = &plan.summary {
        writeln!(out, "summary: {summary}")?;
    }
    writeln!(out, "action key: {}", plan.key)?;
    writeln!(out, "input tree: {}", plan.tree)?;
    writeln!(
        out,
        "manifest: {} {} ({})",
        plan.manifest.name, plan.manifest.version, plan.manifest.digest
    )?;
    writeln!(
        out,
        "cache: {}",
        if plan.cache { "content" } else { "none" }
    )?;
    if !plan.depends_on.is_empty() {
        writeln!(out, "depends on: {}", plan.depends_on.join(", "))?;
    }
    writeln!(out, "proof: {}", plan.proof)?;
    if plan.requires.is_empty() {
        writeln!(out, "requires: none")?;
    } else {
        for requirement in &plan.requires {
            writeln!(out, "requires: {}", format_request(requirement))?;
        }
    }
    Ok(())
}

fn command_graph(
    resolved: &Resolved,
    action: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut client = connect(resolved)?;
    let graph = client.graph(action)?;
    if json {
        print_json(out, &graph)?;
    } else {
        writeln!(out, "action: {}", graph.action)?;
        writeln!(out, "graph digest: {}", graph.digest)?;
        for node in &graph.nodes {
            writeln!(out, "node: {} ({})", node.action, node.key)?;
            if !node.depends_on.is_empty() {
                writeln!(out, "  depends on: {}", node.depends_on.join(", "))?;
            }
        }
    }
    Ok(0)
}

fn write_graph_summary(out: &mut dyn Write, summary: &GraphRunSummary) -> Result<()> {
    writeln!(out, "graph: {}", summary.action)?;
    writeln!(out, "graph digest: {}", summary.graph_digest)?;
    for (index, node) in summary.nodes.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        write_summary(out, node)?;
    }
    if let Some(failed) = &summary.failed {
        writeln!(out, "graph failed at: {failed}")?;
    }
    Ok(())
}

fn command_requires(
    resolved: &Resolved,
    action: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut client = connect(resolved)?;
    let requirements = client.requires(action)?;
    if json {
        print_json(out, &requirements)?;
    } else if requirements.is_empty() {
        writeln!(out, "no capability requirements")?;
    } else {
        for requirement in &requirements {
            writeln!(out, "{}", format_request(requirement))?;
        }
    }
    Ok(0)
}

fn command_grant(
    resolved: &Resolved,
    action: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut client = connect(resolved)?;
    let response: GrantResponse = client.grant(action)?;
    if json {
        print_json(out, &response)?;
    } else if response.created.is_empty() {
        writeln!(out, "no new grants (already covered)")?;
    } else {
        for grant in &response.created {
            writeln!(out, "granted {}", format_grant(grant))?;
        }
    }
    Ok(0)
}

fn command_run(resolved: &Resolved, run: &RunArgs, out: &mut dyn Write) -> Result<i32> {
    let mut client = connect(resolved)?;
    let options = RunOptions {
        sandbox: run.sandbox,
        timeout_ms: run.timeout_ms,
        cache: run.cache,
        grant: run.grant,
        job_id: run.job_id.clone(),
        limits: run.limits.clone(),
    };
    let graph = client.graph(&run.action)?;
    if graph.nodes.len() > 1 {
        let summary = client.run_graph(&run.action, &options)?;
        if run.json {
            print_json(out, &summary)?;
        } else {
            write_graph_summary(out, &summary)?;
        }
        return Ok(if summary.ok { 0 } else { 1 });
    }
    let summary = client.run(&run.action, &options)?;
    if run.json {
        print_json(out, &summary)?;
    } else {
        write_summary(out, &summary)?;
    }
    Ok(if summary.ok { 0 } else { 1 })
}

fn command_solve(resolved: &Resolved, args: &SolveArgs, out: &mut dyn Write) -> Result<i32> {
    let text = if args.request == "-" {
        let mut text = String::new();
        io::stdin().read_to_string(&mut text)?;
        text
    } else {
        fs::read_to_string(&args.request)
            .map_err(|error| Error::Invalid(format!("cannot read solve request: {error}")))?
    };
    let mut request: SolveRequest = serde_json::from_str(&text)
        .map_err(|error| Error::Invalid(format!("solve request is invalid: {error}")))?;
    if args.grant {
        request.grant = true;
    }
    if args.no_cache {
        request.cache = false;
    }
    let mut client = connect(resolved)?;
    let summary = client.solve(&request)?;
    if args.json {
        print_json(out, &summary)?;
    } else {
        write_solve_summary(out, &summary)?;
    }
    Ok(if summary.accepted { 0 } else { 1 })
}

fn write_solve_summary(out: &mut dyn Write, summary: &SolveSummary) -> Result<()> {
    writeln!(out, "solve: {}", summary.solve_id)?;
    writeln!(out, "task: {}", summary.task)?;
    writeln!(
        out,
        "accepted: {}{}",
        summary.accepted,
        summary
            .accepted_rung
            .as_ref()
            .map(|rung| format!(" ({rung})"))
            .unwrap_or_default()
    )?;
    if let Some(answer) = &summary.answer {
        writeln!(out, "answer: {answer}")?;
    }
    let cache = match summary.cache_state {
        CacheState::Hit => "hit",
        CacheState::Miss => "miss",
        CacheState::Disabled => "disabled",
    };
    writeln!(out, "cache: {cache}")?;
    writeln!(
        out,
        "cost: ${:.6} (model calls {}, latency {:.1} ms)",
        summary.cost_usd, summary.model_calls, summary.latency_ms
    )?;
    writeln!(
        out,
        "privacy: {} / {}",
        summary.privacy.label, summary.privacy.egress
    )?;
    writeln!(out, "verifier: {}", summary.verifier)?;
    for rung in &summary.rungs {
        write!(
            out,
            "rung: {}:{} [{}] role={} model={} score={:.4} cost=${:.6} latency={:.1}ms",
            rung.kind,
            rung.name,
            rung.status,
            rung.role,
            rung.model,
            rung.score,
            rung.cost_usd,
            rung.latency_ms
        )?;
        if let Some(reason) = &rung.reason {
            write!(out, " - {reason}")?;
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "proof: {} (digest {})",
        summary.proof.record, summary.proof.digest
    )?;
    writeln!(
        out,
        "trace: {} (record {}, digest {})",
        summary.trace.id, summary.trace.record, summary.trace.digest
    )?;
    if let Some(error) = &summary.error {
        writeln!(out, "error: {error}")?;
    }
    Ok(())
}

fn command_proof(
    resolved: &Resolved,
    action: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut client = connect(resolved)?;
    let view: ProofView = client.proof(action)?;
    if json {
        print_json(out, &view)?;
    } else if let Some(proof) = &view.proof {
        write_verified(out, proof)?;
    } else {
        writeln!(
            out,
            "no proof for action {} at action key {}",
            view.action, view.action_key
        )?;
    }
    Ok(if view.proof.is_some() { 0 } else { 1 })
}

fn command_verify(
    resolved: &Resolved,
    record: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    let mut client = connect(resolved)?;
    let verified = client.verify(record)?;
    if json {
        print_json(out, &verified)?;
    } else {
        write_verified(out, &verified)?;
    }
    Ok(0)
}

fn command_init(resolved: &Resolved, json: bool, out: &mut dyn Write) -> Result<i32> {
    let mut client = connect(resolved)?;
    let value = client.status()?;
    if json {
        print_json(out, &value)?;
    } else {
        writeln!(out, "dir: {}", str_field(&value, "/dir"))?;
        writeln!(out, "workspace: {}", str_field(&value, "/workspace"))?;
        writeln!(
            out,
            "manifest: {} {} ({})",
            str_field(&value, "/manifest/name"),
            str_field(&value, "/manifest/version"),
            str_field(&value, "/manifest/digest")
        )?;
        writeln!(out, "head: {}", str_field(&value, "/head"))?;
        writeln!(out, "events: {}", u64_field(&value, "/events"))?;
        writeln!(
            out,
            "identity: {} ({})",
            str_field(&value, "/identity/key_id"),
            str_field(&value, "/identity/public_key")
        )?;
    }
    Ok(0)
}

fn command_status(resolved: &Resolved, json: bool, out: &mut dyn Write) -> Result<i32> {
    let mut client = connect(resolved)?;
    let value = client.status()?;
    if json {
        print_json(out, &value)?;
    } else {
        writeln!(out, "dir: {}", str_field(&value, "/dir"))?;
        writeln!(out, "workspace: {}", str_field(&value, "/workspace"))?;
        writeln!(
            out,
            "manifest: {} {} ({})",
            str_field(&value, "/manifest/name"),
            str_field(&value, "/manifest/version"),
            str_field(&value, "/manifest/digest")
        )?;
        writeln!(out, "head: {}", str_field(&value, "/head"))?;
        writeln!(out, "events: {}", u64_field(&value, "/events"))?;
        writeln!(out, "identity: {}", str_field(&value, "/identity/key_id"))?;
        writeln!(out, "grants: {} active", array_len(&value, "/grants"))?;
        writeln!(out, "leases: {}", array_len(&value, "/leases"))?;
        writeln!(out, "proofs: {}", u64_field(&value, "/proofs"))?;
        let jobs = value.get("jobs").and_then(Value::as_object);
        if let Some(jobs) = jobs {
            let counts: Vec<String> = jobs
                .iter()
                .map(|(state, count)| format!("{state} {}", count.as_u64().unwrap_or(0)))
                .collect();
            writeln!(out, "jobs: {}", counts.join(", "))?;
        }
    }
    Ok(0)
}

fn command_serve(
    resolved: &Resolved,
    socket: &Path,
    command_token_file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<i32> {
    let cwd = env::current_dir()?;
    let socket = absolutize(&cwd, socket);
    let token_file = match command_token_file {
        Some(path) => Some(absolutize(&cwd, path)),
        None => resolved.token_file.clone(),
    };
    let token = crate::auth::load_token(token_file.as_deref())?;
    let workbench = open(resolved)?;
    crate::server::serve_with_token(workbench, &socket, token, out)?;
    Ok(0)
}

pub fn execute(cli: Cli, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match execute_inner(cli, out, err) {
        Ok(code) => code,
        Err(error) => {
            write_error(err, &error);
            1
        }
    }
}

fn execute_inner(cli: Cli, out: &mut dyn Write, err: &mut dyn Write) -> Result<i32> {
    match &cli.command {
        Command::Help => {
            write!(out, "{HELP}")?;
            Ok(0)
        }
        Command::Console => console::run(cli.global, out, err),
        _ => {
            let resolved = resolve(&cli.global)?;
            match &cli.command {
                Command::Init { json } => command_init(&resolved, *json, out),
                Command::Status { json } => command_status(&resolved, *json, out),
                Command::Plan { action, json } => command_plan(&resolved, action, *json, out),
                Command::Graph { action, json } => command_graph(&resolved, action, *json, out),
                Command::Requires { action, json } => {
                    command_requires(&resolved, action, *json, out)
                }
                Command::Grant { action, json } => command_grant(&resolved, action, *json, out),
                Command::Run(run) => command_run(&resolved, run, out),
                Command::Solve(solve) => command_solve(&resolved, solve, out),
                Command::Proof { action, json } => command_proof(&resolved, action, *json, out),
                Command::Verify { record, json } => command_verify(&resolved, record, *json, out),
                Command::Serve { socket, token_file } => {
                    if cli.global.socket.is_some() {
                        return Err(Error::Invalid(
                            "global --socket selects a daemon to connect to; use `serve --socket PATH` to choose the listen socket".into(),
                        ));
                    }
                    command_serve(&resolved, socket, token_file.as_deref(), out)
                }
                Command::Console | Command::Help => unreachable!(),
            }
        }
    }
}

pub fn main(args: Vec<String>) -> i32 {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    match crate::args::parse(&args) {
        Ok(cli) => execute(cli, &mut out, &mut err),
        Err(error) => {
            write_error(&mut err, &error);
            1
        }
    }
}
