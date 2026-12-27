//! Runs one parsed command. Sits below both entry points: `cli` for one-shot
//! invocations and `console` for each line it reads.

use crate::args::{Cli, Command, GlobalOptions, RunArgs, SolveArgs};
use crate::client::Client;
use crate::error::{Error, Result};
use crate::render::{self, emit};
use crate::solve::SolveRequest;
use crate::workbench::Workbench;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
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
    let absolute = |path: &Option<PathBuf>| path.as_ref().map(|path| cwd.join(path));
    let workspace_flag = absolute(&global.workspace);
    let manifest = absolute(&global.manifest).unwrap_or_else(|| {
        workspace_flag
            .clone()
            .unwrap_or_else(|| cwd.clone())
            .join("keel.json")
    });
    let workspace = workspace_flag.unwrap_or_else(|| {
        manifest
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(&cwd)
            .to_path_buf()
    });
    let dir = absolute(&global.dir).unwrap_or_else(|| default_state_dir(&workspace));
    Ok(Resolved {
        socket: absolute(&global.socket),
        secrets_dir: absolute(&global.secrets_dir),
        token_file: absolute(&global.token_file),
        manifest,
        workspace,
        dir,
    })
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

fn command_run(client: &mut Client, run: &RunArgs, out: &mut dyn Write) -> Result<i32> {
    let ok = if client.graph(&run.action)?.nodes.len() > 1 {
        let summary = client.run_graph(&run.action, &run.options)?;
        emit(out, run.json, &summary, render::write_graph_summary)?;
        summary.ok
    } else {
        let summary = client.run(&run.action, &run.options)?;
        emit(out, run.json, &summary, render::write_summary)?;
        summary.ok
    };
    Ok(if ok { 0 } else { 1 })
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
    let summary = connect(resolved)?.solve(&request)?;
    emit(out, args.json, &summary, render::write_solve_summary)?;
    Ok(if summary.accepted { 0 } else { 1 })
}

fn command_serve(
    resolved: &Resolved,
    socket: &Path,
    command_token_file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<i32> {
    let cwd = env::current_dir()?;
    let socket = cwd.join(socket);
    let token_file = match command_token_file {
        Some(path) => Some(cwd.join(path)),
        None => resolved.token_file.clone(),
    };
    let token = crate::auth::load_token(token_file.as_deref())?;
    let workbench = open(resolved)?;
    crate::server::serve_with_token(workbench, &socket, token, out)?;
    Ok(0)
}

fn dispatch(cli: &Cli, out: &mut dyn Write) -> Result<i32> {
    match &cli.command {
        Command::Help => {
            write!(out, "{HELP}")?;
            return Ok(0);
        }
        // The top-level console is `cli`'s; here a console line asked for another.
        Command::Console => {
            writeln!(out, "already in console")?;
            return Ok(0);
        }
        _ => {}
    }
    let resolved = resolve(&cli.global)?;
    let client = || connect(&resolved);
    match &cli.command {
        Command::Init { json } => {
            emit(out, *json, &client()?.status()?, render::write_init)?;
        }
        Command::Status { json } => {
            emit(out, *json, &client()?.status()?, render::write_status)?;
        }
        Command::Plan { action, json } => {
            emit(out, *json, &client()?.plan(action)?, render::write_plan)?;
        }
        Command::Graph { action, json } => {
            emit(out, *json, &client()?.graph(action)?, render::write_graph)?;
        }
        Command::Requires { action, json } => {
            let requirements = client()?.requires(action)?;
            emit(out, *json, &requirements[..], render::write_requirements)?;
        }
        Command::Grant { action, json } => {
            emit(out, *json, &client()?.grant(action)?, render::write_grants)?;
        }
        Command::Run(run) => return command_run(&mut client()?, run, out),
        Command::Solve(solve) => return command_solve(&resolved, solve, out),
        Command::Proof { action, json } => {
            let view = client()?.proof(action)?;
            emit(out, *json, &view, render::write_proof)?;
            return Ok(if view.proof.is_some() { 0 } else { 1 });
        }
        Command::Verify { record, json } => {
            emit(
                out,
                *json,
                &client()?.verify(record)?,
                render::write_verified,
            )?;
        }
        Command::Serve { socket, token_file } => {
            if cli.global.socket.is_some() {
                return Err(Error::Invalid(
                    "global --socket selects a daemon to connect to; use `serve --socket PATH` to choose the listen socket".into(),
                ));
            }
            command_serve(&resolved, socket, token_file.as_deref(), out)?;
        }
        Command::Console | Command::Help => {}
    }
    Ok(0)
}

pub fn run(cli: &Cli, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    dispatch(cli, out).unwrap_or_else(|error| {
        render::write_error(err, &error);
        1
    })
}
