//! Unix-socket daemon: one JSON request per line, one JSON response per line,
//! using Weft's protocol envelope.
//!
//! Mutating operations are serialized through a mutex around one
//! manifest-backed workbench. Read-only planning and status requests bypass
//! that lock: `plan`, `graph`, and `requires` load the manifest directly, and
//! `status` replays a fresh read-only kernel view so it reports a running job
//! while the workbench lock is held. An optional token (from `--token-file`,
//! `LOOM_TOKEN_FILE`, or `LOOM_TOKEN`) authenticates every request.

use crate::auth;
use crate::error::{Error, Result};
use crate::ops;
use crate::workbench::Workbench;
use serde_json::json;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use weft::protocol::{encode_line, Request, Response};

struct ServerState {
    workbench: Arc<Mutex<Workbench>>,
    manifest_path: PathBuf,
    workspace: PathBuf,
    state_dir: PathBuf,
    token: Option<String>,
}

/// Serve a Loom daemon over `socket` until the process stops. Creates the
/// socket with mode 0600 because any client can run manifest actions and issue
/// grants through it.
pub fn serve(workbench: Workbench, socket: &Path, out: &mut dyn Write) -> Result<()> {
    serve_with_token(workbench, socket, None, out)
}

/// Same as [`serve`], requiring requests to carry `token` when it is set.
pub fn serve_with_token(
    workbench: Workbench,
    socket: &Path,
    token: Option<String>,
    out: &mut dyn Write,
) -> Result<()> {
    if let Some(parent) = socket.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::symlink_metadata(socket) {
        Ok(metadata) => {
            if UnixStream::connect(socket).is_ok() {
                return Err(Error::Invalid(format!(
                    "socket {} is already in use",
                    socket.display()
                )));
            }
            if metadata.file_type().is_socket() {
                fs::remove_file(socket)?;
            } else {
                return Err(Error::Invalid(format!(
                    "{} exists and is not a socket",
                    socket.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    let announce = json!({
        "listening": socket,
        "dir": workbench.state_dir(),
        "workspace": workbench.workspace(),
        "manifest": {
            "id": workbench.manifest().id,
            "name": workbench.manifest().name,
            "version": workbench.manifest().version,
            "digest": workbench.manifest().digest,
        },
        "protocol": "loom/v1",
        "auth": token.is_some(),
        "operations": ["status", "plan", "graph", "requires", "grant", "run", "solve", "proof", "verify"],
    });
    writeln!(out, "{}", serde_json::to_string(&announce)?)?;
    out.flush()?;
    let state = Arc::new(ServerState {
        manifest_path: workbench.manifest_path().to_path_buf(),
        workspace: workbench.workspace().to_path_buf(),
        state_dir: workbench.state_dir().to_path_buf(),
        workbench: Arc::new(Mutex::new(workbench)),
        token,
    });
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let state = Arc::clone(&state);
                thread::spawn(move || handle_connection(stream, state));
            }
            Err(error) => eprintln!("loom serve: accept failed: {error}"),
        }
    }
    Ok(())
}

fn handle_connection(stream: UnixStream, state: Arc<ServerState>) {
    let mut writer = match stream.try_clone() {
        Ok(writer) => writer,
        Err(_) => return,
    };
    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Request>(&line) {
            Ok(request) => dispatch_request(&state, request),
            Err(error) => Response::failure(None, "invalid_request", error.to_string()),
        };
        let encoded = match encode_line(&response) {
            Ok(text) => text,
            Err(_) => break,
        };
        if writer.write_all(encoded.as_bytes()).is_err() || writer.flush().is_err() {
            break;
        }
    }
}

fn dispatch_request(state: &ServerState, request: Request) -> Response {
    let id = request.id.clone();
    if let Some(expected) = &state.token {
        if !auth::token_matches(expected, request.auth.as_deref()) {
            return Response::failure(id, "unauthorized", "valid auth token required");
        }
    }
    match request.op.as_str() {
        "plan" | "graph" | "requires" => match ops::dispatch_read_only(
            &state.manifest_path,
            &state.workspace,
            &request.op,
            request.params,
        ) {
            Ok(result) => Response::success(id, result),
            Err(error) => Response::failure(id, error.kind(), error.to_string()),
        },
        "status" => match Workbench::open(
            &state.manifest_path,
            &state.state_dir,
            Some(state.workspace.clone()),
        ) {
            Ok(mut fresh) => match ops::dispatch(&mut fresh, "status", request.params) {
                Ok(result) => Response::success(id, result),
                Err(error) => Response::failure(id, error.kind(), error.to_string()),
            },
            Err(error) => Response::failure(id, error.kind(), error.to_string()),
        },
        _ => {
            let mut guard = match state.workbench.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    return Response::failure(id, "poisoned", "workbench state lock poisoned")
                }
            };
            match ops::dispatch(&mut guard, &request.op, request.params) {
                Ok(result) => Response::success(id, result),
                Err(error) => Response::failure(id, error.kind(), error.to_string()),
            }
        }
    }
}
