//! Unix-socket daemon: one JSON request per line, one JSON response per line,
//! using Weft's protocol envelope. State changes are serialized through a
//! mutex around one manifest-backed workbench.

use crate::error::{Error, Result};
use crate::ops;
use crate::workbench::Workbench;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use weft::protocol::{encode_line, Request, Response};

/// Serve a Loom daemon over `socket` until the process stops. Creates the
/// socket with mode 0600 because any client can run manifest actions and issue
/// grants through it.
pub fn serve(workbench: Workbench, socket: &Path, out: &mut dyn Write) -> Result<()> {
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
        "operations": ["status", "plan", "requires", "grant", "run", "proof", "verify"],
    });
    writeln!(out, "{}", serde_json::to_string(&announce)?)?;
    out.flush()?;
    let workbench = Arc::new(Mutex::new(workbench));
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let workbench = Arc::clone(&workbench);
                thread::spawn(move || handle_connection(stream, workbench));
            }
            Err(error) => eprintln!("loom serve: accept failed: {error}"),
        }
    }
    Ok(())
}

/// Handle one connection's request lines until EOF or a write failure.
pub fn handle_connection(stream: UnixStream, workbench: Arc<Mutex<Workbench>>) {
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
            Ok(request) => dispatch_request(&workbench, request),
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

fn dispatch_request(workbench: &Arc<Mutex<Workbench>>, request: Request) -> Response {
    let id = request.id.clone();
    let mut guard = match workbench.lock() {
        Ok(guard) => guard,
        Err(_) => return Response::failure(id, "poisoned", "workbench state lock poisoned"),
    };
    dispatch_workbench(&mut guard, &request.op, request.params, id)
}

fn dispatch_workbench(
    workbench: &mut Workbench,
    op: &str,
    params: Value,
    id: Option<Value>,
) -> Response {
    match ops::dispatch(workbench, op, params) {
        Ok(result) => Response::success(id, result),
        Err(error) => Response::failure(id, error.kind(), error.to_string()),
    }
}
