use crate::error::{Error, Result};
use std::path::PathBuf;
use weft::sandbox::SandboxMode;
use weft::scheduler::ResourceLimits;

#[derive(Clone, Debug, Default)]
pub struct GlobalOptions {
    pub dir: Option<PathBuf>,
    pub manifest: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub secrets_dir: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct RunArgs {
    pub action: String,
    pub sandbox: SandboxMode,
    pub timeout_ms: Option<u64>,
    pub cache: bool,
    pub grant: bool,
    pub job_id: Option<String>,
    pub limits: ResourceLimits,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct SolveArgs {
    pub request: String,
    pub json: bool,
    pub grant: bool,
    pub no_cache: bool,
}

#[derive(Clone, Debug)]
pub enum Command {
    Init {
        json: bool,
    },
    Status {
        json: bool,
    },
    Plan {
        action: String,
        json: bool,
    },
    Graph {
        action: String,
        json: bool,
    },
    Requires {
        action: String,
        json: bool,
    },
    Grant {
        action: String,
        json: bool,
    },
    Run(RunArgs),
    Solve(SolveArgs),
    Proof {
        action: String,
        json: bool,
    },
    Verify {
        record: String,
        json: bool,
    },
    Serve {
        socket: PathBuf,
        token_file: Option<PathBuf>,
    },
    Console,
    Help,
}

#[derive(Clone, Debug)]
pub struct Cli {
    pub global: GlobalOptions,
    pub command: Command,
}

fn take_value(tokens: &[String], index: &mut usize, flag: &str) -> Result<String> {
    *index += 1;
    tokens
        .get(*index)
        .cloned()
        .ok_or_else(|| Error::Invalid(format!("{flag} requires a value")))
}

fn parse_bool_flag(rest: &[String], flag: &str) -> Result<bool> {
    let mut seen = false;
    for token in rest {
        if token == flag {
            if seen {
                return Err(Error::Invalid(format!("{flag} given more than once")));
            }
            seen = true;
        } else {
            return Err(Error::Invalid(format!("unexpected argument {token:?}")));
        }
    }
    Ok(seen)
}

fn single_positional_with_json(rest: &[String], what: &str) -> Result<(String, bool)> {
    let mut positional: Option<String> = None;
    let mut json = false;
    for token in rest {
        match token.as_str() {
            "--json" => json = true,
            other if other.starts_with('-') => {
                return Err(Error::Invalid(format!("unknown option {other:?}")));
            }
            other => {
                if positional.replace(other.to_string()).is_some() {
                    return Err(Error::Invalid(format!(
                        "expected one {what}, got an extra argument {other:?}"
                    )));
                }
            }
        }
    }
    let value = positional.ok_or_else(|| Error::Invalid(format!("missing {what}")))?;
    Ok((value, json))
}

fn parse_socket_flag(rest: &[String]) -> Result<(PathBuf, Option<PathBuf>)> {
    let mut socket: Option<PathBuf> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut index = 0;
    while index < rest.len() {
        let token = rest[index].as_str();
        match token {
            "--socket" => {
                if socket.is_some() {
                    return Err(Error::Invalid("--socket given more than once".into()));
                }
                socket = Some(PathBuf::from(take_value(rest, &mut index, "--socket")?));
            }
            other if other.starts_with("--socket=") => {
                if socket.is_some() {
                    return Err(Error::Invalid("--socket given more than once".into()));
                }
                socket = Some(PathBuf::from(&other["--socket=".len()..]));
            }
            "--token-file" => {
                if token_file.is_some() {
                    return Err(Error::Invalid("--token-file given more than once".into()));
                }
                token_file = Some(PathBuf::from(take_value(rest, &mut index, "--token-file")?));
            }
            other if other.starts_with("--token-file=") => {
                if token_file.is_some() {
                    return Err(Error::Invalid("--token-file given more than once".into()));
                }
                token_file = Some(PathBuf::from(&other["--token-file=".len()..]));
            }
            other => {
                return Err(Error::Invalid(format!("unknown serve option {other:?}")));
            }
        }
        index += 1;
    }
    let socket = socket.ok_or_else(|| Error::Invalid("serve needs --socket PATH".into()))?;
    Ok((socket, token_file))
}

fn parse_run(rest: &[String]) -> Result<RunArgs> {
    let mut action: Option<String> = None;
    let mut sandbox = SandboxMode::Auto;
    let mut timeout_ms = None;
    let mut limits = ResourceLimits::default();
    let mut cache = true;
    let mut grant = false;
    let mut job_id = None;
    let mut json = false;
    let mut index = 0;
    while index < rest.len() {
        let token = rest[index].as_str();
        match token {
            "--sandbox" => {
                let value = take_value(rest, &mut index, "--sandbox")?;
                sandbox = SandboxMode::parse(&value)?;
            }
            "--timeout-ms" => {
                let value = take_value(rest, &mut index, "--timeout-ms")?;
                let parsed: u64 = value.parse().map_err(|_| {
                    Error::Invalid(format!("--timeout-ms must be an integer: {value:?}"))
                })?;
                if parsed == 0 {
                    return Err(Error::Invalid("--timeout-ms must be positive".to_string()));
                }
                timeout_ms = Some(parsed);
            }
            "--cpu-seconds" => {
                limits.cpu_seconds = Some(parse_positive(
                    &take_value(rest, &mut index, "--cpu-seconds")?,
                    "--cpu-seconds",
                )?);
            }
            "--memory-bytes" => {
                limits.memory_bytes = Some(parse_positive(
                    &take_value(rest, &mut index, "--memory-bytes")?,
                    "--memory-bytes",
                )?);
            }
            "--file-size-bytes" => {
                limits.file_size_bytes = Some(parse_positive(
                    &take_value(rest, &mut index, "--file-size-bytes")?,
                    "--file-size-bytes",
                )?);
            }
            "--open-files" => {
                limits.open_files = Some(parse_positive(
                    &take_value(rest, &mut index, "--open-files")?,
                    "--open-files",
                )?);
            }
            "--processes" => {
                limits.processes = Some(parse_positive(
                    &take_value(rest, &mut index, "--processes")?,
                    "--processes",
                )?);
            }
            "--job-id" => {
                job_id = Some(take_value(rest, &mut index, "--job-id")?);
            }
            "--no-cache" => cache = false,
            "--grant" => grant = true,
            "--json" => json = true,
            other if other.starts_with("--sandbox=") => {
                sandbox = SandboxMode::parse(&other["--sandbox=".len()..])?;
            }
            other if other.starts_with("--timeout-ms=") => {
                let value = &other["--timeout-ms=".len()..];
                let parsed: u64 = value.parse().map_err(|_| {
                    Error::Invalid(format!("--timeout-ms must be an integer: {value:?}"))
                })?;
                if parsed == 0 {
                    return Err(Error::Invalid("--timeout-ms must be positive".to_string()));
                }
                timeout_ms = Some(parsed);
            }
            other if other.starts_with("--job-id=") => {
                job_id = Some(other["--job-id=".len()..].to_string());
            }
            other if other.starts_with("--cpu-seconds=") => {
                let value = &other["--cpu-seconds=".len()..];
                limits.cpu_seconds = Some(parse_positive(value, "--cpu-seconds")?);
            }
            other if other.starts_with("--memory-bytes=") => {
                let value = &other["--memory-bytes=".len()..];
                limits.memory_bytes = Some(parse_positive(value, "--memory-bytes")?);
            }
            other if other.starts_with("--file-size-bytes=") => {
                let value = &other["--file-size-bytes=".len()..];
                limits.file_size_bytes = Some(parse_positive(value, "--file-size-bytes")?);
            }
            other if other.starts_with("--open-files=") => {
                let value = &other["--open-files=".len()..];
                limits.open_files = Some(parse_positive(value, "--open-files")?);
            }
            other if other.starts_with("--processes=") => {
                let value = &other["--processes=".len()..];
                limits.processes = Some(parse_positive(value, "--processes")?);
            }
            other if other.starts_with('-') => {
                return Err(Error::Invalid(format!("unknown option {other:?}")));
            }
            other => {
                if action.replace(other.to_string()).is_some() {
                    return Err(Error::Invalid(format!(
                        "expected one action, got an extra argument {other:?}"
                    )));
                }
            }
        }
        index += 1;
    }
    let action = action.ok_or_else(|| Error::Invalid("missing action".to_string()))?;
    Ok(RunArgs {
        action,
        sandbox,
        timeout_ms,
        cache,
        grant,
        job_id,
        limits,
        json,
    })
}

fn parse_solve(rest: &[String]) -> Result<SolveArgs> {
    let mut request: Option<String> = None;
    let mut json = false;
    let mut grant = false;
    let mut no_cache = false;
    for token in rest {
        match token.as_str() {
            "--json" => json = true,
            "--grant" => grant = true,
            "--no-cache" => no_cache = true,
            "-" => {
                if request.replace("-".into()).is_some() {
                    return Err(Error::Invalid(
                        "expected one solve request path, got an extra argument".into(),
                    ));
                }
            }
            other if other.starts_with('-') => {
                return Err(Error::Invalid(format!("unknown solve option {other:?}")));
            }
            other => {
                if request.replace(other.to_string()).is_some() {
                    return Err(Error::Invalid(format!(
                        "expected one solve request path, got an extra argument {other:?}"
                    )));
                }
            }
        }
    }
    let request = request
        .ok_or_else(|| Error::Invalid("solve needs a request path or - for stdin".into()))?;
    Ok(SolveArgs {
        request,
        json,
        grant,
        no_cache,
    })
}

fn parse_positive(value: &str, name: &str) -> Result<u64> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| Error::Invalid(format!("{name} must be an integer: {value:?}")))?;
    if parsed == 0 {
        return Err(Error::Invalid(format!("{name} must be positive")));
    }
    Ok(parsed)
}

pub fn parse(tokens: &[String]) -> Result<Cli> {
    let mut global = GlobalOptions::default();
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index].as_str();
        match token {
            "--dir" => {
                global.dir = Some(PathBuf::from(take_value(tokens, &mut index, "--dir")?));
            }
            "--manifest" => {
                global.manifest =
                    Some(PathBuf::from(take_value(tokens, &mut index, "--manifest")?));
            }
            "--workspace" => {
                global.workspace = Some(PathBuf::from(take_value(
                    tokens,
                    &mut index,
                    "--workspace",
                )?));
            }
            "--socket" => {
                global.socket = Some(PathBuf::from(take_value(tokens, &mut index, "--socket")?));
            }
            "--secrets-dir" => {
                global.secrets_dir = Some(PathBuf::from(take_value(
                    tokens,
                    &mut index,
                    "--secrets-dir",
                )?));
            }
            "--token-file" => {
                global.token_file = Some(PathBuf::from(take_value(
                    tokens,
                    &mut index,
                    "--token-file",
                )?));
            }
            other if other.starts_with("--dir=") => {
                global.dir = Some(PathBuf::from(&other["--dir=".len()..]));
            }
            other if other.starts_with("--manifest=") => {
                global.manifest = Some(PathBuf::from(&other["--manifest=".len()..]));
            }
            other if other.starts_with("--workspace=") => {
                global.workspace = Some(PathBuf::from(&other["--workspace=".len()..]));
            }
            other if other.starts_with("--socket=") => {
                global.socket = Some(PathBuf::from(&other["--socket=".len()..]));
            }
            other if other.starts_with("--secrets-dir=") => {
                global.secrets_dir = Some(PathBuf::from(&other["--secrets-dir=".len()..]));
            }
            other if other.starts_with("--token-file=") => {
                global.token_file = Some(PathBuf::from(&other["--token-file=".len()..]));
            }
            "-h" | "--help" => {
                return Ok(Cli {
                    global,
                    command: Command::Help,
                });
            }
            other if other.starts_with('-') => {
                return Err(Error::Invalid(format!(
                    "unknown global option {other:?}; global options are --dir, --manifest, --workspace, --socket, --secrets-dir"
                )));
            }
            _ => break,
        }
        index += 1;
    }
    let Some(name) = tokens.get(index) else {
        return Ok(Cli {
            global,
            command: Command::Help,
        });
    };
    index += 1;
    let rest = &tokens[index..];
    let command = match name.as_str() {
        "init" => Command::Init {
            json: parse_bool_flag(rest, "--json")?,
        },
        "status" => Command::Status {
            json: parse_bool_flag(rest, "--json")?,
        },
        "plan" => {
            let (action, json) = single_positional_with_json(rest, "action")?;
            Command::Plan { action, json }
        }
        "graph" => {
            let (action, json) = single_positional_with_json(rest, "action")?;
            Command::Graph { action, json }
        }
        "requires" => {
            let (action, json) = single_positional_with_json(rest, "action")?;
            Command::Requires { action, json }
        }
        "grant" => {
            let (action, json) = single_positional_with_json(rest, "action")?;
            Command::Grant { action, json }
        }
        "run" => Command::Run(parse_run(rest)?),
        "solve" => Command::Solve(parse_solve(rest)?),
        "proof" => {
            let (action, json) = single_positional_with_json(rest, "action")?;
            Command::Proof { action, json }
        }
        "verify" => {
            let (record, json) = single_positional_with_json(rest, "proof record")?;
            Command::Verify { record, json }
        }
        "serve" => {
            let (socket, token_file) = parse_socket_flag(rest)?;
            Command::Serve { socket, token_file }
        }
        "console" => {
            if let Some(extra) = rest.first() {
                return Err(Error::Invalid(format!(
                    "console takes no arguments; got {extra:?}"
                )));
            }
            Command::Console
        }
        "help" => Command::Help,
        other => {
            return Err(Error::Invalid(format!(
                "unknown command {other:?}; run `loom help`"
            )));
        }
    };
    Ok(Cli { global, command })
}
