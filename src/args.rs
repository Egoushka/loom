use crate::error::{Error, Result};
use crate::workbench::RunOptions;
use std::path::PathBuf;
use weft::sandbox::SandboxMode;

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
    pub options: RunOptions,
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

/// Splits `--name=value`; any other token comes back whole.
fn split_flag(token: &str) -> (&str, Option<&str>) {
    match token.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value)),
        _ => (token, None),
    }
}

/// A flag's value: the one attached with `=`, else the next token.
fn take_value(
    tokens: &[String],
    index: &mut usize,
    flag: &str,
    inline: Option<&str>,
) -> Result<String> {
    if let Some(value) = inline {
        return Ok(value.to_string());
    }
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
        let (name, inline) = split_flag(token);
        let slot = match name {
            "--socket" => &mut socket,
            "--token-file" => &mut token_file,
            _ => return Err(Error::Invalid(format!("unknown serve option {token:?}"))),
        };
        if slot.is_some() {
            return Err(Error::Invalid(format!("{name} given more than once")));
        }
        *slot = Some(take_value(rest, &mut index, name, inline)?.into());
        index += 1;
    }
    let socket = socket.ok_or_else(|| Error::Invalid("serve needs --socket PATH".into()))?;
    Ok((socket, token_file))
}

fn parse_run(rest: &[String]) -> Result<RunArgs> {
    let mut action: Option<String> = None;
    let mut options = RunOptions::default();
    let mut json = false;
    let mut index = 0;
    while index < rest.len() {
        let token = rest[index].as_str();
        let (name, inline) = split_flag(token);
        let mut value = || take_value(rest, &mut index, name, inline);
        let positive = |value: String| parse_positive(&value, name).map(Some);
        match name {
            "--sandbox" => options.sandbox = SandboxMode::parse(&value()?)?,
            "--timeout-ms" => options.timeout_ms = positive(value()?)?,
            "--cpu-seconds" => options.limits.cpu_seconds = positive(value()?)?,
            "--memory-bytes" => options.limits.memory_bytes = positive(value()?)?,
            "--file-size-bytes" => options.limits.file_size_bytes = positive(value()?)?,
            "--open-files" => options.limits.open_files = positive(value()?)?,
            "--processes" => options.limits.processes = positive(value()?)?,
            "--job-id" => options.job_id = Some(value()?),
            "--no-cache" if inline.is_none() => options.cache = false,
            "--grant" if inline.is_none() => options.grant = true,
            "--json" if inline.is_none() => json = true,
            _ if token.starts_with('-') => {
                return Err(Error::Invalid(format!("unknown option {token:?}")));
            }
            _ => {
                if action.replace(token.to_string()).is_some() {
                    return Err(Error::Invalid(format!(
                        "expected one action, got an extra argument {token:?}"
                    )));
                }
            }
        }
        index += 1;
    }
    let action = action.ok_or_else(|| Error::Invalid("missing action".to_string()))?;
    Ok(RunArgs {
        action,
        options,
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
        let (name, inline) = split_flag(token);
        let slot = match name {
            "--dir" => &mut global.dir,
            "--manifest" => &mut global.manifest,
            "--workspace" => &mut global.workspace,
            "--socket" => &mut global.socket,
            "--secrets-dir" => &mut global.secrets_dir,
            "--token-file" => &mut global.token_file,
            "-h" | "--help" if inline.is_none() => {
                return Ok(Cli {
                    global,
                    command: Command::Help,
                });
            }
            _ if token.starts_with('-') => {
                return Err(Error::Invalid(format!(
                    "unknown global option {token:?}; global options are --dir, --manifest, --workspace, --socket, --secrets-dir"
                )));
            }
            _ => break,
        };
        *slot = Some(take_value(tokens, &mut index, name, inline)?.into());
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
