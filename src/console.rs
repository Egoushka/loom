use crate::args::{self, GlobalOptions};
use crate::commands;
use crate::error::Result;
use crate::render;
use std::io::{self, BufRead, IsTerminal, Write};

const CONSOLE_HELP: &str = "\
console commands:
  plan <action> [--json]
  graph <action> [--json]
  requires <action> [--json]
  grant <action> [--json]
  run <action> [--sandbox MODE] [--grant] [--no-cache] [--json]
  solve <request.json> [--grant] [--no-cache] [--json]
  proof <action> [--json]
  verify <record> [--json]
  status [--json]
  help
  quit

Launch with global `--dir`, `--manifest`, `--workspace`, or `--socket` options
to choose local state or a running daemon.
";

pub fn run(global: GlobalOptions, out: &mut dyn Write, err: &mut dyn Write) -> Result<i32> {
    let stdin = io::stdin();
    let interactive = stdin.is_terminal() && io::stdout().is_terminal();
    if interactive {
        writeln!(out, "Loom console. Type `help` for commands.")?;
        out.flush()?;
    }
    let mut code = 0;
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
        let first = tokens.first().map(String::as_str).unwrap_or_default();
        match first {
            "quit" | "exit" => break,
            "help" => {
                write!(out, "{CONSOLE_HELP}")?;
            }
            "console" => {
                writeln!(out, "already in console")?;
            }
            _ => match args::parse(&tokens) {
                Ok(mut cli) => {
                    cli.global = global.clone();
                    code = commands::run(&cli, out, err);
                }
                Err(error) => {
                    render::write_error(err, &error);
                    code = 1;
                }
            },
        }
        if interactive {
            write!(out, "loom> ")?;
            out.flush()?;
        }
    }
    Ok(code)
}
