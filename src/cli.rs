use crate::args::{Cli, Command};
use crate::{commands, console, render};
use std::io::{self, Write};

pub fn execute(cli: Cli, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match cli.command {
        Command::Console => console::run(cli.global, out, err).unwrap_or_else(|error| {
            render::write_error(err, &error);
            1
        }),
        _ => commands::run(&cli, out, err),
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
            render::write_error(&mut err, &error);
            1
        }
    }
}
