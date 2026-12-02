#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use arlog::adapters::inbound::cli::{EXIT_ERROR, run_cli_with_stdin};

fn main() -> ExitCode {
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("error: failed to resolve current working directory: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let stdin_handle = io::stdin();
    let stdout_handle = io::stdout();
    let stderr_handle = io::stderr();
    let stdin = stdin_handle.lock();
    let mut stdout = stdout_handle.lock();
    let mut stderr = stderr_handle.lock();

    let code = run_cli_with_stdin(std::env::args_os(), &cwd, stdin, &mut stdout, &mut stderr);
    ExitCode::from(code)
}
