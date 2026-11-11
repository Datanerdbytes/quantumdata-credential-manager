mod cli;
mod config;
mod crypto;
mod env_import;
mod models;
mod notion;
mod rotation;
mod secrets;

fn main() -> std::process::ExitCode {
    match cli::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Application error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
