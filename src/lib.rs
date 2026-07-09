pub(crate) mod cli;
pub(crate) mod error;
pub(crate) mod sandbox;
pub(crate) mod utils;

pub(crate) mod helper;
mod socket;

use error::Result;
use sandbox::Sandbox;
use sandbox::config::SandboxConfig;

pub fn run() -> Result<()> {
    let args = cli::parse_args();
    match args.command {
        cli::Commands::Launcher(args) => {
            let cfg = SandboxConfig::from(args);
            let sandbox = Sandbox::new(cfg)?;
            sandbox.run()?;
        }

        cli::Commands::Helper(args) => {
            helper::setup_sandbox(&args.sync_socket, &args.commands)?;
        }
    }

    Ok(())
}
