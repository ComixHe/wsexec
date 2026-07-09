pub mod wayland;

pub mod config;

use config::SandboxConfig;

use crate::error::SandboxError;
use wayland::SecurityContext;

pub struct Sandbox {
    ctx: SecurityContext,
    // Will be used when wiring up systemd transient unit creation.
    #[expect(dead_code)]
    cfg: SandboxConfig,
}

impl Sandbox {
    pub fn new(cfg: SandboxConfig) -> Result<Self, SandboxError> {
        let ctx = SecurityContext::new()?;
        Ok(Self { ctx, cfg })
    }

    pub fn run(&self) -> Result<(), SandboxError> {
        self.ctx.setup()?;
        // TODO: after SecurityContext setup, spawn the target command via systemd
        // using self.cfg.app_id, self.cfg.env_vars, self.cfg.no_network, and self.cfg.commands
        Ok(())
    }
}
