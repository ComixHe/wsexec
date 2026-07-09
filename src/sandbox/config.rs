use crate::cli::{AppId, EnvVar, LauncherArgs};

#[derive(Debug)]
#[expect(dead_code)]
pub struct SandboxConfig {
    pub app_id: AppId,
    pub env_vars: Vec<EnvVar>,
    pub no_network: bool,
    pub commands: Vec<String>,
}

impl From<LauncherArgs> for SandboxConfig {
    fn from(value: LauncherArgs) -> Self {
        Self {
            app_id: value.app_id,
            env_vars: value.env_vars,
            no_network: value.no_network,
            commands: value.commands,
        }
    }
}
