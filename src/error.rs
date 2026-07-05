#[derive(thiserror::Error, Debug)]
pub enum ConfigError {
    #[error("Obfuscation mode is missing")]
    ObfsModeMissing,

    #[error("Invalid obfuscation mode: {0}")]
    InvalidObfsMode(String),

    #[error("Failed to load environment configuration: {0}")]
    EnvInvalid(String),

    #[error("Missing required fields: remote address and port must be specified")]
    MissingRequiredField,

    #[error("Configuration validation failed: {0}")]
    ConfigValidFailed(String),
}

impl ConfigError {
    pub fn exit_with_help(self, help_text: &str) -> ! {
        match self {
            ConfigError::ObfsModeMissing
            | ConfigError::InvalidObfsMode(_)
            | ConfigError::MissingRequiredField => {
                print!("{}", help_text);
                eprintln!("Fatal error: {}", self);
                std::process::exit(1);
            }

            _ => {
                eprintln!("Startup failed: {}", self);
                std::process::exit(1);
            }
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum AppError {
    #[error("Network IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error("Invalid obfuscation header received (possible scanning attempt)")]
    InvalidObfsHeader,

    #[error("Internal pipeline closed")]
    PipelineClosed,

    #[error("Fatal startup failure during {0}: {1}")]
    StartupFailed(&'static str, String),

    #[error("An unexpected error occurred: {0}")]
    Other(String),
}
