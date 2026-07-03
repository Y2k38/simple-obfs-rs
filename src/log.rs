use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::time::SystemTime;

use crate::error::AppError;

pub fn init(verbose: bool, daemon: bool) -> Result<(), AppError> {
    let default_level = if verbose {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    };

    let filter = EnvFilter::builder()
        .with_default_directive(default_level.into())
        .from_env_lossy();

    if daemon {
        // Daemonized: write structured logs to stderr.
        // stderr is captured by journald/syslog in typical daemon setups.
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_timer(SystemTime)
            .try_init()
            .map_err(|e| AppError::StartupFailed("init stderr logger", e.to_string()))?;
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_timer(SystemTime)
            .try_init()
            .map_err(|e| AppError::StartupFailed("init stdout logger", e.to_string()))?;
    }

    Ok(())
}
