use log::LevelFilter;
use syslog::{BasicLogger, Facility, Formatter3164};

use crate::error::AppError;

pub fn init(verbose: bool, use_syslog: bool) -> Result<(), AppError> {
    let log_level = if verbose {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    };

    if use_syslog {
        let formatter = Formatter3164 {
            facility: Facility::LOG_USER,
            hostname: None,
            process:  env!("CARGO_PKG_NAME").into(),
            pid:      0,
        };

        let logger = syslog::unix(formatter)
            .map_err(|e| AppError::StartupFailed("connect to syslog", e.to_string()))?;

        log::set_boxed_logger(Box::new(BasicLogger::new(logger))).map_err(
            |e: log::SetLoggerError| {
                AppError::StartupFailed("register global logger", e.to_string())
            },
        )?;
        log::set_max_level(log_level);
    } else {
        let level_str = log_level.to_string().to_lowercase();

        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(&level_str))
            .try_init()
            .map_err(|e| AppError::StartupFailed("init stdout logger", e.to_string()))?;
    }
    Ok(())
}
