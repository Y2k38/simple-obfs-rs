use tokio_util::sync::CancellationToken;

use crate::error::AppError;

#[cfg(unix)]
fn get_ppid() -> u32 {
    unsafe { libc::getppid() as u32 }
}

pub async fn listen(token: CancellationToken) -> Result<(), AppError> {
    // Ignore SIGPIPE on all Unix platforms. On Linux tokio uses MSG_NOSIGNAL for
    // async send calls, but SIGPIPE can still be raised by raw socket2 operations
    // and on macOS/BSD where MSG_NOSIGNAL is unavailable.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    #[cfg(unix)]
    let (mut sigterm, mut sigusr1, mut ticker, last_ppid) = {
        use tokio::signal::unix::{SignalKind, signal};
        use tokio::time::{Duration, interval};

        (
            signal(SignalKind::terminate()).map_err(AppError::from)?,
            signal(SignalKind::user_defined1()).map_err(AppError::from)?,
            interval(Duration::from_secs(5)),
            get_ppid(),
        )
    };

    #[cfg(windows)]
    let mut win_term = tokio::signal::windows::ctrl_c()
        .map_err(|e| AppError::StartupFailed("windows signal registration", e.to_string()))?;

    loop {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Received Ctrl+C, preparing to shut down...");
                }

                _ = sigterm.recv() => {
                    tracing::info!("Received SIGTERM, preparing to shut down...");
                }

                _ = sigusr1.recv() => {
                    tracing::info!("Received SIGUSR1, preparing to shut down...");
                }

                _ = ticker.tick() => {
                    let cur_ppid = get_ppid();
                    if last_ppid == cur_ppid {
                        continue;
                    }

                    tracing::warn!(
                        "Parent process termination detected (PPID changed from {} to {}). Initiating emergency self-shutdown...",
                        last_ppid,
                        cur_ppid
                    );
                }
            }

            token.cancel();
            break;
        }

        #[cfg(windows)]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Received Ctrl+C, preparing to shut down...");
                }
                _ = win_term.recv() => {
                    tracing::info!("Console session closed, preparing to shut down...");
                }
            }

            token.cancel();
            break;
        }
    }

    Ok(())
}
