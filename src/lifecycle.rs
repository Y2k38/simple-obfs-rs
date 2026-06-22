use tokio_util::sync::CancellationToken;

use crate::error::AppError;

#[cfg(unix)]
fn get_ppid() -> u32 {
    unsafe { libc::getppid() as u32 }
}

pub async fn listen(token: CancellationToken) -> Result<(), AppError> {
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
    let mut win_term = tokio::signal::windows::ctrl_c().map_err(AppError::RegisterFailed)?;

    loop {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    log::info!("Received Ctrl+C, preparing to shut down...");
                }

                _ = sigterm.recv() => {
                    log::info!("Received SIGTERM, preparing to shut down...");
                }

                _ = sigusr1.recv() => {
                    log::info!("Received SIGUSR1, initiating hot reload...");
                }

                _ = ticker.tick() => {
                    let cur_ppid = get_ppid();
                    if last_ppid == cur_ppid {
                        continue;
                    }

                    log::warn!(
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
                    log::info!("Received Ctrl+C, preparing to shut down...");
                }
                _ = win_term.recv() => {
                    log::info!("Console session closed, preparing to shut down...");
                }
            }

            token.cancel();
            break;
        }
    }

    Ok(())
}
