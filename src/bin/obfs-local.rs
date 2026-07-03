use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::BytesMut;
use rand::prelude::IndexedRandom;
use simple_obfs_rs::config::Config;
use simple_obfs_rs::error::AppError;
use simple_obfs_rs::lifecycle;
use simple_obfs_rs::obfs::{Obfs, State};
use simple_obfs_rs::stat::STATS;
use simple_obfs_rs::utils::{self, create_outbound_stream};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::time::{Duration, timeout};
use tokio_util::sync::CancellationToken;

/// Read/Write buffer size for each connection.
const BUF_SIZE: usize = 2048;

/// Maximum allowed timeout for connecting to remote server.
const MAX_CONNECT_TIMEOUT: u64 = 10;

struct Context {
    config: Arc<RwLock<Config>>,
    engine: Arc<dyn Obfs>,
}

#[tokio::main]
async fn main() {
    // step 1: load config
    let config = Config::initialize_or_exit(false);

    // step 2: setup process: daemonize, limit resources, switch user
    if let Some(pid_path) = config.pid_path.clone() {
        if let Err(e) = utils::daemonize(&pid_path) {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    }

    match utils::init_nofile(config.nofile) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("Failed to raise NOFILE limit: {}", e);
            std::process::exit(1);
        }
    }

    if let Some(user) = config.user.clone() {
        if let Err(e) = utils::switch_user(&user) {
            eprintln!("Failed to switch user: {}", e);
            std::process::exit(1);
        }
    }

    // step 3: init logger
    if let Err(e) = simple_obfs_rs::log::init(config.verbose, config.pid_path.is_some()) {
        eprintln!("Failed to initialize logging system: {}", e);
        std::process::exit(1);
    }

    let token = CancellationToken::new();

    // step 4: start process lifecycle listener (signals & parent monitor)
    let lifecycle_token = token.clone();
    tokio::spawn(async move {
        if let Err(e) = lifecycle::listen(lifecycle_token).await {
            tracing::error!("Lifecycle listener exited with error: {}", e);
            std::process::exit(1);
        }
    });

    // step 5: wait for signals or app exit
    tracing::info!("System initialization completed, entering main loop...");

    run(token, Arc::new(RwLock::new(config))).await;

    tracing::info!("Program exited safely");
}

async fn run(token: CancellationToken, config: Arc<RwLock<Config>>) {
    tokio::select! {
        _ = token.cancelled() => {
            tracing::info!("Received stop signal, preparing for graceful shutdown...");
        }
        _ = do_run(config) => {
            tracing::info!("Proxy main logic has exited.");
        }
    }

    tracing::info!("Process is preparing for safe shutdown.");
}

async fn do_run(config: Arc<RwLock<Config>>) {
    let (obfs, obfs_host, obfs_uri, http_method, destination_port, ipv6first) = {
        let cfg = config.read().await;
        (
            cfg.obfs.clone(),
            cfg.obfs_host.clone(),
            cfg.obfs_uri.clone(),
            cfg.http_method.clone(),
            cfg.destination_port.clone(),
            cfg.ipv6first,
        )
    };

    match &obfs {
        Some(mode) => tracing::info!("Obfs mode: {:?}", mode),
        None => tracing::info!("Obfs mode: none (plain TCP relay)"),
    }

    let engine: Arc<dyn Obfs> = simple_obfs_rs::new_engine(
        obfs,
        obfs_host,
        obfs_uri,
        http_method,
        Some(destination_port),
    );

    let ctx = Arc::new(Context {
        config: Arc::clone(&config),
        engine: Arc::clone(&engine),
    });

    let (listen_addr, listen_port) = {
        let cfg = config.read().await;
        (cfg.listen_addr.clone(), cfg.listen_port)
    };

    let listener = match launch_or_create(&listen_addr[0], listen_port, ipv6first).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("{}", e);
            return;
        }
    };

    tracing::info!("Listening on {}:{}", listen_addr[0], listen_port);

    loop {
        match listener.accept().await {
            Ok((client_stream, client_addr)) => {
                tracing::info!("Accepted incoming connection from {}", client_addr);

                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    handle_accept(ctx, client_stream).await;
                });
            }
            Err(e) => {
                tracing::error!("Failed to accept incoming connection: {}", e);
                continue;
            }
        }
    }
}

async fn handle_accept(ctx: Arc<Context>, client_stream: TcpStream) {
    // Step 1: Read first chunk from client BEFORE connecting to remote (lazy connect).
    // This avoids wasting a remote connection when the client sends nothing.
    let _ = client_stream.set_nodelay(true);

    let (mut client_read, mut client_write) = client_stream.into_split();

    let timeout_secs = ctx.config.read().await.timeout_secs;
    let remote_timeout = Duration::from_secs(timeout_secs);
    let first_send_timeout = Duration::from_secs(timeout_secs.min(MAX_CONNECT_TIMEOUT));

    let mut first_buf = BytesMut::with_capacity(BUF_SIZE);
    let mut state = State::new();

    // read_buf uses BufMut and correctly fills into the uninitialized capacity.
    let n = match client_read.read_buf(&mut first_buf).await {
        Ok(0) => {
            tracing::debug!("Client closed connection before sending any data");
            return;
        }
        Ok(n) => n,
        Err(e) => {
            tracing::error!("Failed to read first chunk from client: {}", e);
            return;
        }
    };

    STATS
        .tx
        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);

    ctx.engine.encode_request(&mut first_buf, &mut state);

    // Step 2: Now that we have data, resolve and connect to remote.
    let (destination_addr, destination_port, ipv6first) = {
        let cfg = ctx.config.read().await;
        (
            cfg.destination_addr.clone(),
            cfg.destination_port,
            cfg.ipv6first.clone(),
        )
    };
    let mut resolved_addrs = Vec::with_capacity(destination_addr.len());
    for addr in &destination_addr {
        match utils::get_sockaddr(addr, destination_port, ipv6first).await {
            Ok(a) => resolved_addrs.push(a),
            Err(e) => {
                tracing::error!("Failed to resolve address '{}': {}", addr, e);
                continue;
            }
        }
    }
    if resolved_addrs.is_empty() {
        tracing::error!("No valid remote address available; unable to start the server");
        return;
    }

    let picked_addr = *resolved_addrs.choose(&mut rand::rng()).unwrap();

    tracing::debug!("Picked remote server address: {}", picked_addr);

    let mut remote_stream =
        match create_outbound_stream(picked_addr, Arc::clone(&ctx.config), false).await {
            Ok(stream) => stream,
            Err(e) => {
                tracing::error!("Failed to connect to remote server {}: {}", picked_addr, e);
                return;
            }
        };

    let _ = remote_stream.set_nodelay(true);

    // Step 3: Android VPN socket protection (must happen before first write).
    #[cfg(target_os = "android")]
    {
        let vpn_mode = {
            let cfg = ctx.config.read().await;
            cfg.vpn
        };

        if vpn_mode {
            if let Ok(peer_addr) = remote_stream.peer_addr() {
                let mut not_protect = false;
                if let std::net::SocketAddr::V4(addr_v4) = peer_addr {
                    if addr_v4.ip().is_loopback() {
                        not_protect = true;
                    }
                }

                if !not_protect {
                    use std::os::unix::io::AsRawFd;
                    let fd = remote_stream.as_raw_fd();

                    // protect_socket uses blocking Unix socket I/O; run it off the
                    // Tokio thread pool so we don't stall the async runtime.
                    let protect_result = tokio::task::spawn_blocking(move || {
                        simple_obfs_rs::android::protect_socket(fd)
                    })
                    .await;

                    match protect_result {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            tracing::error!("Android VPN protect failed: {}", e);
                            return;
                        }
                        Err(e) => {
                            tracing::error!("Android VPN protect task panicked: {}", e);
                            return;
                        }
                    }
                    tracing::debug!(
                        "Successfully protected outbound socket from Android VPN routing (fd: {}).",
                        fd
                    );
                }
            }
        }
    }

    // Step 4: Send the first (already encoded) chunk to remote.
    // On ENOTCONN the kernel rejected TCP_FASTOPEN_CONNECT; disable TFO in config,
    // reconnect once without it, and resend — matching C shadowsocks fallback behaviour.
    let config = Arc::clone(&ctx.config);
    match timeout(first_send_timeout, remote_stream.write_all(&first_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOTCONN) => {
            tracing::warn!(
                "TCP Fast Open unavailable (ENOTCONN); disabling TFO and reconnecting..."
            );
            {
                let mut cfg = config.write().await;
                cfg.fast_open = false;
            }
            remote_stream =
                match create_outbound_stream(picked_addr, Arc::clone(&ctx.config), false).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!("Reconnect after TFO fallback failed: {}", e);
                        return;
                    }
                };
            let _ = remote_stream.set_nodelay(true);
            if let Err(e) = remote_stream.write_all(&first_buf).await {
                tracing::error!("Failed to write first chunk after TFO fallback: {}", e);
                return;
            }
        }
        Ok(Err(e)) => {
            tracing::error!("Failed to write first chunk to remote: {}", e);
            return;
        }
        Err(_) => {
            tracing::error!("Timed out while writing first chunk to remote");
            return;
        }
    }
    drop(first_buf);

    let (mut remote_read, mut remote_write) = remote_stream.into_split();

    // Step 5: Spawn bidirectional relay tasks.
    let nagle_triggered = Arc::new(AtomicBool::new(false));

    let engine = Arc::clone(&ctx.engine);
    let client_to_remote = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(BUF_SIZE);
        let mut state = state;

        loop {
            match client_read.read_buf(&mut buf).await {
                Ok(0) => {
                    tracing::debug!("Client connection has been closed");
                    break;
                }
                Ok(n) => {
                    STATS
                        .tx
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);

                    engine.encode_request(&mut buf, &mut state);

                    if let Err(e) = remote_write.write_all(&buf).await {
                        tracing::error!("Failed to write data to remote: {}", e);
                        break;
                    }

                    buf.clear();
                }
                Err(e) => {
                    tracing::error!("Failed to read data from client: {}", e);
                    break;
                }
            }
        }
    });

    let engine = Arc::clone(&ctx.engine);
    let config = Arc::clone(&ctx.config);
    let remote_to_client = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(BUF_SIZE);
        let mut state = State::new();

        loop {
            match timeout(remote_timeout, remote_read.read_buf(&mut buf)).await {
                Ok(Ok(0)) => {
                    tracing::debug!("Remote connection has been closed");
                    break;
                }
                Ok(Ok(n)) => {
                    STATS
                        .rx
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);

                    engine.decode_response(&mut buf, &mut state);

                    match client_write.write_all(&buf).await {
                        Ok(_) => {}
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                            continue;
                        }
                        Err(e) => {
                            if e.raw_os_error() == Some(libc::ENOTCONN) {
                                tracing::error!(
                                    "TFO is unavailable on this platform/environment; attempting fallback..."
                                );
                                let mut cfg = config.write().await;
                                cfg.fast_open = false;
                            }

                            tracing::error!("Failed to write data to client: {}", e);
                            break;
                        }
                    }

                    buf.clear();

                    if !nagle_triggered.load(Ordering::SeqCst) {
                        let _ = client_write.as_ref().set_nodelay(false);
                        let _ = remote_read.as_ref().set_nodelay(false);

                        nagle_triggered.store(true, Ordering::SeqCst);
                        tracing::debug!("Switched to Nagle mode (nodelay=false)");
                    }
                }
                Ok(Err(e)) => {
                    tracing::error!("Failed to read data from remote: {}", e);
                    break;
                }
                Err(_) => {
                    tracing::warn!("Timed out while reading data from remote");
                    break;
                }
            }
        }
    });

    let up_handle = client_to_remote.abort_handle();
    let down_handle = remote_to_client.abort_handle();

    tokio::select! {
        _ = client_to_remote => {
            tracing::debug!("Upstream task finished, aborting downstream.");
            down_handle.abort();
        },
        _ = remote_to_client => {
            tracing::debug!("Downstream task finished, aborting upstream.");
            up_handle.abort();
        },
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn launch_activate_socket(
        name: *const libc::c_char,
        fds: *mut *mut libc::c_int,
        cnt: *mut libc::size_t,
    ) -> libc::c_int;
}

async fn launch_or_create(host: &str, port: u16, ipv6first: bool) -> Result<TcpListener, AppError> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::io::FromRawFd;

        let mut fds: *mut libc::c_int = std::ptr::null_mut();
        let mut cnt: libc::size_t = 0;
        let name = CString::new("Listeners").unwrap();

        let error = unsafe { launch_activate_socket(name.as_ptr(), &mut fds, &mut cnt) };

        if error == 0 {
            // Always free the fds array returned by launch_activate_socket.
            let raw_fd = if !fds.is_null() && cnt == 1 {
                let fd = unsafe { *fds };
                unsafe { libc::free(fds as *mut libc::c_void) };
                Some(fd)
            } else {
                if !fds.is_null() {
                    unsafe { libc::free(fds as *mut libc::c_void) };
                }
                None
            };

            match raw_fd {
                Some(raw_fd) => {
                    tracing::info!(
                        "Successfully inherited socket from macOS launchd (fd: {})",
                        raw_fd
                    );

                    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(raw_fd) };
                    match TcpListener::from_std(std_listener) {
                        Ok(l) => return Ok(l),
                        Err(e) => {
                            return Err(AppError::Other(format!(
                                "Failed to convert standard socket to Tokio TcpListener: {}",
                                e
                            )));
                        }
                    }
                }
                None if cnt == 0 => {
                    tracing::error!("launchd returned success but provided no socket fds");
                    return Err(AppError::Other(
                        "launchd socket entry has no fds configured".to_string(),
                    ));
                }
                None => {
                    tracing::error!(
                        "Please don't specify multiple socket entries in your launchd.plist"
                    );
                    return Err(AppError::Other(
                        "Multiple launchd socket entries not supported".to_string(),
                    ));
                }
            }
        } else if error != libc::ESRCH && error != libc::ENOENT {
            tracing::error!(
                "launch_activate_socket() failed with system error code: {}",
                error
            );
            return Err(AppError::Io(std::io::Error::from_raw_os_error(error)));
        }

        tracing::debug!(
            "Process not managed by launchd or socket name not found. Falling back to manual bind..."
        );
    }

    create_and_bind(host, port, ipv6first).await
}

async fn create_and_bind(host: &str, port: u16, ipv6first: bool) -> Result<TcpListener, AppError> {
    let addr = utils::get_sockaddr(host, port, ipv6first).await?;

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    // socket
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;

    socket.set_nonblocking(true)?;

    socket.set_reuse_address(true)?;

    #[cfg(unix)]
    {
        socket.set_reuse_port(true)?;
    }

    socket.bind(&addr.into())?;

    socket.listen(4096)?;

    let listener = TcpListener::from_std(socket.into())?;

    Ok(listener)
}
