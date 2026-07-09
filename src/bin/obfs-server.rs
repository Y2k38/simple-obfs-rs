use std::io::{Error, ErrorKind};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::BytesMut;
use rand::prelude::*;
use simple_obfs_rs::config::Config;
use simple_obfs_rs::error::AppError;
use simple_obfs_rs::lifecycle;
use simple_obfs_rs::obfs::Result as ObfsResult;
use simple_obfs_rs::obfs::{Obfs, State};
use simple_obfs_rs::stat::STATS;
use simple_obfs_rs::utils::{self, create_outbound_stream};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::task::JoinSet;
use tokio::time::{Duration, sleep, timeout};
use tokio_util::sync::CancellationToken;

/// Read/Write buffer size for each connection.
const BUF_SIZE: usize = 16384;

/// Maximum allowed timeout for client requests.
const MAX_REQUEST_TIMEOUT: u64 = 60;

struct Context {
    config: Arc<RwLock<Config>>,
    engine: Arc<dyn Obfs>,
}

#[tokio::main]
async fn main() {
    // step 1: load config
    let config = Config::initialize_or_exit(true);

    // step 2: setup process: daemonize, limit resources, switch user
    if let Some(user) = config.user.clone() {
        if let Err(e) = utils::switch_user(&user) {
            eprintln!("Failed to switch user: {}", e);
            std::process::exit(1);
        }
    }

    // step 3: init logger
    if let Err(e) = simple_obfs_rs::log::init(config.verbose) {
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
    let (obfs, obfs_host, obfs_uri, http_method) = {
        let cfg = config.read().await;
        (
            cfg.obfs.clone(),
            cfg.obfs_host.clone(),
            cfg.obfs_uri.clone(),
            cfg.http_method.clone(),
        )
    };

    match &obfs {
        Some(mode) => tracing::info!("Obfs mode: {:?}", mode),
        None => tracing::info!("Obfs mode: none (plain TCP relay)"),
    }

    let engine: Arc<dyn Obfs> =
        simple_obfs_rs::new_engine(obfs, obfs_host, obfs_uri, http_method, None);

    let ctx = Arc::new(Context {
        config: Arc::clone(&config),
        engine: Arc::clone(&engine),
    });

    let (listen_addr, listen_port) = {
        let cfg = config.read().await;
        (cfg.listen_addr.clone(), cfg.listen_port.clone())
    };

    let mut listeners_set = JoinSet::new();
    for addr_str in listen_addr.iter() {
        let listener = match create_and_bind(&addr_str, listen_port, Arc::clone(&config)).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("{}", e);
                return;
            }
        };

        tracing::info!("Listening on {}:{}", addr_str, listen_port);

        let ctx = Arc::clone(&ctx);

        listeners_set.spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((client_stream, client_addr)) => {
                        tracing::debug!("Accepted incoming connection from {}", client_addr);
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
        });
    }

    if listeners_set.is_empty() {
        tracing::error!("All listen addresses failed to bind. Exiting do_run.");
        return;
    }

    while let Some(res) = listeners_set.join_next().await {
        let Err(e) = res;
        tracing::error!("A listener task panicked: {:?}", e);
    }
}

async fn handle_accept(ctx: Arc<Context>, mut client_stream: TcpStream) {
    let mut client_state = State::new();
    let mut client_buf = BytesMut::with_capacity(BUF_SIZE);

    let _ = client_stream.set_nodelay(true);

    let remote_stream =
        match handshake_and_connect(&ctx, &mut client_stream, &mut client_state, &mut client_buf)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("Failed to connect to remote: {}", e);
                return;
            }
        };

    let _ = remote_stream.set_nodelay(true);

    let (mut client_read, mut client_write) = client_stream.into_split();
    let (mut remote_read, mut remote_write) = remote_stream.into_split();

    // Forward any payload that was decoded from the handshake buffer.
    if !client_buf.is_empty() {
        if let Err(e) = remote_write.write_all(&client_buf).await {
            tracing::error!("Failed to forward handshake payload to remote: {}", e);
            return;
        }
    }

    let nagle_triggered = Arc::new(AtomicBool::new(false));
    let timeout_secs = ctx.config.read().await.timeout_secs;
    let client_timeout = Duration::from_secs(timeout_secs);

    let engine = Arc::clone(&ctx.engine);
    let config = Arc::clone(&ctx.config);

    let client_to_remote = tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(BUF_SIZE);
        // Use the post-handshake state: dec_stage is already Stage::Continue,
        // so decode_request passes data through without trying to strip a new header.
        let mut state = client_state;

        loop {
            match timeout(client_timeout, client_read.read_buf(&mut buf)).await {
                Ok(Ok(0)) => {
                    tracing::debug!("Client connection has been closed");
                    break;
                }
                Ok(Ok(n)) => {
                    STATS
                        .tx
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);

                    engine.decode_request(&mut buf, &mut state);

                    match timeout(client_timeout, remote_write.write_all(&buf)).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => continue,
                        Ok(Err(e)) => {
                            if e.raw_os_error() == Some(libc::ENOTCONN) {
                                tracing::error!(
                                    "TFO is unavailable on this platform/environment; attempting fallback..."
                                );
                                let mut cfg = config.write().await;
                                cfg.fast_open = false;
                            }
                            tracing::error!("Failed to write data to remote: {}", e);
                            break;
                        }
                        Err(_) => {
                            tracing::error!("Timed out while writing data to the remote");
                            break;
                        }
                    }

                    buf.clear();
                }
                Ok(Err(e)) => {
                    tracing::error!("Failed to read data from client: {}", e);
                    break;
                }
                Err(_) => {
                    tracing::warn!("Timed out while reading data from client");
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
            match remote_read.read_buf(&mut buf).await {
                Ok(0) => {
                    tracing::debug!("Remote connection has been closed");
                    break;
                }
                Ok(n) => {
                    STATS
                        .rx
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);

                    engine.encode_response(&mut buf, &mut state);

                    match client_write.write_all(&buf).await {
                        Ok(_) => {}
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => {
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

                            tracing::error!("Timed out while writing data to the client: {}", e);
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
                Err(e) => {
                    tracing::error!("Failed to read data from remote: {}", e);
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

async fn handshake_and_connect(
    ctx: &Arc<Context>,
    client_stream: &mut TcpStream,
    state: &mut State,
    buf: &mut BytesMut,
) -> Result<TcpStream, AppError> {
    let (dst_addr, dst_port, timeout_secs, reverse_proxy, failover) = {
        let cfg = ctx.config.read().await;
        (
            cfg.dst_addr.clone(),
            cfg.dst_port,
            cfg.timeout_secs,
            cfg.reverse_proxy,
            cfg.failover.clone(),
        )
    };

    let engine = ctx.engine.clone();

    let rand_secs = rand::rng().random_range(0..MAX_REQUEST_TIMEOUT);
    let client_timeout = Duration::from_secs(timeout_secs);
    let mut current_timeout =
        Duration::from_secs((timeout_secs.min(MAX_REQUEST_TIMEOUT)) + rand_secs);

    loop {
        match timeout(current_timeout, client_stream.read_buf(buf)).await {
            Ok(Ok(0)) => {
                tracing::debug!("Client connection has been closed");
                return Err(Error::from(ErrorKind::UnexpectedEof).into());
            }
            Ok(Ok(n)) => {
                STATS
                    .tx
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);

                current_timeout = client_timeout;

                let tmp = buf.clone().freeze();
                if engine.is_enabled(state) {
                    match engine.check_header(&tmp) {
                        ObfsResult::Okay => match engine.decode_request(buf, state) {
                            ObfsResult::Okay => {
                                tracing::debug!("handshake: decode request success");
                                break;
                            }
                            ObfsResult::NeedMore => continue,
                            ObfsResult::Error(_) => {
                                tracing::debug!("handshake: decode request failed");
                                engine.disable(state);
                                break;
                            }
                        },
                        ObfsResult::NeedMore => continue,
                        ObfsResult::Error(e) => {
                            tracing::debug!("handshake: check header failed. err: {:?}", e);
                            engine.disable(state);
                            break;
                        }
                    }
                } else {
                    tracing::debug!("handshake: engine is desabled");
                    break;
                }
            }
            Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => continue,
            Ok(Err(e)) => {
                return Err(e.into());
            }
            Err(_) => {
                tracing::warn!("Client single-read operation timed out during handshake");
                return Err(Error::from(ErrorKind::TimedOut).into());
            }
        }
    }

    if reverse_proxy && engine.allows_empty_body() {
        tracing::debug!("handshake: reverse proxy mode");
        let mut tmp = BytesMut::new();
        engine.encode_request(&mut tmp, state);
        client_stream.write_all(&tmp).await?;
    }

    // handshake
    let mut host = dst_addr[0].clone();
    let mut port = dst_port;

    // If the engine is disabled (header check failed), try to override the target with the
    // failover address. If none is configured or parsing fails, keep the default backend.
    if !engine.is_enabled(state) {
        tracing::debug!("handshake: failover mode");
        if let Some(addr) = &failover {
            if let Ok((h, p)) = utils::parse_host_port(addr) {
                tracing::debug!("Obfs handshake; routing to failover {}:{}", h, p);
                host = h;
                port = p;
            }
        }
    }

    // return if fail
    let remote_addr: std::net::SocketAddr = format!("{}:{}", host, port)
        .parse()
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;

    tracing::debug!("Handshake complete, connecting to remote {}", remote_addr);
    let stream = create_outbound_stream(remote_addr, Arc::clone(&ctx.config), true).await?;

    Ok(stream)
}

async fn create_and_bind(
    host: &str,
    port: u16,
    others: Arc<RwLock<Config>>,
) -> Result<TcpListener, AppError> {
    #[cfg(target_os = "linux")]
    let mptcp = others.read().await.mptcp;
    let ipv6first = others.read().await.ipv6first;
    let mut lookup_result = None;

    for i in 1..8 {
        match utils::get_sockaddr(host, port, ipv6first).await {
            Ok(v) => {
                lookup_result = Some(v);
                break;
            }
            Err(e) => {
                let wait_secs = 1 << i;

                tracing::warn!(
                    "[Retry {}/7] DNS resolution failed for {}:{}, sleeping {}s. Reason: {}",
                    i,
                    host,
                    port,
                    wait_secs,
                    e
                );

                if i < 7 {
                    sleep(Duration::from_secs(wait_secs)).await;
                } else {
                    return Err(e);
                }
            }
        };
    }

    let addr = lookup_result.expect("DNS lookup result must exist after successful retry loop");

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    // socket
    let protocol = {
        #[cfg(target_os = "linux")]
        {
            if mptcp {
                const IPPROTO_MPTCP: i32 = 262;
                Protocol::from(IPPROTO_MPTCP)
            } else {
                Protocol::TCP
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            Protocol::TCP
        }
    };

    let socket = Socket::new(domain, Type::STREAM, Some(protocol))
        .or_else(|e| {
            #[cfg(target_os = "linux")]
            if mptcp {
                tracing::warn!(
                    "Native MPTCP is not supported by the current kernel ({}), falling back to regular TCP.",
                    e
                );
                return Socket::new(domain, Type::STREAM, Some(Protocol::TCP));
            }
            Err(e)
        })?;

    socket.set_nonblocking(true)?;

    socket.set_reuse_address(true)?;

    #[cfg(unix)]
    {
        socket.set_reuse_port(true)?;
    }

    socket.bind(&addr.into())?;

    socket.listen(1024)?;

    let listener = TcpListener::from_std(socket.into())?;

    Ok(listener)
}
